package decosys

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// smartipd's PHY power-down (interference-audit B6, R8b). smartipd is kept
// (it is the unit's DHCP client), and on the master its "AP mode dhcp
// detect_fail" path runs `ethctl <port> phy-power down` (smartipd strings:
// 'ethctl %s phy-power down 2>&1 1>/dev/null', '##### disconnect eth
// port %d'). TP-Link brings the PHY back from awnd's link events and its
// detect-success path, neither of which can run under the takeover (awnd is
// stopped, and no DHCP answer arrives over a PHY that is off): a gateway
// that was down once (a fibre cut on the UCG) left every unit's Ethernet
// PHYs powered off for good, across reboots, until a factory reset.
//
// So once smartipd is seen powering a port down (its log line, or an
// `ethctl ... phy-power down` child the watch reports), and once no
// `ethctl ... phy-power` runs any more, a port that still has no carrier
// PHYSettle later and that ethctl reports powered down gets `ethctl
// <port> phy-power up`:
//
//   - a running ethctl is never interrupted (watch.go) and no repair is
//     planned while any `ethctl ... phy-power` runs (TP-Link's own down,
//     sleep 1, up replugs: 03-lanv6 replug_brlan_device at a lanv6 ifup,
//     B5, and /usr/lib/disconnect_lan.sh); the settle runs from the last
//     time one was seen, so a replug's own "up" always comes first;
//   - nothing while TP-Link's boot scripts or a firmware upgrade run
//     (Guard): the boot chain powers every PHY down on purpose
//     (/etc/init.d/phyLinkDown) and up again later;
//   - the PHY state is read with `ethctl <port> phy-power` ("Interface
//     eth1 phy power status is down."): a port reported powered up is left
//     alone (no carrier there is a cable, not smartipd); an unreadable
//     state falls back to the carrier alone;
//   - at most one power-up per port per PHYRetry, logged as an ALERT and
//     reported as a Finding (KindPHY), so a smartipd that keeps powering a
//     port down does not get a fight every pass;
//   - a log line that names no port (smartipd's "disconnect eth port %d"
//     gives a switch port number, its "detect_fail" none) makes every
//     Ethernet port of the unit (/sys/class/net/eth*) a candidate: each is
//     still checked for carrier and PHY state before anything runs.
//
// Command syntax, from the X20 firmware's /sbin/ethctl usage text: `ethctl
// <interface> phy-power [<up|down>] [port <sub_port#>]` (no argument: the
// status). The X20's two Ethernet ports are eth0 and eth1 (B5).
const (
	// DefaultPHYSettle: a powered-down port without carrier this long after
	// the last ethctl phy-power is powered up (Options.PHYSettle).
	DefaultPHYSettle = 30 * time.Second
	// DefaultPHYRetry: the shortest time between two power-ups of one port
	// (Options.PHYRetry).
	DefaultPHYRetry = 5 * time.Minute
)

// phyTrigger matches the smartipd log lines (already filtered by
// smartipLog) after which the Ethernet PHYs are checked.
var phyTrigger = regexp.MustCompile(`(?i)phy-power down|disconnect eth|detect_fail|dial down`)

// ethIfName is an Ethernet port's netdev name; ethInLine finds them in a
// log line.
var (
	ethIfName = regexp.MustCompile(`^eth[0-9]+$`)
	ethInLine = regexp.MustCompile(`\beth[0-9]+\b`)
)

// phyStatus is ethctl's PHY power status line.
var phyStatus = regexp.MustCompile(`phy power status is (up|down)`)

// phyPort is the repair state of one Ethernet port.
type phyPort struct {
	since  time.Time // evidence of a power-down first seen (zero: nothing to check)
	busy   time.Time // an ethctl phy-power for this port last seen running
	upAt   time.Time // the last power-up run
	waited bool      // "rate-limited" logged for the current evidence
}

// ethctlPHY reports whether argv runs `ethctl <if> phy-power [op]`
// (directly, or as a `sh -c` line as smartipd's system() does), with the
// interface ("" when it is not an Ethernet port name) and op ("" for a
// status read).
func ethctlPHY(argv []string) (ifc, op string, ok bool) {
	argv = program(argv)
	if len(argv) > 2 && slices.Contains(shells, path.Base(argv[0])) && argv[1] == "-c" {
		f := strings.Fields(argv[2])
		i := slices.IndexFunc(f, func(a string) bool { return path.Base(a) == "ethctl" })
		if i < 0 {
			return "", "", false
		}
		argv = f[i:]
	}
	if len(argv) < 2 || path.Base(argv[0]) != "ethctl" {
		return "", "", false
	}
	i := slices.Index(argv, "phy-power")
	if i < 1 {
		return "", "", false
	}
	if i >= 2 && ethIfName.MatchString(argv[1]) {
		ifc = argv[1]
	}
	if i+1 < len(argv) && (argv[i+1] == "up" || argv[i+1] == "down") {
		op = argv[i+1]
	}
	return ifc, op, true
}

// ethPorts lists the unit's Ethernet ports (/sys/class/net/eth<N>).
func (m *Manager) ethPorts() []string {
	ents, err := os.ReadDir(filepath.Join(m.o.Root, "sys/class/net"))
	if err != nil {
		return nil
	}
	var ports []string
	for _, e := range ents {
		if ethIfName.MatchString(e.Name()) {
			ports = append(ports, e.Name())
		}
	}
	return ports
}

// phyPower reads a port's PHY power state with ethctl: "up", "down", or ""
// when it cannot be read.
func (m *Manager) phyPower(ctx context.Context, ethctl, port string) string {
	out, err := m.o.Run.Run(ctx, ethctl, port, "phy-power")
	if err != nil {
		return ""
	}
	if s := phyStatus.FindStringSubmatch(string(out)); s != nil {
		return s[1]
	}
	return ""
}

func (m *Manager) phySettle() time.Duration {
	if m.o.PHYSettle > 0 {
		return m.o.PHYSettle
	}
	return DefaultPHYSettle
}

func (m *Manager) phyRetry() time.Duration {
	if m.o.PHYRetry > 0 {
		return m.o.PHYRetry
	}
	return DefaultPHYRetry
}

// phySteps records this pass's evidence (the running ethctl processes and
// the new smartipd log lines) and returns the power-up steps due. Callers
// hold m.mu.
func (m *Manager) phySteps(ctx context.Context, procs []proc, g Guard, lines []string) []Step {
	now := m.now()
	busy := false
	for _, pr := range procs {
		ifc, op, ok := ethctlPHY(pr.argv)
		if !ok {
			continue
		}
		busy = true
		if ifc == "" {
			continue
		}
		st := m.phy[ifc]
		st.busy = now
		if op == "down" && st.since.IsZero() {
			st.since, st.waited = now, false
		}
		m.phy[ifc] = st
	}
	for _, l := range lines {
		if !phyTrigger.MatchString(l) {
			continue
		}
		var ports []string
		for _, w := range ethInLine.FindAllString(l, -1) {
			if !slices.Contains(ports, w) {
				ports = append(ports, w)
			}
		}
		if len(ports) == 0 {
			ports = m.ethPorts()
		}
		for _, p := range ports {
			if st := m.phy[p]; st.since.IsZero() {
				st.since, st.waited = now, false
				m.phy[p] = st
			}
		}
	}
	if busy || len(g.Boot) > 0 || len(g.Upgrade) > 0 {
		return nil
	}
	var due []string
	for _, p := range slices.Sorted(maps.Keys(m.phy)) {
		st := m.phy[p]
		if !st.since.IsZero() && now.Sub(later(st.since, st.busy)) >= m.phySettle() {
			due = append(due, p)
		}
	}
	if len(due) == 0 {
		return nil
	}
	ethctl := m.bin("ethctl")
	if !strings.HasPrefix(ethctl, "/") {
		m.note("no-ethctl", "ethctl not found: a PHY smartipd powered down is not powered up again (B6)")
		return nil
	}
	var steps []Step
	for _, p := range due {
		st := m.phy[p]
		if m.carrier(p) {
			st.since = time.Time{}
			m.phy[p] = st
			continue
		}
		power := m.phyPower(ctx, ethctl, p)
		if power == "up" {
			// powered, no link: a cable or the far end, not smartipd
			st.since = time.Time{}
			m.phy[p] = st
			continue
		}
		if !st.upAt.IsZero() && now.Sub(st.upAt) < m.phyRetry() {
			if !st.waited {
				st.waited = true
				m.o.Logf("decosys: ALERT: %s has no link and its PHY is %s again (powered up %s ago): the next power-up waits until %s after that one",
					p, orUnknown(power), now.Sub(st.upAt).Round(time.Second), m.phyRetry())
				m.phy[p] = st
			}
			continue
		}
		why := fmt.Sprintf("smartipd powered its PHY down (B6); PHY %s and no carrier %s after the last ethctl", orUnknown(power), m.phySettle())
		cmd := []string{ethctl, p, "phy-power", "up"}
		steps = append(steps, Step{Kind: KindPHY, Target: p, Reason: why, Cmd: cmd,
			do: func(ctx context.Context) error {
				m.o.Logf("decosys: ALERT: %s: %s: powering it up", p, why)
				_, err := m.o.Run.Run(ctx, cmd[0], cmd[1:]...)
				st := m.phy[p]
				st.upAt = m.now()
				if err == nil {
					st.since, st.waited = time.Time{}, false
				}
				m.phy[p] = st
				return err
			}})
	}
	return steps
}

// later is the later of two times.
func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func orUnknown(s string) string {
	if s == "" {
		return "state unknown"
	}
	return "powered " + s
}

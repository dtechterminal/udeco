package decosys

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/dtechterminal/udeco/internal/unit"
)

// Watch kinds: report-only findings (Finding.Kind) that are not steps.
const (
	WatchSmartIP  = "smartip"     // smartipd logged a disconnect, clear ip, phy-power or udhcpc restart
	WatchProcess  = "process"     // a 'wifi disconn*' or 'ethctl ... phy-power' process is running
	WatchDHCPD    = "dhcpd-other" // a DHCP server on a bridge other than br-lan (not killed)
	WatchHook     = "hook"        // the boot hook is missing (stock: the persist_shell.sh include; udeco firmware: an rc.d link) or a stock one is back on udeco firmware
	WatchCrond    = "crond"       // crond is not running (stock: no cron supervision)
	WatchApsd     = "apsd"        // apsd is not running (R19: reported, not restarted)
	WatchImsnoop  = "imsnoop"     // imsnoop restarted or is not running
	WatchWorkMode = "work_mode"   // /tmp/work_mode changed since the first Enforce
	WatchUnitIP   = "unit-ip"     // UnitIP is not on br-lan
	WatchQdisc    = "qdisc-other" // a root qdisc on br-lan that is not TP-Link's htb 2:
	WatchError    = "watch-error" // a watch could not read its input (ip, tc)
)

const (
	firewallConfig = "/etc/config/firewall"
	persistScript  = "/data/persist_shell.sh"
	workModeFile   = "/tmp/work_mode"
	// logLines is how much of logd's ring each pass reads (logread -l).
	logLines = "200"
)

// lanAddrs returns the IPv4 addresses (CIDR) on the LAN bridge, or ok=false
// when ip is not available.
func (m *Manager) lanAddrs(ctx context.Context) (addrs []string, ok bool, err error) {
	ip := m.bin("ip")
	if !strings.HasPrefix(ip, "/") {
		m.note("no-ip", "ip not found: the br-lan address watch (R8a) is off")
		return nil, false, nil
	}
	out, err := m.o.Run.Run(ctx, ip, "-o", "-4", "addr", "show", "dev", m.o.LANDev)
	if err != nil {
		return nil, false, fmt.Errorf("ip addr show %s: %w", m.o.LANDev, err)
	}
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		for i := 0; i+1 < len(f); i++ {
			if f[i] == "inet" {
				if _, _, err := net.ParseCIDR(f[i+1]); err == nil {
					addrs = append(addrs, f[i+1])
				}
				break
			}
		}
	}
	return addrs, true, nil
}

// addrIP returns the address part of a CIDR.
func addrIP(cidr string) string {
	ip, _, _ := strings.Cut(cidr, "/")
	return ip
}

// addrSteps deletes IPv4 addresses on br-lan that are not the unit's lease
// (R8a; on udeco firmware only forbidden ones, below). TP-Link's netifd holds the lan config 192.168.0.1/22, the
// gateway's own address, and re-adds it on a netifd respawn or ifup (B5):
// br-lan would then answer ARP for the gateway.
//
// Lock-out safety:
//   - UnitIP counts as the lease only when it is neither the gateway's nor
//     the controller's address (a reading taken while TP-Link's default was
//     back would otherwise make the alias "the lease" and delete the real
//     one), nor when it is link-local; a LANCIDR inside 169.254.0.0/16
//     counts as unknown (the link-local fallback ahead of a lease that
//     came after it is no lease and no LAN);
//   - an address equal to the gateway's or the controller's is always
//     deleted (that one is always wrong);
//   - any other address is deleted only while the lease is on br-lan, and
//     never when it lies inside LANCIDR (or LANCIDR is unknown): that can
//     be a new lease the agent has not been told about yet (a DHCP change
//     racing SetLAN), and deleting it would cut the unit off;
//   - after a delete the lease is checked and re-added if the kernel dropped
//     it with the deleted address;
//   - when the gateway's/controller's addresses are the only IPv4 on br-lan
//     (netifd's 192.168.0.1/22 before smartipd has a lease), a replacement
//     step runs first (addrReplaceStep) and the deletes run only once it
//     put another address on br-lan: the unit never ends without IPv4;
//   - on udeco firmware (dhcpOwnsLAN) only forbidden addresses are
//     deleted (the gateway's, the controller's and TP-Link's default
//     TPLinkDefaultIP): the agent's DHCP client owns the lease and adds a
//     new one before it deletes the old, so an address outside LANCIDR
//     can be the new lease. After a delete the client's address
//     (Options.DHCPAddr) is put back only when the kernel took it with
//     the deleted one, as its secondary (same network, same mask length:
//     promote_secondaries is off), and only while it is still the
//     client's: one the client left stays off, nothing else would ever
//     remove it (leaseBack).
func (m *Manager) addrSteps(ctx context.Context) ([]Step, []Finding, error) {
	addrs, ok, err := m.lanAddrs(ctx)
	if !ok || err != nil {
		return nil, nil, err
	}
	lease := m.o.UnitIP
	if lease == m.o.GatewayIP || lease == m.o.ControllerIP {
		lease = ""
	}
	var lan *net.IPNet
	if m.o.LANCIDR != "" {
		_, lan, _ = net.ParseCIDR(m.o.LANCIDR)
	}
	// the link-local fallback (169.254.x.y/16) is never the lease, nor its
	// /16 the LAN: both count as unknown, so nothing is deleted for lying
	// outside 169.254.0.0/16 (the real lease, which came after it)
	if ip := net.ParseIP(lease); ip != nil && ip.IsLinkLocalUnicast() {
		lease = ""
	}
	if lan != nil && lan.IP.IsLinkLocalUnicast() {
		lan = nil
	}
	var unit string
	for _, a := range addrs {
		if lease != "" && addrIP(a) == lease {
			unit = a
		}
	}
	notes := m.edge(WatchUnitIP, "unit-ip", m.o.UnitIP != "" && unit == "",
		fmt.Sprintf("the unit's lease %s is not on %s (have %v): only the gateway's address is removed", m.o.UnitIP, m.o.LANDev, addrs))
	var steps []Step
	tplinkDefault := func(a string) bool { return dhcpOwnsLAN && addrIP(a) == TPLinkDefaultIP }
	isBad := func(a string) bool {
		return ForbiddenUnitAddr(addrIP(a), m.o.GatewayIP, m.o.ControllerIP) || tplinkDefault(a)
	}
	// the gateway's/controller's addresses are all br-lan has: get another
	// one before any goes
	var repl *addrRepl
	if len(addrs) > 0 && !slices.ContainsFunc(addrs, func(a string) bool { return !isBad(a) }) {
		repl = &addrRepl{}
		steps = append(steps, m.addrReplaceStep(addrs, isBad, repl))
	}
	for _, a := range addrs {
		ip := addrIP(a)
		bad := isBad(a)
		inLAN := lan == nil || lan.Contains(net.ParseIP(ip))
		if a == unit || !bad && (dhcpOwnsLAN || unit == "" || inLAN) {
			continue
		}
		why := "not the unit's lease " + lease + " and outside " + m.o.LANCIDR
		switch {
		case bad && !ForbiddenUnitAddr(ip, m.o.GatewayIP, m.o.ControllerIP):
			why = "TP-Link's default " + TPLinkDefaultIP + ", never the unit's: br-lan would answer ARP for it"
		case bad:
			why = "the gateway's/controller's own address: br-lan would answer ARP for it"
		}
		cmd := []string{m.bin("ip"), "addr", "del", a, "dev", m.o.LANDev}
		steps = append(steps, Step{Kind: KindAddr, Target: m.o.LANDev + " " + a, Reason: why, Cmd: cmd,
			do: func(ctx context.Context) error {
				keep, what := unit, "lease"
				if repl != nil {
					if repl.cidr == "" {
						m.o.Logf("decosys: ALERT: %s is the last IPv4 on %s and no replacement could be added: left in place, so the unit keeps an address", a, m.o.LANDev)
						return fmt.Errorf("%s left on %s: no replacement IPv4", a, m.o.LANDev)
					}
					keep, what = repl.cidr, "replacement address"
				}
				m.o.Logf("decosys: ALERT: foreign address %s on %s (%s): deleting", a, m.o.LANDev, why)
				_, err := m.o.Run.Run(ctx, cmd[0], cmd[1:]...)
				if repl == nil && dhcpOwnsLAN {
					return errors.Join(err, m.leaseBack(ctx, a, unit))
				}
				if keep == "" {
					return err
				}
				// Deleting a primary can take its secondaries with it.
				now, _, rerr := m.lanAddrs(ctx)
				if rerr == nil && !slices.Contains(now, keep) {
					m.o.Logf("decosys: ALERT: %s %s left %s with %s: re-adding", what, keep, m.o.LANDev, a)
					_, aerr := m.o.Run.Run(ctx, cmd[0], "addr", "add", keep, "brd", "+", "dev", m.o.LANDev)
					err = errors.Join(err, aerr)
				}
				return errors.Join(err, rerr)
			}})
	}
	return steps, notes, nil
}

// The one-shot lease of addrReplaceStep: its udhcpc script and PID file,
// in the agent's run directory (ramfs).
var (
	replScript = path.Join(unit.RunDir, "udhcpc-addr.sh")
	replPID    = path.Join(unit.RunDir, "udhcpc-addr.pid")
)

// replNoPath is the PATH udhcpc runs with. TP-Link's udhcpc (busybox
// 1.22.1, patched) runs `ubus send smartip '...'` through system() on its
// state changes; with no PATH it finds no ubus, so smartipd never hears of
// this lease. The script calls ip by its absolute path.
const replNoPath = "/dev/null"

// addrRepl is the outcome of a replacement step, read by the deletes
// planned with it: the CIDR it left on br-lan ("" none).
type addrRepl struct{ cidr string }

// leaseBackTries bounds leaseBack's rounds: each one after the first
// follows the DHCP client to a new lease.
const leaseBackTries = 3

// leaseBack puts the DHCP client's address back on LANDev after addrSteps
// deleted a (udeco firmware). With promote_secondaries off (the kernel's
// default; udeco firmware does not set it, and an X20 reads 0 for all,
// default and br-lan) deleting a primary deletes its secondaries: the
// addresses added after it in its network with its mask length. The
// client's address can be one. It is put back only when it is such a
// secondary of a (a network that merely holds it, 192.168.0.1/22 around a
// /24 lease, is not) and is still the client's (Options.DHCPAddr; unit's
// without it): the client reports a new lease before it deletes the old
// one, and an old lease put back after the client took it off would stay
// for good, since on udeco firmware nothing deletes a non-forbidden
// address but the client, which deletes only its own. The client is read
// before br-lan, so an address it reports and br-lan lacks was gone
// after the client added it. Should the client move on while its old
// lease goes back, that comes off again and the new one is looked at.
func (m *Manager) leaseBack(ctx context.Context, a, unit string) error {
	cur := func() string {
		if m.o.DHCPAddr != nil {
			if c, ok := m.o.DHCPAddr(); ok {
				return c
			}
		}
		return unit
	}
	ip := m.bin("ip")
	var errs []error
	for range leaseBackTries {
		keep := cur()
		if keep == "" {
			break
		}
		now, _, err := m.lanAddrs(ctx)
		if err != nil || slices.Contains(now, keep) {
			return errors.Join(append(errs, err)...)
		}
		if !kernelSecondary(a, keep) {
			m.o.Logf("decosys: lease %s is not on %s, but was no secondary of %s: the DHCP client's to put back, not re-added", keep, m.o.LANDev, a)
			break
		}
		m.o.Logf("decosys: ALERT: lease %s left %s with %s: re-adding", keep, m.o.LANDev, a)
		if _, err := m.o.Run.Run(ctx, ip, "addr", "add", keep, "brd", "+", "dev", m.o.LANDev); err != nil {
			return errors.Join(append(errs, err)...)
		}
		if cur() == keep {
			break
		}
		// the client left keep meanwhile; its delete may have come first
		m.o.Logf("decosys: %s is no longer the DHCP client's lease: taking it off again", keep)
		if _, err := m.o.Run.Run(ctx, ip, "addr", "del", keep, "dev", m.o.LANDev); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// kernelSecondary: deleting a takes b with it when a is a primary and b
// its secondary, which the kernel makes of an address in a's network with
// a's mask length (not merely one a's network holds).
func kernelSecondary(a, b string) bool {
	_, na, err := net.ParseCIDR(a)
	if err != nil {
		return false
	}
	_, nb, err := net.ParseCIDR(b)
	if err != nil {
		return false
	}
	return na.IP.Equal(nb.IP) && slices.Equal(na.Mask, nb.Mask)
}

// TPLinkDefaultIP is TP-Link's lan default (netifd's 192.168.0.1/22, B5)
// and the CFE's recovery address: never the unit's. On udeco firmware
// addrSteps deletes it from br-lan and the DHCP client refuses it.
const TPLinkDefaultIP = "192.168.0.1"

// ForbiddenUnitAddr is the rule addrSteps applies to br-lan: the unit
// never holds the gateway's or the controller's address (br-lan would
// answer ARP for it). udeco firmware's DHCP client (internal/dhcpc)
// refuses such a lease by the same rule.
func ForbiddenUnitAddr(ip, gateway, controller string) bool {
	return ip != "" && (ip == gateway || ip == controller)
}

// LinkLocalCIDR is the link-local fallback address for mac (replLinkLocal),
// shared with udeco firmware's DHCP client.
func LinkLocalCIDR(mac string) (string, bool) { return replLinkLocal(mac) }

// replLinkLocal is the fallback replacement: 169.254.<b4>.<b5>/16 from the
// last two bytes of mac (RFC 3927 hosts are 169.254.1.0-169.254.254.255,
// so the third byte is kept within 1..254). ok is false when mac is not a
// MAC address.
func replLinkLocal(mac string) (cidr string, ok bool) {
	hw, err := net.ParseMAC(strings.TrimSpace(mac))
	if err != nil || len(hw) < 2 {
		return "", false
	}
	x, y := hw[len(hw)-2], hw[len(hw)-1]
	x = min(max(x, 1), 254)
	return fmt.Sprintf("169.254.%d.%d/16", x, y), true
}

// replScriptText is the address-only udhcpc script: on a lease it adds the
// address to the interface, nothing else (no routes, no DNS, nothing
// removed on deconfig, no /etc/udhcpc.user). prefix is used when udhcpc
// gives no mask.
func replScriptText(ip string, prefix int) string {
	return fmt.Sprintf(`#!/bin/sh
# udeco (decosys addrReplaceStep): one-shot lease, address only.
case "$1" in
bound|renew)
	[ -n "$ip" ] && %s addr add "$ip/${mask:-%d}" brd + dev "$interface"
	;;
esac
exit 0
`, ip, prefix)
}

// addrReplaceStep puts another IPv4 address on br-lan when the gateway's
// or controller's addresses (bad) are all it has, before addrSteps deletes
// them: a one-shot DHCP lease (udhcpc -n -q with the address-only script,
// no release on exit), else replLinkLocal from br-lan's MAC. It records
// the address in repl; without one the deletes leave the addresses alone.
func (m *Manager) addrReplaceStep(addrs []string, bad func(string) bool, repl *addrRepl) Step {
	ipBin := m.bin("ip")
	udhcpc, env := m.bin("udhcpc"), m.bin("env")
	prefix := 24
	if _, lan, err := net.ParseCIDR(m.o.LANCIDR); err == nil {
		prefix, _ = lan.Mask.Size()
	}
	dhcp := strings.HasPrefix(udhcpc, "/") && strings.HasPrefix(env, "/")
	cmd := []string{env, "PATH=" + replNoPath, udhcpc, "-i", m.o.LANDev, "-f", "-q", "-n", "-t", "3", "-T", "2",
		"-s", replScript, "-p", replPID}
	if !dhcp {
		cmd = []string{ipBin, "addr", "add", "169.254.x.y/16", "brd", "+", "dev", m.o.LANDev}
	}
	why := fmt.Sprintf("%v is all the IPv4 %s has: a one-shot DHCP lease (else a 169.254/16 address) before it goes, so the unit keeps an address", addrs, m.o.LANDev)
	other := func(as []string) string {
		for _, a := range as {
			if !bad(a) {
				return a
			}
		}
		return ""
	}
	return Step{Kind: KindAddr, Target: m.o.LANDev + " replacement", Reason: why, Cmd: cmd,
		do: func(ctx context.Context) error {
			m.o.Logf("decosys: ALERT: %s: getting a replacement address first", why)
			var errs []error
			if dhcp {
				err := os.MkdirAll(filepath.Join(m.o.Root, unit.RunDir), 0o700)
				if err == nil {
					err = os.WriteFile(filepath.Join(m.o.Root, replScript), []byte(replScriptText(ipBin, prefix)), 0o700)
				}
				if err == nil {
					_, err = m.o.Run.Run(ctx, cmd[0], cmd[1:]...)
				}
				errs = append(errs, err)
				now, _, rerr := m.lanAddrs(ctx)
				errs = append(errs, rerr)
				if a := other(now); rerr == nil && a != "" {
					m.o.Logf("decosys: %s: DHCP lease %s added", m.o.LANDev, a)
					repl.cidr = a
					return nil
				}
			} else {
				m.note("no-udhcpc", "udhcpc or env not found: a last address on br-lan is replaced with a 169.254/16 one only")
			}
			mac, err := os.ReadFile(filepath.Join(m.o.Root, "sys/class/net", m.o.LANDev, "address"))
			ll, ok := replLinkLocal(string(mac))
			if err != nil || !ok {
				return errors.Join(append(errs, fmt.Errorf("%s: no MAC address for a 169.254/16 address: %v", m.o.LANDev, err))...)
			}
			if _, err := m.o.Run.Run(ctx, ipBin, "addr", "add", ll, "brd", "+", "dev", m.o.LANDev); err != nil {
				return errors.Join(append(errs, fmt.Errorf("ip addr add %s: %w", ll, err))...)
			}
			m.o.Logf("decosys: ALERT: %s: no DHCP lease: %s added", m.o.LANDev, ll)
			repl.cidr = ll
			return nil
		}}
}

// dhcpServers are DHCP server programs. The unit is an AP: nothing on it
// serves DHCP. smartipd starts udhcpd on br-lan when the master's DHCP
// detection fails (B6), with the gateway's own address as router.
var dhcpServers = []string{"udhcpd", "dhcpd"}

// dhcpdIface returns the interface a DHCP server serves, "" when unknown.
func (m *Manager) dhcpdIface(argv []string) string {
	if path.Base(argv[0]) == "dhcpd" { // ISC: interfaces are the trailing arguments
		for _, a := range argv[1:] {
			if a == m.o.LANDev {
				return a
			}
		}
		return ""
	}
	// busybox: udhcpd [-fS] [-I ADDR] [-a MSEC] [-P PORT] [CONFFILE]
	conf := "/etc/udhcpd.conf"
	for i := 1; i < len(argv); i++ {
		switch a := argv[i]; {
		case a == "-I" || a == "-a" || a == "-P":
			i++
		case !strings.HasPrefix(a, "-"):
			conf = a
		}
	}
	b, err := os.ReadFile(filepath.Join(m.o.Root, conf))
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "interface" {
			return f[1]
		}
	}
	return ""
}

// dhcpdSteps kills DHCP servers on br-lan (or on an interface it cannot
// tell, which on an AP is br-lan) and reports the others.
func (m *Manager) dhcpdSteps(procs []proc) ([]Step, []Finding) {
	var steps []Step
	var notes []Finding
	for _, pr := range procs {
		if !slices.Contains(dhcpServers, path.Base(pr.argv[0])) {
			continue
		}
		ifc := m.dhcpdIface(pr.argv)
		if ifc != "" && ifc != m.o.LANDev {
			if m.cond(fmt.Sprintf("pid:%d:dhcpd", pr.pid), "on") {
				notes = append(notes, Finding{Kind: WatchDHCPD, Detail: fmt.Sprintf("pid %d serves %s: %s", pr.pid, ifc, strings.Join(pr.argv, " "))})
			}
			continue
		}
		argv0 := pr.argv[0]
		s := m.killStep(path.Base(argv0), "DHCP server on "+m.o.LANDev+" (a rogue server for the whole LAN)",
			[]int{pr.pid}, func(a []string) bool { return a[0] == argv0 })
		s.Kind = KindDHCPD
		steps = append(steps, s)
	}
	return steps, notes
}

// cond records the state of a watch condition and reports whether it
// changed since the last pass (edge triggering, so a lasting condition is
// reported once, and again when it clears).
func (m *Manager) cond(key, state string) bool {
	if m.conds[key] == state {
		return false
	}
	if state == "" {
		delete(m.conds, key)
	} else {
		m.conds[key] = state
	}
	return true
}

// edge returns a finding when the condition key changes: detail when it
// appears, "cleared" when it goes away.
func (m *Manager) edge(kind, key string, on bool, detail string) []Finding {
	state := ""
	if on {
		state = detail
	}
	if !m.cond(key, state) {
		return nil
	}
	if !on {
		detail = "cleared"
	}
	return []Finding{{Kind: kind, Detail: detail}}
}

// smartipAlarm matches the smartipd log lines that mean it acted on the
// LAN or the radios (audit B6, R8b).
var smartipAlarm = regexp.MustCompile(`(?i)disconnect|clear ip|phy-power|restart udhcpc`)

// watch runs the report-only checks (R8b, R10, R19). Callers hold m.mu.
func (m *Manager) watch(ctx context.Context, procs []proc) []Finding {
	var res []Finding
	running := func(base string) []int {
		var pids []int
		for _, pr := range procs {
			if path.Base(program(pr.argv)[0]) == base {
				pids = append(pids, pr.pid)
			}
		}
		return pids
	}

	// smartipd's children that act on clients or the uplink (B6). Never
	// killed: cutting 'ethctl phy-power down/up' half way leaves the PHY down.
	for _, pr := range procs {
		argv := program(pr.argv)
		b := path.Base(argv[0])
		if b == "wifi" && slices.ContainsFunc(argv[1:], func(a string) bool { return strings.HasPrefix(a, "disconn") }) ||
			b == "ethctl" && slices.Contains(argv[1:], "phy-power") {
			res = append(res, m.edge(WatchProcess, fmt.Sprintf("proc-%d", pr.pid), true,
				fmt.Sprintf("pid %d: %s", pr.pid, strings.Join(pr.argv, " ")))...)
		}
	}
	// Per-process conditions end with their process.
	for k := range m.conds {
		if rest, ok := strings.CutPrefix(k, "pid:"); ok {
			pid, _, _ := strings.Cut(rest, ":")
			if !slices.ContainsFunc(procs, func(p proc) bool { return fmt.Sprint(p.pid) == pid }) {
				delete(m.conds, k)
			}
		}
	}

	res = append(res, m.smartipLog(ctx)...)

	res = append(res, m.bootHook()...)
	crond := "crond is not running: nothing restarts the agent or /data/dropbear"
	if !stockBootHook {
		crond = "crond is not running: no cron job runs (procd, not cron, restarts the agent)"
	}
	res = append(res, m.edge(WatchCrond, "crond", len(running("crond")) == 0, crond)...)
	res = append(res, m.edge(WatchApsd, "apsd", len(running("apsd")) == 0,
		"apsd is not running (not restarted: TP-Link's bridge port typing is unmanaged)")...)

	ims := running("imsnoop")
	res = append(res, m.edge(WatchImsnoop, "imsnoop", len(ims) == 0, "imsnoop is not running")...)
	if len(ims) > 0 {
		if m.imsnoopPID != 0 && ims[0] != m.imsnoopPID {
			res = append(res, Finding{Kind: WatchImsnoop, Detail: fmt.Sprintf("imsnoop restarted (pid %d -> %d): br-lan multicast tables rebuilt", m.imsnoopPID, ims[0])})
		}
		m.imsnoopPID = ims[0]
	}

	// The role smartipd and apsd act on (R10b). Frozen once awnd is stopped.
	wm, err := os.ReadFile(filepath.Join(m.o.Root, workModeFile))
	cur := strings.TrimSpace(string(wm))
	if errors.Is(err, fs.ErrNotExist) {
		cur = "(missing)"
	}
	if m.workMode == nil {
		m.workMode = &cur
	}
	res = append(res, m.edge(WatchWorkMode, "work_mode", cur != *m.workMode,
		fmt.Sprintf("%s changed from %s to %s", workModeFile, *m.workMode, cur))...)

	return res
}

// smartipLog reports new smartipd alarm lines from logd's ring.
func (m *Manager) smartipLog(ctx context.Context) []Finding {
	lr := m.bin("logread")
	if !strings.HasPrefix(lr, "/") {
		m.note("no-logread", "logread not found: the smartipd log watch (R8b) is off")
		return nil
	}
	out, err := m.o.Run.Run(ctx, lr, "-l", logLines)
	if err != nil {
		m.note("logread-err", fmt.Sprintf("logread: %v (smartipd log watch skipped)", err))
		return nil
	}
	var res []Finding
	now := map[string]bool{}
	for _, l := range strings.Split(string(out), "\n") {
		if !strings.Contains(strings.ToLower(l), "smartip") || !smartipAlarm.MatchString(l) {
			continue
		}
		now[l] = true
		if !m.logSeen[l] {
			res = append(res, Finding{Kind: WatchSmartIP, Detail: strings.TrimSpace(l)})
		}
	}
	m.logSeen = now // lines that left the ring cannot come back
	return res
}

// imageHooks are udeco firmware's own boot hooks: the rc.d links
// tools/deco-fw/build.sh makes for the overlay's init scripts
// (firmware/deco-x20/overlay/etc/init.d, START=NN).
var imageHooks = []struct{ link, init string }{
	{"S13udeco-rescue", "udeco-rescue"}, // the boot watchdog
	{"S90udeco", "udeco"},               // the agent
}

// bootHook watches the boot hook (B11, R10h).
//
// Stock firmware: without the firewall include for persist_shell.sh
// nothing starts /data/dropbear or the agent after a reboot.
//
// udeco firmware: (a) "hook", an rc.d link of imageHooks that is missing or
// points elsewhere (or its init script is gone): the next reboot comes up
// without the agent or the watchdog; (b) "hook-stock", the stock
// deployment's hook is back, a firewall include or a cron line that runs
// from /data or /tp_data (udeco-defaults deletes them at boot, I6). The
// two are separate conditions, so one clearing does not hide the other.
func (m *Manager) bootHook() []Finding {
	fw, fwErr := os.ReadFile(filepath.Join(m.o.Root, firewallConfig))
	if stockBootHook {
		hook := fwErr == nil && slices.Contains(includes(fw), persistScript)
		return m.edge(WatchHook, "hook", !hook,
			"no firewall include runs "+persistScript+": the next reboot comes up without root SSH or the agent")
	}
	var missing []string
	for _, h := range imageHooks {
		dst, err := os.Readlink(filepath.Join(m.o.Root, "/etc/rc.d", h.link))
		if err != nil || path.Base(dst) != h.init || !m.exists("/etc/init.d/"+h.init) {
			missing = append(missing, "/etc/rc.d/"+h.link+" -> ../init.d/"+h.init)
		}
	}
	res := m.edge(WatchHook, "hook", len(missing) > 0,
		"rc.d link "+strings.Join(missing, ", ")+" is missing: the next reboot comes up without the agent or its boot watchdog")
	var stock []string
	for _, p := range includes(fw) {
		if underData(p) {
			stock = append(stock, "firewall include "+p)
		}
	}
	cron, _ := m.readLines(crontabPath)
	for _, l := range cron {
		if isDataCron(l) {
			stock = append(stock, "cron "+cronProgram(cronCommand(l)))
		}
	}
	return append(res, m.edge(WatchHook, "hook-stock", len(stock) > 0,
		"the stock deployment's boot hook is back: "+strings.Join(stock, ", ")+
			" (udeco firmware never runs code from /data or /tp_data; udeco-defaults removes it at boot)")...)
}

// includes returns the paths of a uci firewall config's include sections.
func includes(conf []byte) []string {
	var ps []string
	in := false
	for _, l := range bytes.Split(conf, []byte("\n")) {
		f := strings.Fields(string(l))
		if len(f) == 0 {
			continue
		}
		switch {
		case f[0] == "config":
			in = len(f) >= 2 && f[1] == "include"
		case in && f[0] == "option" && len(f) >= 3 && f[1] == "path":
			ps = append(ps, strings.Trim(f[2], `'"`))
		}
	}
	return ps
}

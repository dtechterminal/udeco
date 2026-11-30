package decosys

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	ethctlBin = "/sbin/ethctl"
	// the smartipd line of the outage: no port named, every port is checked
	detectFail = "Sat Nov 28 03:12:09 2026 daemon.err smartip: [smartip_handle_detect_fail 512]  AP mode dhcp detect_fail to make dhcpd on."
)

// phyStatusOut is ethctl's answer to `ethctl <port> phy-power`.
func phyStatusOut(port, state string) string {
	return "    Interface " + port + " phy power status is " + state + ".\n"
}

// phyUnit is a taken-over unit with two Ethernet ports, ethctl and a clock
// the test moves. eth0 has carrier, eth1 has none.
type phyUnit struct {
	t     *testing.T
	u     *fakeUnit
	r     *fakeRun
	m     *Manager
	clock time.Time
	base  map[int][]string
	// uptime is /proc/uptime for each pass ("" none: setProcs clears /proc)
	uptime string
}

func newPHYUnit(t *testing.T) *phyUnit {
	u, r, m := watchUnit(t)
	u.write(ethctlBin[1:], "")
	u.write("sys/class/net/eth0/carrier", "1\n")
	u.write("sys/class/net/eth1/carrier", "0\n")
	r.set(addrShow, ipLine("192.168.0.205/24"), nil)
	p := &phyUnit{t: t, u: u, r: r, m: m, clock: time.Date(2026, 11, 28, 3, 12, 0, 0, time.UTC),
		base: keepProcs(readProcsFixture(t, "205"), "192.168.0.1")}
	m.now = func() time.Time { return p.clock }
	return p
}

// pass moves the clock by d, sets the extra processes, runs one Enforce and
// returns the ethctl commands it ran and the PHY findings.
func (p *phyUnit) pass(d time.Duration, extra map[int][]string) (cmds []string, found []Finding) {
	p.t.Helper()
	p.clock = p.clock.Add(d)
	ps := maps.Clone(p.base)
	maps.Copy(ps, extra)
	p.u.setProcs(ps)
	if p.uptime != "" {
		p.u.write("proc/uptime", p.uptime)
	}
	rep, err := p.m.Enforce(context.Background())
	if err != nil {
		p.t.Fatal(err)
	}
	for _, c := range p.r.take() {
		if strings.HasPrefix(c, ethctlBin) {
			cmds = append(cmds, c)
		}
	}
	for _, f := range rep.Foreign {
		if f.Kind == KindPHY {
			found = append(found, f)
		}
	}
	return cmds, found
}

var smartipDown = map[int][]string{950: {"ethctl", "eth1", "phy-power", "down"}}

// B6: smartipd powers eth1 down. Nothing runs while its ethctl runs, nor
// for PHYSettle after it; then eth1, still without carrier and reported
// powered down, is powered up (an ALERT and a KindPHY finding). eth0, which
// the port-less detect_fail line also makes a candidate, has carrier and is
// left alone (not even queried).
func TestPHYPowerUpAfterSmartipd(t *testing.T) {
	p := newPHYUnit(t)
	p.r.set(logreadCmd, detectFail+"\n", nil)
	p.r.set(ethctlBin+" eth1 phy-power", phyStatusOut("eth1", "down"), nil)
	var logs []string
	p.m.o.Logf = func(f string, a ...any) { logs = append(logs, f) }

	cmds, _ := p.pass(0, smartipDown)
	diff(t, cmds, nil)
	cmds, _ = p.pass(5*time.Second, smartipDown) // still running
	diff(t, cmds, nil)
	cmds, _ = p.pass(29*time.Second, nil) // 29 s after the last ethctl
	diff(t, cmds, nil)
	cmds, found := p.pass(time.Second, nil)
	diff(t, cmds, []string{ethctlBin + " eth1 phy-power", ethctlBin + " eth1 phy-power up"})
	if len(found) != 1 || !found[0].Fixed || !strings.HasPrefix(found[0].Detail, "eth1: ") || p.m.Counts()[KindPHY] != 1 {
		t.Errorf("findings %v counts %v", found, p.m.Counts())
	}
	if !slices.ContainsFunc(logs, func(l string) bool { return strings.Contains(l, "ALERT") && strings.Contains(l, "powering it up") }) {
		t.Errorf("no ALERT logged: %q", logs)
	}
	// done: the evidence is used up
	cmds, _ = p.pass(time.Minute, nil)
	diff(t, cmds, nil)
}

// A port smartipd keeps powering down is powered up at most once per
// PHYRetry (logged once while it waits).
func TestPHYPowerUpRateLimit(t *testing.T) {
	p := newPHYUnit(t)
	p.r.set(ethctlBin+" eth1 phy-power", phyStatusOut("eth1", "down"), nil)
	p.pass(0, smartipDown)
	if cmds, _ := p.pass(DefaultPHYSettle, nil); len(cmds) != 2 {
		t.Fatalf("first power-up: %v", cmds)
	}
	// smartipd again, 1 minute later
	p.pass(time.Minute, smartipDown)
	cmds, _ := p.pass(DefaultPHYSettle, nil)
	diff(t, cmds, []string{ethctlBin + " eth1 phy-power"}) // checked, not powered
	for range 3 {
		cmds, _ = p.pass(time.Minute, nil)
		diff(t, cmds, []string{ethctlBin + " eth1 phy-power"})
	}
	// 5 min after the first power-up
	cmds, _ = p.pass(30*time.Second, nil)
	diff(t, cmds, []string{ethctlBin + " eth1 phy-power", ethctlBin + " eth1 phy-power up"})
}

// No action on a port that is fine: carrier back, or a PHY ethctl reports
// powered up (no carrier there is a cable or the far end). TP-Link's own
// replug (down, sleep 1, up) ends powered up, so it is never fought.
func TestPHYLeavesWorkingPorts(t *testing.T) {
	p := newPHYUnit(t)
	p.r.set(ethctlBin+" eth1 phy-power", phyStatusOut("eth1", "up"), nil)
	p.pass(0, smartipDown)
	p.pass(time.Second, map[int][]string{951: {"/bin/sh", "-c", "ethctl eth1 phy-power up 2>&1 1>/dev/null"}})
	cmds, _ := p.pass(DefaultPHYSettle, nil)
	diff(t, cmds, []string{ethctlBin + " eth1 phy-power"})
	cmds, _ = p.pass(time.Hour, nil)
	diff(t, cmds, nil)

	// carrier back before the settle ends: not even queried
	p.pass(0, smartipDown)
	p.u.write("sys/class/net/eth1/carrier", "1\n")
	cmds, _ = p.pass(DefaultPHYSettle, nil)
	diff(t, cmds, nil)
}

// Nothing while TP-Link's boot scripts run (the boot chain powers every
// PHY down on purpose, /etc/init.d/phyLinkDown), nor while any ethctl
// phy-power runs (on any port), even long past the settle.
func TestPHYWaitsForBootAndEthctl(t *testing.T) {
	p := newPHYUnit(t)
	p.r.set(ethctlBin+" eth1 phy-power", phyStatusOut("eth1", "down"), nil)
	p.pass(0, smartipDown)
	boot := map[int][]string{960: {"/bin/sh", "/etc/rc.common", "/etc/rc.d/S99zz", "boot"}}
	cmds, _ := p.pass(time.Minute, boot)
	diff(t, cmds, nil)
	other := map[int][]string{961: {"/sbin/ethctl", "eth0", "phy-power", "up"}}
	cmds, _ = p.pass(time.Minute, other)
	diff(t, cmds, nil)
	cmds, _ = p.pass(time.Minute, nil)
	diff(t, cmds, []string{ethctlBin + " eth1 phy-power", ethctlBin + " eth1 phy-power up"})
}

// The boot chain's hold ends at BootHoldMax of uptime: an rc.d script that
// never returns (S45firewall sourcing a launcher that never came back, so
// S84 wanDetection never powered the PHYs up) no longer keeps the repair
// off. Below it, or with no readable uptime, the boot chain still holds.
func TestPHYBootHoldExpires(t *testing.T) {
	boot := map[int][]string{960: {"/bin/sh", "/etc/rc.common", "/etc/rc.d/S45firewall", "boot"}}
	up := []string{ethctlBin + " eth1 phy-power", ethctlBin + " eth1 phy-power up"}
	for _, c := range []struct {
		name, uptime string
		want         []string
	}{
		{"past the give-up", "601.37 1150.20\n", up},
		{"exactly the give-up", "600.00 1150.20\n", up},
		{"early boot", "100.00 180.11\n", nil},
		{"just below", "599.99 1150.20\n", nil},
		{"unreadable uptime", "", nil},
		{"garbage uptime", "x y\n", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newPHYUnit(t)
			p.uptime = c.uptime
			p.r.set(ethctlBin+" eth1 phy-power", phyStatusOut("eth1", "down"), nil)
			var logs []string
			p.m.o.Logf = func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }
			both := maps.Clone(boot)
			maps.Copy(both, smartipDown)
			p.pass(0, both)
			cmds, found := p.pass(DefaultPHYSettle, boot)
			diff(t, cmds, c.want)
			if (len(found) > 0) != (c.want != nil) {
				t.Errorf("findings %v", found)
			}
			expired := slices.ContainsFunc(logs, func(l string) bool { return strings.Contains(l, "no longer holds") })
			if expired != (c.want != nil) {
				t.Errorf("expiry logged %v: %q", expired, logs)
			}
		})
	}
	// an upgrade in flight still holds, whatever the uptime
	p := newPHYUnit(t)
	p.uptime = "5000.00 9000.00\n"
	p.r.set(ethctlBin+" eth1 phy-power", phyStatusOut("eth1", "down"), nil)
	p.u.write("tmp/firmware_upgrade_flag", "1")
	p.pass(0, smartipDown)
	cmds, _ := p.pass(time.Hour, nil)
	diff(t, cmds, nil)
}

// With no smartipd line and no ethctl child, a port without carrier whose
// PHY ethctl reports powered down (the boot chain's phyLinkDown, never
// undone) is found by the sweep and powered up after the settle; then not
// again before PHYRetry. A port that has carrier is never queried.
func TestPHYSweepWithoutLogLine(t *testing.T) {
	p := newPHYUnit(t)
	p.r.set(ethctlBin+" eth1 phy-power", phyStatusOut("eth1", "down"), nil)
	cmds, _ := p.pass(0, nil) // swept: a candidate, settling
	diff(t, cmds, nil)
	cmds, _ = p.pass(29*time.Second, nil)
	diff(t, cmds, nil)
	cmds, found := p.pass(time.Second, nil)
	diff(t, cmds, []string{ethctlBin + " eth1 phy-power", ethctlBin + " eth1 phy-power up"})
	if len(found) != 1 || !found[0].Fixed || !strings.Contains(found[0].Detail, "sweep") {
		t.Errorf("findings %v", found)
	}
	// still down (the fake says so): the next sweep comes PHYRetry after
	// the last one, and the power-up waits for its settle
	cmds, _ = p.pass(4*time.Minute, nil)
	diff(t, cmds, nil)
	cmds, _ = p.pass(time.Minute, nil) // 5 min after the last sweep
	diff(t, cmds, nil)
	cmds, _ = p.pass(DefaultPHYSettle, nil)
	diff(t, cmds, []string{ethctlBin + " eth1 phy-power", ethctlBin + " eth1 phy-power up"})
}

// The sweep leaves alone: a port in the loop guard's record, a PHY ethctl
// reports powered up (no cable; read at most once per PHYRetry) or whose
// state it cannot read, and every port while any ethctl phy-power runs or
// the boot chain holds.
func TestPHYSweepLeavesAlone(t *testing.T) {
	t.Run("loop guard", func(t *testing.T) {
		p := newPHYUnit(t)
		p.m.o.LoopGuardFile = "/tmp/udeco/loopguard"
		p.u.write("tmp/udeco/loopguard", "eth1 lldp\n")
		p.r.set(ethctlBin+" eth1 phy-power", phyStatusOut("eth1", "down"), nil)
		for range 4 {
			cmds, _ := p.pass(10*time.Minute, nil)
			diff(t, cmds, nil)
		}
	})
	for _, c := range []struct {
		name string
		out  string
		err  error
	}{
		{"powered up", phyStatusOut("eth1", "up"), nil},
		{"unreadable", "", errors.New("exit status 1")},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newPHYUnit(t)
			p.r.set(ethctlBin+" eth1 phy-power", c.out, c.err)
			p.pass(0, nil)
			cmds, _ := p.pass(DefaultPHYSettle, nil)
			diff(t, cmds, []string{ethctlBin + " eth1 phy-power"})
			for range 4 { // 4 min: no new sweep yet
				cmds, _ = p.pass(time.Minute, nil)
				diff(t, cmds, nil)
			}
			cmds, _ = p.pass(30*time.Second, nil) // swept again
			diff(t, cmds, nil)
			cmds, _ = p.pass(DefaultPHYSettle, nil)
			diff(t, cmds, []string{ethctlBin + " eth1 phy-power"})
		})
	}
	t.Run("ethctl running or boot", func(t *testing.T) {
		p := newPHYUnit(t)
		p.uptime = "200.00 300.00\n"
		p.r.set(ethctlBin+" eth1 phy-power", phyStatusOut("eth1", "down"), nil)
		other := map[int][]string{961: {"/sbin/ethctl", "eth0", "phy-power"}}
		boot := map[int][]string{960: {"/bin/sh", "/etc/rc.common", "/etc/rc.d/S45firewall", "boot"}}
		for _, extra := range []map[int][]string{other, other, boot, boot} {
			cmds, _ := p.pass(time.Minute, extra)
			diff(t, cmds, nil)
		}
		// both gone: swept now, powered up after the settle
		cmds, _ := p.pass(time.Minute, nil)
		diff(t, cmds, nil)
		cmds, _ = p.pass(DefaultPHYSettle, nil)
		diff(t, cmds, []string{ethctlBin + " eth1 phy-power", ethctlBin + " eth1 phy-power up"})
	})
}

// An unreadable PHY state falls back to the carrier; a failed power-up is
// retried after PHYRetry and does not fail Enforce. PHYSettle and PHYRetry
// come from Options.
func TestPHYUnknownStateAndFailure(t *testing.T) {
	p := newPHYUnit(t)
	p.m.o.PHYSettle, p.m.o.PHYRetry = 10*time.Second, time.Minute
	p.r.set(ethctlBin+" eth1 phy-power", "", errors.New("exit status 1"))
	p.r.set(ethctlBin+" eth1 phy-power up", "", errors.New("exit status 1"))
	p.r.set(logreadCmd, "Sat Nov 28 03:12:09 2026 daemon.notice smartip: ethctl eth1 phy-power down\n", nil)
	p.pass(0, nil)
	cmds, found := p.pass(10*time.Second, nil)
	diff(t, cmds, []string{ethctlBin + " eth1 phy-power", ethctlBin + " eth1 phy-power up"})
	if len(found) != 1 || found[0].Fixed {
		t.Errorf("failed power-up reported as %v", found)
	}
	cmds, _ = p.pass(30*time.Second, nil)
	diff(t, cmds, []string{ethctlBin + " eth1 phy-power"})
	p.r.set(ethctlBin+" eth1 phy-power up", "", nil)
	cmds, _ = p.pass(30*time.Second, nil)
	diff(t, cmds, []string{ethctlBin + " eth1 phy-power", ethctlBin + " eth1 phy-power up"})
	cmds, _ = p.pass(time.Hour, nil)
	diff(t, cmds, nil)
}

// Plan does not consume the evidence, and without any no command runs.
func TestPHYPlanAndQuiet(t *testing.T) {
	p := newPHYUnit(t)
	cmds, _ := p.pass(time.Hour, nil)
	diff(t, cmds, nil)
	p.pass(0, smartipDown)
	p.clock = p.clock.Add(time.Minute)
	p.u.setProcs(p.base)
	steps, err := p.m.Plan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(steps, func(s Step) bool { return s.Kind == KindPHY }) {
		t.Errorf("plan: %v", steps)
	}
	p.r.take()
	cmds, _ = p.pass(0, nil)
	diff(t, cmds, []string{ethctlBin + " eth1 phy-power", ethctlBin + " eth1 phy-power up"})
}

func TestEthctlPHY(t *testing.T) {
	for _, c := range []struct {
		argv    []string
		ifc, op string
		ok      bool
	}{
		{[]string{"ethctl", "eth1", "phy-power", "down"}, "eth1", "down", true},
		{[]string{"/sbin/ethctl", "eth0", "phy-power", "up"}, "eth0", "up", true},
		{[]string{"ethctl", "eth0", "phy-power"}, "eth0", "", true},
		{[]string{"sh", "-c", "ethctl eth1 phy-power down 2>&1 1>/dev/null"}, "eth1", "down", true},
		{[]string{"ethctl", "../x", "phy-power", "down"}, "", "down", true},
		{[]string{"ethctl", "eth0", "eee", "off"}, "", "", false},
		{[]string{"sh", "-c", "ifconfig eth1 down"}, "", "", false},
		{[]string{"/bin/sh", "/usr/lib/disconnect_lan.sh"}, "", "", false},
	} {
		ifc, op, ok := ethctlPHY(c.argv)
		if ifc != c.ifc || op != c.op || ok != c.ok {
			t.Errorf("%q: %q %q %v, want %q %q %v", c.argv, ifc, op, ok, c.ifc, c.op, c.ok)
		}
	}
}

package decosys

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	ipBin      = "/usr/sbin/ip"
	tcBin      = "/usr/sbin/tc"
	logreadBin = "/sbin/logread"
	addrShow   = ipBin + " -o -4 addr show dev br-lan"
	qdiscShow  = tcBin + " qdisc show dev br-lan"
	logreadCmd = logreadBin + " -l 200"
)

// ipLine renders one 'ip -o -4 addr show' line as on .205.
func ipLine(cidr string) string {
	return "15: br-lan    inet " + cidr + " brd 192.168.0.255 scope global br-lan\\       valid_lft forever preferred_lft forever\n"
}

// watchUnit is a quiet, taken-over 205 with the watch tools present.
func watchUnit(t *testing.T) (*fakeUnit, *fakeRun, *Manager) {
	t.Helper()
	u := newUnit(t, "205")
	u.setProcs(keepProcs(readProcsFixture(t, "205"), "192.168.0.1"))
	if stockBootHook {
		u.write("etc/crontabs/root", "* * * * * sh /data/persist_shell.sh\n")
		u.write("etc/config/firewall", "config include\n    option type 'script'\n    option path '/data/persist_shell.sh'\n")
	} else {
		imageRoot(u)
	}
	u.write("tmp/work_mode", `{"work_mode":"RE"}`)
	for _, b := range []string{ipBin, tcBin, logreadBin} {
		u.write(b[1:], "")
	}
	r := newFakeRun()
	m := New(Options{Root: u.root, Run: r, ControllerIP: "192.168.0.1", GatewayIP: "192.168.0.1",
		LANCIDR: "192.168.0.0/24", UnitIP: "192.168.0.205"})
	m.triggersClean, m.triggersAt = true, time.Now()
	return u, r, m
}

// imageRoot gives a fake unit udeco firmware's boot: the image's init
// scripts and their rc.d links (imageHooks), no stock hook (udeco-defaults
// removed it), and an empty crontab.
func imageRoot(u *fakeUnit) {
	u.t.Helper()
	u.write("etc/crontabs/root", "")
	u.write("etc/config/firewall", "config include\n    option path '/etc/firewall.user'\n")
	for _, h := range imageHooks {
		u.write("etc/init.d/"+h.init, "#!/bin/sh /etc/rc.common\n")
		imageLink(u, h.link, h.init)
	}
}

// imageLink makes /etc/rc.d/<link> -> ../init.d/<init>, as build.sh does.
func imageLink(u *fakeUnit, link, init string) {
	u.t.Helper()
	p := filepath.Join(u.root, "etc/rc.d", link)
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.Remove(p)
	if err := os.Symlink("../init.d/"+init, p); err != nil {
		u.t.Fatal(err)
	}
}

// breakHook takes this build's boot hook away: the include no longer runs
// persist_shell.sh (stock), or the agent's rc.d link goes (udeco firmware).
func breakHook(u *fakeUnit) {
	u.t.Helper()
	if stockBootHook {
		u.write("etc/config/firewall", "config include\n    option path '/etc/firewall.user'\n")
		return
	}
	u.rm("etc/rc.d/S90udeco")
}

// fixHook puts it back.
func fixHook(u *fakeUnit) {
	u.t.Helper()
	if stockBootHook {
		u.write("etc/config/firewall", "config include\n    option path '/data/persist_shell.sh'\n")
		return
	}
	imageLink(u, "S90udeco", "udeco")
}

func kinds(fs []Finding) []string {
	var k []string
	for _, f := range fs {
		k = append(k, f.Kind)
	}
	return k
}

// R8a: the lan default 192.168.0.1/22 (the gateway's own address) is
// deleted; the lease stays.
func TestAddrWatchDeletesAlias(t *testing.T) {
	_, r, m := watchUnit(t)
	r.on(addrShow, ipLine("192.168.0.205/24")+ipLine("192.168.0.1/22"), nil)
	r.on(addrShow, ipLine("192.168.0.205/24"), nil)
	rep, err := m.Enforce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	diff(t, r.take(), []string{addrShow, qdiscShow, logreadCmd,
		ipBin + " addr del 192.168.0.1/22 dev br-lan", addrShow})
	if !slices.Contains(kinds(rep.Foreign), KindAddr) || m.Counts()[KindAddr] != 1 {
		t.Errorf("foreign %v counts %v", rep.Foreign, m.Counts())
	}
}

// If deleting the alias took the lease with it, the lease is re-added
// (the lease went on after the alias, in its network with its mask
// length: the kernel made it the alias's secondary).
func TestAddrWatchReaddsLease(t *testing.T) {
	_, r, m := watchUnit(t)
	r.on(addrShow, ipLine("192.168.0.1/24")+ipLine("192.168.0.205/24"), nil)
	r.on(addrShow, "", nil)
	if _, err := m.Enforce(context.Background()); err != nil {
		t.Fatal(err)
	}
	diff(t, r.take(), []string{addrShow, qdiscShow, logreadCmd,
		ipBin + " addr del 192.168.0.1/24 dev br-lan", addrShow,
		ipBin + " addr add 192.168.0.205/24 brd + dev br-lan"})
}

const (
	envBin    = "/usr/bin/env"
	udhcpcBin = "/sbin/udhcpc"
	// udhcpcOnce is the replacement step's one-shot lease
	udhcpcOnce = envBin + " PATH=/dev/null " + udhcpcBin + " -i br-lan -f -q -n -t 3 -T 2 -s /tmp/udeco/udhcpc-addr.sh -p /tmp/udeco/udhcpc-addr.pid"
)

// The gateway's address is still deleted when it is the last IPv4 on
// br-lan (netifd's 192.168.0.1/22 before smartipd has a lease), but a
// replacement comes first, so the unit never ends with no IPv4: a one-shot
// DHCP lease (address-only script, no PATH so TP-Link's udhcpc cannot tell
// smartipd), else 169.254.<b4>.<b5>/16 from br-lan's MAC. Without either
// the address stays.
func TestAddrWatchLastAddressReplaced(t *testing.T) {
	alias := ipLine("192.168.0.1/22")
	del := ipBin + " addr del 192.168.0.1/22 dev br-lan"
	for _, c := range []struct {
		name    string
		dhcp    bool   // udhcpc and env present
		lease   bool   // the one-shot lease arrives
		mac     string // br-lan's MAC ("" none)
		repl    string // the replacement address
		want    []string
		deleted bool
	}{
		{name: "dhcp lease", dhcp: true, lease: true, mac: "50:91:e3:12:34:56", repl: "192.168.0.205/24",
			want:    []string{udhcpcOnce, addrShow, del, addrShow},
			deleted: true},
		{name: "no lease: link-local", dhcp: true, mac: "50:91:e3:12:34:56", repl: "169.254.52.86/16",
			want:    []string{udhcpcOnce, addrShow, ipBin + " addr add 169.254.52.86/16 brd + dev br-lan", del, addrShow},
			deleted: true},
		{name: "link-local third byte kept in range", dhcp: true, mac: "50:91:e3:12:00:ff", repl: "169.254.1.255/16",
			want:    []string{udhcpcOnce, addrShow, ipBin + " addr add 169.254.1.255/16 brd + dev br-lan", del, addrShow},
			deleted: true},
		{name: "no udhcpc: link-local", mac: "50:91:e3:12:ff:07", repl: "169.254.254.7/16",
			want:    []string{ipBin + " addr add 169.254.254.7/16 brd + dev br-lan", del, addrShow},
			deleted: true},
		{name: "no replacement: the address stays", dhcp: true,
			want: []string{udhcpcOnce, addrShow}},
	} {
		t.Run(c.name, func(t *testing.T) {
			u, r, m := watchUnit(t)
			m.o.UnitIP = ""
			if c.dhcp {
				u.write(envBin[1:], "")
				u.write(udhcpcBin[1:], "")
			}
			if c.mac != "" {
				u.write("sys/class/net/br-lan/address", c.mac+"\n")
			}
			r.on(addrShow, alias, nil) // the plan's reading: one address
			if c.dhcp {                // after udhcpc
				if c.lease {
					r.on(addrShow, alias+ipLine("192.168.0.205/24"), nil)
				} else {
					r.on(addrShow, alias, nil)
				}
			}
			// after the delete: the replacement is still there
			r.on(addrShow, ipLine(c.repl), nil)
			rep, err := m.Enforce(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, cmd := range r.take() {
				if !strings.HasPrefix(cmd, tcBin) && !strings.HasPrefix(cmd, logreadBin) {
					got = append(got, cmd)
				}
			}
			diff(t, got[1:], c.want) // got[0] is the plan's reading
			var addr []Step
			for _, s := range rep.Steps {
				if s.Kind == KindAddr {
					addr = append(addr, s)
				}
			}
			if len(addr) != 2 || addr[0].Target != "br-lan replacement" || addr[1].Target != "br-lan 192.168.0.1/22" {
				t.Fatalf("addr steps %v", addr)
			}
			if (addr[0].Err == nil) != c.deleted || (addr[1].Err == nil) != c.deleted {
				t.Errorf("step errors %v / %v, want success %v", addr[0].Err, addr[1].Err, c.deleted)
			}
			if c.dhcp {
				sc := u.read("tmp/udeco/udhcpc-addr.sh")
				for _, w := range []string{"bound|renew)", ipBin + ` addr add "$ip/${mask:-24}" brd + dev "$interface"`, "exit 0"} {
					if !strings.Contains(sc, w) {
						t.Errorf("udhcpc script lacks %q:\n%s", w, sc)
					}
				}
				for _, bad := range []string{"deconfig", "route", "resolv", "udhcpc.user", "ubus"} {
					if strings.Contains(sc, bad) {
						t.Errorf("udhcpc script has %q:\n%s", bad, sc)
					}
				}
			}
		})
	}
	// a second address, the unit's lease or not, means no replacement
	_, r, m := watchUnit(t)
	m.o.UnitIP = ""
	r.on(addrShow, ipLine("192.168.0.77/24")+alias, nil)
	steps, err := m.Plan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var addr []string
	for _, s := range steps {
		if s.Kind == KindAddr {
			addr = append(addr, s.Target)
		}
	}
	diff(t, addr, []string{"br-lan 192.168.0.1/22"})

	// the replacement taken away with the deleted address is put back
	u, r, m := watchUnit(t)
	m.o.UnitIP = ""
	u.write("sys/class/net/br-lan/address", "50:91:e3:12:34:56\n")
	r.on(addrShow, alias, nil)
	r.on(addrShow, "", nil)
	if _, err := m.Enforce(context.Background()); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, cmd := range r.take() {
		if strings.Contains(cmd, " addr add ") || strings.Contains(cmd, " addr del ") {
			got = append(got, cmd)
		}
	}
	diff(t, got, []string{ipBin + " addr add 169.254.52.86/16 brd + dev br-lan", del,
		ipBin + " addr add 169.254.52.86/16 brd + dev br-lan"})
}

func TestReplLinkLocal(t *testing.T) {
	for _, c := range []struct{ mac, want string }{
		{"50:91:e3:12:34:56", "169.254.52.86/16"},
		{"50:91:E3:12:00:00", "169.254.1.0/16"},
		{"50:91:e3:12:ff:ff", "169.254.254.255/16"},
		{"02:66:77:55:55:10", "169.254.85.16/16"},
	} {
		if got, ok := replLinkLocal(c.mac + "\n"); !ok || got != c.want {
			t.Errorf("%s: %q %v, want %q", c.mac, got, ok, c.want)
		}
	}
	for _, bad := range []string{"", "not a mac", "50:91"} {
		if got, ok := replLinkLocal(bad); ok {
			t.Errorf("%q: %q", bad, got)
		}
	}
}

// Without the lease on br-lan (or with no UnitIP) only the gateway's own
// address goes: deleting anything else could cut the unit off.
func TestAddrWatchLockoutSafe(t *testing.T) {
	for _, unitIP := range []string{"", "192.168.0.99"} {
		_, r, m := watchUnit(t)
		m.o.UnitIP = unitIP
		r.on(addrShow, ipLine("192.168.0.205/24")+ipLine("10.0.0.5/8")+ipLine("192.168.0.1/22"), nil)
		rep, err := m.Enforce(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		var dels []string
		for _, c := range r.take() {
			if strings.Contains(c, " addr del ") || strings.Contains(c, " addr add ") {
				dels = append(dels, c)
			}
		}
		diff(t, dels, []string{ipBin + " addr del 192.168.0.1/22 dev br-lan"})
		if hasUnit := slices.Contains(kinds(rep.Foreign), WatchUnitIP); hasUnit != (unitIP != "") {
			t.Errorf("UnitIP %q: foreign %v", unitIP, rep.Foreign)
		}
	}
}

// The link-local fallback told as the unit's address (169.254.x.y ahead of
// a lease that came after it) is no lease and its /16 no LAN: the real
// lease, outside 169.254.0.0/16, is never deleted for it, nor anything else
// but the gateway's own address.
func TestAddrWatchLinkLocalUnitIP(t *testing.T) {
	for _, lan := range []string{"169.254.0.0/16", "192.168.0.0/24"} {
		_, r, m := watchUnit(t)
		m.o.UnitIP, m.o.LANCIDR = "169.254.38.252", lan
		r.on(addrShow, ipLine("169.254.38.252/16")+ipLine("192.168.0.232/24")+ipLine("10.0.0.5/8"), nil)
		if _, err := m.Enforce(context.Background()); err != nil {
			t.Fatal(err)
		}
		var dels []string
		for _, c := range r.take() {
			if strings.Contains(c, " addr del ") || strings.Contains(c, " addr add ") {
				dels = append(dels, c)
			}
		}
		diff(t, dels, nil)
	}
	_, r, m := watchUnit(t)
	m.o.UnitIP, m.o.LANCIDR = "192.168.0.232", "169.254.0.0/16"
	r.on(addrShow, ipLine("192.168.0.232/24")+ipLine("192.168.0.77/24"), nil)
	if _, err := m.Enforce(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, c := range r.take() {
		if strings.Contains(c, " addr del ") {
			t.Errorf("a link-local LANCIDR deleted %s", c)
		}
	}
}

// Lease-change race and a lease that is really the gateway's alias: an
// address inside LANCIDR other than the gateway's/controller's is never
// deleted, one outside it is (while the lease is on br-lan), and a UnitIP
// equal to the gateway's or controller's address is never taken as the
// lease (it would keep TP-Link's 192.168.0.1/22 and delete the real lease).
func TestAddrWatchLeaseRace(t *testing.T) {
	cases := []struct {
		name, unitIP, addrs string
		want                []string
	}{
		{"new lease not told yet", "192.168.0.205", ipLine("192.168.0.205/24") + ipLine("192.168.0.77/24"), nil},
		{"outside the LAN", "192.168.0.205", ipLine("192.168.0.205/24") + ipLine("10.0.0.5/8"),
			[]string{ipBin + " addr del 10.0.0.5/8 dev br-lan"}},
		{"UnitIP is the gateway's", "192.168.0.1", ipLine("192.168.0.1/22") + ipLine("192.168.0.205/24") + ipLine("10.0.0.5/8"),
			[]string{ipBin + " addr del 192.168.0.1/22 dev br-lan"}},
	}
	if dhcpOwnsLAN {
		// udeco firmware: the address outside the LAN can be the DHCP
		// client's new lease (TestAddrWatchFirmwareLeaseMove)
		cases[1].want = nil
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, r, m := watchUnit(t)
			m.o.UnitIP = tc.unitIP
			r.on(addrShow, tc.addrs, nil)
			if _, err := m.Enforce(context.Background()); err != nil {
				t.Fatal(err)
			}
			var dels []string
			for _, c := range r.take() {
				if strings.Contains(c, " addr del ") || strings.Contains(c, " addr add ") {
					dels = append(dels, c)
				}
			}
			diff(t, dels, tc.want)
		})
	}
	// a controller on another address is protected the same way
	_, r, m := watchUnit(t)
	m.o.ControllerIP, m.o.UnitIP = "192.168.0.9", "192.168.0.9"
	r.on(addrShow, ipLine("192.168.0.9/24")+ipLine("192.168.0.205/24"), nil)
	if _, err := m.Enforce(context.Background()); err != nil {
		t.Fatal(err)
	}
	var dels []string
	for _, c := range r.take() {
		if strings.Contains(c, " addr del ") {
			dels = append(dels, c)
		}
	}
	diff(t, dels, []string{ipBin + " addr del 192.168.0.9/24 dev br-lan"})
}

// R8: a udhcpd on br-lan is killed (smartipd's FAP fallback, B6); one on
// another bridge is only reported.
func TestDHCPDWatch(t *testing.T) {
	u, r, m := watchUnit(t)
	ps := keepProcs(readProcsFixture(t, "205"), "192.168.0.1")
	ps[700] = []string{"udhcpd", "-f", "/tmp/udhcpd_lan.conf"}
	ps[701] = []string{"/usr/sbin/udhcpd", "/tmp/udhcpd_guest.conf"}
	u.setProcs(ps)
	u.write("tmp/udhcpd_lan.conf", "start 192.168.0.100\nend 192.168.0.250\ninterface br-lan\nopt router 192.168.0.1\n")
	u.write("tmp/udhcpd_guest.conf", "interface br-guest\n")
	rep, err := m.Enforce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	calls := r.take()
	if !slices.Contains(calls, "/bin/kill 700") || slices.ContainsFunc(calls, func(c string) bool { return strings.Contains(c, "701") }) {
		t.Errorf("calls %q: want pid 700 killed, 701 left", calls)
	}
	k := kinds(rep.Foreign)
	if !slices.Contains(k, KindDHCPD) || !slices.Contains(k, WatchDHCPD) {
		t.Errorf("foreign kinds %v", k)
	}
	// The other bridge's server is reported once, not every pass.
	u.setProcs(map[int][]string{1: {"/sbin/procd"}, 701: ps[701], 2: {"/usr/sbin/crond"}, 3: {"/usr/bin/apsd"}, 4: {"/usr/sbin/imsnoop"}})
	rep, _ = m.Enforce(context.Background())
	if slices.Contains(kinds(rep.Foreign), WatchDHCPD) {
		t.Errorf("reported again: %v", rep.Foreign)
	}
}

// R8b: smartipd's alarm lines are reported once each; its routine lines
// (the boot alias removal) are not.
func TestSmartipLogWatch(t *testing.T) {
	_, r, m := watchUnit(t)
	l1 := "Wed Nov 18 22:23:30 2026 daemon.notice smartip: !!ip addr del!! 192.168.0.1"
	l2 := "Wed Nov 18 23:40:01 2026 daemon.notice smartip: lan ip change to another subnet, disconnect all sta"
	l3 := "Wed Nov 18 23:41:01 2026 daemon.notice smartip: ethctl eth1 phy-power down"
	r.on(logreadCmd, l1+"\n"+l2+"\n", nil)
	r.on(logreadCmd, l1+"\n"+l2+"\n"+l3+"\n", nil)
	var got []string
	for range 3 {
		rep, err := m.Enforce(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range rep.Foreign {
			if f.Kind == WatchSmartIP {
				got = append(got, f.Detail)
			}
		}
	}
	diff(t, got, []string{l2, l3})
}

// R10/R19: lasting conditions are reported when they appear and when they
// clear; apsd is never restarted; an imsnoop restart and a work_mode change
// are reported; a 'wifi disconnsta' child is reported, not killed.
func TestWatchConditions(t *testing.T) {
	u, r, m := watchUnit(t)
	r.on(addrShow, ipLine("192.168.0.205/24"), nil)
	ctx := context.Background()
	if rep, _ := m.Enforce(ctx); len(rep.Foreign) != 0 {
		t.Fatalf("quiet unit reports %v", rep.Foreign)
	}
	base := keepProcs(readProcsFixture(t, "205"), "192.168.0.1")
	ps := map[int][]string{}
	for pid, argv := range base {
		if len(argv) > 0 && (filepath.Base(argv[0]) == "apsd" || filepath.Base(argv[0]) == "imsnoop") {
			continue
		}
		ps[pid] = argv
	}
	ps[900] = []string{"/usr/sbin/imsnoop", "-d", "-C", "/tmp/ims.conf"}
	ps[901] = []string{"/bin/sh", "/sbin/wifi", "disconnsta", "lan"}
	u.setProcs(ps)
	breakHook(u)
	u.write("tmp/work_mode", `{"work_mode":"HAP"}`)
	rep, err := m.Enforce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	k := kinds(rep.Foreign)
	slices.Sort(k)
	diff(t, k, []string{WatchApsd, WatchHook, WatchImsnoop, WatchProcess, WatchWorkMode})
	for _, c := range r.take() {
		if strings.Contains(c, "apsd") || strings.Contains(c, " 901") {
			t.Errorf("acted on a report-only condition: %q", c)
		}
	}
	// Unchanged: nothing new.
	if rep, _ := m.Enforce(ctx); len(rep.Foreign) != 0 {
		t.Errorf("repeated: %v", rep.Foreign)
	}
	// Cleared.
	u.setProcs(base)
	fixHook(u)
	rep, _ = m.Enforce(ctx)
	var cleared []string
	for _, f := range rep.Foreign {
		if f.Detail == "cleared" {
			cleared = append(cleared, f.Kind)
		}
	}
	slices.Sort(cleared)
	diff(t, cleared, []string{WatchApsd, WatchHook})
	if c := m.Counts(); c[WatchHook] != 2 || c[WatchApsd] != 2 {
		t.Errorf("counts %v", c)
	}
}

// R10: once taken over, a TP-Link daemon that comes back is stopped again
// and reported as foreign.
func TestForeignAfterTakeover(t *testing.T) {
	stockLists(t) // the TP-Link stop lists (services_stock.go)
	u, r, m := watchUnit(t)
	ctx := context.Background()
	if _, err := m.Enforce(ctx); err != nil {
		t.Fatal(err)
	}
	ps := keepProcs(readProcsFixture(t, "205"), "192.168.0.1")
	ps[4000] = []string{"/usr/sbin/nrd"}
	u.setProcs(ps)
	r.on("/bin/ubus call service list", `{"nrd":{}}`, nil)
	rep, err := m.Enforce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(rep.Foreign, func(f Finding) bool { return f.Kind == KindStop && f.Fixed && strings.Contains(f.Detail, "nrd") }) {
		t.Errorf("foreign %v", rep.Foreign)
	}
	if m.Counts()[KindStop] != 1 {
		t.Errorf("counts %v", m.Counts())
	}
}

// D13/R24: TP-Link's htb on br-lan is saved and deleted at takeover and
// replayed by Restore.
func TestQdiscTakeoverAndRestore(t *testing.T) {
	u, r, m := watchUnit(t)
	ctx := context.Background()
	// 'tc ... show dev br-lan' as read on .205.
	r.on(qdiscShow, "qdisc htb 2: root refcnt 2 r2q 10 default 202 direct_packets_stat 0\n"+
		"qdisc sfq 202: parent 2:202 limit 127p quantum 1514b depth 127 divisor 1024 perturb 10sec \n", nil)
	r.on(tcBin+" class show dev br-lan", "class htb 2:202 parent 2:2 leaf 202: prio 3 rate 1024Mbit ceil 1024Mbit burst 129408b cburst 129408b \n"+
		"class htb 2:2 root rate 317440Kbit ceil 317440Kbit burst 41267b cburst 41267b \n", nil)
	rep, err := m.Enforce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(r.take(), tcBin+" qdisc del dev br-lan root") || len(rep.Steps) != 1 || rep.Steps[0].Kind != KindQdisc {
		t.Fatalf("steps %v", rep.Steps)
	}
	if !strings.Contains(u.read("etc/udeco/qos.br-lan.tplink"), "class htb 2:2 root rate 317440Kbit") {
		t.Error("qdisc tree not saved")
	}

	r.set(qdiscShow, "qdisc noqueue 0: root refcnt 2 \n", nil)
	for _, b := range []string{ipt, ip6t} {
		r.on(b+" -w -C OUTPUT -j UDECO-OUT", "", errExit1)
		r.on(b+" -w -S UDECO-OUT", "", errExit1)
		r.on(b+" -w -C INPUT -j UDECO-IN", "", errExit1)
		r.on(b+" -w -S UDECO-IN", "", errExit1)
	}
	if err := m.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	var tc []string
	for _, c := range r.take() {
		if strings.HasPrefix(c, tcBin+" ") && !strings.Contains(c, " show ") {
			tc = append(tc, c)
		}
	}
	diff(t, tc, []string{
		tcBin + " qdisc add dev br-lan root handle 2: htb r2q 10 default 202",
		tcBin + " class add dev br-lan parent 2: classid 2:2 htb rate 317440Kbit ceil 317440Kbit burst 41267b cburst 41267b",
		tcBin + " class add dev br-lan parent 2:2 classid 2:202 htb prio 3 rate 1024Mbit ceil 1024Mbit burst 129408b cburst 129408b",
		tcBin + " qdisc add dev br-lan parent 2:202 handle 202: sfq limit 127 quantum 1514b depth 127 divisor 1024 perturb 10",
	})
	if _, err := os.Stat(filepath.Join(u.root, "etc/udeco/qos.br-lan.tplink")); !os.IsNotExist(err) {
		t.Error("qos record left behind")
	}
}

// A root qdisc that is not TP-Link's is reported once and left alone.
func TestQdiscOtherLeftAlone(t *testing.T) {
	_, r, m := watchUnit(t)
	r.on(qdiscShow, "qdisc prio 1: root refcnt 2 bands 3\n", nil)
	rep, err := m.Enforce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Steps) != 0 || !slices.Contains(kinds(rep.Foreign), WatchQdisc) {
		t.Errorf("steps %v foreign %v", rep.Steps, rep.Foreign)
	}
}

// R21: flushes are scoped, and a MAC still in the bridge flow list is an
// error.
func TestFlushFlows(t *testing.T) {
	u := newUnit(t, "205")
	r := newFakeRun()
	m := newManager(u, r, false)
	ctx := context.Background()
	if err := m.FlushFlows(ctx, FlowScope{Dev: "eth0"}); err != nil {
		t.Fatal(err)
	}
	diff(t, r.take(), nil) // no fc: nothing to flush
	u.write("sbin/fc", "")
	u.write("proc/fcache/brlist", "Broadcom Packet Flow Cache v4.0\n00012 ... AA:BB:CC:00:11:22 wl02\n")
	if err := m.FlushFlows(ctx, FlowScope{Dev: "eth0"}); err != nil {
		t.Fatal(err)
	}
	if err := m.FlushFlows(ctx, FlowScope{MAC: "aa:bb:cc:00:11:22"}); err == nil {
		t.Error("want an error while the MAC is still in brlist")
	}
	u.write("proc/fcache/brlist", "Broadcom Packet Flow Cache v4.0\n")
	if err := m.FlushFlows(ctx, FlowScope{MAC: "AA:BB:CC:00:11:22"}); err != nil {
		t.Fatal(err)
	}
	if err := m.FlushFlows(ctx, FlowScope{}); err != nil {
		t.Fatal(err)
	}
	if err := m.FlushFlows(ctx, FlowScope{Dev: "eth0", MAC: "aa:bb:cc:00:11:22"}); err == nil {
		t.Error("want an error for two scopes")
	}
	diff(t, r.take(), []string{"/sbin/fc flush --if eth0", "/sbin/fc flush --mac aa:bb:cc:00:11:22",
		"/sbin/fc flush --mac aa:bb:cc:00:11:22", "/sbin/fc flush"})
}

// Plan does not consume edge-triggered watch state: the following Enforce
// still reports what Plan saw.
func TestPlanKeepsWatchState(t *testing.T) {
	u, r, m := watchUnit(t)
	r.on(addrShow, ipLine("192.168.0.205/24"), nil)
	if stockBootHook {
		u.write("etc/config/firewall", "")
	} else {
		breakHook(u)
	}
	if _, err := m.Plan(context.Background()); err != nil {
		t.Fatal(err)
	}
	rep, err := m.Enforce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(kinds(rep.Foreign), WatchHook) {
		t.Errorf("foreign %v lacks the missing hook", rep.Foreign)
	}
}

// A watch that cannot read, or a watch step that fails, never fails
// Enforce: the agent owns Wi-Fi only after a clean Enforce.
func TestWatchFailuresDoNotFailEnforce(t *testing.T) {
	_, r, m := watchUnit(t)
	r.on(addrShow, ipLine("192.168.0.205/24")+ipLine("192.168.0.1/22"), nil)
	r.on(ipBin+" addr del 192.168.0.1/22 dev br-lan", "", errExit1)
	r.on(qdiscShow, "", errExit1)
	rep, err := m.Enforce(context.Background())
	if err != nil {
		t.Fatalf("Enforce = %v, want nil", err)
	}
	k := kinds(rep.Foreign)
	if !slices.Contains(k, WatchError) || !slices.ContainsFunc(rep.Foreign, func(f Finding) bool { return f.Kind == KindAddr && !f.Fixed }) {
		t.Errorf("foreign %v", rep.Foreign)
	}
	if !m.tookOver {
		t.Error("a watch failure blocked the takeover")
	}
}

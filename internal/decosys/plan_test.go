package decosys

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// R14/R17: a boot chain that is still running holds the stop of TP-Link's
// management (phaseFirst: tmpsvr, dropbear :20001) only until BootHoldMax
// of uptime; an rc.d script that never returns does not keep it up for
// good. An unreadable uptime keeps the hold, and an upgrade in flight
// holds whatever the uptime.
func TestPhaseFirstBootHoldExpires(t *testing.T) {
	stockLists(t) // the TP-Link stop lists (services_stock.go)
	for _, c := range []struct {
		name, uptime string
		upgrade      bool
		stops        bool
	}{
		{name: "past the give-up", uptime: "601.00 1100.00\n", stops: true},
		{name: "early boot", uptime: "100.00 150.00\n"},
		{name: "unreadable uptime"},
		{name: "upgrade past the give-up", uptime: "5000.00 9000.00\n", upgrade: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			u := newUnit(t, "205")
			ps := readProcsFixture(t, "205")
			ps[31000] = []string{"/bin/sh", "/etc/rc.common", "/etc/rc.d/S45firewall", "boot"}
			u.setProcs(ps)
			if c.uptime != "" {
				u.write("proc/uptime", c.uptime)
			}
			if c.upgrade {
				u.write("tmp/firmware_upgrade_flag", "1")
			}
			r := newFakeRun()
			r.on("/bin/ubus call service list", string(readFixture(t, "ubus-service-list-205.json")), nil)
			rep, err := newManager(u, r, false).Enforce(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			calls := r.take()
			stopped := slices.Contains(calls, "/etc/init.d/tmpsvr stop") && slices.Contains(calls, "/etc/init.d/dropbear stop")
			if stopped != c.stops {
				t.Errorf("tmpsvr/dropbear stopped %v, want %v: %q", stopped, c.stops, calls)
			}
			if !c.stops && slices.ContainsFunc(calls, func(s string) bool { return strings.Contains(s, "tmpsvr") || strings.Contains(s, "dropbear") }) {
				t.Errorf("management touched while held: %q", calls)
			}
			if slices.ContainsFunc(calls, func(s string) bool { return strings.Contains(s, " 31000") }) {
				t.Errorf("the boot script was signalled: %q", calls)
			}
			if !slices.Contains(calls, "/etc/init.d/awn stop") {
				t.Error("the rest of the takeover did not run")
			}
			// the boot chain is still reported in flight either way
			if len(rep.Guard.Boot) == 0 {
				t.Errorf("Report.Guard %+v", rep.Guard)
			}
		})
	}
}

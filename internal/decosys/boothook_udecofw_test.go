// SPDX-License-Identifier: GPL-2.0-or-later

//go:build udecofw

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

// firmwareUnit is a quiet udeco firmware root (imageRoot) with the given
// crontab and a Manager past its first trigger check.
func firmwareUnit(t *testing.T, crontab string) (*fakeUnit, *Manager) {
	t.Helper()
	u := newUnit(t, "205")
	u.setProcs(map[int][]string{1: {"/sbin/procd"}, 2: {"/usr/sbin/crond"}})
	imageRoot(u)
	u.write("etc/crontabs/root", crontab)
	m := New(Options{Root: u.root, Run: newFakeRun()})
	m.triggersClean, m.triggersAt = true, time.Now()
	return u, m
}

// has reports whether the fake root has p.
func (u *fakeUnit) has(p string) bool {
	_, err := os.Lstat(filepath.Join(u.root, p))
	return err == nil
}

// On udeco firmware the crontab step never adds the persist line and drops
// every job that runs from /data or /tp_data, as udeco-defaults' boot
// cleanup does; TP-Link's jobs go to the backup as on stock, the stock
// deployment's never do, and Restore writes back only TP-Link's.
func TestFirmwareCronHasNoStockHook(t *testing.T) {
	tplink := "*/10 * * * * echo 3 > /proc/sys/vm/drop_caches\n0 3 * * * sh /lib/snort/checkSnortRules.sh /tmp/rules\n"
	cases := []struct {
		name, in, want string
	}{
		{"empty", "", ""},
		{"TP-Link only", tplink, ""},
		{"205 captured", string(readFixture(t, "crontab-205")), ""},
		{"stock deployment's hooks",
			"# mine\n* * * * * sh /data/persist_shell.sh\n*/5 * * * * sh /tp_data/udeco/start.sh # udeco\n" +
				"* * * * * pgrep -f '^/data/dropbear -p 22' >/dev/null || /data/dropbear -p 22\n" + tplink +
				"*/5 * * * * logger keep\n",
			"# mine\n*/5 * * * * logger keep\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			u, m := firmwareUnit(t, c.in)
			if _, err := m.Enforce(context.Background()); err != nil {
				t.Fatal(err)
			}
			got := u.read("etc/crontabs/root")
			if got != c.want {
				t.Errorf("crontab =\n%s\nwant\n%s", got, c.want)
			}
			for _, l := range strings.Split(got, "\n") {
				if strings.Contains(l, "/data/") || strings.Contains(l, "/tp_data/") || strings.Contains(l, persistScript) {
					t.Errorf("crontab keeps %q", l)
				}
			}
			if u.has(cronBackup) {
				for _, l := range strings.Split(u.read(cronBackup[1:]), "\n") {
					if isDataCron(l) {
						t.Errorf("the TP-Link backup holds %q", l)
					}
				}
			}
			p, err := m.Plan(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range p {
				if s.Kind == KindCron {
					t.Errorf("crontab still planned: %s", s)
				}
			}
			if err := m.Restore(context.Background()); err != nil {
				t.Fatal(err)
			}
			for _, l := range strings.Split(u.read("etc/crontabs/root"), "\n") {
				if isDataCron(l) || strings.Contains(l, persistScript) {
					t.Errorf("Restore wrote back %q", l)
				}
			}
		})
	}
}

// Restore's own filter: a backup that does hold /data and /tp_data jobs
// (one an older agent build wrote in the same boot) gives back only
// TP-Link's; the stock deployment's hooks never return on udeco firmware.
func TestFirmwareRestoreSkipsDataCron(t *testing.T) {
	u, m := firmwareUnit(t, "*/5 * * * * logger keep\n")
	u.write(cronBackup[1:], "* * * * * sh /data/persist_shell.sh\n*/5 * * * * sh /tp_data/udeco/start.sh # udeco\n"+
		"0 3 * * * sh /lib/snort/checkSnortRules.sh /tmp/rules\n")
	if err := m.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, want := u.read("etc/crontabs/root"), "0 3 * * * sh /lib/snort/checkSnortRules.sh /tmp/rules\n*/5 * * * * logger keep\n"; got != want {
		t.Errorf("crontab after Restore =\n%s\nwant\n%s", got, want)
	}
	if u.has(cronBackup) {
		t.Error("the backup stays after Restore")
	}
}

// A missing crontab stays missing: no persist line to add.
func TestFirmwareCronMissingStaysMissing(t *testing.T) {
	u, m := firmwareUnit(t, "")
	u.rm("etc/crontabs/root")
	if _, err := m.Enforce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if u.has("etc/crontabs/root") {
		t.Errorf("crontab written: %q", u.read("etc/crontabs/root"))
	}
}

// The hook watch on udeco firmware: a fresh image (rc.d links, no stock
// include) is quiet; a missing rc.d link is one "hook" finding; a stock
// include under /data (or a /tp_data cron line) is one, under its own key,
// so the two clear separately.
func TestFirmwareBootHookWatch(t *testing.T) {
	hooks := func(fs []Finding) []Finding {
		var h []Finding
		for _, f := range fs {
			if f.Kind == WatchHook {
				h = append(h, f)
			}
		}
		return h
	}
	enforce := func(t *testing.T, m *Manager) []Finding {
		t.Helper()
		rep, err := m.Enforce(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return hooks(rep.Foreign)
	}

	t.Run("fresh image", func(t *testing.T) {
		_, m := firmwareUnit(t, "")
		if h := enforce(t, m); len(h) != 0 {
			t.Errorf("fresh image reports %v", h)
		}
	})
	t.Run("missing link", func(t *testing.T) {
		u, m := firmwareUnit(t, "")
		u.rm("etc/rc.d/S13udeco-rescue")
		h := enforce(t, m)
		if len(h) != 1 || !strings.Contains(h[0].Detail, "/etc/rc.d/S13udeco-rescue") || strings.Contains(h[0].Detail, "S90udeco") {
			t.Errorf("missing S13udeco-rescue: %v", h)
		}
		imageLink(u, "S13udeco-rescue", "udeco-rescue")
		if h := enforce(t, m); len(h) != 1 || h[0].Detail != "cleared" {
			t.Errorf("link back: %v", h)
		}
	})
	t.Run("link elsewhere", func(t *testing.T) {
		u, m := firmwareUnit(t, "")
		imageLink(u, "S90udeco", "dropbear")
		if h := enforce(t, m); len(h) != 1 || !strings.Contains(h[0].Detail, "/etc/rc.d/S90udeco") {
			t.Errorf("S90udeco -> dropbear: %v", h)
		}
	})
	t.Run("stock include", func(t *testing.T) {
		u, m := firmwareUnit(t, "")
		u.write("etc/config/firewall", "config include\n    option path '/etc/firewall.user'\n"+
			"config include 'persist'\n    option type 'script'\n    option path '/data/persist_shell.sh'\n")
		h := enforce(t, m)
		if len(h) != 1 || !strings.Contains(h[0].Detail, "firewall include /data/persist_shell.sh") {
			t.Errorf("stock include: %v", h)
		}
		// a missing link as well is a second condition
		u.rm("etc/rc.d/S90udeco")
		if h := enforce(t, m); len(h) != 1 || !strings.Contains(h[0].Detail, "S90udeco") {
			t.Errorf("then a missing link: %v", h)
		}
		u.write("etc/config/firewall", "config include\n    option path '/etc/firewall.user'\n")
		if h := enforce(t, m); len(h) != 1 || h[0].Detail != "cleared" {
			t.Errorf("include gone, link still missing: %v", h)
		}
	})
	t.Run("stock cron line", func(t *testing.T) {
		u, m := firmwareUnit(t, "*/5 * * * * sh /tp_data/udeco/start.sh # udeco\n")
		h := enforce(t, m)
		if len(h) != 1 || !strings.Contains(h[0].Detail, "cron /tp_data/udeco/start.sh") {
			t.Errorf("stock cron line: %v", h)
		}
		// the cron step removed it in the same pass
		if got := u.read("etc/crontabs/root"); got != "" {
			t.Errorf("crontab = %q", got)
		}
		if h := enforce(t, m); len(h) != 1 || h[0].Detail != "cleared" {
			t.Errorf("next pass: %v", h)
		}
	})
}

// crond's detail names what it means on udeco firmware: procd, not cron,
// restarts the agent.
func TestFirmwareCrondDetail(t *testing.T) {
	u, m := firmwareUnit(t, "")
	u.setProcs(map[int][]string{1: {"/sbin/procd"}})
	rep, err := m.Enforce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(rep.Foreign, func(f Finding) bool { return f.Kind == WatchCrond })
	if i < 0 {
		t.Fatalf("no crond finding: %v", rep.Foreign)
	}
	if d := rep.Foreign[i].Detail; strings.Contains(d, "/data/dropbear") || !strings.Contains(d, "procd") {
		t.Errorf("crond detail %q", d)
	}
}

package decosys

import (
	"bytes"
	"context"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/dtechterminal/udeco/internal/repotest"
)

// tplinkReset stands in for TP-Link's /etc/rc.button/reset: gated on
// /tmp/done_boot (under the test root), and on ACTION=pressed the two
// commands of its factory reset.
const tplinkReset = `#!/bin/sh
[ -e "$UDECO_RESET_ROOT/tmp/done_boot" ] || exit 0
if [ "$ACTION" = "pressed" ]; then
	ubus call leds device '{"state":"resetting"}'
	lua -l luci.model.app_cloudfirm -e 'luci.model.app_cloudfirm.config_factory()'
fi
`

// An older agent's wrapper: it has the marker, so it is never saved as
// TP-Link's script.
const oldWrapper = "#!/bin/sh\n# udeco-ap reset wrapper (decosys; runtime only)\nexit 0\n"

// The wrapper is installed at takeover with TP-Link's script saved in the
// run directory, stays put, comes back when the stock file does (without
// saving an older wrapper as TP-Link's), and outlives Restore: the button
// keeps removing udeco before TP-Link's factory reset after a hand-back.
func TestResetButtonEnforce(t *testing.T) {
	stockLists(t) // udeco firmware keeps its own handler (manageResetButton)
	u, r, m := watchUnit(t)
	ctx := context.Background()
	u.write("etc/rc.button/reset", tplinkReset)
	if _, err := m.Enforce(ctx); err != nil {
		t.Fatal(err)
	}
	if u.read("etc/rc.button/reset") != string(resetScript) || u.read("tmp/udeco/reset.tplink") != tplinkReset {
		t.Fatalf("wrapper not installed / stock not saved:\n%s", u.read("etc/rc.button/reset"))
	}
	for _, p := range []string{"etc/rc.button/reset", "tmp/udeco/reset.tplink"} {
		if fi, _ := os.Stat(filepath.Join(u.root, p)); fi.Mode().Perm() != 0o755 {
			t.Errorf("%s: mode %v", p, fi.Mode())
		}
	}
	if rep, _ := m.Enforce(ctx); len(rep.Steps) != 0 {
		t.Errorf("re-installed an installed wrapper: %v", rep.Steps)
	}
	u.write("etc/rc.button/reset", tplinkReset) // something restored the stock file
	rep, _ := m.Enforce(ctx)
	if len(rep.Steps) != 1 || rep.Steps[0].Kind != KindButton || m.Counts()[KindButton] != 1 ||
		!strings.Contains(rep.Steps[0].Reason, "5000 ms hold") {
		t.Errorf("steps %v counts %v", rep.Steps, m.Counts())
	}
	u.write("etc/rc.button/reset", oldWrapper) // an older agent's
	if _, err := m.Enforce(ctx); err != nil {
		t.Fatal(err)
	}
	if u.read("etc/rc.button/reset") != string(resetScript) || u.read("tmp/udeco/reset.tplink") != tplinkReset {
		t.Errorf("an older wrapper was saved as TP-Link's script or not replaced")
	}
	for _, b := range []string{ipt, ip6t} {
		r.on(b+" -w -C OUTPUT -j UDECO-OUT", "", errExit1)
		r.on(b+" -w -S UDECO-OUT", "", errExit1)
		r.on(b+" -w -C INPUT -j UDECO-IN", "", errExit1)
		r.on(b+" -w -S UDECO-IN", "", errExit1)
	}
	if err := m.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	if u.read("etc/rc.button/reset") != string(resetScript) || u.read("tmp/udeco/reset.tplink") != tplinkReset {
		t.Error("Restore took the wrapper (or TP-Link's saved script) away")
	}
}

// No button directory, no handler: nothing to wrap, nothing written.
func TestInstallResetButtonNoButtons(t *testing.T) {
	root := t.TempDir()
	if ok, err := InstallResetButton(root); ok || err != nil {
		t.Errorf("installed into a root without /etc/rc.button: %v %v", ok, err)
	}
	if _, err := os.Stat(filepath.Join(root, "etc")); !os.IsNotExist(err) {
		t.Errorf("wrote under a root without buttons: %v", err)
	}
}

// The Go install (agent phase 1, Enforce) and "reset.sh install" (the
// launcher) end in the same files from the same starts: stock saved, the
// script's own bytes as the handler, an older wrapper replaced unsaved, a
// second run a no-op.
func TestResetInstallersAgree(t *testing.T) {
	stockLists(t) // udeco firmware keeps its own handler (manageResetButton)
	sh := shellOrSkip(t)
	for _, name := range []string{"go", "sh"} {
		t.Run(name, func(t *testing.T) {
			u := newResetUnit(t, sh)
			install := func() bool {
				t.Helper()
				if name == "go" {
					ok, err := InstallResetButton(u.root)
					if err != nil {
						t.Fatal(err)
					}
					return ok
				}
				before := u.read("etc/rc.button/reset")
				if out, err := u.sh(u.env(), "sh \"$UDECO_RESET_ROOT/tp_data/udeco/reset.sh\" install"); err != nil {
					t.Fatalf("reset.sh install: %v %s", err, out)
				}
				return u.read("etc/rc.button/reset") != before
			}
			u.write("etc/rc.button/reset", tplinkReset, 0o755)
			u.remove("tmp/udeco") // the run directory is made for the copy
			if !install() || u.read("etc/rc.button/reset") != string(resetScript) || u.read("tmp/udeco/reset.tplink") != tplinkReset {
				t.Fatalf("first install: handler\n%s\nsaved\n%s", u.read("etc/rc.button/reset"), u.read("tmp/udeco/reset.tplink"))
			}
			if fi, _ := os.Stat(filepath.Join(u.root, "etc/rc.button/reset")); fi.Mode().Perm() != 0o755 {
				t.Errorf("handler mode %v", fi.Mode())
			}
			if install() {
				t.Error("a second install changed the handler")
			}
			u.write("etc/rc.button/reset", oldWrapper, 0o755)
			if !install() || u.read("etc/rc.button/reset") != string(resetScript) || u.read("tmp/udeco/reset.tplink") != tplinkReset {
				t.Errorf("older wrapper: handler replaced %v, saved\n%s", u.read("etc/rc.button/reset") == string(resetScript), u.read("tmp/udeco/reset.tplink"))
			}
			if _, err := os.Stat(filepath.Join(u.root, resetTmp)); !os.IsNotExist(err) {
				t.Errorf("temporary file left: %v", err)
			}
		})
	}
}

// The script and the Go side name the same things: the hold (5000 ms, the
// kernel's SEEN unit), the marker, the saved script, the syslog tag, and
// the persist file and crontab decosys keeps (cron.go).
func TestResetScriptContract(t *testing.T) {
	s := string(resetScript)
	if resetHoldMS != 5000 {
		t.Errorf("resetHoldMS %d, want 5000", resetHoldMS)
	}
	for name, want := range map[string]string{
		"RESET_HOLD_MS": strconv.Itoa(resetHoldMS), "MARKER": resetMarker, "TAG": SyslogTag,
		"BACKUP": "$R" + resetBackup, "HANDLER": "$R" + resetButton, "PERSIST": "$R" + persistScript,
		"CRONTAB": "$R" + crontabPath, "R": "", "RESCUE": "$R/tmp/udeco/rescue-open", "PRESS": "$R/tmp/udeco-btn",
		"DIR": "$R/tp_data/udeco",
	} {
		if got := repotest.ShellVar(t, s, name); got != want {
			t.Errorf("reset.sh %s=%q, want %q", name, got, want)
		}
	}
	if !strings.HasPrefix(s, "#!/bin/sh\n") || !strings.Contains(s, resetMarker) {
		t.Error("reset.sh: no #!/bin/sh or no marker")
	}
	// every log line goes through log(), under the agent's tag
	if n := strings.Count(s, "logger"); n != 1 || !strings.Contains(s, `logger -t "$TAG"`) {
		t.Errorf("reset.sh has logger %d times; want once, in log(), with -t \"$TAG\"", n)
	}
	// the prefix is a test seam: every file the script touches is under
	// it (a test must never reach the host's /tmp/udeco or /data); the
	// exceptions are the real root's view, this process's /proc entries
	// and the text patterns it matches lines and command lines with
	under := []string{"$R", `"$R"`, "$v", "*", `"$PERSIST" `}
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		for _, ix := range regexp.MustCompile(`/(?:etc|tmp|data|tp_data|proc|rom|var)/[\w.-]*`).FindAllStringIndex(l, -1) {
			p, pre := l[ix[0]:ix[1]], l[:ix[0]]
			if p == "/tmp/tplink-rootview." || strings.HasPrefix(p, "/proc/") ||
				slices.ContainsFunc(under, func(u string) bool { return strings.HasSuffix(pre, u) }) {
				continue
			}
			t.Errorf("reset.sh names %s without $R: %s", p, strings.TrimSpace(l))
		}
	}
	// it never execs TP-Link's script (that would be the gated, press-only
	// behaviour again); it runs it as a child after the removal
	if regexp.MustCompile(`(?m)^[^#\n]*\bexec\b`).MatchString(s) {
		t.Error("reset.sh execs something")
	}
}

// The decision path never waits for TP-Link's boot: done_boot appears
// only where the removal makes it for TP-Link's script (nuke), never as a
// gate.
func TestResetScriptNoDoneBootGate(t *testing.T) {
	s := string(resetScript)
	nuke := repotest.ShellFunc(t, s, "nuke")
	for _, l := range strings.Split(s, "\n") {
		code := strings.TrimSpace(l)
		if code == "" || strings.HasPrefix(code, "#") || !strings.Contains(strings.ToLower(code), "done_boot") {
			continue
		}
		if code == "DONE_BOOT=$R/tmp/done_boot" {
			continue
		}
		if !strings.Contains(nuke, l) {
			t.Errorf("reset.sh uses done_boot outside nuke(): %s", code)
		}
	}
	if regexp.MustCompile(`done_boot\S*\s*\]\s*\|\|\s*exit`).MatchString(s) {
		t.Error("reset.sh has TP-Link's done_boot gate")
	}
	for _, fn := range []string{"uptime_cs", "hold_ms", "decimal"} {
		if f := repotest.ShellFunc(t, s, fn); strings.Contains(f, "DONE_BOOT") || strings.Contains(f, "$DIR") || strings.Contains(f, "tp_data") {
			t.Errorf("%s() depends on done_boot or /tp_data:\n%s", fn, f)
		}
	}
}

// The wrapper run by a real shell (busybox ash in docker with
// UDECO_TEST_BUSYBOX=1; the unit's is busybox 1.22.1 ash): the hold
// decides, measured from the uptime at the press, else the kernel's SEEN
// (ms).
func TestResetScriptHold(t *testing.T) {
	sh := shellOrSkip(t)
	cases := []struct {
		name         string
		press, relse string // uptime at the press ("" none) and at the release
		env          []string
		rescue, nuke bool
	}{
		{name: "120 ms", press: "100.00", relse: "100.12", rescue: true},
		{name: "4990 ms", press: "100.00", relse: "104.99", rescue: true},
		{name: "SEEN 4999 without a press", relse: "500.00", env: []string{"SEEN=4999"}, rescue: true},
		{name: "30 ms is a bounce", press: "100.00", relse: "100.03"},
		{name: "no press, no SEEN", relse: "100.00"},
		{name: "SEEN not a number", relse: "100.00", env: []string{"SEEN=5s"}},
		{name: "the press beats SEEN", press: "100.00", relse: "100.50", env: []string{"SEEN=9000"}, rescue: true},
		{name: "5000 ms", press: "100.00", relse: "105.00", nuke: true},
		{name: "SEEN 5000 without a press", relse: "500.00", env: []string{"SEEN=05000"}, nuke: true},
		{name: "uptime unreadable, SEEN", press: "100.00", relse: "", env: []string{"SEEN=7000"}, nuke: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			u := newResetUnit(t, sh)
			persist, cron := u.read("data/persist_shell.sh"), u.read("etc/crontabs/root")
			if c.press != "" {
				u.uptime(c.press)
				u.event("ACTION=pressed")
				if !u.exists("tmp/udeco-btn") {
					t.Fatal("the press left no record")
				}
			}
			u.uptime(c.relse)
			u.event(append([]string{"ACTION=released"}, c.env...)...)
			if u.exists("tmp/udeco-btn") {
				t.Error("the press record outlived the release")
			}
			calls := u.calls()
			if c.nuke {
				if !slices.Contains(calls, "lua -l luci.model.app_cloudfirm -e luci.model.app_cloudfirm.config_factory()") {
					t.Errorf("TP-Link's factory reset did not run: %q", calls)
				}
				if u.exists("tp_data/udeco") {
					t.Error("/tp_data/udeco left")
				}
				return
			}
			if got := u.exists("tmp/udeco/rescue-open"); got != c.rescue {
				t.Errorf("rescue-open %v, want %v", got, c.rescue)
			}
			if len(calls) != 0 {
				t.Errorf("a short press ran %q", calls)
			}
			if !u.exists("tp_data/udeco/udeco-ap") || u.read("data/persist_shell.sh") != persist ||
				u.read("etc/crontabs/root") != cron || u.read("etc/rc.button/reset") != string(resetScript) {
				t.Error("a short press changed the unit")
			}
		})
	}
}

// A long hold removes udeco, all of it, and then runs TP-Link's script
// with ACTION=pressed past its done_boot gate, whether or not the boot had
// finished; a unit still up after the grace is rebooted.
func TestResetScriptNuke(t *testing.T) {
	sh := shellOrSkip(t)
	for _, doneBoot := range []bool{false, true} {
		t.Run("done_boot="+strconv.FormatBool(doneBoot), func(t *testing.T) {
			u := newResetUnit(t, sh)
			if doneBoot {
				u.write("tmp/done_boot", "", 0o644)
			}
			// processes: udeco's (killed) and the root setup's dropbear (kept)
			procs := map[string][]string{
				"agent":    {"/tmp/udeco-bin/udeco-ap", "-config", "/tp_data/udeco/udeco-ap.json"},
				"sshd":     {"udeco-ap", "-rescue-sshd", "-port", "2022"},
				"watchdog": {"sh", "/tp_data/udeco/rescue.sh", "watch"},
				"launcher": {"sh", "/tp_data/udeco/start.sh"},
				"dropbear": {"/data/dropbear", "-p", "22"},
			}
			var pre strings.Builder
			pre.WriteString("spawn() { n=$1; shift; ( sleep 300 </dev/null >/dev/null 2>&1 & echo $! >\"$P/$n.pid\" ); " +
				"p=$(cat \"$P/$n.pid\"); mkdir -p \"$UDECO_RESET_ROOT/proc/$p\"; printf '%s\\000' \"$@\" >\"$UDECO_RESET_ROOT/proc/$p/cmdline\"; }\n")
			for _, n := range slices.Sorted(maps.Keys(procs)) {
				pre.WriteString("spawn " + n + " " + shellQuote(procs[n]...) + "\n")
			}
			post := "alive() { kill -0 \"$1\" 2>/dev/null || return 1; [ -r /proc/$1/stat ] || return 0; s=$(cat /proc/$1/stat); s=${s##*) }; [ \"${s%% *}\" != Z ]; }\n" +
				"for f in \"$P\"/*.pid; do p=$(cat \"$f\"); n=${f##*/}; if alive \"$p\"; then echo \"alive ${n%.pid}\"; kill -9 \"$p\"; fi; done\n"
			env := append(u.env(), "P="+u.dir, "ACTION=released", "SEEN=6000")
			out, err := u.sh(env, pre.String()+"sh \"$UDECO_RESET_ROOT/etc/rc.button/reset\"\n"+post)
			if err != nil {
				t.Fatalf("%v %s", err, out)
			}
			var alive []string
			for _, l := range strings.Split(out, "\n") {
				if n, ok := strings.CutPrefix(l, "alive "); ok {
					alive = append(alive, n)
				}
			}
			if !slices.Equal(alive, []string{"dropbear"}) {
				t.Errorf("still running after the reset: %q, want only dropbear\n%s", alive, out)
			}
			// the persist file: udeco's two lines gone, every other byte kept
			if got := u.read("data/persist_shell.sh"); got != persistKept {
				t.Errorf("persist file:\n%q\nwant\n%q", got, persistKept)
			}
			if fi, _ := os.Stat(filepath.Join(u.root, "data/persist_shell.sh")); fi.Mode().Perm() != 0o755 {
				t.Errorf("persist file mode %v", fi.Mode())
			}
			if got := u.read("etc/crontabs/root"); got != "* * * * * sh /data/persist_shell.sh\n" {
				t.Errorf("crontab %q", got)
			}
			for _, p := range []string{"tp_data/udeco", "tmp/udeco", "tmp/udeco-bin", "tmp/udeco-btn", "etc/udeco", "var/run/udeco-hostapd"} {
				if u.exists(p) {
					t.Errorf("%s left", p)
				}
			}
			for _, p := range []string{"tp_data/keep", "data/dropbear", "tmp/other"} {
				if !u.exists(p) {
					t.Errorf("%s removed: not udeco's", p)
				}
			}
			if u.read("etc/rc.button/reset") != tplinkReset {
				t.Errorf("TP-Link's script not back:\n%s", u.read("etc/rc.button/reset"))
			}
			if !u.exists("tmp/done_boot") {
				t.Error("no done_boot for TP-Link's script")
			}
			if got := u.calls(); !slices.Equal(got, nukeCalls) {
				t.Errorf("calls:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(nukeCalls, "\n"))
			}
			logs := u.logs()
			for _, l := range logs {
				if !strings.HasPrefix(l, "logger -t "+SyslogTag+" reset button: ") {
					t.Errorf("log line %q", l)
				}
			}
			if i, j := slices.IndexFunc(logs, func(l string) bool { return strings.Contains(l, "removed /tp_data/udeco") }),
				slices.IndexFunc(logs, func(l string) bool { return strings.Contains(l, "removed udeco's lines from /data/persist_shell.sh") }); i < 0 || j < 0 || j > i {
				t.Errorf("the persist line is not removed (and logged) before /tp_data/udeco:\n%s", strings.Join(logs, "\n"))
			}
		})
	}
}

// Without TP-Link's script saved anywhere, udeco still goes, and the
// unit reboots (which brings TP-Link's script back) instead of running a
// wrapper as TP-Link's. The decision needs nothing under /tp_data.
func TestResetScriptNukeWithoutStock(t *testing.T) {
	sh := shellOrSkip(t)
	u := newResetUnit(t, sh)
	u.remove("tmp/udeco/reset.tplink")
	u.write("etc/udeco/reset.tplink", oldWrapper, 0o755) // an older agent's copy of a wrapper: not TP-Link's
	u.remove("tp_data/udeco")
	u.event("ACTION=released", "SEEN=5000")
	calls := u.calls()
	if len(calls) == 0 || calls[len(calls)-1] != "reboot" || slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "lua") }) {
		t.Errorf("calls %q: want the removal and a reboot, no factory reset", calls)
	}
	if u.read("data/persist_shell.sh") != persistKept || u.exists("tmp/udeco") {
		t.Error("udeco not removed")
	}
}

// ---------------------------------------------------------------- harness

// persist is a root setup's persist file with udeco's lines: the old
// launcher line that never returned to S45, and deploy's supervise line.
// The other lines are kept byte for byte (tabs, trailing blanks, CRLF, no
// newline at the end).
const (
	persistKept = "#!/bin/sh\n# root setup\n/data/dropbear -p 22 -r /data/key &\n" +
		"grep -q persist /etc/crontabs/root || echo '* * * * * sh /data/persist_shell.sh' >>/etc/crontabs/root\n" +
		"x=\"tab\there\"   \nc=\\$HOME\r\nlast line"
	persistFull = "#!/bin/sh\n# root setup\n/data/dropbear -p 22 -r /data/key &\n" +
		"[ -f /tp_data/udeco/start.sh ] && sh /tp_data/udeco/start.sh\n" +
		"grep -q persist /etc/crontabs/root || echo '* * * * * sh /data/persist_shell.sh' >>/etc/crontabs/root\n" +
		"[ -f /tp_data/udeco/start.sh ] && sh /tp_data/udeco/start.sh </dev/null >/dev/null 2>&1 & # udeco-ap supervise (deploy/deco-ap.sh)\n" +
		"x=\"tab\there\"   \nc=\\$HOME\r\nlast line"
)

// nukeCalls are the commands a removal runs (logger aside), in order.
var nukeCalls = []string{
	"sync", // after the persist file's edit (unhook)
	"sync", // after /tp_data/udeco's removal
	"sync", // after the second stop and removal
	"iptables -w -t filter -S",
	"iptables -w -t filter -D OUTPUT 1",
	"iptables -w -t filter -D INPUT 2",
	"iptables -w -t filter -D INPUT 1",
	"iptables -w -t filter -F UDECO-IN",
	"iptables -w -t filter -F UDECO-LOCK",
	"iptables -w -t filter -F UDECO-OUT",
	"iptables -w -t filter -X UDECO-IN",
	"iptables -w -t filter -X UDECO-LOCK",
	"iptables -w -t filter -X UDECO-OUT",
	"iptables -w -t nat -S",
	"iptables -w -t mangle -S",
	"iptables -w -t raw -S",
	"ip6tables -w -t filter -S",
	"ip6tables -w -t filter -D INPUT 1",
	"ip6tables -w -t filter -F UDECO-IN",
	"ip6tables -w -t filter -X UDECO-IN",
	"ip6tables -w -t nat -S",
	"ip6tables -w -t mangle -S",
	"ip6tables -w -t raw -S",
	"ebtables -t filter -L",
	"ebtables -t filter -D FORWARD 2",
	"ebtables -t filter -D FORWARD 1",
	"ebtables -t filter -F UDECO-BGA",
	"ebtables -t filter -F UDECO-GIN",
	"ebtables -t filter -X UDECO-BGA",
	"ebtables -t filter -X UDECO-GIN",
	"ebtables -t nat -L",
	"ebtables -t broute -L",
	"ip neigh show nud permanent",
	"ip neigh del 192.168.0.1 dev br-lan",
	`ubus call leds device {"state":"resetting"}`,
	"lua -l luci.model.app_cloudfirm -e luci.model.app_cloudfirm.config_factory()",
	"reboot",
}

const (
	iptFilter = "-P INPUT ACCEPT\n-P OUTPUT ACCEPT\n-N UDECO-IN\n-N UDECO-LOCK\n-N UDECO-OUT\n" +
		"-A INPUT -j UDECO-LOCK\n-A INPUT -j UDECO-IN\n-A INPUT -i br-lan -m comment --comment \"keep -j ACCEPT\" -j ACCEPT\n" +
		"-A OUTPUT -j UDECO-OUT\n-A UDECO-IN -p tcp -m tcp --dport 80 -j DROP\n-A UDECO-OUT -j UDECO-LOCK\n"
	ip6tFilter = "-P INPUT ACCEPT\n-N UDECO-IN\n-A INPUT -j UDECO-IN\n-A UDECO-IN -p tcp --dport 80 -j DROP\n"
	ebFilter   = "Bridge table: filter\n\nBridge chain: INPUT, entries: 0, policy: ACCEPT\n\n" +
		"Bridge chain: FORWARD, entries: 3, policy: ACCEPT\n-j UDECO-BGA \n-p IPv4 -i wl0.1 -j UDECO-GIN \n-p ARP -j ACCEPT \n\n" +
		"Bridge chain: OUTPUT, entries: 0, policy: ACCEPT\n\n" +
		"Bridge chain: UDECO-BGA, entries: 1, policy: RETURN\n-o wl0 -d BGA -j DROP \n\n" +
		"Bridge chain: UDECO-GIN, entries: 0, policy: RETURN\n"
	neighPerm = "192.168.0.1 dev br-lan lladdr 70:a7:41:00:00:01 PERMANENT\n"
)

// stubs are the unit's commands the wrapper runs, each logging its
// arguments to $CALLS; the firewall ones print the fixtures in $FIX.
var stubs = map[string]string{
	"logger":    "",
	"ubus":      "",
	"lua":       "",
	"reboot":    "",
	"sync":      "",
	"mount":     "exit 1\n",
	"iptables":  "case \"$*\" in \"-w -t filter -S\") cat \"$FIX/iptables\" ;; *\" -S\") exit 1 ;; esac\n",
	"ip6tables": "case \"$*\" in \"-w -t filter -S\") cat \"$FIX/ip6tables\" ;; *\" -S\") exit 1 ;; esac\n",
	"ebtables":  "case \"$*\" in \"-t filter -L\") cat \"$FIX/ebtables\" ;; *\" -L\") exit 1 ;; esac\n",
	"ip":        "case \"$*\" in \"neigh show nud permanent\") cat \"$FIX/neigh\" ;; esac\n",
}

// resetUnit is a fake unit root with udeco installed, the wrapper as the
// handler and TP-Link's script saved, and stubbed commands.
type resetUnit struct {
	t                     *testing.T
	shell                 string
	dir, root, bin, fix   string
	callsPath, uptimePath string
}

func newResetUnit(t *testing.T, sh string) *resetUnit {
	t.Helper()
	dir := t.TempDir()
	u := &resetUnit{t: t, shell: sh, dir: dir, root: filepath.Join(dir, "root"), bin: filepath.Join(dir, "bin"),
		fix: filepath.Join(dir, "fix"), callsPath: filepath.Join(dir, "calls")}
	u.write("etc/rc.button/reset", string(resetScript), 0o755)
	u.write("tmp/udeco/reset.tplink", tplinkReset, 0o755)
	u.write("data/persist_shell.sh", persistFull, 0o755)
	u.write("data/dropbear", "", 0o755)
	u.write("etc/crontabs/root", "* * * * * sh /data/persist_shell.sh\n*/5 * * * * sh /tp_data/udeco/start.sh # udeco\n", 0o600)
	for _, f := range []string{"udeco-ap", "start.sh", "rescue.sh", "udeco-ap.json", "rescue_authorized_keys", "state/x"} {
		u.write("tp_data/udeco/"+f, "x", 0o600)
	}
	u.write("tp_data/udeco/reset.sh", string(resetScript), 0o755)
	u.write("tp_data/keep", "x", 0o600)
	u.write("tmp/udeco/agent.pid", "1\n", 0o600)
	u.write("tmp/udeco-bin/udeco-ap", "x", 0o755)
	u.write("tmp/other", "x", 0o600)
	u.write("etc/udeco/stopped", "x", 0o600)
	u.write("var/run/udeco-hostapd/wl0", "", 0o600)
	u.uptime("100.00")
	for name, body := range stubs {
		writeFile(t, filepath.Join(u.bin, name), "#!/bin/sh\necho \"${0##*/} $*\" >>\"$CALLS\"\n"+body, 0o755)
	}
	for name, body := range map[string]string{"iptables": iptFilter, "ip6tables": ip6tFilter, "ebtables": ebFilter, "neigh": neighPerm} {
		writeFile(t, filepath.Join(u.fix, name), body, 0o644)
	}
	return u
}

func writeFile(t *testing.T, p, body string, perm os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, perm); err != nil {
		t.Fatal(err)
	}
}

func (u *resetUnit) write(rel, body string, perm os.FileMode) {
	writeFile(u.t, filepath.Join(u.root, rel), body, perm)
}

func (u *resetUnit) read(rel string) string {
	b, _ := os.ReadFile(filepath.Join(u.root, rel))
	return string(b)
}

func (u *resetUnit) exists(rel string) bool {
	_, err := os.Lstat(filepath.Join(u.root, rel))
	return err == nil
}

func (u *resetUnit) remove(rel string) {
	if err := os.RemoveAll(filepath.Join(u.root, rel)); err != nil {
		u.t.Fatal(err)
	}
}

// uptime sets /proc/uptime ("" removes it).
func (u *resetUnit) uptime(v string) {
	if v == "" {
		u.remove("proc/uptime")
		return
	}
	u.write("proc/uptime", v+" 42.00\n", 0o644)
}

func (u *resetUnit) env() []string {
	return []string{"PATH=" + u.bin + ":/usr/bin:/bin:/usr/sbin:/sbin", "UDECO_RESET_ROOT=" + u.root, "UDECO_RESET_FG=1",
		"UDECO_RESET_GRACE=0", "CALLS=" + u.callsPath, "FIX=" + u.fix, "BUTTON=reset"}
}

// event runs the handler as procd does for one button event.
func (u *resetUnit) event(env ...string) {
	u.t.Helper()
	if out, err := u.sh(append(u.env(), env...), "sh \"$UDECO_RESET_ROOT/etc/rc.button/reset\""); err != nil {
		u.t.Fatalf("%v: %v %s", env, err, out)
	}
}

// calls are the stubbed commands run so far, logger aside.
func (u *resetUnit) calls() []string {
	var c []string
	for _, l := range u.callLines() {
		if !strings.HasPrefix(l, "logger ") {
			c = append(c, l)
		}
	}
	return c
}

func (u *resetUnit) logs() []string {
	var c []string
	for _, l := range u.callLines() {
		if strings.HasPrefix(l, "logger ") {
			c = append(c, l)
		}
	}
	return c
}

func (u *resetUnit) callLines() []string {
	b, _ := os.ReadFile(u.callsPath)
	var c []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			c = append(c, l)
		}
	}
	return c
}

// sh runs script with env: with the host's sh, or with busybox ash in
// docker (UDECO_TEST_BUSYBOX=1), the test directory mounted at its own
// path. UDECO_TEST_BUSYBOX_IMAGE picks the image (default busybox:musl);
// the unit's own busybox 1.22.1 runs from an image of its rootfs:
//
//	tar -C rootfs -cf - . | docker import --platform linux/arm/v7 - deco-fw
//	UDECO_TEST_BUSYBOX=1 UDECO_TEST_BUSYBOX_IMAGE=deco-fw go test -run Reset ./internal/decosys
func (u *resetUnit) sh(env []string, script string) (string, error) {
	var cmd *exec.Cmd
	if u.shell == "docker" {
		args := []string{"run", "--rm", "--init", "-v", u.dir + ":" + u.dir}
		for _, e := range env {
			if strings.HasPrefix(e, "PATH=") {
				e = "PATH=" + u.bin + ":/bin:/usr/bin:/sbin:/usr/sbin"
			}
			args = append(args, "-e", e)
		}
		img := os.Getenv("UDECO_TEST_BUSYBOX_IMAGE")
		if img == "" {
			img = "busybox:musl"
		}
		cmd = exec.Command("docker", append(args, img, "sh", "-c", script)...)
	} else {
		cmd = exec.Command(u.shell, "-c", script)
		cmd.Env = env
	}
	var b bytes.Buffer
	cmd.Stdout, cmd.Stderr = &b, &b
	err := cmd.Run()
	return b.String(), err
}

// shellOrSkip is the shell the script tests run under: "docker" (busybox
// ash) with UDECO_TEST_BUSYBOX=1, else the host's sh.
func shellOrSkip(t *testing.T) string {
	t.Helper()
	if os.Getenv("UDECO_TEST_BUSYBOX") == "1" {
		if _, err := exec.LookPath("docker"); err != nil {
			t.Fatal("UDECO_TEST_BUSYBOX=1 without docker")
		}
		return "docker"
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	return sh
}

// shellQuote quotes words for sh.
func shellQuote(words ...string) string {
	q := make([]string, len(words))
	for i, w := range words {
		q[i] = "'" + strings.ReplaceAll(w, "'", `'\''`) + "'"
	}
	return strings.Join(q, " ")
}

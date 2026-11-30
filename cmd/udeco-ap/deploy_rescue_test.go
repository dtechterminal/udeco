// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dtechterminal/udeco/internal/decosys"
	"github.com/dtechterminal/udeco/internal/device"
	"github.com/dtechterminal/udeco/internal/repotest"
	"github.com/dtechterminal/udeco/internal/unit"
)

// The Deco's boot path, run without a device: the launcher that must never
// hold up TP-Link's boot, the persist file's supervise line that deploy
// rewrites, and the rescue watchdog deploy/rescue.sh. The shell is the
// host's sh; a busybox ash runs the same tests from a linux test binary
// (go test -c) in a busybox container.

const rescueSh = "deploy/rescue.sh"

func hostSh(t *testing.T) string {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	return sh
}

func writeExec(t *testing.T, path, body string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

// runTimed runs name args with env added, output to a file (a detached
// child that kept a pipe open would hold up the wait), and fails the test
// when it has not returned within limit.
func runTimed(t *testing.T, limit time.Duration, env []string, name string, args ...string) (string, time.Duration) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "out")
	f, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdout, cmd.Stderr = f, f
	start := time.Now()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(limit + 10*time.Second):
		cmd.Process.Kill()
		<-done
		t.Fatalf("%s %v did not return within %s", name, args, limit+10*time.Second)
	}
	took := time.Since(start)
	b, _ := os.ReadFile(out)
	if took > limit {
		t.Errorf("%s %v took %s, want under %s:\n%s", name, args, took, limit, b)
	}
	return string(b), took
}

// waitFile waits up to d for path to exist with content, and returns it.
func waitFile(path string, d time.Duration) string {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if b, err := os.ReadFile(path); err == nil && len(b) > 0 {
			return string(b)
		}
	}
	return ""
}

func killPidFile(path string) {
	if b, err := os.ReadFile(path); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n > 0 {
			syscall.Kill(n, syscall.SIGKILL)
		}
	}
}

// The root cause this guards against: persist_shell.sh, sourced in the
// foreground of S45firewall (TP-Link's firewall include), had the launcher
// line without '&', and the launcher ended in exec udeco-ap, so S45 never
// returned and the rest of TP-Link's boot never ran. Whatever line the
// file has (the old foreground one, the supervise line) and however the
// launcher is called, the caller gets control back at once, and the
// launcher's detached run installs the reset wrapper, starts the rescue
// watchdog and the agent.
func TestDeployLauncherNeverBlocks(t *testing.T) {
	sh := hostSh(t)
	vars := scriptVars(t, decoDeploy, "DIR", "START", "MARK", "LINE")
	for _, c := range []struct{ name, line string }{
		{"old foreground line", "[ -f $START ] && sh $START"},
		{"old marked line, no redirections", "[ -f $START ] && sh $START & " + vars["MARK"]},
		{"supervise line", "$LINE"},
		{"launcher called plainly", "sh $START"},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, unit.DecoDir)
			bin := filepath.Join(root, "bin")
			calls := filepath.Join(root, "calls")
			writeExec(t, filepath.Join(bin, "pidof"), "#!/bin/sh\nexit 1\n")
			writeExec(t, filepath.Join(bin, "logger"), "#!/bin/sh\nexit 0\n")
			fakeIptables(t, bin, filepath.Join(root, "iptables.log"))
			// the agent runs until killed; the helpers only say they ran
			writeExec(t, filepath.Join(dir, "udeco-ap"), "#!/bin/sh\necho \"agent $*\" >>"+calls+"\nexec sleep 600\n")
			writeExec(t, filepath.Join(dir, "reset.sh"), "#!/bin/sh\necho \"reset $*\" >>"+calls+"\n")
			writeExec(t, filepath.Join(dir, "rescue.sh"), "#!/bin/sh\necho \"rescue $*\" >>"+calls+"\n")
			start := filepath.Join(root, vars["START"])
			writeExec(t, start, launcher(t, root))
			pid := filepath.Join(root, unit.RAMDir, "agent.pid")
			t.Cleanup(func() { killPidFile(pid) })

			line := strings.NewReplacer("$LINE", strings.ReplaceAll(vars["LINE"], vars["START"], start), "$START", start).Replace(c.line)
			persist := filepath.Join(root, "persist_shell.sh")
			writeExec(t, persist, "#!/bin/sh\n: /data/dropbear -p 22\n"+line+"\nexit 0\n")
			// as fw_load_include runs it: sourced in a subshell
			out, _ := runTimed(t, 2*time.Second, []string{"PATH=" + bin + ":" + os.Getenv("PATH"), "P=" + persist}, sh, "-c", `( . "$P" ); echo returned`)
			if strings.TrimSpace(out) != "returned" {
				t.Errorf("output %q", out)
			}
			p := strings.TrimSpace(waitFile(pid, 5*time.Second))
			n, err := strconv.Atoi(p)
			if err != nil || syscall.Kill(n, 0) != nil {
				t.Fatalf("no agent running after the launcher returned (agent.pid %q)", p)
			}
			got := ""
			for end := time.Now().Add(5 * time.Second); time.Now().Before(end) && !strings.Contains(got, "agent "); time.Sleep(20 * time.Millisecond) {
				got = waitFile(calls, time.Second)
			}
			for _, want := range []string{"reset install\n", "rescue watch\n", "agent -config " + filepath.Join(dir, unit.ConfigFile) + "\n"} {
				if !strings.Contains(got, want) {
					t.Errorf("the launcher's run did not call %q:\n%s", want, got)
				}
			}
			// reset wrapper and watchdog before the agent
			if i, j := strings.Index(got, "reset install"), strings.Index(got, "agent "); i < 0 || j < i {
				t.Errorf("calls in order:\n%s", got)
			}
			// cron's next minute: the agent runs, nothing else starts
			os.Remove(calls)
			writeExec(t, filepath.Join(bin, "pidof"), "#!/bin/sh\necho "+p+"\n")
			runTimed(t, 2*time.Second, []string{"PATH=" + bin + ":" + os.Getenv("PATH"), "P=" + persist}, sh, "-c", `( . "$P" )`)
			time.Sleep(300 * time.Millisecond)
			if b, _ := os.ReadFile(calls); strings.Contains(string(b), "agent") {
				t.Errorf("a second agent started:\n%s", b)
			}
		})
	}
}

// persistEdit is deploy/deco-ap.sh's persist_edit program as the unit
// gets it, with ADD (--edit-persist) set.
func persistEdit(t *testing.T, add bool) string {
	t.Helper()
	vars := scriptVars(t, decoDeploy, "DIR", "START", "PERSIST", "MARK", "LINE")
	text, unknown := repotest.HeredocText(repotest.Heredoc(t, repotest.Read(t, decoDeploy), "PERSISTEDIT"), vars)
	if len(unknown) != 0 {
		t.Fatalf("persist_edit uses %q, which this test does not know", unknown)
	}
	a := "0"
	if add {
		a = "1"
	}
	return "ADD=" + a + "\n" + text + "\n"
}

// runPersistEdit runs the program on a file with body, and returns the
// file afterwards, the program's output and whether it succeeded.
func runPersistEdit(t *testing.T, body string, add bool) (string, string, bool) {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "persist_shell.sh")
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(hostSh(t), "-s")
	cmd.Stdin = strings.NewReader(persistEdit(t, add))
	cmd.Env = append(os.Environ(), "UDECO_PERSIST="+p)
	out, err := cmd.CombinedOutput()
	got, _ := os.ReadFile(p)
	if _, e := os.Stat(p + ".udeco-tmp"); e == nil {
		t.Errorf("left %s.udeco-tmp behind", p)
	}
	return string(got), string(out), err == nil
}

// Every line of the persist file that runs the launcher becomes the one
// supervise line, wherever it was and however it was written; every other
// line stays byte for byte; the edit is idempotent.
func TestDeployPersistMigration(t *testing.T) {
	v := scriptVars(t, decoDeploy, "DIR", "START", "MARK", "LINE")
	S, M, L := v["START"], v["MARK"], v["LINE"]
	head := "#!/bin/sh\n# root setup\n/data/dropbear -p 22 -r /data/key # dropbear\n\tgrep -q '/data/persist_shell' /etc/crontabs/root || echo '* * * * * sh /data/persist_shell.sh' >> /etc/crontabs/root\n"
	foreign := "telnetd -l /bin/sh -p 2323 & \n[ -f /data/other.sh ] && sh /data/other.sh & # supervise something else\n# sh " + S + " was here once (comment: kept)\necho 'a & b > c' $HOME \"quote\" \\\n  continued\n\n"
	for _, c := range []struct {
		name, in, want string
		add, ok        bool
		say            string
	}{
		{"canonical", head + L + "\n" + foreign + "exit 0\n", head + L + "\n" + foreign + "exit 0\n", false, true, "already"},
		{"unmarked foreground", head + "[ -f " + S + " ] && sh " + S + "\n" + foreign + "exit 0\n", head + L + "\n" + foreign + "exit 0\n", false, true, "replaces 1"},
		{"unmarked background, indented", head + "  sh " + S + " >/dev/null 2>&1 &\n" + foreign, head + L + "\n" + foreign, false, true, "replaces 1"},
		{"marked old", head + "[ -f " + S + " ] && sh " + S + " & " + M + "\n" + foreign + "exit 0\n", head + L + "\n" + foreign + "exit 0\n", false, true, "replaces 1"},
		{"duplicates", head + L + "\n" + foreign + "[ -f " + S + " ] && sh " + S + "\n" + L + "\nexit 0\n", head + L + "\n" + foreign + "exit 0\n", false, true, "replaces 3"},
		{"after a top-level exit", head + foreign + "exit 0\n[ -f " + S + " ] && sh " + S + "\n", head + foreign + L + "\nexit 0\n", false, true, "replaces 1"},
		{"no line, no --edit-persist", head + foreign + "exit 0\n", head + foreign + "exit 0\n", false, true, "NOLINE"},
		{"no line, --edit-persist: before the exit", head + foreign + "if true; then\n\texit 0\nfi\nexit 0\n", head + foreign + "if true; then\n\texit 0\nfi\n" + L + "\nexit 0\n", true, true, "--edit-persist"},
		{"no line, --edit-persist: at the end", head + foreign, head + foreign + L + "\n", true, true, "--edit-persist"},
		{"--edit-persist with a line: rewritten", head + "sh " + S + "\n", head + L + "\n", true, true, "replaces 1"},
		{"a line of its own shape: refused", head + "[ -f " + S + " ] && sh " + S + "; /data/dropbear\n" + foreign, head + "[ -f " + S + " ] && sh " + S + "; /data/dropbear\n" + foreign, false, false, "of its own shape"},
		{"a file that would not parse: refused", head + "sh " + S + "\nif then\n", head + "sh " + S + "\nif then\n", false, false, "sh -n"},
	} {
		got, out, ok := runPersistEdit(t, c.in, c.add)
		if ok != c.ok || got != c.want || !strings.Contains(out, c.say) {
			t.Errorf("%s: ok=%v, output:\n%s\nfile:\n%s\nwant:\n%s", c.name, ok, out, got, c.want)
			continue
		}
		if c.ok && c.say != "NOLINE" {
			if n := strings.Count(got, "\n"+L+"\n"); n != 1 {
				t.Errorf("%s: %d supervise lines", c.name, n)
			}
			// idempotent: the edited file is left as it is
			again, out, ok := runPersistEdit(t, got, false)
			if !ok || again != got || !strings.Contains(out, "already") {
				t.Errorf("%s: a second run: ok=%v %s\n%s", c.name, ok, out, again)
			}
		}
	}
	// the file keeps its mode (stat -c is busybox's and GNU's)
	if runtime.GOOS == "linux" {
		dir := t.TempDir()
		p := filepath.Join(dir, "persist_shell.sh")
		os.WriteFile(p, []byte(head+"sh "+S+"\n"), 0o700)
		os.Chmod(p, 0o700)
		cmd := exec.Command(hostSh(t), "-s")
		cmd.Stdin = strings.NewReader(persistEdit(t, false))
		cmd.Env = append(os.Environ(), "UDECO_PERSIST="+p)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o700 {
			t.Errorf("mode %v after the edit", fi.Mode().Perm())
		}
	}
}

// --rescue-keys takes the owner's plain public keys only, and at least one.
func TestDeployRescueKeys(t *testing.T) {
	dir := t.TempDir()
	pf := filepath.Join(dir, "pf.txt")
	os.WriteFile(pf, []byte(pf205), 0o644)
	ed := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGxvbmdlbm91Z2hrZXlibG9iZm9ydGhldGVzdA== owner@laptop"
	ec := "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTY="
	rsa := "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ"
	for _, c := range []struct {
		name, keys string
		ok         bool
		want       string
	}{
		{"three types, comments and blanks", "# mine\n" + ed + "\n\n" + ec + "\r\n" + rsa + "\n", true, "preflight OK"},
		{"options", `command="/bin/sh" ` + ed + "\n", false, "not an ssh-ed25519"},
		{"another type", "ssh-dss AAAAB3NzaC1kc3MAAACBAP\n", false, "not an ssh-ed25519"},
		{"a private key", "-----BEGIN OPENSSH PRIVATE KEY-----\n", false, "not an ssh-ed25519"},
		{"empty", "", false, "no key in it"},
		{"comments only", "# nothing\n\n", false, "no key in it"},
	} {
		k := filepath.Join(dir, strings.ReplaceAll(c.name, " ", "_"))
		os.WriteFile(k, []byte(c.keys), 0o600)
		cmd := exec.Command(bashPath(t), "../../deploy/deco-ap.sh", "--preflight-file", pf, "--rescue-keys", k)
		out, err := cmd.CombinedOutput()
		if (err == nil) != c.ok || !strings.Contains(string(out), c.want) {
			t.Errorf("%s: err=%v, output:\n%s", c.name, err, out)
		}
	}
	cmd := exec.Command(bashPath(t), "../../deploy/deco-ap.sh", "--preflight-file", pf, "--rescue-keys", filepath.Join(dir, "none"))
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "not readable") {
		t.Errorf("missing keys file: %v %s", err, out)
	}
	// what the unit gets is the key lines alone
	b := repotest.Read(t, decoDeploy)
	if !strings.Contains(b, `keys_text=$(check_keys "$rescue_keys") || exit 1`) || !strings.Contains(b, `ship "$keys_tmp" "$KEYS" 600`) {
		t.Error("deploy/deco-ap.sh does not ship the checked key lines, mode 600")
	}
}

// deploy/deco-ap.sh's replace path stops the agent and waits for it, but
// leaves the rescue watchdog's udeco-ap -rescue-sshd alone: one draining
// with the owner's session open (perhaps the deploy's own) runs on after a
// SIGTERM, so waiting for it timed out WAIT_EXIT later with the launcher
// and the agent already removed, and the deploy aborted.
func TestDeployStopLeavesRescueSSHD(t *testing.T) {
	sh := hostSh(t)
	root := t.TempDir()
	vars := map[string]string{"WAIT_EXIT": "3"}
	for n, p := range scriptVars(t, decoDeploy, "DIR", "START", "BIN", "GZ", "SUM", "RAMDIR") {
		if n != "WAIT_EXIT" && n != "SITE_GATEWAY" {
			vars[n] = root + p
		}
	}
	text, unknown := repotest.HeredocText(repotest.Heredoc(t, repotest.Read(t, decoDeploy), "STOPAGENT"), vars)
	if len(unknown) != 0 {
		t.Fatalf("the stop uses %q, which this test does not know:\n%s", unknown, text)
	}
	bin, proc, st := filepath.Join(root, "bin"), filepath.Join(root, "proc"), filepath.Join(root, "st")
	os.MkdirAll(st, 0o755)
	// pidof: the listed pids that still run
	writeExec(t, filepath.Join(bin, "pidof"), "#!/bin/sh\nfor p in $(cat "+st+"/pids); do kill -0 $p 2>/dev/null && echo $p; done\n")
	spawn := func(cmdline string, name string, args ...string) *exec.Cmd {
		c := exec.Command(name, args...)
		c.Env = append(os.Environ(), "M="+filepath.Join(st, "rescue.term"))
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		go c.Wait() // reaped once it ends: no zombie for kill -0
		t.Cleanup(func() { c.Process.Kill() })
		putFile(t, proc, strconv.Itoa(c.Process.Pid)+"/cmdline", []byte(cmdline))
		return c
	}
	agent := spawn("/tmp/udeco-bin/udeco-ap\x00-config\x00/tp_data/udeco/udeco-ap.json\x00", "sleep", "600")
	// a draining -rescue-sshd with a session open: SIGTERM does not end it
	rescue := spawn("/tmp/udeco-bin/udeco-ap\x00-rescue-sshd\x00-config\x00/tp_data/udeco/udeco-ap.json\x00",
		sh, "-c", `trap 'echo TERM >>"$M"' TERM; while :; do sleep 0.1; done`)
	os.WriteFile(filepath.Join(st, "pids"), []byte(fmt.Sprintf("%d %d\n", agent.Process.Pid, rescue.Process.Pid)), 0o644)
	putFile(t, root, vars["START"][len(root):], []byte("launcher\n"))

	cmd := exec.Command(sh, "-c", text)
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "UDECO_PROC="+proc)
	start := time.Now()
	out, err := cmd.CombinedOutput()
	if err != nil || time.Since(start) > 2500*time.Millisecond {
		t.Fatalf("the stop: %v after %s:\n%s", err, time.Since(start), out)
	}
	if syscall.Kill(agent.Process.Pid, 0) == nil {
		t.Error("the agent still runs")
	}
	time.Sleep(300 * time.Millisecond)
	if syscall.Kill(rescue.Process.Pid, 0) != nil {
		t.Fatal("the rescue server ended")
	}
	if _, err := os.Stat(filepath.Join(st, "rescue.term")); err == nil {
		t.Error("the rescue server was sent SIGTERM")
	}
	if _, err := os.Stat(vars["START"]); err == nil {
		t.Error("the launcher is still there")
	}
}

// rescueUnit is a fake Deco for deploy/rescue.sh: fake ethctl, uci, ip,
// iptables, udhcpc, pidof and an agent binary, the unit's files under a
// temporary root.
type rescueUnit struct {
	t                     *testing.T
	root, d, a, r, bin    string
	proc, up, done, calls string
}

func newRescueUnit(t *testing.T) *rescueUnit {
	t.Helper()
	root := t.TempDir()
	u := &rescueUnit{t: t, root: root,
		d: filepath.Join(root, unit.DecoDir), a: filepath.Join(root, unit.RunDir), r: filepath.Join(root, unit.RAMDir),
		bin: filepath.Join(root, "bin"), proc: filepath.Join(root, "proc"), up: filepath.Join(root, "uptime"),
		done: filepath.Join(root, "done_boot"), calls: filepath.Join(root, "calls")}
	for _, d := range []string{u.d, u.a, u.proc, filepath.Join(root, "net/br-lan")} {
		os.MkdirAll(d, 0o755)
	}
	os.WriteFile(filepath.Join(root, "net/br-lan/address"), []byte("b0:a7:b9:3e:17:00\n"), 0o644)
	os.MkdirAll(filepath.Join(root, "net/eth0"), 0o755)
	os.MkdirAll(filepath.Join(root, "net/eth1"), 0o755)
	st := filepath.Join(root, "st")
	os.MkdirAll(st, 0o755)
	log := `echo "$(basename $0) $*" >>` + u.calls + "\n"
	// ethctl: PHYs down until powered up; phy-power alone is the status
	writeExec(t, filepath.Join(u.bin, "ethctl"), "#!/bin/sh\n"+`[ "$2" = phy-power ] || exit 1
f=`+st+`/phy.$1
if [ -z "$3" ]; then echo "Interface $1 phy power status is $(cat $f 2>/dev/null || echo down)."; exit 0; fi
`+log+`echo $3 >$f
`)
	// uci: TP-Link's /etc/profile.d interfaces, two eth ports and a wifi one
	writeExec(t, filepath.Join(u.bin, "uci"), "#!/bin/sh\n"+`case "$*" in
*"interfaces.@interface[0].type") echo eth ;;
*"interfaces.@interface[0].name") echo eth0 ;;
*"interfaces.@interface[1].type") echo wifi ;;
*"interfaces.@interface[1].name") echo wl0 ;;
*"interfaces.@interface[2].type") echo eth ;;
*"interfaces.@interface[2].name") echo eth1 ;;
*) exit 1 ;;
esac
`)
	// ip: br-lan's IPv4 addresses in a file
	writeExec(t, filepath.Join(u.bin, "ip"), "#!/bin/sh\n"+`f=`+st+`/addr
case "$*" in
"-4 addr show dev br-lan") [ -s $f ] && sed 's/^/    inet /' $f; exit 0 ;;
"addr add "*)
	`+log+`	echo "$3" >>$f ;;
"addr del "*)
	grep -qxF "$3" $f 2>/dev/null || exit 2
	`+log+`	grep -vxF "$3" $f >$f.n; mv $f.n $f ;;
*) exit 1 ;;
esac
`)
	// iptables, ip6tables: INPUT and the lock chain in files; -C, -I, -D,
	// -S, -F, -X as the real ones answer them
	for _, n := range []string{"iptables", "ip6tables"} {
		writeExec(t, filepath.Join(u.bin, n), "#!/bin/sh\n"+`f=`+st+`/`+n+`.input
[ "$1" = -w ] && shift
call="`+n+` $*"
op=$1 ch=$2; shift 2
case $op in
-S) [ "$ch" = UDECO-LOCK ] && [ -e `+st+`/`+n+`.lock ]; exit ;;
-F) exit 0 ;;
-X) [ -e `+st+`/`+n+`.lock ] || exit 1; echo "$call" >>`+u.calls+`; rm -f `+st+`/`+n+`.lock; exit 0 ;;
-C) grep -qxF -- "$*" $f 2>/dev/null; exit ;;
-I) [ "$1" = 1 ] && shift; echo "$call" >>`+u.calls+`; { echo "$*"; cat $f 2>/dev/null || true; } >$f.n && mv $f.n $f ;;
-D) grep -qxF -- "$*" $f 2>/dev/null || exit 1; echo "$call" >>`+u.calls+`; grep -vxF -- "$*" $f >$f.n; mv $f.n $f ;;
*) exit 1 ;;
esac
`)
	}
	// udhcpc: a lease when FAKE_LEASE is set, given to the script as
	// busybox's udhcpc does; it runs with the PATH it was given (no
	// commands of its own but builtins) and keeps that PATH
	writeExec(t, filepath.Join(u.bin, "udhcpc"), "#!/bin/sh\n"+`echo "${0##*/} $*" >>`+u.calls+`
echo "$PATH" >`+st+`/udhcpc.path
s=
while [ $# -gt 0 ]; do [ "$1" = -s ] && s=$2; shift; done
[ -n "$FAKE_LEASE" ] || exit 1
ip=$FAKE_LEASE subnet=255.255.252.0 interface=br-lan "$s" bound
`)
	writeExec(t, filepath.Join(u.bin, "pidof"), "#!/bin/sh\ncat "+st+"/pids 2>/dev/null | grep .\n")
	writeExec(t, filepath.Join(u.bin, "logger"), "#!/bin/sh\nexit 0\n")
	// the agent's binary: as the rescue server it stays up, its cmdline in
	// the fake /proc
	writeExec(t, filepath.Join(u.d, "udeco-ap"), "#!/bin/sh\n"+`mkdir -p $UDECO_PROC/$$; echo "udeco-ap $*" >$UDECO_PROC/$$/cmdline
echo "udeco-ap $*" >>`+u.calls+`
exec sleep 600
`)
	writeExec(t, filepath.Join(u.d, "reset.sh"), "#!/bin/sh\necho \"reset.sh $*\" >>"+u.calls+"\n")
	writeExec(t, filepath.Join(u.d, "rescue.sh"), repotest.Read(t, rescueSh))
	u.uptime(400)
	t.Cleanup(func() { killPidFile(filepath.Join(u.a, "rescue-sshd.pid")) })
	return u
}

func (u *rescueUnit) uptime(s int) {
	os.WriteFile(u.up, []byte(fmt.Sprintf("%d.42 900.00\n", s)), 0o644)
}

// agentRuns makes pidof report an agent (a pid with an agent's cmdline)
// or none.
func (u *rescueUnit) agentRuns(on bool) {
	pids := filepath.Join(u.root, "st/pids")
	if !on {
		os.Remove(pids)
		return
	}
	os.MkdirAll(filepath.Join(u.proc, "4242"), 0o755)
	os.WriteFile(filepath.Join(u.proc, "4242/cmdline"), []byte("/tmp/udeco-bin/udeco-ap\x00-config\x00/tp_data/udeco/udeco-ap.json\x00"), 0o644)
	os.WriteFile(pids, []byte("4242\n"), 0o644)
}

func (u *rescueUnit) lock(on bool) {
	for _, n := range []string{"iptables", "ip6tables"} {
		if on {
			os.WriteFile(filepath.Join(u.root, "st", n+".lock"), nil, 0o644)
		}
	}
}

func (u *rescueUnit) env(extra ...string) []string {
	return append([]string{"PATH=" + u.bin + ":" + os.Getenv("PATH"), "UDECO_D=" + u.d, "UDECO_A=" + u.a, "UDECO_R=" + u.r,
		"UDECO_UPTIME=" + u.up, "UDECO_PROC=" + u.proc, "UDECO_NET=" + filepath.Join(u.root, "net"), "UDECO_DONE=" + u.done}, extra...)
}

// tick runs one pass and returns the calls it made.
func (u *rescueUnit) tick(extra ...string) string {
	u.t.Helper()
	os.Remove(u.calls)
	out, _ := runTimed(u.t, 5*time.Second, u.env(extra...), hostSh(u.t), filepath.Join(u.d, "rescue.sh"), "tick")
	if out != "" {
		u.t.Logf("rescue.sh tick: %s", out)
	}
	// a rescue server it started writes its call (and its cmdline) first
	if p := strings.TrimSpace(u.file("tmp/udeco/rescue-sshd.pid")); p != "" {
		waitFile(filepath.Join(u.proc, p, "cmdline"), 2*time.Second)
	}
	b, _ := os.ReadFile(u.calls)
	return string(b)
}

func (u *rescueUnit) file(rel string) string {
	b, _ := os.ReadFile(filepath.Join(u.root, rel))
	return string(b)
}

func (u *rescueUnit) events() string {
	b, _ := os.ReadFile(filepath.Join(u.d, eventsFile))
	return string(b)
}

func TestRescueShSyntax(t *testing.T) {
	if out, err := exec.Command(hostSh(t), "-n", filepath.Join(repotest.Root(t), rescueSh)).CombinedOutput(); err != nil {
		t.Fatalf("sh -n %s: %v %s", rescueSh, err, out)
	}
	out, err := exec.Command(hostSh(t), filepath.Join(repotest.Root(t), rescueSh)).CombinedOutput()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 2 || !strings.Contains(string(out), "usage") {
		t.Errorf("no command: %v %s", err, out)
	}
}

// A stalled boot with no agent: the rescue opens all the way, once; a
// second pass changes nothing; a healthy agent closes it again.
func TestRescueOpenIdempotent(t *testing.T) {
	u := newRescueUnit(t)
	u.uptime(700)
	u.lock(true)
	calls := u.tick()
	sshd := strings.TrimSpace(u.file("tmp/udeco/rescue-sshd.pid"))
	want := []string{
		"reset.sh install\n",
		"ethctl eth0 phy-power up\n", "ethctl eth1 phy-power up\n",
		"udhcpc -i br-lan -n -q -t 3 -T 3 -p " + filepath.Join(u.a, "udhcpc-rescue.pid") + " -s " + filepath.Join(u.d, "rescue.sh") + "\n",
		"ip addr add 169.254.23.0/16 dev br-lan\n",
		"iptables -X UDECO-LOCK\n", "ip6tables -X UDECO-LOCK\n",
		"iptables -I INPUT 1 -i br-lan -p tcp --dport 2022 -j ACCEPT\n",
		"ip6tables -I INPUT 1 -i br-lan -s fe80::/10 -p tcp --dport 2022 -j ACCEPT\n",
		"udeco-ap -rescue-sshd -config " + filepath.Join(u.d, unit.ConfigFile) + "\n",
	}
	for _, w := range want {
		if !strings.Contains(calls, w) {
			t.Errorf("first pass: no %q in:\n%s", w, calls)
		}
	}
	if strings.Contains(calls, "wl0") {
		t.Errorf("a non-eth interface touched:\n%s", calls)
	}
	// TP-Link's udhcpc never gets a PATH to find ubus with
	if got := u.file("st/udhcpc.path"); got != "/dev/null\n" {
		t.Errorf("udhcpc's PATH %q, want /dev/null", got)
	}
	ev := u.events()
	re := regexp.MustCompile(`^(unsynced|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ) up=700 rescue: open: boot stalled: no \S+ at 700s of uptime, eth0 powered up, eth1 powered up, br-lan 169\.254\.23\.0/16, login lock removed, tcp 2022 accepted, tcp 2022 accepted \(IPv6 link-local\), \S+ -rescue-sshd started \(pid \d+\)\n$`)
	if !re.MatchString(ev) {
		t.Errorf("events.log:\n%s", ev)
	}
	if got := u.file("tmp/udeco/rescue.state"); got != "boot\n" {
		t.Errorf("state %q", got)
	}

	// the same again: only the reset wrapper's install, nothing logged
	if calls := u.tick(); calls != "reset.sh install\n" {
		t.Errorf("second pass:\n%s", calls)
	}
	if u.events() != ev {
		t.Errorf("second pass logged:\n%s", u.events())
	}
	if got := strings.TrimSpace(u.file("tmp/udeco/rescue-sshd.pid")); got != sshd {
		t.Errorf("rescue server pid %s, then %s", sshd, got)
	}
	if got := u.file("st/iptables.input"); got != "-i br-lan -p tcp --dport 2022 -j ACCEPT\n" {
		t.Errorf("iptables INPUT:\n%s", got)
	}

	// the boot ends and the agent comes up, heartbeating: closed, and the
	// rescue server stopped
	os.WriteFile(u.done, nil, 0o644)
	os.WriteFile(filepath.Join(u.a, heartbeatFile), []byte("695\n"), 0o644)
	u.agentRuns(true)
	u.tick()
	n, _ := strconv.Atoi(sshd)
	waitGone(t, sshd, 2*time.Second)
	if syscall.Kill(n, 0) == nil {
		t.Error("the rescue server still runs after the close")
	}
	if !strings.Contains(u.events(), "rescue: closed (was: boot), rescue server (pid "+sshd+") stopped (open sessions stay)\n") {
		t.Errorf("events.log:\n%s", u.events())
	}
	if _, err := os.Stat(filepath.Join(u.a, "rescue.state")); err == nil {
		t.Error("state left after the close")
	}
	if calls := u.tick(); calls != "reset.sh install\n" {
		t.Errorf("closed, a pass:\n%s", calls)
	}
}

// The reasons, the config's port, DHCP, and what a running agent keeps.
func TestRescueReasons(t *testing.T) {
	// boot done, agent running, fresh heartbeat: nothing, at any uptime
	u := newRescueUnit(t)
	os.WriteFile(u.done, nil, 0o644)
	u.agentRuns(true)
	u.uptime(5000)
	os.WriteFile(filepath.Join(u.a, heartbeatFile), []byte("4900\n"), 0o644)
	if calls := u.tick(); calls != "reset.sh install\n" || u.events() != "" {
		t.Errorf("healthy: %s %s", calls, u.events())
	}
	// heartbeat 180 s old: silent; the hung agent's lock goes, no rescue
	// server beside it (it runs)
	u.lock(true)
	os.WriteFile(filepath.Join(u.a, heartbeatFile), []byte("4820\n"), 0o644)
	calls := u.tick()
	if !strings.Contains(u.events(), "rescue: open: agent heartbeat 180s old") || !strings.Contains(calls, "iptables -X UDECO-LOCK") || strings.Contains(calls, "-rescue-sshd") {
		t.Errorf("silent: %s\n%s", calls, u.events())
	}
	// early in the boot: no reason yet without the flag
	u = newRescueUnit(t)
	u.uptime(100)
	if calls := u.tick(); calls != "reset.sh install\n" {
		t.Errorf("uptime 100: %s", calls)
	}
	// the flag opens it at once; a healthy agent keeps its lock and no
	// rescue server starts; the config's port; a DHCP lease
	u.agentRuns(true)
	u.lock(true)
	os.WriteFile(filepath.Join(u.a, "rescue-open"), nil, 0o644)
	os.WriteFile(filepath.Join(u.d, unit.ConfigFile), []byte("{\n  \"inform_url\": \"http://192.168.0.1:8080/inform\",\n  \"rescue_port\": 2200,\n  \"takeover\": true\n}\n"), 0o600)
	calls = u.tick("FAKE_LEASE=192.168.0.77")
	if !strings.Contains(calls, "iptables -I INPUT 1 -i br-lan -p tcp --dport 2200 -j ACCEPT\n") {
		t.Errorf("flag: no accept in:\n%s", calls)
	}
	// 100 s into the boot: TP-Link's boot is left alone (no PHY, no
	// address) until done_boot or HOLD s
	if strings.Contains(calls, "UDECO-LOCK") || strings.Contains(calls, "-rescue-sshd") || strings.Contains(calls, "ethctl") || strings.Contains(calls, "udhcpc") || strings.Contains(calls, "ip addr") {
		t.Errorf("flag at 100 s, healthy agent:\n%s", calls)
	}
	if !strings.HasSuffix(u.events(), "up=100 rescue: open: "+filepath.Join(u.a, "rescue-open")+", tcp 2200 accepted, tcp 2200 accepted (IPv6 link-local)\n") {
		t.Errorf("events.log:\n%s", u.events())
	}
	// the boot done: the PHYs, then a DHCP lease
	os.WriteFile(u.done, nil, 0o644)
	calls = u.tick("FAKE_LEASE=192.168.0.77")
	for _, w := range []string{"ethctl eth0 phy-power up\n", "ip addr add 192.168.0.77/22 broadcast + dev br-lan\n"} {
		if !strings.Contains(calls, w) {
			t.Errorf("flag, boot done: no %q in:\n%s", w, calls)
		}
	}
	if strings.Contains(calls, "UDECO-LOCK") || strings.Contains(calls, "-rescue-sshd") || strings.Contains(calls, "169.254") || strings.Contains(calls, "iptables -I") {
		t.Errorf("flag, boot done, healthy agent:\n%s", calls)
	}
	// the flag goes: closed
	os.Remove(filepath.Join(u.a, "rescue-open"))
	u.tick()
	if !strings.Contains(u.events(), "rescue: closed (was: requested)\n") {
		t.Errorf("events.log:\n%s", u.events())
	}
	// rescue_open always, a port the agent would refuse (the default then)
	os.WriteFile(filepath.Join(u.d, unit.ConfigFile), []byte(`{"rescue_open": "always", "rescue_port": 99999}`), 0o600)
	if calls := u.tick(); !strings.Contains(calls, "--dport 2022 -j ACCEPT") || !strings.Contains(u.events(), "rescue: open: rescue_open always") {
		t.Errorf("always: %s\n%s", calls, u.events())
	}
}

// A stalled boot opens the rescue at STALL s, but the PHYs and br-lan's
// address wait for HOLD s (decosys.BootHoldMax), as the agent's own PHY
// repair does.
func TestRescueBootHold(t *testing.T) {
	u := newRescueUnit(t) // uptime 400, no done_boot, no agent
	calls := u.tick()
	if !strings.Contains(calls, "-rescue-sshd") || !strings.Contains(calls, "--dport 2022 -j ACCEPT") {
		t.Errorf("400 s: not open:\n%s", calls)
	}
	if strings.Contains(calls, "ethctl") || strings.Contains(calls, "udhcpc") || strings.Contains(calls, "ip addr") {
		t.Errorf("400 s: TP-Link's boot touched:\n%s", calls)
	}
	u.uptime(600)
	calls = u.tick()
	for _, w := range []string{"ethctl eth0 phy-power up\n", "udhcpc ", "ip addr add 169.254.23.0/16 dev br-lan\n"} {
		if !strings.Contains(calls, w) {
			t.Errorf("600 s: no %q in:\n%s", w, calls)
		}
	}
}

// br-lan without a routable IPv4 for NOADDR s opens the rescue with a
// healthy agent running (rc.2 on Bedroom: no DHCP client, the agent alive,
// its rescue never reached): the link-local address goes on and the
// watch's own rescue server serves on LLPORT beside the agent's, whatever
// the agent decides. A lease closes it again.
func TestRescueNoRoutableAddress(t *testing.T) {
	u := newRescueUnit(t)
	os.WriteFile(u.done, nil, 0o644)
	u.agentRuns(true)
	healthy := func(up int) {
		u.uptime(up)
		os.WriteFile(filepath.Join(u.a, heartbeatFile), []byte(strconv.Itoa(up-10)+"\n"), 0o644)
	}
	healthy(1000)
	if calls := u.tick(); calls != "reset.sh install\n" || u.events() != "" {
		t.Errorf("first pass without an address: %s %s", calls, u.events())
	}
	healthy(1299)
	if calls := u.tick(); calls != "reset.sh install\n" {
		t.Errorf("299 s without an address: %s", calls)
	}
	healthy(1300)
	calls := u.tick()
	for _, w := range []string{"ip addr add 169.254.23.0/16 dev br-lan\n", "--dport 2022 -j ACCEPT\n", "iptables -I INPUT 1 -i br-lan -p tcp --dport 2023 -j ACCEPT\n",
		"ip6tables -I INPUT 1 -i br-lan -s fe80::/10 -p tcp --dport 2023 -j ACCEPT\n", "udeco-ap -rescue-sshd -rescue-port 2023 -config "} {
		if !strings.Contains(calls, w) {
			t.Errorf("300 s without an address: no %q in:\n%s", w, calls)
		}
	}
	if strings.Contains(calls, "UDECO-LOCK") {
		t.Errorf("a healthy agent's lock removed:\n%s", calls)
	}
	if !strings.Contains(u.events(), "rescue: open: br-lan has had no routable IPv4 for 300s") || !strings.Contains(u.events(), "on tcp 2023 (link-local, beside the agent)") {
		t.Errorf("events.log:\n%s", u.events())
	}
	// the same server on the next pass: not started again
	healthy(1315)
	if calls := u.tick(); strings.Contains(calls, "-rescue-sshd") {
		t.Errorf("started again:\n%s", calls)
	}
	// a lease: closed, the server stopped
	f, _ := os.OpenFile(filepath.Join(u.root, "st/addr"), os.O_APPEND|os.O_WRONLY, 0o644)
	f.WriteString("192.168.0.77/22\n")
	f.Close()
	healthy(1330)
	u.tick()
	if !strings.Contains(u.events(), "rescue: closed (was: noaddr), rescue server (pid ") {
		t.Errorf("events.log:\n%s", u.events())
	}
	if _, err := os.Stat(filepath.Join(u.a, "noaddr")); err == nil {
		t.Error("$A/noaddr left with a routable address")
	}
}

// healthy is an uptime with a fresh agent heartbeat.
func (u *rescueUnit) healthy(up int) {
	u.uptime(up)
	os.WriteFile(filepath.Join(u.a, heartbeatFile), []byte(strconv.Itoa(up-10)+"\n"), 0o644)
}

// drainingAgent makes the agent's binary a rescue server that stops as
// cmd/udeco-ap's does (drainRescueSSHD): it listens (st/listen.<port>)
// until SIGTERM, then runs on while its session (st/session.<pid>) does.
// At the end the sessions go, so the draining ones end by themselves.
func (u *rescueUnit) drainingAgent() {
	st := filepath.Join(u.root, "st")
	writeExec(u.t, filepath.Join(u.d, "udeco-ap"), "#!/bin/sh\n"+`mkdir -p $UDECO_PROC/$$; echo "udeco-ap $*" >$UDECO_PROC/$$/cmdline
echo "udeco-ap $*" >>`+u.calls+`
port=2022
[ "$2" = -rescue-port ] && port=$3
: >`+st+`/listen.$port
echo "server $$ on $port" >&2
trap 'rm -f `+st+`/listen.'$port'; echo "server '$$' draining" >&2; while [ -e `+st+`/session.'$$' ]; do sleep 0.05; done; echo "server '$$' ended" >&2; exit 0' TERM
i=0
while [ $i -lt 600 ]; do sleep 0.1; i=$((i + 1)); done
`)
	u.t.Cleanup(func() {
		ms, _ := filepath.Glob(filepath.Join(st, "session.*"))
		for _, m := range ms {
			os.Remove(m)
		}
	})
}

// A change of the port the watch wants (the agent stops, or starts, while
// br-lan has no routable IPv4) drains the old rescue server: it stops
// listening at once and the watch forgets it, but it runs on while the
// owner's session does, so the session they restarted the agent from is
// not cut; a new server serves the new port. The close drains the same
// way, and a server still running DRAIN s after its stop is killed.
func TestRescuePortSwitchDrains(t *testing.T) {
	u := newRescueUnit(t)
	u.drainingAgent()
	st := filepath.Join(u.root, "st")
	listening := func(port int) bool {
		_, err := os.Stat(filepath.Join(st, "listen."+strconv.Itoa(port)))
		return err == nil
	}
	session := func(pid string, on bool) {
		p := filepath.Join(st, "session."+pid)
		if on {
			os.WriteFile(p, nil, 0o644)
		} else {
			os.Remove(p)
		}
	}
	alive := func(pid string) bool {
		n, err := strconv.Atoi(pid)
		return err == nil && n > 0 && syscall.Kill(n, 0) == nil
	}
	tracked := func() string { return strings.TrimSpace(u.file("tmp/udeco/rescue-sshd.pid")) }
	draining := func() string { return u.file("tmp/udeco/rescue-sshd.draining") }
	os.WriteFile(u.done, nil, 0o644)
	u.agentRuns(true)
	u.healthy(1000)
	u.tick()
	u.healthy(1300)
	u.tick()
	ll := tracked()
	if !listening(2023) || !alive(ll) {
		t.Fatalf("no link-local server on 2023 (pid %q)", ll)
	}
	session(ll, true)

	// the owner restarts the agent from that session: gone for a pass
	u.agentRuns(false)
	u.healthy(1315)
	calls := u.tick()
	if strings.Count(calls, "-rescue-sshd") != 1 || !strings.Contains(calls, "udeco-ap -rescue-sshd -config ") {
		t.Errorf("agent gone: not one server on rescue_port:\n%s", calls)
	}
	main := tracked()
	if main == ll || u.file("tmp/udeco/rescue-sshd.port") != "2022\n" {
		t.Errorf("tracked pid %s port %q, want a new server on 2022", main, u.file("tmp/udeco/rescue-sshd.port"))
	}
	eventually(t, "2023 not listening", func() bool { return !listening(2023) })
	time.Sleep(300 * time.Millisecond)
	if !alive(ll) {
		t.Fatal("the old server ended with the owner's session open")
	}
	if draining() != ll+" 1315\n" {
		t.Errorf("draining %q, want %q", draining(), ll+" 1315\n")
	}
	// the draining server writes on in its own log, moved aside: the new
	// server's log is its own (an end of it is told with its own tail)
	eventually(t, "the drain logged", func() bool { return strings.Contains(u.file("tmp/udeco/rescue-sshd.drained.log"), "draining") })
	if got, want := u.file("tmp/udeco/rescue-sshd.drained.log"), "server "+ll+" on 2023\nserver "+ll+" draining\n"; got != want {
		t.Errorf("rescue-sshd.drained.log %q, want %q", got, want)
	}
	if got, want := u.file("tmp/udeco/rescue-sshd.log"), "server "+main+" on 2022\n"; got != want {
		t.Errorf("rescue-sshd.log %q, want %q", got, want)
	}
	if !strings.Contains(u.events(), "-rescue-sshd started (pid "+main+") (br-lan has had no routable IPv4 for 315s), rescue server (pid "+ll+") on tcp 2023 stopped (open sessions stay)\n") {
		t.Errorf("events.log:\n%s", u.events())
	}

	// the reverse: on 2022 with a session, the agent starts again
	session(main, true)
	u.agentRuns(true)
	u.healthy(1330)
	calls = u.tick()
	if !strings.Contains(calls, "udeco-ap -rescue-sshd -rescue-port 2023 -config ") {
		t.Errorf("agent back: no server on 2023:\n%s", calls)
	}
	ll2 := tracked()
	eventually(t, "2022 not listening", func() bool { return !listening(2022) })
	time.Sleep(300 * time.Millisecond)
	if !alive(main) || !alive(ll) {
		t.Fatal("a draining server ended with its session open")
	}
	// the draining one is never adopted or signalled again
	if ll2 == ll || ll2 == main || draining() != ll+" 1315\n"+main+" 1330\n" {
		t.Errorf("tracked %s, draining %q", ll2, draining())
	}

	// a lease closes the rescue: the server drains, with no session it ends
	f, _ := os.OpenFile(filepath.Join(st, "addr"), os.O_APPEND|os.O_WRONLY, 0o644)
	f.WriteString("192.168.0.77/22\n")
	f.Close()
	u.healthy(1345)
	u.tick()
	if !strings.Contains(u.events(), "rescue: closed (was: noaddr), rescue server (pid "+ll2+") stopped (open sessions stay)\n") {
		t.Errorf("events.log:\n%s", u.events())
	}
	waitGone(t, ll2, 3*time.Second)
	if alive(ll2) || tracked() != "" {
		t.Errorf("after the close: %s alive %v, tracked %q", ll2, alive(ll2), tracked())
	}
	// the first session ends: its server with it, and the watch forgets it
	session(ll, false)
	waitGone(t, ll, 3*time.Second)
	if alive(ll) {
		t.Error("the old server runs on after its session ended")
	}
	u.healthy(1360)
	if calls := u.tick(); calls != "reset.sh install\n" {
		t.Errorf("closed, a pass:\n%s", calls)
	}
	if draining() != main+" 1330\n" {
		t.Errorf("draining %q", draining())
	}
	// DRAIN s after its stop, the last one is killed, with its session
	u.healthy(1330 + 3660)
	u.tick()
	waitGone(t, main, 3*time.Second)
	if alive(main) || draining() != "" {
		t.Errorf("past DRAIN: %s alive %v, draining %q", main, alive(main), draining())
	}
	if !strings.Contains(u.events(), "rescue: rescue server (pid "+main+") killed: its sessions still open 3660s after its stop\n") {
		t.Errorf("events.log:\n%s", u.events())
	}
}

// llport skips the ports the link-local server would be refused: 22,
// rescue_port and an explicit sshd_port.
func TestRescueLinkLocalPort(t *testing.T) {
	for _, c := range []struct {
		name, cfg string
		want      int
	}{
		{"sshd_port", `{"sshd_port": 2023}`, 2024},
		{"rescue_port", `{"rescue_port": 2023}`, 2024},
		{"both", `{"sshd_port": 2023, "rescue_port": 2024}`, 2025},
		{"other_sshd_port", `{"sshd_port": 2222}`, 2023},
	} {
		// a name the fakes' unquoted paths take (no braces, no commas)
		t.Run(c.name, func(t *testing.T) {
			u := newRescueUnit(t)
			os.WriteFile(u.done, nil, 0o644)
			os.WriteFile(filepath.Join(u.d, unit.ConfigFile), []byte(c.cfg), 0o600)
			u.agentRuns(true)
			os.WriteFile(filepath.Join(u.a, "noaddr"), []byte("1000\n"), 0o644) // no routable IPv4 since 1000 s
			u.healthy(1300)
			calls := u.tick()
			p := strconv.Itoa(c.want)
			for _, w := range []string{"iptables -I INPUT 1 -i br-lan -p tcp --dport " + p + " -j ACCEPT\n", "udeco-ap -rescue-sshd -rescue-port " + p + " -config "} {
				if !strings.Contains(calls, w) {
					t.Errorf("no %q in:\n%s", w, calls)
				}
			}
		})
	}
}

// A rescue server that ends at once (here: its port is taken) is one
// event with its log's tail; it is started again on every pass without
// another line on flash, until one has run KEPT s (an hour). Its next
// end is an event again.
func TestRescueServerEndsOnce(t *testing.T) {
	u := newRescueUnit(t)
	u.uptime(700)
	bin := filepath.Join(u.d, "udeco-ap")
	live := u.file(filepath.Join(unit.DecoDir, "udeco-ap"))
	dies := "#!/bin/sh\n" + `mkdir -p $UDECO_PROC/$$; echo "udeco-ap $*" >$UDECO_PROC/$$/cmdline
echo "udeco-ap $*" >>` + u.calls + `
echo "udeco-ap -rescue-sshd: rescue SSH: listening on [::]:2022: bind: address already in use" >&2
exit 1
`
	writeExec(t, bin, dies)
	ended := func() int { return strings.Count(u.events(), "on tcp 2022 ended: ") }
	u.tick()
	if !strings.Contains(u.events(), "-rescue-sshd started (pid ") || ended() != 0 {
		t.Fatalf("events.log:\n%s", u.events())
	}
	for i := 0; i < 4; i++ {
		waitGone(t, strings.TrimSpace(u.file("tmp/udeco/rescue-sshd.pid")), 3*time.Second)
		if calls := u.tick(); !strings.Contains(calls, "udeco-ap -rescue-sshd -config ") {
			t.Errorf("pass %d: not started again:\n%s", i, calls)
		}
		if ended() != 1 {
			t.Errorf("pass %d: %d end events:\n%s", i, ended(), u.events())
		}
	}
	if !strings.Contains(u.events(), "bind: address already in use (started again on every pass, logged no more until one runs 3600s)\n") {
		t.Errorf("no log tail in events.log:\n%s", u.events())
	}
	// one that keeps running: started quietly, the mark kept while it has
	// run less than KEPT s, gone once it has run that long
	writeExec(t, bin, live)
	waitGone(t, strings.TrimSpace(u.file("tmp/udeco/rescue-sshd.pid")), 3*time.Second)
	before := u.events()
	u.tick()
	if u.events() != before {
		t.Errorf("a restart written to flash:\n%s", u.events())
	}
	mark := filepath.Join(u.a, "rescue-sshd.failed")
	u.uptime(700 + 3599)
	u.tick()
	if _, err := os.Stat(mark); err != nil {
		t.Error("the mark gone before the server ran KEPT s")
	}
	u.uptime(700 + 3600)
	u.tick()
	if _, err := os.Stat(mark); err == nil {
		t.Error("the mark stays with a server running KEPT s")
	}
	// it ends: an event again
	writeExec(t, bin, dies)
	killPidFile(filepath.Join(u.a, "rescue-sshd.pid"))
	waitGone(t, strings.TrimSpace(u.file("tmp/udeco/rescue-sshd.pid")), 3*time.Second)
	u.tick()
	if ended() != 2 {
		t.Errorf("%d end events, want 2:\n%s", ended(), u.events())
	}
}

// A rescue server that survives a pass and then ends, again and again, is
// one event too: a pass that finds it alive does not count as one that
// keeps running until it has run KEPT s.
func TestRescueServerFlapsOnce(t *testing.T) {
	u := newRescueUnit(t)
	up := 700
	u.uptime(up)
	ended := func() int { return strings.Count(u.events(), "on tcp 2022 ended: ") }
	pass := func() {
		up += 15
		u.uptime(up)
		u.tick()
	}
	u.tick()
	for i := 0; i < 6; i++ {
		pass() // alive
		killPidFile(filepath.Join(u.a, "rescue-sshd.pid"))
		waitGone(t, strings.TrimSpace(u.file("tmp/udeco/rescue-sshd.pid")), 3*time.Second)
		pass() // ended: started again
		if ended() != 1 {
			t.Fatalf("round %d: %d end events, want 1:\n%s", i, ended(), u.events())
		}
	}
	// one that has kept running: its end is an event again
	up += 3600
	u.uptime(up)
	u.tick()
	killPidFile(filepath.Join(u.a, "rescue-sshd.pid"))
	waitGone(t, strings.TrimSpace(u.file("tmp/udeco/rescue-sshd.pid")), 3*time.Second)
	pass()
	if ended() != 2 {
		t.Errorf("%d end events after one kept running, want 2:\n%s", ended(), u.events())
	}
}

// TP-Link's lan default 192.168.0.1/22 (netifd's, before smartipd: audit
// B5) is the UCG's address: the rescue never powers the wired ports up
// while br-lan holds it, and takes it off once another address is there.
func TestRescueGatewayAddress(t *testing.T) {
	u := newRescueUnit(t)
	os.WriteFile(u.done, nil, 0o644)
	os.WriteFile(filepath.Join(u.d, unit.ConfigFile), []byte("{\n  \"inform_url\": \"http://192.168.0.2:8080/inform\",\n  \"console_ip\": \"192.168.0.9\"\n}\n"), 0o600)
	os.WriteFile(filepath.Join(u.root, "st/addr"), []byte("192.168.0.1/22\n192.168.0.9/24\n"), 0o644)
	calls := u.tick()
	order := []string{"ip addr add 169.254.23.0/16 dev br-lan\n", "ip addr del 192.168.0.1/22 dev br-lan\n",
		"ip addr del 192.168.0.9/24 dev br-lan\n", "ethctl eth0 phy-power up\n", "udhcpc "}
	last := -1
	for _, w := range order {
		i := strings.Index(calls, w)
		if i < 0 || i < last {
			t.Errorf("%q missing or out of order in:\n%s", w, calls)
		}
		last = i
	}
	if got := u.file("st/addr"); got != "169.254.23.0/16\n" {
		t.Errorf("br-lan:\n%s", got)
	}
	if !strings.Contains(u.events(), "br-lan 192.168.0.1/22 removed (another host's address)") {
		t.Errorf("events.log:\n%s", u.events())
	}
	// the inform host is another host's address too; with no MAC for a
	// 169.254 address and no DHCP, it stays, and so do the PHYs' state
	u = newRescueUnit(t)
	os.WriteFile(u.done, nil, 0o644)
	os.WriteFile(filepath.Join(u.d, unit.ConfigFile), []byte(`{"inform_url": "http://10.1.2.3:8080/inform"}`), 0o600)
	os.WriteFile(filepath.Join(u.root, "st/addr"), []byte("10.1.2.3/24\n"), 0o644)
	os.Remove(filepath.Join(u.root, "net/br-lan/address"))
	calls = u.tick()
	if strings.Contains(calls, "ethctl") || strings.Contains(calls, "ip addr del") {
		t.Errorf("only the controller's address: %s", calls)
	}
	if got := u.file("st/addr"); got != "10.1.2.3/24\n" {
		t.Errorf("br-lan:\n%s", got)
	}
	if !strings.Contains(u.events(), "br-lan keeps 10.1.2.3/24 (no other address: Ethernet left powered down)") {
		t.Errorf("events.log:\n%s", u.events())
	}
}

// The watchdog's own DHCP try, with only the 169.254 address on br-lan,
// takes that address off once the lease is on: left ahead of the lease, it
// would be what readers take as the unit's address.
func TestRescueLeaseTakesLinkLocalOff(t *testing.T) {
	u := newRescueUnit(t)
	os.WriteFile(u.done, nil, 0o644)
	os.WriteFile(filepath.Join(u.root, "st/addr"), []byte("169.254.23.0/16\n"), 0o644)
	calls := u.tick("FAKE_LEASE=192.168.0.77")
	add, del := strings.Index(calls, "ip addr add 192.168.0.77/22 broadcast + dev br-lan\n"), strings.Index(calls, "ip addr del 169.254.23.0/16 dev br-lan\n")
	if add < 0 || del < add {
		t.Errorf("the lease on, then the link-local address off:\n%s", calls)
	}
	if got := u.file("st/addr"); got != "192.168.0.77/22\n" {
		t.Errorf("br-lan:\n%s", got)
	}
	if !strings.Contains(u.events(), "br-lan address by DHCP, 169.254.23.0/16 off") {
		t.Errorf("events.log:\n%s", u.events())
	}
}

// A watch killed in its sleep leaves no child holding the lock: the next
// watch starts at once (deploy/deco-ap.sh kills a changed one).
func TestRescueWatchKilledFreesLock(t *testing.T) {
	sh := hostSh(t)
	if _, err := exec.LookPath("flock"); err != nil {
		t.Skip("no flock")
	}
	u := newRescueUnit(t)
	os.WriteFile(u.done, nil, 0o644)
	u.agentRuns(true)
	u.uptime(10)
	start := func() *exec.Cmd {
		cmd := exec.Command(sh, filepath.Join(u.d, "rescue.sh"), "watch")
		cmd.Env = append(os.Environ(), u.env("UDECO_EVERY=30")...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // its children go with it at the end
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		t.Cleanup(func() {
			syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			<-done
			time.Sleep(50 * time.Millisecond) // the killed children's last writes
		})
		return cmd
	}
	first := start()
	pid := filepath.Join(u.a, "rescue-watch.pid")
	if p := strings.TrimSpace(waitFile(pid, 5*time.Second)); p != strconv.Itoa(first.Process.Pid) {
		t.Fatalf("rescue-watch.pid %q, the watch is %d", p, first.Process.Pid)
	}
	waitFile(filepath.Join(u.a, "noaddr"), 5*time.Second) // the first pass is done: no routable IPv4 is the last thing it notes
	time.Sleep(200 * time.Millisecond)                    // in its sleep
	first.Process.Kill()
	os.Remove(pid)
	second := start()
	if p := strings.TrimSpace(waitFile(pid, 5*time.Second)); p != strconv.Itoa(second.Process.Pid) {
		t.Errorf("the next watch did not start (rescue-watch.pid %q, want %d)", p, second.Process.Pid)
	}
}

// One watch at a time: a second ends at once; removing rescue.sh ends the
// first.
func TestRescueWatchSingle(t *testing.T) {
	u := newRescueUnit(t)
	os.WriteFile(u.done, nil, 0o644)
	u.agentRuns(true)
	u.uptime(10)
	sh := hostSh(t)
	cmd := exec.Command(sh, filepath.Join(u.d, "rescue.sh"), "watch")
	cmd.Env = append(os.Environ(), u.env("UDECO_EVERY=1")...)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() { cmd.Process.Kill() })
	if p := strings.TrimSpace(waitFile(filepath.Join(u.a, "rescue-watch.pid"), 5*time.Second)); p != strconv.Itoa(cmd.Process.Pid) {
		t.Fatalf("rescue-watch.pid %q, the watch is %d", p, cmd.Process.Pid)
	}
	runTimed(t, 2*time.Second, u.env("UDECO_EVERY=1"), sh, filepath.Join(u.d, "rescue.sh"), "watch")
	if p := strings.TrimSpace(u.file("tmp/udeco/rescue-watch.pid")); p != strconv.Itoa(cmd.Process.Pid) {
		t.Errorf("a second watch took over: %s", p)
	}
	select {
	case err := <-done:
		t.Fatalf("the first watch ended: %v", err)
	case <-time.After(1500 * time.Millisecond):
	}
	if n := strings.Count(u.file("calls"), "reset.sh install"); n < 1 {
		t.Errorf("the watch did not install the reset wrapper: %d", n)
	}
	os.Remove(filepath.Join(u.d, "rescue.sh"))
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the watch did not end without rescue.sh")
	}
}

// What deploy/rescue.sh writes out of what the agent, deploy/deco-ap.sh
// and its launcher hold.
func TestRescueShAgrees(t *testing.T) {
	text := repotest.Read(t, rescueSh)
	for name, want := range map[string]string{
		"UDECO_D:-": unit.DecoDir, "UDECO_A:-": unit.RunDir, "UDECO_R:-": unit.RAMDir,
	} {
		if !strings.Contains(text, "${"+name+want+"}") {
			t.Errorf("%s: no ${%s%s}", rescueSh, name, want)
		}
	}
	if tag := repotest.ShellVar(t, text, "TAG"); tag != decosys.SyslogTag {
		t.Errorf("%s TAG=%s, want decosys.SyslogTag %s", rescueSh, tag, decosys.SyslogTag)
	}
	// the PHYs and br-lan wait as long as the agent's PHY repair does
	if h := repotest.ShellVar(t, text, "HOLD"); h != strconv.Itoa(int(decosys.BootHoldMax.Seconds())) {
		t.Errorf("%s HOLD=%s, want decosys.BootHoldMax %s", rescueSh, h, decosys.BootHoldMax)
	}
	// the events ring: its file, the clock the agent trusts, its size
	ev := repotest.ShellFunc(t, text, "event") + repotest.ShellFunc(t, text, "event_add")
	for _, w := range []string{"$D/" + eventsFile, fmt.Sprintf("-ge %d ]", device.ClockSane.Year()), fmt.Sprintf("-gt %d ]", eventMax), fmt.Sprintf("tail -c %d ", eventMax/2),
		// its writers take turns on the agent's lock for the trim
		"} 8>>$A/" + eventsLockFile, "flock 8\n", `echo "$1" >>$D/` + eventsFile} {
		if !strings.Contains(ev, w) {
			t.Errorf("%s event() does not have %q:\n%s", rescueSh, w, ev)
		}
	}
	// the login lock goes as the launcher removes it
	if a, b := unlockLoop(t, rescueSh, repotest.ShellFunc(t, text, "unlock")), unlockLoop(t, "the Deco launcher", launcher(t, "")); a != b {
		t.Errorf("%s removes the login lock differently:\n%s\nthe launcher:\n%s", rescueSh, a, b)
	}
	// the deploy ships it and the reset wrapper where the launcher runs them
	deco := scriptVars(t, decoDeploy, "DIR", "RESET", "RESCUE", "KEYS", "RUN", "RESET_SRC", "RESCUE_SRC")
	for _, c := range []struct{ what, got, want string }{
		{"RESCUE", deco["RESCUE"], unit.DecoDir + "/rescue.sh"},
		{"RESET", deco["RESET"], unit.DecoDir + "/reset.sh"},
		{"KEYS", deco["KEYS"], unit.DecoDir + "/rescue_authorized_keys"},
		{"RUN", deco["RUN"], unit.RunDir},
		{"RESCUE_SRC", deco["RESCUE_SRC"], rescueSh},
		{"RESET_SRC", deco["RESET_SRC"], "internal/decosys/reset.sh"},
	} {
		if c.got != c.want {
			t.Errorf("deploy/deco-ap.sh %s is %q, want %q", c.what, c.got, c.want)
		}
	}
	l := launcher(t, "")
	for _, w := range []string{
		"[ -f " + deco["RESET"] + " ] && sh " + deco["RESET"] + " install </dev/null >/dev/null 2>&1\n",
		"[ -f " + deco["RESCUE"] + " ] && ( sh " + deco["RESCUE"] + " watch </dev/null >/dev/null 2>&1 & )\n",
	} {
		if !strings.Contains(l, w) {
			t.Errorf("the launcher does not run %q", strings.TrimSpace(w))
		}
	}
	// the watchdog's own pid file is where the deploy looks for it, and the
	// keys file is the one the deploy writes
	if !strings.Contains(text, "$A/rescue-watch.pid") || !strings.Contains(repotest.Read(t, decoDeploy), "$RUN/rescue-watch.pid") {
		t.Error("rescue-watch.pid: the watchdog and the deploy name it differently")
	}
	if !strings.Contains(text, "$D/rescue_authorized_keys") {
		t.Errorf("%s does not name the keys file", rescueSh)
	}
}

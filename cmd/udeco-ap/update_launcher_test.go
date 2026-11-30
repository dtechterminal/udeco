// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"bytes"
	"compress/gzip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dtechterminal/udeco/internal/fwupdate"
	"github.com/dtechterminal/udeco/internal/repotest"
	"github.com/dtechterminal/udeco/internal/unit"
)

// updLauncher is the Deco launcher in a temporary root, with a fake
// pidof (the PID in FAKE_PIDFILE while that process lives), iptables and,
// where the host has none, md5sum; /proc/uptime is UDECO_UPTIME's file.
type updLauncher struct {
	t                         *testing.T
	sh, root, dir, ram, bin   string
	script, marker, pidf, upf string
}

func newUpdLauncher(t *testing.T) *updLauncher {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	if _, err := exec.LookPath("gunzip"); err != nil {
		t.Skip("no gunzip")
	}
	root := t.TempDir()
	l := &updLauncher{t: t, sh: sh, root: root, dir: filepath.Join(root, unit.DecoDir), ram: filepath.Join(root, unit.RAMDir),
		bin: filepath.Join(root, "bin"), marker: filepath.Join(root, "started"), pidf: filepath.Join(root, "agent-running.pid"),
		upf: filepath.Join(root, "uptime")}
	for _, d := range []string{l.dir, filepath.Dir(l.ram), l.bin} {
		os.MkdirAll(d, 0o755)
	}
	os.WriteFile(filepath.Join(l.bin, "pidof"), []byte("#!/bin/sh\n[ -f \"$FAKE_PIDFILE\" ] && p=$(cat \"$FAKE_PIDFILE\") && kill -0 \"$p\" 2>/dev/null && echo \"$p\"\nexit 0\n"), 0o755)
	os.WriteFile(filepath.Join(l.bin, "logger"), []byte("#!/bin/sh\necho \"$*\" >>"+filepath.Join(root, "logger.log")+"\n"), 0o755)
	fakeIptables(t, l.bin, filepath.Join(root, "iptables.log"))
	if _, err := exec.LookPath("md5sum"); err != nil {
		os.WriteFile(filepath.Join(l.bin, "md5sum"), []byte("#!/bin/sh\nif [ $# -eq 0 ]; then h=$(md5 -q) || exit 1; echo \"$h  -\"; exit 0; fi\nh=$(md5 -q \"$1\" 2>/dev/null) || exit 1\necho \"$h  $1\"\n"), 0o755)
	}
	l.script = filepath.Join(root, "start.sh")
	os.WriteFile(l.script, []byte(launcher(t, root)), 0o755)
	l.uptime(100)
	return l
}

func (l *updLauncher) p(name string) string { return filepath.Join(l.dir, name) }

func (l *updLauncher) uptime(s int) {
	os.WriteFile(l.upf, []byte(strconv.Itoa(s)+".42 1234.00\n"), 0o644)
}

// agent is an "agent" binary: it records its start and, with stay, writes
// its PID where the fake pidof finds it and keeps running.
func (l *updLauncher) agent(name string, stay bool) []byte {
	s := "#!/bin/sh\necho " + name + " >" + l.marker + "\n"
	if stay {
		s += "echo $$ >" + l.pidf + "\nexec sleep 30\n"
	}
	return []byte(s)
}

func gzipOf(b []byte) []byte {
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	z.Write(b)
	z.Close()
	return buf.Bytes()
}

// install puts a gzip-shipped agent in place, as the deploy does.
func (l *updLauncher) install(agent []byte) {
	os.WriteFile(l.p(fwupdate.AgentGzFile), gzipOf(agent), 0o755)
	os.WriteFile(l.p(fwupdate.AgentSumFile), []byte(md5hex(string(agent))+"\n"), 0o644)
}

// stage is what fwupdate.AgentInstaller leaves for the launcher.
func (l *updLauncher) stage(agent []byte, version string) {
	os.WriteFile(l.p(fwupdate.AgentGzFile+fwupdate.NewSuffix), gzipOf(agent), 0o600)
	os.WriteFile(l.p(fwupdate.AgentSumFile+fwupdate.NewSuffix), []byte(md5hex(string(agent))+"\n"), 0o600)
	os.WriteFile(l.p(fwupdate.ReadyFile), []byte("version "+version+"\n"), 0o600)
}

// run is one launcher run ("start.sh run"); it returns which agent it
// started ("" none).
func (l *updLauncher) run() string {
	l.t.Helper()
	os.Remove(l.marker)
	os.Remove(filepath.Join(l.ram, "agent.pid"))
	cmd := exec.Command(l.sh, l.script, "run")
	cmd.Env = append(os.Environ(), "PATH="+l.bin+":"+os.Getenv("PATH"), "FAKE_PIDFILE="+l.pidf, "UDECO_UPTIME="+l.upf)
	out, err := cmd.CombinedOutput()
	if err != nil || len(out) > 0 {
		l.t.Logf("launcher: %v %s", err, out)
	}
	if b, _ := os.ReadFile(filepath.Join(l.root, "logger.log")); len(b) > 0 {
		l.t.Logf("logger: %s", b)
		os.Remove(filepath.Join(l.root, "logger.log"))
	}
	// the agent runs in the background: wait for its mark
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if b, err := os.ReadFile(l.marker); err == nil && len(b) > 0 {
			return strings.TrimSpace(string(b))
		}
		if b, _ := os.ReadFile(filepath.Join(l.ram, "agent.pid")); len(b) == 0 {
			break
		}
	}
	b, _ := os.ReadFile(l.marker)
	if lg, _ := os.ReadFile(filepath.Join(l.ram, "agent.log")); len(lg) > 0 {
		l.t.Logf("agent.log: %s", lg)
	}
	return strings.TrimSpace(string(b))
}

func (l *updLauncher) read(name string) string {
	b, err := os.ReadFile(l.p(name))
	if err != nil {
		return "<none>"
	}
	return string(b)
}

func (l *updLauncher) exists(name string) bool { _, err := os.Stat(l.p(name)); return err == nil }

func (l *updLauncher) gunzip(name string) []byte {
	l.t.Helper()
	f, err := os.Open(l.p(name))
	if err != nil {
		return nil
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		return nil
	}
	var b bytes.Buffer
	b.ReadFrom(z)
	return b.Bytes()
}

// A staged agent is swapped in with no agent running, the previous one
// kept, and the trial counted; a 4th start without a commit rolls back to
// the previous agent and marks the version failed.
func TestUpdateLauncherCrashLoopRollback(t *testing.T) {
	l := newUpdLauncher(t)
	oldA, newA := l.agent("old", false), l.agent("new", false)
	l.install(oldA)
	l.stage(newA, "v0.5.0")
	if got := l.run(); got != "new" {
		t.Fatalf("after the swap the launcher started %q, want the new agent", got)
	}
	if !bytes.Equal(l.gunzip(fwupdate.AgentGzFile), newA) || !bytes.Equal(l.gunzip(fwupdate.AgentGzFile+fwupdate.PrevSuffix), oldA) {
		t.Error("the swap did not put the new agent in place and keep the old one")
	}
	if l.read(fwupdate.AgentSumFile) != md5hex(string(newA))+"\n" || l.read(fwupdate.AgentSumFile+fwupdate.PrevSuffix) != md5hex(string(oldA))+"\n" {
		t.Errorf("md5 files: %q, prev %q", l.read(fwupdate.AgentSumFile), l.read(fwupdate.AgentSumFile+fwupdate.PrevSuffix))
	}
	if l.exists(fwupdate.ReadyFile) || l.exists(fwupdate.AgentGzFile+fwupdate.NewSuffix) || l.exists(fwupdate.AgentSumFile+fwupdate.NewSuffix) {
		t.Error("staged files left after the swap")
	}
	if tr, _ := fwupdate.ReadTrial(l.dir); tr == nil || tr.Version != "v0.5.0" || tr.Prev != "gz" {
		t.Fatalf("trial %+v", tr)
	}
	// the new agent dies at once, twice more: still on trial
	for i := 2; i <= fwupdate.TrialStarts; i++ {
		if got := l.run(); got != "new" {
			t.Fatalf("start %d: %q", i, got)
		}
		if s := strings.TrimSpace(l.read(fwupdate.TrialStartsFile)); s != strconv.Itoa(i) {
			t.Errorf("start %d: starts %q", i, s)
		}
	}
	// one more start is due: the previous agent comes back instead
	if got := l.run(); got != "old" {
		t.Fatalf("rollback started %q", got)
	}
	if !bytes.Equal(l.gunzip(fwupdate.AgentGzFile), oldA) || l.read(fwupdate.AgentSumFile) != md5hex(string(oldA))+"\n" {
		t.Error("the old agent is not back in place")
	}
	if l.exists(fwupdate.TrialFile) || l.exists(fwupdate.TrialStartsFile) || l.exists(fwupdate.AgentGzFile+fwupdate.PrevSuffix) {
		t.Error("trial files left after the rollback")
	}
	if fwupdate.FailedVersion(l.dir) != "v0.5.0" {
		t.Errorf("update-failed %q", l.read(fwupdate.FailedFile))
	}
	// and it stays the old agent
	if got := l.run(); got != "old" {
		t.Errorf("after the rollback: %q", got)
	}
}

// A new agent that runs but has no reply under the device key within
// 10 min of the launcher's first look is stopped and rolled back; one
// that commits in time stays.
func TestUpdateLauncherDeadline(t *testing.T) {
	for _, commit := range []bool{false, true} {
		l := newUpdLauncher(t)
		oldA, newA := l.agent("old", false), l.agent("new", true)
		l.install(oldA)
		l.stage(newA, "v0.5.0")
		l.uptime(100)
		if got := l.run(); got != "new" {
			t.Fatalf("swap: %q", got)
		}
		pid := waitPid(t, l.pidf)
		l.uptime(650)
		if got := l.run(); got != "" {
			t.Fatalf("an agent runs, yet the launcher started %q", got)
		}
		if commit {
			if tr, err := fwupdate.Commit(l.dir, "v0.5.0"); tr == nil || err != nil {
				t.Fatalf("commit: %v %v", tr, err)
			}
		}
		l.uptime(701) // 601 s after the first look
		got := l.run()
		if commit {
			if got != "" || !alive(pid) || !bytes.Equal(l.gunzip(fwupdate.AgentGzFile), newA) {
				t.Errorf("a committed agent was touched: started %q, alive %v", got, alive(pid))
			}
		} else {
			if got != "old" || alive(pid) || !bytes.Equal(l.gunzip(fwupdate.AgentGzFile), oldA) || fwupdate.FailedVersion(l.dir) != "v0.5.0" {
				t.Errorf("deadline: started %q, new agent alive %v, failed %q", got, alive(pid), l.read(fwupdate.FailedFile))
			}
		}
		if p, err := os.FindProcess(pid); err == nil {
			p.Kill()
		}
	}
}

func waitPid(t *testing.T, f string) int {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if b, err := os.ReadFile(f); err == nil {
			if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n > 0 && alive(n) {
				return n
			}
		}
	}
	t.Fatal("the agent did not start")
	return 0
}

func alive(pid int) bool {
	if syscall.Kill(pid, 0) != nil {
		return false
	}
	// a zombie still answers signal 0 (the launcher's children are
	// reparented and reaped later)
	out, _ := exec.Command("ps", "-o", "stat=", "-p", strconv.Itoa(pid)).Output()
	s := strings.TrimSpace(string(out))
	return s != "" && !strings.HasPrefix(s, "Z")
}

// A plain-binary install: the gzip goes in front of it and the rollback
// takes the gzip away again; the binary is never touched.
func TestUpdateLauncherPlainPrevious(t *testing.T) {
	l := newUpdLauncher(t)
	oldA, newA := l.agent("old", false), l.agent("new", false)
	os.WriteFile(l.p("udeco-ap"), oldA, 0o755)
	os.WriteFile(l.p(fwupdate.AgentSumFile), []byte(md5hex(string(oldA))+"\n"), 0o644)
	if got := l.run(); got != "old" {
		t.Fatalf("plain binary: %q", got)
	}
	l.stage(newA, "v0.5.0")
	if got := l.run(); got != "new" {
		t.Fatalf("swap: %q", got)
	}
	if tr, _ := fwupdate.ReadTrial(l.dir); tr == nil || tr.Prev != "bin" {
		t.Fatalf("trial %+v", tr)
	}
	for i := 0; i < fwupdate.TrialStarts; i++ {
		l.run()
	}
	if l.exists(fwupdate.AgentGzFile) || l.read(fwupdate.AgentSumFile) != md5hex(string(oldA))+"\n" || !bytes.Equal([]byte(l.read("udeco-ap")), oldA) {
		t.Errorf("rollback to the plain binary: gz %v, md5 %q", l.exists(fwupdate.AgentGzFile), l.read(fwupdate.AgentSumFile))
	}
	if got := l.run(); got != "old" {
		t.Errorf("after the rollback: %q", got)
	}
}

// A power cut in the middle of the swap is resumed; a staged agent that
// does not unpack to its md5 is dropped; nothing is swapped while an
// agent runs.
func TestUpdateLauncherResumeAndRefuse(t *testing.T) {
	l := newUpdLauncher(t)
	oldA, newA := l.agent("old", false), l.agent("new", false)
	l.install(oldA)
	l.stage(newA, "v0.5.0")
	// cut after the trial was written and the old gzip moved aside
	os.WriteFile(l.p(fwupdate.TrialFile), []byte("version v0.5.0\nprev gz\n"), 0o600)
	os.WriteFile(l.p(fwupdate.TrialStartsFile), []byte("0\n"), 0o600)
	os.Rename(l.p(fwupdate.AgentGzFile), l.p(fwupdate.AgentGzFile+fwupdate.PrevSuffix))
	if got := l.run(); got != "new" {
		t.Fatalf("resumed swap: %q", got)
	}
	if !bytes.Equal(l.gunzip(fwupdate.AgentGzFile), newA) || !bytes.Equal(l.gunzip(fwupdate.AgentGzFile+fwupdate.PrevSuffix), oldA) ||
		l.read(fwupdate.AgentSumFile+fwupdate.PrevSuffix) != md5hex(string(oldA))+"\n" || l.exists(fwupdate.ReadyFile) {
		t.Error("the resumed swap is not the whole swap")
	}

	// a bad staging: dropped, the running agent stays
	l2 := newUpdLauncher(t)
	oldA, newA = l2.agent("old", false), l2.agent("new", false)
	l2.install(oldA)
	l2.stage(newA, "v0.5.0")
	os.WriteFile(l2.p(fwupdate.AgentSumFile+fwupdate.NewSuffix), []byte(md5hex(string(oldA))+"\n"), 0o600)
	if got := l2.run(); got != "old" || l2.exists(fwupdate.TrialFile) || l2.exists(fwupdate.ReadyFile) || l2.exists(fwupdate.AgentGzFile+fwupdate.NewSuffix) {
		t.Errorf("bad staging: started %q, trial %v", got, l2.exists(fwupdate.TrialFile))
	}

	// an agent runs: nothing is swapped yet
	l3 := newUpdLauncher(t)
	l3.install(oldA)
	sleeper := exec.Command("sleep", "30")
	if err := sleeper.Start(); err != nil {
		t.Skip(err)
	}
	go sleeper.Wait()
	defer sleeper.Process.Kill()
	os.WriteFile(l3.pidf, []byte(strconv.Itoa(sleeper.Process.Pid)), 0o644)
	l3.stage(newA, "v0.5.0")
	if got := l3.run(); got != "" || !l3.exists(fwupdate.ReadyFile) || l3.exists(fwupdate.TrialFile) {
		t.Errorf("an agent runs: started %q, ready %v, trial %v", got, l3.exists(fwupdate.ReadyFile), l3.exists(fwupdate.TrialFile))
	}
}

// The launcher and the deploy work on fwupdate's file names, and a deploy
// clears an update in flight.
func TestUpdateLauncherNames(t *testing.T) {
	s := repotest.Read(t, decoDeploy)
	paths := scriptVars(t, decoDeploy, "DIR", "GZ", "SUM")
	if paths["GZ"] != paths["DIR"]+"/"+fwupdate.AgentGzFile || paths["SUM"] != paths["DIR"]+"/"+fwupdate.AgentSumFile {
		t.Errorf("deploy/deco-ap.sh GZ %s, SUM %s; fwupdate has %s and %s", paths["GZ"], paths["SUM"], fwupdate.AgentGzFile, fwupdate.AgentSumFile)
	}
	launch := repotest.Heredoc(t, s, "LAUNCH")
	for _, n := range []string{"$DIR/" + fwupdate.ReadyFile, "$DIR/" + fwupdate.TrialFile, "$DIR/" + fwupdate.TrialStartsFile,
		"$DIR/" + fwupdate.FailedFile, "$GZ" + fwupdate.NewSuffix, "$GZ" + fwupdate.PrevSuffix, "$SUM" + fwupdate.NewSuffix, "$SUM" + fwupdate.PrevSuffix,
		"-ge " + strconv.Itoa(int(fwupdate.TrialWindow.Seconds())), "-gt " + strconv.Itoa(fwupdate.TrialStarts)} {
		if !strings.Contains(launch, n) {
			t.Errorf("the launcher does not have %q", n)
		}
	}
	clear := "rm -f $SUM.new $GZ.prev $SUM.prev $DIR/update-ready $DIR/update-trial $DIR/update-trial.starts $DIR/update-failed"
	if !strings.Contains(s, clear) {
		t.Errorf("the deploy does not clear an update in flight (%q)", clear)
	}
}

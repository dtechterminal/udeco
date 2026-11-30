// SPDX-License-Identifier: GPL-2.0-or-later

package fwupdate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Staging is resumable (the same version staged and intact is taken as
// it is), waits for a trial to commit, and frees an old previous agent
// only when space is short.
func TestAgentInstaller(t *testing.T) {
	k := newTestKey(t)
	b := agentBundle(t, k, "v0.5.0", "v0.0.0", 7)
	src := filepath.Join(t.TempDir(), b.name)
	os.WriteFile(src, b.payload, 0o600)
	free := int64(64 << 20)
	ai := &AgentInstaller{Dir: t.TempDir(), FreeSpace: func(string) (int64, error) { return free, nil }, MinFree: 1 << 20}
	p := func(n string) string { return filepath.Join(ai.Dir, n) }

	r, err := ai.Install(context.Background(), b.m, src)
	if err != nil || r.State != StateInstalled || !r.Restart {
		t.Fatalf("%+v, %v", r, err)
	}
	st1, _ := os.Stat(p(AgentGzFile + NewSuffix))
	// again (a restart that did not happen, a crash): nothing rewritten
	os.Remove(src)
	if r, err := ai.Install(context.Background(), b.m, src); err != nil || r.State != StateInstalled {
		t.Errorf("resume: %+v, %v", r, err)
	}
	if st2, _ := os.Stat(p(AgentGzFile + NewSuffix)); !os.SameFile(st1, st2) {
		t.Error("an intact staging was written again")
	}
	// half written (no ready marker): written again
	os.WriteFile(src, b.payload, 0o600)
	os.Remove(p(ReadyFile))
	os.WriteFile(p(AgentGzFile+NewSuffix), []byte("partial"), 0o600)
	if _, err := ai.Install(context.Background(), b.m, src); err != nil || !fileExists(p(ReadyFile)) {
		t.Errorf("half-written staging: %v", err)
	}
	if b.m.CheckFile(p(AgentGzFile+NewSuffix)) != nil {
		t.Error("the staged agent is not the bundle's")
	}

	// a trial runs: no second update
	os.WriteFile(p(TrialFile), []byte("version v0.4.9\nprev gz\n"), 0o600)
	if _, err := ai.Install(context.Background(), b.m, src); !errors.Is(err, ErrBusy) {
		t.Errorf("during a trial: %v", err)
	}
	os.Remove(p(TrialFile))

	// short of space: an old .prev goes, then it fits; still short: refused
	os.Remove(p(ReadyFile))
	os.Remove(p(AgentGzFile + NewSuffix))
	os.WriteFile(p(AgentGzFile+PrevSuffix), []byte("old agent"), 0o600)
	free = b.m.Image.Size // less than the size plus MinFree
	if _, err := ai.Install(context.Background(), b.m, src); !errors.Is(err, ErrNoSpace) {
		t.Errorf("no space: %v", err)
	}
	if fileExists(p(AgentGzFile+PrevSuffix)) || fileExists(p(ReadyFile)) {
		t.Error("short of space: .prev kept or the agent staged")
	}
}

// Commit ends only a trial of the running version.
func TestCommitTrial(t *testing.T) {
	dir := t.TempDir()
	if tr, err := Commit(dir, "v0.5.0"); tr != nil || err != nil {
		t.Errorf("no trial: %v %v", tr, err)
	}
	os.WriteFile(filepath.Join(dir, TrialFile), []byte("version v0.5.0\nprev bin\n"), 0o600)
	os.WriteFile(filepath.Join(dir, TrialStartsFile), []byte("2\n"), 0o600)
	if tr, _ := ReadTrial(dir); tr == nil || tr.Version != "v0.5.0" || tr.Prev != "bin" {
		t.Errorf("trial %+v", tr)
	}
	if tr, err := Commit(dir, "v0.4.0"); tr != nil || err != nil || !fileExists(filepath.Join(dir, TrialFile)) {
		t.Errorf("another version committed it: %v %v", tr, err)
	}
	if tr, err := Commit(dir, "v0.5.0"); tr == nil || err != nil || fileExists(filepath.Join(dir, TrialFile)) || fileExists(filepath.Join(dir, TrialStartsFile)) {
		t.Errorf("commit: %v %v", tr, err)
	}
	if FailedVersion(dir) != "" {
		t.Error("a failed version out of nothing")
	}
	os.WriteFile(filepath.Join(dir, FailedFile), []byte("v0.5.0\n"), 0o600)
	if FailedVersion(dir) != "v0.5.0" {
		t.Error("failed version not read")
	}
	os.WriteFile(filepath.Join(dir, FailedFile), []byte("garbage"), 0o600)
	if FailedVersion(dir) != "" {
		t.Error("garbage read as a version")
	}
}

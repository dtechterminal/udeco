// SPDX-License-Identifier: GPL-2.0-or-later

package device

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A power cut on the Garage's UBIFS left state.json with zero bytes and
// the agent exited at every start ("unexpected end of JSON input"). Save
// keeps the previous good copy; LoadRecover moves the empty file aside and
// takes the copy back.
func TestLoadRecoverEmptyStateUsesBackup(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, StateFile)
	s := NewState("http://192.0.2.1:8080/inform")
	s.CfgVersion, s.Adopted = "one", true
	if err := s.Save(p); err != nil {
		t.Fatal(err)
	}
	s.CfgVersion = "two"
	if err := s.Save(p); err != nil {
		t.Fatal(err)
	}
	if b, _, _ := Load(p + StateBackupSuffix); b.CfgVersion != "one" {
		t.Fatalf("backup holds cfgversion %q, want the replaced one", b.CfgVersion)
	}
	for _, bad := range []string{"", "  \n", "\x00\x00\x00\x00", `{"key":"a0`} {
		if err := os.WriteFile(p, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		now := time.Unix(1764400000, 0)
		got, found, note, err := LoadRecover(p, now)
		if err != nil || !found || got.CfgVersion != "one" || !got.Adopted {
			t.Fatalf("%q: %+v found=%v err=%v", bad, got, found, err)
		}
		if !strings.Contains(note, "unreadable") || !strings.Contains(note, "restored the previous copy") {
			t.Errorf("%q: note %q", bad, note)
		}
		// the corrupt file is kept aside, the backup is the state again
		aside := p + ".corrupt-1764400000"
		if b, err := os.ReadFile(aside); err != nil || string(b) != bad {
			t.Errorf("%q: aside %q %v", bad, b, err)
		}
		os.Remove(aside)
		if again, found, note, err := LoadRecover(p, now); err != nil || !found || again.CfgVersion != "one" || note != "" {
			t.Errorf("%q: after the recovery: %+v %v %q %v", bad, again, found, note, err)
		}
	}
}

// No usable backup: no error, no state (a fresh start), the corrupt file
// moved aside so the next Save does not keep it as the backup.
func TestLoadRecoverEmptyStateNoBackup(t *testing.T) {
	for _, bak := range []string{"", "missing", "{"} {
		dir := t.TempDir()
		p := filepath.Join(dir, StateFile)
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if bak != "missing" {
			os.WriteFile(p+StateBackupSuffix, []byte(bak), 0o600)
		}
		got, found, note, err := LoadRecover(p, time.Unix(42, 0))
		if err != nil || found || got.Key != "" {
			t.Fatalf("backup %q: %+v found=%v err=%v", bak, got, found, err)
		}
		if !strings.Contains(note, "starting with no state") {
			t.Errorf("backup %q: note %q", bak, note)
		}
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("backup %q: the empty state file is still in place: %v", bak, err)
		}
		if fi, err := os.Stat(p + ".corrupt-42"); err != nil || fi.Size() != 0 {
			t.Errorf("backup %q: not moved aside: %v", bak, err)
		}
		// Load (the old entry point) is as tolerant
		if _, found, err := Load(p); err != nil || found {
			t.Errorf("backup %q: Load after: found=%v %v", bak, found, err)
		}
		// a fresh state saved now keeps no corrupt backup
		if err := NewState("http://192.0.2.1:8080/inform").Save(p); err != nil {
			t.Fatal(err)
		}
		if _, found, note, err := LoadRecover(p, time.Unix(43, 0)); err != nil || !found || note != "" {
			t.Errorf("backup %q: fresh state: %v %q %v", bak, found, note, err)
		}
	}
}

// A missing state file is a new unit (unchanged), even with a backup
// beside it: removing state.json still resets the session.
func TestLoadMissingStateIgnoresBackup(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, StateFile)
	NewState("u").Save(p + StateBackupSuffix)
	if _, found, note, err := LoadRecover(p, time.Now()); err != nil || found || note != "" {
		t.Errorf("found=%v note=%q err=%v", found, note, err)
	}
}

// Save never makes an unparseable state file the backup.
func TestSaveKeepsGoodBackupOverCorrupt(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, StateFile)
	s := NewState("u")
	s.CfgVersion = "good"
	s.Save(p)
	s.CfgVersion = "next"
	s.Save(p) // backup: good
	os.WriteFile(p, nil, 0o600)
	s.CfgVersion = "after"
	if err := s.Save(p); err != nil {
		t.Fatal(err)
	}
	if b, _, _ := Load(p + StateBackupSuffix); b.CfgVersion != "good" {
		t.Errorf("backup %q", b.CfgVersion)
	}
}

// An empty system_cfg.txt comes back from the newest non-empty history
// copy of the state's cfgversion and size; without one it is removed (a
// missing file: the controller sends system_cfg again).
func TestRepairSystemCfg(t *testing.T) {
	cfg := "aaa.1.ssid=home\nwireless.1.ssid=home\n"
	st := State{CfgVersion: "cv1", PendingCfgVersion: "cv2", SystemCfgN: len(cfg)}
	setup := func(t *testing.T, hist map[string]string) string {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, SystemCfgFile), nil, 0o600)
		h := filepath.Join(dir, SystemCfgHistoryDir)
		os.MkdirAll(h, 0o700)
		for n, b := range hist {
			os.WriteFile(filepath.Join(h, n), []byte(b), 0o600)
		}
		return dir
	}
	read := func(dir string) (string, bool) {
		b, err := os.ReadFile(filepath.Join(dir, SystemCfgFile))
		return string(b), err == nil
	}

	// the newest matching copy; newer empty ones, other versions and other
	// sizes are skipped
	dir := setup(t, map[string]string{
		"20261129-112700-cv2.txt": "",
		"20261129-110000-cv2.txt": cfg,
		"20261129-100000-cv2.txt": strings.ToUpper(cfg),
		"20261129-112600-cv1.txt": cfg + "x",
		"20261129-112800-cv9.txt": cfg,
	})
	note := RepairSystemCfg(dir, st)
	if got, _ := read(dir); got != cfg || !strings.Contains(note, "restored from system_cfg.history/20261129-110000-cv2.txt") {
		t.Errorf("restored %q, note %q", got, note)
	}
	if RepairSystemCfg(dir, st) != "" {
		t.Error("a good file repaired again")
	}

	// no matching copy (only empty ones): the empty file goes
	dir = setup(t, map[string]string{"20261129-112700-cv2.txt": "", "20261129-112701-cv2.txt": ""})
	note = RepairSystemCfg(dir, st)
	if _, ok := read(dir); ok || !strings.Contains(note, "removed it") {
		t.Errorf("empty file kept (%v), note %q", ok, note)
	}

	// no state (a fresh start after a corrupt state): removed
	dir = setup(t, map[string]string{"20261129-110000-cv2.txt": cfg})
	if note := RepairSystemCfg(dir, State{}); !strings.Contains(note, "removed it") {
		t.Errorf("note %q", note)
	}

	// missing or non-empty: nothing to do
	dir = t.TempDir()
	if note := RepairSystemCfg(dir, st); note != "" {
		t.Errorf("missing file: %q", note)
	}
	os.WriteFile(filepath.Join(dir, SystemCfgFile), []byte("x=1\n"), 0o600)
	if note := RepairSystemCfg(dir, st); note != "" {
		t.Errorf("non-empty file: %q", note)
	}
}

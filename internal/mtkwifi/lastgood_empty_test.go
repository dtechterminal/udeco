// SPDX-License-Identifier: GPL-2.0-or-later

package mtkwifi

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A power cut on the Garage's UBIFS left last-good.json and
// last-good-desired.json with zero bytes. Empty files are no last-good: a
// rollback hands Wi-Fi back to the vendor (as without them), says why, and
// a later apply writes them again.
func TestEmptyLastGoodIsAbsent(t *testing.T) {
	f := newFakeDev(t)
	var logs []string
	a := New(Options{Root: f.root, Run: f, RunDir: "/tmp/udeco", StateDir: "/state", Uplink: "eth0.4.1",
		VerifyTimeout: time.Millisecond, sleep: func(context.Context, time.Duration) error { return nil },
		Logf: func(s string, args ...any) { logs = append(logs, fmt.Sprintf(s, args...)) }})
	ctx := context.Background()
	p, _ := a.Plan(ctx, home())
	if err := a.Apply(ctx, p); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{lastGoodFile, lastGoodDesired} {
		if err := os.WriteFile(filepath.Join(f.root, "state", n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.loadLastGood(); !os.IsNotExist(err) {
		t.Errorf("empty last-good: %v, want not-exist", err)
	}
	if _, ok := a.loadLastGoodDesired(); ok {
		t.Error("empty last-good-desired loaded")
	}
	if err := a.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if a.Owned() {
		t.Error("still owned after a rollback with an empty last-good")
	}
	if b, _ := os.ReadFile(filepath.Join(f.root, JCOW414[0].Dat)); string(b) != baseDat {
		t.Errorf("vendor profile not restored")
	}
	if !strings.Contains(strings.Join(logs, "\n"), "last-good.json is empty") {
		t.Errorf("no log line for the empty file:\n%s", strings.Join(logs, "\n"))
	}
	p, _ = a.Plan(ctx, home())
	if err := a.Apply(ctx, p); err != nil {
		t.Fatal(err)
	}
	if lg, err := a.loadLastGood(); err != nil || len(lg) == 0 {
		t.Errorf("last-good after a new apply: %v %v", lg, err)
	}
}

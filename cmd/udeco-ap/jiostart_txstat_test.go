// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dtechterminal/udeco/internal/repotest"
)

// deploy/jio-start.sh's 5 GHz TX statistics module (txstat5g), run without
// a device: insmod and rmmod are fakes that log their arguments (and fail
// where a test says); /proc/modules and /proc/udeco_txstat are files.

type txstatRun struct {
	d     string
	calls []string
}

func (g txstatRun) has(name string) bool {
	_, err := os.Stat(filepath.Join(g.d, name))
	return err == nil
}

func (g txstatRun) events() string {
	b, _ := os.ReadFile(filepath.Join(g.d, "guard.events"))
	return string(b)
}

// runTxstat runs "start.sh txstat5g". proc is what /proc/udeco_txstat
// holds after the insmod ("" = no such file); files go to $D.
func runTxstat(t *testing.T, modules, proc string, fail map[string]bool, files map[string]string, noModule bool) txstatRun {
	t.Helper()
	for _, tool := range []string{"sh", "gzip", "gunzip", "head", "grep"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("no %s", tool)
		}
	}
	d, r, bin := t.TempDir(), t.TempDir(), t.TempDir()
	log := filepath.Join(t.TempDir(), "calls")
	procFile := filepath.Join(t.TempDir(), "udeco_txstat")
	for _, c := range []string{"insmod", "rmmod"} {
		body := "#!/bin/sh\necho \"" + c + " $*\" >> " + log + "\n"
		for k := range fail {
			if strings.HasPrefix(k, c) {
				body += "exit 1\n"
			}
		}
		if c == "insmod" && proc != "" {
			body += "printf '%s' '" + proc + "' > " + procFile + "\n"
		}
		body += "exit 0\n"
		if err := os.WriteFile(filepath.Join(bin, c), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mods := filepath.Join(t.TempDir(), "modules")
	os.WriteFile(mods, []byte(modules), 0o644)
	up := filepath.Join(t.TempDir(), "uptime")
	os.WriteFile(up, []byte("80.00 90.00\n"), 0o644)
	if !noModule {
		ko := filepath.Join(t.TempDir(), "udeco_txstat.ko")
		os.WriteFile(ko, []byte("module\n"), 0o644)
		if out, err := exec.Command("gzip", ko).CombinedOutput(); err != nil {
			t.Fatalf("gzip: %v %s", err, out)
		}
		gz, _ := os.ReadFile(ko + ".gz")
		os.WriteFile(filepath.Join(d, "udeco_txstat.ko.gz"), gz, 0o644)
	}
	for name, body := range files {
		os.WriteFile(filepath.Join(d, name), []byte(body), 0o644)
	}
	cmd := exec.Command("sh", filepath.Join(repotest.Root(t), filepath.FromSlash(jioStart)), "txstat5g")
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"UDECO_D="+d, "UDECO_R="+r, "UDECO_UPTIME="+up, "UDECO_PROC_MODULES="+mods, "UDECO_TXSTAT_PROC="+procFile)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("txstat5g: %v\n%s", err, out)
	}
	b, _ := os.ReadFile(log)
	var calls []string
	if s := strings.TrimSpace(string(b)); s != "" {
		for _, c := range strings.Split(s, "\n") {
			calls = append(calls, strings.TrimSpace(c))
		}
	}
	if _, err := os.Stat(filepath.Join(r, "udeco_txstat.ko")); err == nil {
		t.Error("the unpacked module was left in $R")
	}
	return txstatRun{d: d, calls: calls}
}

const txstatHeader = "udeco_txstat 1 dev=rai0 stations=0 queries=0 failed=0\n"

func TestJioTxstatLoads(t *testing.T) {
	g := runTxstat(t, vendorLoaded, txstatHeader, nil, nil, false)
	if len(g.calls) != 1 || !strings.HasPrefix(g.calls[0], "insmod ") || !strings.HasSuffix(g.calls[0], "/udeco_txstat.ko") {
		t.Errorf("calls: %q", g.calls)
	}
	if g.has("udeco_txstat.failed") || g.has("udeco_txstat.pending") {
		t.Error("failed or pending mark left")
	}
	if !strings.Contains(g.events(), "txstat5g: udeco_txstat loaded") {
		t.Errorf("events: %s", g.events())
	}
}

// TestJioTxstatRefused: an insmod the module refuses (another kernel: its
// code check) turns it off.
func TestJioTxstatRefused(t *testing.T) {
	g := runTxstat(t, vendorLoaded, "", map[string]bool{"insmod": true}, nil, false)
	if !g.has("udeco_txstat.failed") || g.has("udeco_txstat.pending") {
		t.Errorf("failed %v pending %v", g.has("udeco_txstat.failed"), g.has("udeco_txstat.pending"))
	}
	if !strings.Contains(g.events(), "FAILED (insmod") {
		t.Errorf("events: %s", g.events())
	}
}

// TestJioTxstatBadRead: loaded, but its file does not read as expected:
// unloaded, and off.
func TestJioTxstatBadRead(t *testing.T) {
	g := runTxstat(t, vendorLoaded, "garbage\n", nil, nil, false)
	if !in(g.calls, "rmmod udeco_txstat") || !g.has("udeco_txstat.failed") {
		t.Errorf("calls %q, failed %v", g.calls, g.has("udeco_txstat.failed"))
	}
}

// TestJioTxstatPendingFromLastBoot: the unit went down while the module was
// being loaded: it is never tried again.
func TestJioTxstatPendingFromLastBoot(t *testing.T) {
	g := runTxstat(t, vendorLoaded, txstatHeader, nil, map[string]string{"udeco_txstat.pending": "2026-12-02T11:00:00\n"}, false)
	if len(g.calls) != 0 {
		t.Errorf("tried again: %q", g.calls)
	}
	if !g.has("udeco_txstat.failed") || g.has("udeco_txstat.pending") {
		t.Errorf("failed %v pending %v", g.has("udeco_txstat.failed"), g.has("udeco_txstat.pending"))
	}
}

func TestJioTxstatOff(t *testing.T) {
	for name, tc := range map[string]struct {
		files    map[string]string
		noModule bool
		modules  string
	}{
		"no module":     {noModule: true, modules: vendorLoaded},
		"failed mark":   {files: map[string]string{"udeco_txstat.failed": "x"}, modules: vendorLoaded},
		"force-observe": {files: map[string]string{"force-observe": ""}, modules: vendorLoaded},
		"loaded":        {modules: vendorLoaded + "udeco_txstat 3008 0 - Live 0x00000000\n"},
	} {
		t.Run(name, func(t *testing.T) {
			g := runTxstat(t, tc.modules, txstatHeader, nil, tc.files, tc.noModule)
			if len(g.calls) != 0 {
				t.Errorf("calls: %q", g.calls)
			}
		})
	}
}

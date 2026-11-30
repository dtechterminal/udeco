// SPDX-License-Identifier: GPL-2.0-or-later

package fwupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dtechterminal/udeco/internal/fwbundle"
)

func agentInstaller(t *testing.T) *AgentInstaller {
	return &AgentInstaller{Dir: t.TempDir(), FreeSpace: func(string) (int64, error) { return 64 << 20, nil }, MinFree: 1 << 20}
}

func countPrefix(reqs []string, p string) int {
	n := 0
	for _, r := range reqs {
		if strings.HasPrefix(r, p) {
			n++
		}
	}
	return n
}

// A newer agent bundle in the latest release: the manifest and signature
// first, then the payload (github.com's redirect to the asset host
// followed), verified and staged for the launcher. The fence is opened
// for the resolved addresses and closed after; nothing else is dialled.
// The same release again (a 304) does nothing more.
func TestCheckStagesAgent(t *testing.T) {
	g := newFakeGitHub(t)
	k := newTestKey(t)
	b := agentBundle(t, k, "v0.5.0", "v0.0.0", 1)
	g.release("v0.5.0", b)
	ai := agentInstaller(t)
	u := g.updater(t, k, fwbundle.KindAgent, "v0.4.0", ai)
	r, err := u.Check(context.Background())
	if err != nil || r.State != StateInstalled || !r.Restart || r.Version != "v0.5.0" {
		t.Fatalf("check: %+v, %v", r, err)
	}
	gz, _ := os.ReadFile(filepath.Join(ai.Dir, AgentGzFile+NewSuffix))
	sum, _ := os.ReadFile(filepath.Join(ai.Dir, AgentSumFile+NewSuffix))
	ready, _ := os.ReadFile(filepath.Join(ai.Dir, ReadyFile))
	if !bytes.Equal(gz, b.payload) || strings.TrimSpace(string(sum)) != b.m.Binary.MD5 || string(ready) != "version v0.5.0\n" {
		t.Errorf("staged: gz %v, md5 %q, ready %q", bytes.Equal(gz, b.payload), sum, ready)
	}
	reqs := g.requests()
	want := []string{APIHost + "/repos/" + testRepo + "/releases/latest",
		WebHost + "/" + testRepo + "/releases/download/v0.5.0/" + b.manName, AssetsHost + "/12345/" + b.manName,
		WebHost + "/" + testRepo + "/releases/download/v0.5.0/" + b.sigNm, AssetsHost + "/12345/" + b.sigNm,
		WebHost + "/" + testRepo + "/releases/download/v0.5.0/" + b.name, AssetsHost + "/12345/" + b.name}
	if !slices.Equal(reqs, want) {
		t.Errorf("requests:\n got %q\nwant %q", reqs, want)
	}
	fc := g.fenceCalls()
	if len(fc) != 2 || len(fc[0]) != 5 || len(fc[1]) != 0 {
		t.Errorf("fence calls %v: want the five addresses, then none", fc)
	}
	for _, d := range g.dialed {
		if !strings.HasSuffix(d, ":443") {
			t.Errorf("dialled %s", d)
		}
	}
	// unchanged release: a 304, the last result, no download
	r2, err := u.Check(context.Background())
	if err != nil || r2 != r {
		t.Errorf("second check: %+v, %v", r2, err)
	}
	if n := len(g.requests()); n != len(want)+1 {
		t.Errorf("second check made %d requests, want 1 (the conditional API request)", n-len(want))
	}
}

// The placeholder key (and an all-zero key) refuses before the network.
func TestPlaceholderKeyRefuses(t *testing.T) {
	g := newFakeGitHub(t)
	k := newTestKey(t)
	g.release("v0.5.0", agentBundle(t, k, "v0.5.0", "v0.0.0", 1))
	repoKey, err := os.ReadFile("../../firmware/deco-x20/release-signing.pub")
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string][]byte{
		"the repository's placeholder": repoKey,
		"a placeholder comment":        []byte("# PLACEHOLDER\n"),
		"an all-zero key":              []byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"),
	} {
		u := g.updater(t, testKey{file: key}, fwbundle.KindAgent, "v0.4.0", agentInstaller(t))
		if !bytes.Contains(repoKey, []byte(fwbundle.PlaceholderMarker)) && name == "the repository's placeholder" {
			continue // the owner put the real key in: nothing to check here
		}
		r, err := u.Check(context.Background())
		if !errors.Is(err, fwbundle.ErrPlaceholderKey) || r.State != StateRefused {
			t.Errorf("%s: %+v, %v", name, r, err)
		}
		r, err = u.Fetch(context.Background(), "https://github.com/"+testRepo+"/releases/download/v0.5.0/udeco-ap-deco-x20-armv7.gz")
		if !errors.Is(err, fwbundle.ErrPlaceholderKey) {
			t.Errorf("%s, upgrade URL: %+v, %v", name, r, err)
		}
	}
	if reqs := g.requests(); len(reqs) != 0 || len(g.fenceCalls()) != 0 {
		t.Errorf("a placeholder key reached the network: %q, fence %v", reqs, g.fenceCalls())
	}
}

// A manifest signed with another key, a signature over other bytes and a
// manifest for another device or kind are refused, the payload never
// fetched.
func TestSignatureRefusals(t *testing.T) {
	k, other := newTestKey(t), newTestKey(t)
	good := agentBundle(t, k, "v0.5.0", "v0.0.0", 1)
	wrongKey := agentBundle(t, other, "v0.5.0", "v0.0.0", 1)
	tampered := good
	tampered.man = bytes.Replace(good.man, []byte(`"v0.0.0"`), []byte(`"v0.0.1"`), 1)
	fw := firmwareBundle(t, k, "v0.5.0", 3)
	for name, c := range map[string]struct {
		b    bundle
		kind string
		want error
	}{
		"another key":               {wrongKey, fwbundle.KindAgent, fwbundle.ErrSignature},
		"tampered manifest":         {tampered, fwbundle.KindAgent, fwbundle.ErrSignature},
		"a firmware where an agent": {fw, fwbundle.KindAgent, nil},
	} {
		t.Run(name, func(t *testing.T) {
			g := newFakeGitHub(t)
			g.release("v0.5.0", c.b)
			u := g.updater(t, k, c.kind, "v0.4.0", agentInstaller(t))
			r, err := u.Check(context.Background())
			if r.State != StateRefused || err == nil || (c.want != nil && !errors.Is(err, c.want)) {
				t.Errorf("%+v, %v; want %v", r, err, c.want)
			}
			if n := countPrefix(g.requests(), AssetsHost+"/12345/"+c.b.name); n != 0 {
				t.Errorf("the payload was fetched %d times", n)
			}
		})
	}
}

// Never a downgrade nor a reinstall, and min_from_version is honoured; a
// release whose tag is not newer is not even looked into.
func TestVersionRefusals(t *testing.T) {
	k := newTestKey(t)
	for _, c := range []struct {
		name, tag, manifestV, minFrom, cur string
		state                              State
		want                               error
	}{
		{"older release", "v0.3.0", "v0.3.0", "v0.0.0", "v0.4.0", StateCurrent, nil},
		{"the same release", "v0.4.0", "v0.4.0", "v0.0.0", "v0.4.0", StateCurrent, nil},
		{"a release above a pre-release of it", "v0.4.0", "v0.4.0", "v0.0.0", "v0.4.0-rc.1", StateInstalled, nil},
		{"min_from_version above the running one", "v0.5.0", "v0.5.0", "v0.4.5", "v0.4.0", StateRefused, fwbundle.ErrMinFrom},
		{"a newer tag with an older manifest", "v0.5.0", "v0.3.0", "v0.0.0", "v0.4.0", StateRefused, fwbundle.ErrNotNewer},
		{"a manifest of another version", "v0.6.0", "v0.5.0", "v0.0.0", "v0.4.0", StateRefused, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := newFakeGitHub(t)
			b := agentBundle(t, k, c.manifestV, c.minFrom, 2)
			g.release(c.tag, b)
			u := g.updater(t, k, fwbundle.KindAgent, c.cur, agentInstaller(t))
			r, err := u.Check(context.Background())
			if r.State != c.state || (c.want != nil && !errors.Is(err, c.want)) || (c.state == StateRefused) != (err != nil) {
				t.Errorf("%+v, %v; want %s %v", r, err, c.state, c.want)
			}
			if c.state == StateCurrent && len(g.requests()) != 1 {
				t.Errorf("a current release made %q", g.requests())
			}
		})
	}
	// a running version that is no release version refuses everything
	g := newFakeGitHub(t)
	g.release("v0.5.0", agentBundle(t, k, "v0.5.0", "v0.0.0", 1))
	for _, cur := range []string{"(devel)", "v0.4.0+dirty", ""} {
		u := g.updater(t, k, fwbundle.KindAgent, cur, agentInstaller(t))
		if _, err := u.Check(context.Background()); !errors.Is(err, ErrVersion) {
			t.Errorf("running %q: %v", cur, err)
		}
	}
	if len(g.requests()) != 0 {
		t.Errorf("an unknown running version reached the network: %q", g.requests())
	}
}

// A version a trial rolled back on this unit is not offered again.
func TestFailedVersionSkipped(t *testing.T) {
	g := newFakeGitHub(t)
	k := newTestKey(t)
	b := agentBundle(t, k, "v0.5.0", "v0.0.0", 1)
	g.release("v0.5.0", b)
	u := g.updater(t, k, fwbundle.KindAgent, "v0.4.0", agentInstaller(t))
	u.o.Failed = func() string { return "v0.5.0" }
	if r, err := u.Check(context.Background()); !errors.Is(err, ErrFailed) || r.State != StateRefused {
		t.Errorf("%+v, %v", r, err)
	}
	if countPrefix(g.requests(), AssetsHost+"/12345/"+b.name) != 0 {
		t.Error("the payload of a failed version was fetched")
	}
}

// Too little RAM for twice the payload and the margin: nothing fetched.
func TestLowMemoryRefuses(t *testing.T) {
	g := newFakeGitHub(t)
	k := newTestKey(t)
	b := agentBundle(t, k, "v0.5.0", "v0.0.0", 1)
	g.release("v0.5.0", b)
	ai := agentInstaller(t)
	u := g.updater(t, k, fwbundle.KindAgent, "v0.4.0", ai)
	need := 2*b.m.Image.Size + MemMargin
	u.o.MemAvailable = func() (int64, error) { return need - 1, nil }
	r, err := u.Check(context.Background())
	if !errors.Is(err, ErrLowMemory) || r.State != StateRefused {
		t.Fatalf("%+v, %v", r, err)
	}
	if countPrefix(g.requests(), AssetsHost+"/12345/"+b.name) != 0 || fileExists(filepath.Join(ai.Dir, ReadyFile)) {
		t.Error("low memory: the payload was fetched or staged")
	}
	// exactly enough: it goes ahead (a new release, so not the cached refusal)
	g.release("v0.5.0", b)
	u.o.MemAvailable = func() (int64, error) { return need, nil }
	if r, err := u.Check(context.Background()); err != nil || r.State != StateInstalled {
		t.Errorf("enough memory: %+v, %v", r, err)
	}
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// A payload that does not match its manifest (size or hash) is removed.
func TestPayloadMismatch(t *testing.T) {
	g := newFakeGitHub(t)
	k := newTestKey(t)
	b := agentBundle(t, k, "v0.5.0", "v0.0.0", 1)
	b.payload = append(bytes.Clone(b.payload[:len(b.payload)-1]), b.payload[len(b.payload)-1]^1)
	g.release("v0.5.0", b)
	ai := agentInstaller(t)
	u := g.updater(t, k, fwbundle.KindAgent, "v0.4.0", ai)
	if r, err := u.Check(context.Background()); !errors.Is(err, fwbundle.ErrHash) || r.State != StateRefused {
		t.Errorf("%+v, %v", r, err)
	}
	if ents, _ := os.ReadDir(u.o.TmpDir); len(ents) != 0 || fileExists(filepath.Join(ai.Dir, AgentGzFile+NewSuffix)) {
		t.Errorf("a bad payload was left: %v", ents)
	}
}

// The API's rate limit: no request before its reset time.
func TestRateLimit(t *testing.T) {
	g := newFakeGitHub(t)
	k := newTestKey(t)
	g.release("v0.5.0", agentBundle(t, k, "v0.5.0", "v0.0.0", 1))
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	g.apiCode = http.StatusForbidden
	g.apiHdr = http.Header{"X-Ratelimit-Remaining": {"0"}, "X-Ratelimit-Reset": {strconv.FormatInt(now.Add(30*time.Minute).Unix(), 10)}}
	u := g.updater(t, k, fwbundle.KindAgent, "v0.4.0", agentInstaller(t))
	u.o.Now = func() time.Time { return now }
	if _, err := u.Check(context.Background()); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("rate limited: %v", err)
	}
	now = now.Add(29 * time.Minute)
	if _, err := u.Check(context.Background()); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("before the reset: %v", err)
	}
	if n := countPrefix(g.requests(), APIHost); n != 1 {
		t.Errorf("%d API requests, want 1", n)
	}
	g.apiCode = 0
	now = now.Add(2 * time.Minute)
	if r, err := u.Check(context.Background()); err != nil || r.State != StateInstalled {
		t.Errorf("after the reset: %+v, %v", r, err)
	}
	// Retry-After
	if got := rateReset(http.Header{"Retry-After": {"120"}}, now); !got.Equal(now.Add(2 * time.Minute)) {
		t.Errorf("Retry-After: %s", got)
	}
	if got := rateReset(http.Header{}, now); !got.Equal(now.Add(time.Hour)) {
		t.Errorf("no header: %s", got)
	}
}

// Ready is asked before the network and again before Install.
func TestNotReady(t *testing.T) {
	g := newFakeGitHub(t)
	k := newTestKey(t)
	g.release("v0.5.0", agentBundle(t, k, "v0.5.0", "v0.0.0", 1))
	ai := agentInstaller(t)
	u := g.updater(t, k, fwbundle.KindAgent, "v0.4.0", ai)
	u.o.Ready = func() error { return errors.New("a rescue session is open") }
	if r, err := u.Check(context.Background()); !errors.Is(err, ErrNotReady) || !strings.Contains(r.Msg, "rescue session") {
		t.Errorf("%+v, %v", r, err)
	}
	if len(g.requests()) != 0 {
		t.Errorf("not ready, yet %q", g.requests())
	}
	calls := 0
	u.o.Ready = func() error {
		if calls++; calls > 1 {
			return errors.New("the controller went away")
		}
		return nil
	}
	if r, err := u.Check(context.Background()); !errors.Is(err, ErrNotReady) || fileExists(filepath.Join(ai.Dir, ReadyFile)) {
		t.Errorf("not ready before Install: %+v, %v", r, err)
	}
	// one at a time
	u.busy.Lock()
	if _, err := u.Check(context.Background()); !errors.Is(err, ErrBusy) {
		t.Errorf("busy: %v", err)
	}
	u.busy.Unlock()
}

// The controller's upgrade command: a Ubiquiti image (or any URL that is
// not a udeco bundle by name) and a host other than GitHub's or the LAN
// are refused with nothing fetched and the fence untouched; a udeco
// bundle on the LAN or on GitHub is verified and installed.
func TestFetch(t *testing.T) {
	g := newFakeGitHub(t)
	k := newTestKey(t)
	b := agentBundle(t, k, "v0.5.0", "v0.0.0", 1)
	g.release("v0.5.0", b)
	u := g.updater(t, k, fwbundle.KindAgent, "v0.4.0", agentInstaller(t))
	for raw, want := range map[string]error{
		"https://dl.ui.com/unifi/firmware/UAL6/6.6.77.15402/BZ.mt7621_6.6.77+15402.240710.1622.bin": ErrNotBundle,
		"http://192.168.0.1:8080/dl/firmware/UAL6/6.6.77/firmware.bin":                              ErrNotBundle,
		"https://evil.example/udeco-ap-deco-x20-armv7.gz":                                           ErrHostNotAllowed,
		"http://github.com/" + testRepo + "/releases/download/v0.5.0/udeco-ap-deco-x20-armv7.gz":    ErrHostNotAllowed,
		"https://203.0.113.5/udeco-ap-deco-x20-armv7.gz":                                            ErrHostNotAllowed,
		"https://github.com/x/udeco-ap-deco-x20-armv7.gz?a=b":                                       ErrNotBundle,
		"https://github.com/x/udeco-fw-deco-x20-v0.5.0.bin":                                         ErrNotBundle, // an agent build takes agents only
		"ftp://192.168.0.9/udeco-ap-deco-x20-armv7.gz":                                              ErrNotBundle,
	} {
		r, err := u.Fetch(context.Background(), raw)
		if !errors.Is(err, want) || r.State != StateRefused {
			t.Errorf("%s: %+v, %v; want %v", raw, r, err, want)
		}
	}
	if len(g.requests()) != 0 || len(g.fenceCalls()) != 0 {
		t.Fatalf("a refused upgrade URL reached the network: %q, fence %v", g.requests(), g.fenceCalls())
	}
	// on the LAN, over plain HTTP: the signature is what is trusted
	r, err := u.Fetch(context.Background(), "http://"+lanIP+"/fw/udeco-ap-deco-x20-armv7.gz")
	if err != nil || r.State != StateInstalled {
		t.Fatalf("LAN bundle: %+v, %v", r, err)
	}
	if reqs := g.requests(); !slices.Equal(reqs, []string{"lan/fw/" + b.manName, "lan/fw/" + b.sigNm, "lan/fw/" + b.name}) {
		t.Errorf("LAN requests %q", reqs)
	}
	// on GitHub, by the manifest's URL
	u2 := g.updater(t, k, fwbundle.KindAgent, "v0.4.0", agentInstaller(t))
	if r, err := u2.Fetch(context.Background(), "https://github.com/"+testRepo+"/releases/download/v0.5.0/"+b.manName); err != nil || r.State != StateInstalled {
		t.Errorf("GitHub bundle: %+v, %v", r, err)
	}
}

// A redirect to a host the check did not open is not followed.
func TestRedirectOutsideRefused(t *testing.T) {
	g := newFakeGitHub(t)
	k := newTestKey(t)
	g.release("v0.5.0", agentBundle(t, k, "v0.5.0", "v0.0.0", 1))
	g.redirect = "evil.example"
	u := g.updater(t, k, fwbundle.KindAgent, "v0.4.0", agentInstaller(t))
	if _, err := u.Check(context.Background()); !errors.Is(err, ErrHostNotAllowed) {
		t.Errorf("redirect to evil.example: %v", err)
	}
	if countPrefix(g.requests(), "evil.example") != 0 {
		t.Error("evil.example was reached")
	}
	if fc := g.fenceCalls(); len(fc) != 2 || len(fc[1]) != 0 {
		t.Errorf("the fence was not closed: %v", fc)
	}
}

// update_flash off: a verified newer version is reported, nothing fetched.
func TestFlashOffReports(t *testing.T) {
	g := newFakeGitHub(t)
	k := newTestKey(t)
	b := agentBundle(t, k, "v0.5.0", "v0.0.0", 1)
	g.release("v0.5.0", b)
	u := g.updater(t, k, fwbundle.KindAgent, "v0.4.0", agentInstaller(t))
	u.o.Flash = false
	r, err := u.Check(context.Background())
	if err != nil || r.State != StateAvailable || !strings.Contains(r.Msg, "v0.5.0 available") {
		t.Errorf("%+v, %v", r, err)
	}
	if countPrefix(g.requests(), AssetsHost+"/12345/"+b.name) != 0 {
		t.Error("update_flash off fetched the payload")
	}
}

// udeco firmware: with abSlotSwitchVerified false the verified manifest
// is reported for a CFE flash and the image is never downloaded (in
// /tmp, ramfs, it would hold 26-64 MB until reboot and trip R4's growth
// alarm); nothing at all reaches the MTD. A payload handed to Install
// anyway is removed.
func TestFirmwareReportedNotDownloaded(t *testing.T) {
	if abSlotSwitchVerified {
		t.Skip("the A/B switch is verified: firmware updates flash")
	}
	g := newFakeGitHub(t)
	k := newTestKey(t)
	b := firmwareBundle(t, k, "v0.5.0", 4)
	g.release("v0.5.0", b)
	mtd := &fakeMTD{parts: map[string]*fakeFlash{"bootfs_update": newFakeFlash(4<<20, 128<<10), "rootfs_update": newFakeFlash(26<<20, 128<<10)}}
	fi := &FirmwareInstaller{Device: fwbundle.DeviceDecoX20, Dir: t.TempDir(), MTD: mtd, Slots: &fakeSlots{boot: "bootfs_update", root: "rootfs_update"}, Flash: true}
	u := g.updater(t, k, fwbundle.KindFirmware, "v0.4.0", fi)
	// an image an earlier agent of this boot left in RAM goes too
	os.MkdirAll(u.o.TmpDir, 0o700)
	os.WriteFile(filepath.Join(u.o.TmpDir, b.name), b.payload, 0o600)
	r, err := u.Check(context.Background())
	if err != nil || r.State != StateAvailable || r.Version != "v0.5.0" || r.Path != "" ||
		!strings.Contains(r.Msg, "update v0.5.0 available: flash via CFE recovery") || !strings.Contains(r.Msg, b.m.Image.SHA256) {
		t.Fatalf("%+v, %v", r, err)
	}
	if n := countPrefix(g.requests(), AssetsHost+"/12345/"+b.name) +
		countPrefix(g.requests(), WebHost+"/"+testRepo+"/releases/download/v0.5.0/"+b.name); n != 0 {
		t.Errorf("the image was fetched %d times", n)
	}
	if ents, _ := os.ReadDir(u.o.TmpDir); len(ents) != 0 {
		t.Errorf("RAM still holds %v", ents)
	}
	p := filepath.Join(t.TempDir(), b.name)
	os.WriteFile(p, b.payload, 0o600)
	if r, err := fi.Install(context.Background(), b.m, p); err != nil || r.State != StateAvailable || fileExists(p) {
		t.Errorf("Install with the switch unproven: %+v, %v, payload kept %v", r, err, fileExists(p))
	}
	for n, f := range mtd.parts {
		if f.erases != 0 || f.writes != 0 {
			t.Errorf("%s: %d erases, %d writes with the A/B switch unproven", n, f.erases, f.writes)
		}
	}
	if fileExists(filepath.Join(fi.Dir, FirmwareTrialFile)) {
		t.Error("a firmware trial was recorded")
	}
	if tr, err := fi.Commit("v0.5.0"); tr != nil || err != nil {
		t.Errorf("Commit with the switch unproven: %v, %v", tr, err)
	}
}

// The embedded roots are the ones the file's comments name, pinned.
func TestEmbeddedRoots(t *testing.T) {
	want := []string{
		"4ff460d54b9c86dabfbcfc5712e0400d2bed3fbc4d4fbdaa86e06adcd2a9ad7a", // USERTrust ECC
		"e793c9b02fd8aa13e21c31228accb08119643b749c898964b1746d46c3d4cbd2", // USERTrust RSA
		"c90f26f0fb1b4018b22227519b5ca2b53e2ca5b3be5cf18efe1bef47380c5383", // Sectigo Public Server Authentication Root E46
		"7bb647a62aeeac88bf257aa522d01ffea395e0ab45c73f93f65654ec38f25a06", // Sectigo Public Server Authentication Root R46
		"96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6", // ISRG Root X1
		"69729b8e15a86efc177a57afb7171dfc64add28c2fca8cf1507e34453ccb1470", // ISRG Root X2
		"cb3ccbb76031e5e0138f8dd39a23f9de47ffc35e43c1144cea27d46a5ab1cb5f", // DigiCert Global Root G2
		"4348a0e9444c78cb265e058d5e8944b4d84f9662bd26db257f8934a443c70161", // DigiCert Global Root CA
	}
	var got []string
	for rest := rootsPEM; ; {
		var blk *pem.Block
		if blk, rest = pem.Decode(rest); blk == nil {
			break
		}
		s := sha256.Sum256(blk.Bytes)
		got = append(got, hex.EncodeToString(s[:]))
	}
	if !slices.Equal(got, want) {
		t.Errorf("roots.pem:\n got %q\nwant %q", got, want)
	}
	if RootCAs() == nil || EmbeddedRoots().Equal(x509.NewCertPool()) {
		t.Error("no root pool")
	}
}

// Open: literal LAN addresses and resolved names; nothing resolved, no
// session; an IPv6 answer is dropped.
func TestOpen(t *testing.T) {
	var fence [][]netip.Addr
	n := &Net{
		Resolve: func(_ context.Context, h string) ([]netip.Addr, error) {
			switch h {
			case "v6only.example":
				return []netip.Addr{netip.MustParseAddr("2001:db8::1")}, nil
			case "ok.example":
				return []netip.Addr{netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("2001:db8::2"), netip.MustParseAddr("127.0.0.1")}, nil
			}
			return nil, errors.New("nx")
		},
		Fence: fenceFunc(func(ips []netip.Addr) error { fence = append(fence, ips); return nil }),
	}
	if _, err := n.Open(context.Background(), []string{"v6only.example", "nx.example"}); err == nil {
		t.Error("nothing resolved, yet a session")
	}
	s, err := n.Open(context.Background(), []string{"ok.example", "nx.example", "192.168.0.9"})
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Addrs(); len(got) != 2 || got[0].String() != "192.168.0.9" || got[1].String() != "203.0.113.1" {
		t.Errorf("addrs %v", got)
	}
	s.Close()
	s.Close()
	if len(fence) != 2 || len(fence[0]) != 2 || len(fence[1]) != 0 {
		t.Errorf("fence %v", fence)
	}
}

type fenceFunc func([]netip.Addr) error

func (f fenceFunc) Allow(_ context.Context, ips []netip.Addr) error { return f(ips) }

func TestBundleURLs(t *testing.T) {
	d := fwbundle.DeviceDecoX20
	for _, c := range []struct{ kind, raw, man, payload string }{
		{fwbundle.KindAgent, "https://github.com/o/r/releases/download/v1.0.0/udeco-ap-deco-x20-armv7.gz",
			"https://github.com/o/r/releases/download/v1.0.0/udeco-ap-deco-x20-armv7.manifest.json", "udeco-ap-deco-x20-armv7.gz"},
		{fwbundle.KindAgent, "http://192.168.0.9:8080/fw/udeco-ap-deco-x20-armv7.manifest.json",
			"http://192.168.0.9:8080/fw/udeco-ap-deco-x20-armv7.manifest.json", ""},
		{fwbundle.KindFirmware, "https://github.com/o/r/releases/download/v1.0.0/udeco-fw-deco-x20-v1.0.0.bin",
			"https://github.com/o/r/releases/download/v1.0.0/udeco-fw-deco-x20-v1.0.0.manifest.json", "udeco-fw-deco-x20-v1.0.0.bin"},
		{fwbundle.KindFirmware, "https://github.com/o/r/releases/download/v1.0.0-rc.1/udeco-fw-deco-x20-v1.0.0-rc.1.manifest.json",
			"https://github.com/o/r/releases/download/v1.0.0-rc.1/udeco-fw-deco-x20-v1.0.0-rc.1.manifest.json", ""},
	} {
		m, s, p, err := BundleURLs(d, c.kind, c.raw)
		if err != nil || m != c.man || s != c.man+".sig" || p != c.payload {
			t.Errorf("%s: %q %q %q %v", c.raw, m, s, p, err)
		}
	}
	for _, c := range []struct{ kind, raw string }{
		{fwbundle.KindFirmware, "https://github.com/o/r/udeco-fw-deco-x20-1.0.0.bin"},
		{fwbundle.KindFirmware, "https://github.com/o/r/udeco-fw-deco-x20-v1.0.0.img"},
		{fwbundle.KindFirmware, "https://github.com/o/r/udeco-ap-deco-x20-armv7.gz"},
		{fwbundle.KindAgent, "https://github.com/o/r/udeco-ap-deco-x20-mipsle.gz"},
		{fwbundle.KindAgent, "https://u:p@github.com/o/r/udeco-ap-deco-x20-armv7.gz"},
		{fwbundle.KindAgent, "https://github.com/o/r/udeco-ap-deco-x20-armv7.gz#x"},
		{fwbundle.KindAgent, "/udeco-ap-deco-x20-armv7.gz"},
		{fwbundle.KindAgent, "https://dl.ui.com/unifi/firmware/UAL6/BZ.bin"},
	} {
		if _, _, _, err := BundleURLs(d, c.kind, c.raw); !errors.Is(err, ErrNotBundle) {
			t.Errorf("%s (%s): %v", c.raw, c.kind, err)
		}
	}
}

func TestMemAvailable(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "proc"), 0o755)
	os.WriteFile(filepath.Join(root, "proc/meminfo"), []byte("MemTotal:  505000 kB\nMemFree:   100000 kB\nMemAvailable:   250000 kB\n"), 0o644)
	if n, err := MemAvailable(root); err != nil || n != 250000<<10 {
		t.Errorf("%d, %v", n, err)
	}
	os.WriteFile(filepath.Join(root, "proc/meminfo"), []byte("MemTotal:  505000 kB\n"), 0o644)
	if _, err := MemAvailable(root); err == nil {
		t.Error("no MemAvailable read as some")
	}
}

func TestCheckRepo(t *testing.T) {
	for _, r := range []string{"dtechterminal/udeco", "a/b", "a-b/c.d_e"} {
		if CheckRepo(r) != nil {
			t.Errorf("%s refused", r)
		}
	}
	for _, r := range []string{"", "a", "a/b/c", "-a/b", "a/..", "a/.", "a b/c", "https://github.com/a/b"} {
		if CheckRepo(r) == nil {
			t.Errorf("%s taken", r)
		}
	}
}

func TestCheckSource(t *testing.T) {
	d, k := fwbundle.DeviceDecoX20, fwbundle.KindAgent
	for raw, want := range map[string]error{
		"https://github.com/o/r/releases/download/v1.0.0/udeco-ap-deco-x20-armv7.manifest.json": nil,
		"http://192.168.0.9/fw/udeco-ap-deco-x20-armv7.gz":                                      nil,
		"http://github.com/o/r/releases/download/v1.0.0/udeco-ap-deco-x20-armv7.gz":             ErrHostNotAllowed,
		"https://example.com/udeco-ap-deco-x20-armv7.gz":                                        ErrHostNotAllowed,
		"http://8.8.8.8/udeco-ap-deco-x20-armv7.gz":                                             ErrHostNotAllowed,
		"https://fw-download.ubnt.com/data/unifi-firmware/x/BZ.ipq50xx.v6.6.77.bin":             ErrNotBundle,
	} {
		if err := CheckSource(d, k, raw); !errors.Is(err, want) && !(want == nil && err == nil) {
			t.Errorf("%s: %v, want %v", raw, err, want)
		}
	}
}

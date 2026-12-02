// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dtechterminal/udeco/internal/device"
	"github.com/dtechterminal/udeco/internal/fwbundle"
	"github.com/dtechterminal/udeco/internal/fwupdate"
	"github.com/dtechterminal/udeco/internal/inform"
)

func TestUpdateConfig(t *testing.T) {
	c := &Config{}
	// the release check installs by itself only where the default is auto
	// (stock firmware: an agent swap); udeco firmware's default, notify,
	// installs only on the controller's upgrade command
	if c.updateChannel() != updateStable || c.updateRepo() != defaultUpdateRepo ||
		c.updateFlash() != (defaultUpdateFlash == updateFlashAuto) || !c.updateOnCommand() ||
		updateCheckKey.of(c.UpdateCheckS) != 21600*time.Second {
		t.Errorf("defaults: %s %s %v %v %s", c.updateChannel(), c.updateRepo(), c.updateFlash(), c.updateOnCommand(), updateCheckKey.of(0))
	}
	for mode, want := range map[string][2]bool{updateFlashAuto: {true, true}, updateFlashNotify: {false, true}, updateOff: {false, false}} {
		c := &Config{UpdateFlash: mode}
		if c.updateFlash() != want[0] || c.updateOnCommand() != want[1] {
			t.Errorf("update_flash %s: release check installs %v, upgrade command %v; want %v", mode, c.updateFlash(), c.updateOnCommand(), want)
		}
	}
	for _, ok := range []Config{{UpdateChannel: "off"}, {UpdateChannel: "stable", UpdateRepo: "someone/fork", UpdateCheckS: 3600, UpdateFlash: "off"}, {UpdateCheckS: 604800}, {UpdateFlash: "notify"}} {
		if err := ok.checkUpdate(); err != nil {
			t.Errorf("%+v: %v", ok, err)
		}
	}
	for _, bad := range []Config{{UpdateChannel: "beta"}, {UpdateRepo: "no-slash"}, {UpdateRepo: "a/b/c"}, {UpdateRepo: "../x"},
		{UpdateCheckS: 60}, {UpdateCheckS: 604801}, {UpdateFlash: "yes"}} {
		if err := bad.checkUpdate(); err == nil {
			t.Errorf("%+v taken", bad)
		}
	}
}

// updAgent is an agent with only what the update path reads, on a
// temporary root: never the unit's network (any dial fails the test).
func updAgent(t *testing.T, n *fwupdate.Net) (*agent, *[]string) {
	t.Helper()
	root := t.TempDir()
	var mu sync.Mutex
	var events []string
	a := &agent{cfg: &Config{}, o: options{root: root, base: "/tp_data/udeco", runDir: "/tmp/udeco", logf: t.Logf,
		now: time.Now, update: updateOptions{net: n, version: "v0.4.0"}}}
	a.events = &eventLog{clock: time.Now, logf: func(f string, args ...any) {
		mu.Lock()
		events = append(events, fmt.Sprintf(f, args...))
		mu.Unlock()
		t.Logf(f, args...)
	}}
	a.x = &device.Session{}
	a.x.S.Version = "v0.4.0"
	os.MkdirAll(filepath.Join(root, "tp_data/udeco"), 0o755)
	return a, &events
}

// noNet is a Net whose every use fails the test.
func noNet(t *testing.T) *fwupdate.Net {
	return &fwupdate.Net{
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			t.Error("resolved a name")
			return nil, errors.New("no")
		},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			t.Error("dialled")
			return nil, errors.New("no")
		},
		Fence: fenceFunc(func([]netip.Addr) { t.Error("the fence opened") }),
	}
}

type fenceFunc func([]netip.Addr)

func (f fenceFunc) Allow(_ context.Context, ips []netip.Addr) error { f(ips); return nil }

// Ubiquiti's image (or anything not named as a udeco bundle) is never
// fetched: on udeco firmware the command is refused and the version kept;
// on stock firmware the session fakes it as before.
func TestUpgradeCommandOthers(t *testing.T) {
	a, _ := updAgent(t, noNet(t))
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	a.startUpdates(ctx, cancel)
	if a.x.OnUpgrade == nil {
		t.Fatal("no upgrade hook")
	}
	for _, u := range []string{
		"https://fw-download.ubnt.com/data/unifi-firmware/a3c5-UAL6-6.6.77-abc/BZ.ipq50xx.v6.6.77.bin",
		"http://192.168.0.9/fw/udeco-ap-deco-x20-armv7.gz.tar",
		"https://example.com/udeco-ap-deco-x20-armv7.gz", // a udeco name, but not GitHub nor the LAN
	} {
		handled, ev := a.x.OnUpgrade.Upgrade("6.6.77", u)
		if strings.Contains(u, "example.com") && updateKind == fwbundle.KindAgent {
			if !handled || len(ev) != 1 || !strings.Contains(ev[0], "only GitHub's release hosts") {
				t.Errorf("%s: %v %q", u, handled, ev)
			}
			continue
		}
		if handled != updateRefuseOthers {
			t.Errorf("%s: handled %v, want %v", u, handled, updateRefuseOthers)
		}
		if handled && (len(ev) != 1 || !strings.Contains(ev[0], "refused") || !strings.Contains(ev[0], "nothing downloaded") || !strings.Contains(ev[0], "v0.4.0")) {
			t.Errorf("%s: %q", u, ev)
		}
		for _, e := range ev {
			if strings.Contains(e, "BZ.ipq50xx") || strings.Contains(e, "abc") {
				t.Errorf("the URL's path reached the event: %q", e)
			}
		}
	}
	cancel(nil)
	a.bg.Wait()
}

// A udeco bundle's URL waits for the gate: not adopted, the controller
// silent, the boot not complete, a rescue session, short memory, an
// unset clock, a staged agent each refuse with nothing fetched.
func TestUpdateGate(t *testing.T) {
	a, _ := updAgent(t, noNet(t))
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	a.startUpdates(ctx, cancel)
	name, _ := fwbundle.AgentName(fwbundle.DeviceDecoX20)
	if updateKind == fwbundle.KindFirmware {
		name, _ = fwbundle.FirmwareName(fwbundle.DeviceDecoX20, "v0.5.0")
	}
	url := "https://github.com/dtechterminal/udeco/releases/download/v0.5.0/" + fwbundle.ManifestName(name)
	want := func(step, msg string) {
		t.Helper()
		if err := a.updateReady(); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%s: %v, want %q", step, err, msg)
		}
		if h, ev := a.x.OnUpgrade.Upgrade("v0.5.0", url); !h || len(ev) != 1 || !strings.Contains(ev[0], "refused for now") {
			t.Errorf("%s: upgrade %v %q", step, h, ev)
		}
	}
	want("start", "not adopted")
	a.x.S.Adopted = true
	a.updateInformed(inform.DefaultKeyHex)
	want("default key", "no reply under the device key")
	a.updateInformed("00112233445566778899aabbccddeeff")
	want("no done_boot", "boot is not complete")
	os.MkdirAll(filepath.Join(a.o.root, "tmp"), 0o755)
	os.WriteFile(a.dev(rescueDoneBoot), nil, 0o644)
	a.shed.Store(true)
	want("shed", "memory is short")
	a.shed.Store(false)
	a.o.now = func() time.Time { return time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC) }
	want("clock", "clock is not set")
	a.o.now = time.Now
	if updateKind == fwbundle.KindAgent {
		os.WriteFile(a.dev("/tp_data/udeco/"+fwupdate.ReadyFile), []byte("version v0.4.5\n"), 0o600)
		want("staged", "staged for the launcher")
		os.Remove(a.dev("/tp_data/udeco/" + fwupdate.ReadyFile))
		os.WriteFile(a.dev("/tp_data/udeco/"+fwupdate.TrialFile), []byte("version v0.4.0\nprev gz\n"), 0o600)
		want("trial", "trial of v0.4.0")
		// the trial's own version answers under the device key: committed
		a.upd.committed = false
		a.updateInformed("00112233445566778899aabbccddeeff")
		if _, err := os.Stat(a.dev("/tp_data/udeco/" + fwupdate.TrialFile)); err == nil {
			t.Error("the running version's reply did not commit its trial")
		}
	}
	if err := a.updateReady(); err != nil {
		t.Errorf("all clear: %v", err)
	}
	// the window: 10 min after the last reply under the device key
	a.upd.authAt.Store(time.Now().Add(-updateAuthWindow - time.Second).UnixNano())
	want("silent", "no reply under the device key")
	cancel(nil)
	a.bg.Wait()
}

// The whole stock path from the controller's upgrade command: a signed
// agent bundle on a LAN address is verified, staged for the launcher, and
// the agent run ends so the launcher swaps it in.
func TestUpgradeCommandStagesAgent(t *testing.T) {
	stockOnly(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	bin := make([]byte, 8192)
	copy(bin, "\x7fELF\x01\x01\x01")
	binary.LittleEndian.PutUint16(bin[18:], 40) // EM_ARM
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(bin)
	zw.Close()
	p := filepath.Join(t.TempDir(), "agent.gz")
	os.WriteFile(p, gz.Bytes(), 0o644)
	m, err := fwbundle.NewAgentManifest(fwbundle.DeviceDecoX20, "v0.5.0", "v0.0.0", time.Now(), p)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := m.Marshal()
	sig, _ := fwbundle.Sign(priv, raw)
	name := m.Image.Name
	files := map[string][]byte{"/fw/" + name: gz.Bytes(), "/fw/" + fwbundle.ManifestName(name): raw, "/fw/" + fwbundle.SigName(fwbundle.ManifestName(name)): sig}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	defer srv.Close()
	n := &fwupdate.Net{
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			t.Error("resolved a name")
			return nil, errors.New("no")
		},
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != "192.168.0.9:80" {
				t.Errorf("dialled %s", addr)
				return nil, errors.New("no")
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
		},
		Fence: fenceFunc(func([]netip.Addr) {}),
	}
	a, events := updAgent(t, n)
	a.o.update.key = fwbundle.FormatPublicKey(pub)
	a.o.update.mem = func() (int64, error) { return 512 << 20, nil }
	a.o.update.free = func(string) (int64, error) { return 64 << 20, nil }
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	a.cfg.UpdateChannel = updateOff // no release poller here
	a.startUpdates(ctx, cancel)
	a.x.S.Adopted = true
	a.updateInformed("00112233445566778899aabbccddeeff")
	os.MkdirAll(filepath.Join(a.o.root, "tmp"), 0o755)
	os.WriteFile(a.dev(rescueDoneBoot), nil, 0o644)

	h, ev := a.x.OnUpgrade.Upgrade("v0.5.0", "http://192.168.0.9/fw/"+fwbundle.ManifestName(name))
	if !h || len(ev) != 1 || !strings.Contains(ev[0], "fetching") {
		t.Fatalf("%v %q", h, ev)
	}
	select {
	case <-ctx.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the run was not ended for the staged agent")
	}
	if !errors.Is(context.Cause(ctx), errUpdateRestart) {
		t.Errorf("cause %v", context.Cause(ctx))
	}
	a.bg.Wait()
	dir := a.dev(a.o.base)
	if !fwupdate.Staged(dir) || m.CheckFile(filepath.Join(dir, fwupdate.AgentGzFile+fwupdate.NewSuffix)) != nil {
		t.Error("the agent is not staged")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, fwupdate.AgentSumFile+fwupdate.NewSuffix)); strings.TrimSpace(string(b)) != m.Binary.MD5 {
		t.Errorf("staged md5 %q, want %s", b, m.Binary.MD5)
	}
	if got := strings.Join(*events, "\n"); !strings.Contains(got, "v0.5.0") {
		t.Errorf("events: %s", got)
	}
}

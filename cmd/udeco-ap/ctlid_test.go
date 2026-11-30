// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dtechterminal/udeco/internal/apstate"
	"github.com/dtechterminal/udeco/internal/bcmwifi"
	"github.com/dtechterminal/udeco/internal/inform"
)

const (
	ucgMAC   = "70:a7:41:00:00:01" // the controller's MAC in these tests
	ucgMAC2  = "70:a7:41:00:00:02" // a replaced controller's
	harnessC = "127.0.0.1"         // the harness controller's address (httptest)
)

// arpingOut is busybox arping's output for ip with replies from macs (none:
// nothing answered).
func arpingOut(ip string, macs ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "ARPING %s from 192.168.0.205 br-lan\n", ip)
	for _, m := range macs {
		fmt.Fprintf(&b, "Unicast reply from %s [%s] 0.512ms\n", ip, strings.ToUpper(m))
	}
	fmt.Fprintf(&b, "Sent 2 probe(s) (1 broadcast(s))\nReceived %d response(s)\n", len(macs))
	return b.String()
}

func arpingLine(ip string) string { return "arping " + strings.Join(arpingArgs(ip), " ") }

func neighLine(ip, mac string) string {
	return "run:ip neigh replace " + ip + " lladdr " + mac + " dev br-lan nud permanent"
}

// withARP makes the harness's runner answer the probe of the harness
// controller with out.
func withARP(h *harness, out string) {
	h.a.o.run = fakeRunner{rec: h.rec, out: map[string]string{arpingLine(harnessC): out}}
}

// stubCrashARP makes the crash-loop guard's arping print out, for any
// address.
func stubCrashARP(t *testing.T, out func(ip string) string) {
	t.Helper()
	crashRun = funcRunner(func(name string, args ...string) string {
		if name != "arping" || len(args) == 0 {
			return ""
		}
		return out(args[len(args)-1])
	})
	t.Cleanup(func() { crashRun = execRunner{timeout: arpingTimeout} })
}

type funcRunner func(name string, args ...string) string

func (f funcRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	return []byte(f(name, args...)), nil
}

// fdbRecord is one struct __fdb_entry of brforward for mac (not local).
func fdbRecord(mac string) []byte {
	r := make([]byte, 16)
	for i, x := range strings.Split(mac, ":") {
		fmt.Sscanf(x, "%x", &r[i])
	}
	r[6] = 1
	return r
}

func putFile(t *testing.T, root, p string, b []byte) {
	t.Helper()
	full := filepath.Join(root, p)
	os.MkdirAll(filepath.Dir(full), 0o755)
	if err := os.WriteFile(full, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// arpTable is /proc/net/arp with ip at mac on dev.
func arpTable(ip, mac, dev string) []byte {
	return []byte("IP address       HW type     Flags       HW address            Mask     Device\n" +
		fmt.Sprintf("%-16s 0x1         0x2         %s     *        %s\n", ip, mac, dev))
}

// silentAgent is a takeover agent whose controller has been silent for
// silent seconds (this run's informs began then), pinned to ucgMAC.
func silentAgent(t *testing.T, silent int, mod func(*Config)) *harness {
	h := newHarness(t, func(c *Config, o *options) {
		c.Takeover, c.Apply, c.ControllerMAC = true, true, ucgMAC
		if mod != nil {
			mod(c)
		}
	})
	a := h.a
	a.sys, a.wifi = h.sys, ctlWifi{h.wifi}
	a.takeover.Store(true)
	setUptime(t, h.root, 100000)
	a.reach.start = float64(100000 - silent)
	return h
}

// HARD rule: 20 minutes of inform silence is no hand-back while the
// controller can be reached: its pinned MAC answers ARP or is in br-lan's
// FDB, only an impostor answers for its address (one event however many
// checks), or the probe could not run. Nothing answering at all gets the
// configured action: rescue (the default) keeps the takeover and asks for
// the rescue SSH; handback hands the unit back.
func TestControllerLossReach(t *testing.T) {
	stockOnly(t) // observe, hand-back or stock defaults: not in udeco firmware builds
	for _, c := range []struct {
		name      string
		arp       string // the probe's output
		fdb       bool   // the pinned MAC is in br-lan's FDB
		action    string
		handBack  bool
		impostors int
		rescue    bool
	}{
		{name: "pinned MAC answers ARP", arp: arpingOut(harnessC, ucgMAC), action: lossHandBack},
		{name: "pinned MAC in the FDB only", arp: arpingOut(harnessC), fdb: true, action: lossHandBack},
		{name: "only the CFE answers", arp: arpingOut(harnessC, cfeRecoveryMAC), action: lossHandBack, impostors: 1},
		{name: "CFE and the controller answer", arp: arpingOut(harnessC, cfeRecoveryMAC, ucgMAC), action: lossHandBack, impostors: 1},
		{name: "probe could not run", arp: "", action: lossHandBack},
		{name: "nothing answers, rescue (default)", arp: arpingOut(harnessC), rescue: true},
		{name: "nothing answers, rescue", arp: arpingOut(harnessC), action: lossRescue, rescue: true},
		{name: "nothing answers, handback", arp: arpingOut(harnessC), action: lossHandBack, handBack: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := silentAgent(t, 1200, func(cfg *Config) { cfg.ControllerLossAction = c.action })
			withARP(h, c.arp)
			if c.fdb {
				putFile(t, h.root, "sys/class/net/br-lan/brforward", fdbRecord(ucgMAC))
			}
			var got bool
			for range 5 {
				if got = h.a.controllerLossTick(context.Background()); got {
					break
				}
			}
			if got != c.handBack || (h.rec.index("restore") >= 0) != c.handBack {
				t.Errorf("handed back %v, want %v: %v", got, c.handBack, h.rec.list())
			}
			if h.a.takeover.Load() == c.handBack {
				t.Errorf("takeover %v", h.a.takeover.Load())
			}
			if n := countRingEvents(t, h.root, "impostor at controller IP "+harnessC+": "+cfeRecoveryMAC); n != c.impostors {
				t.Errorf("%d impostor events, want %d", n, c.impostors)
			}
			_, err := os.Stat(filepath.Join(h.root, "tmp/udeco", rescueOpenFile))
			if (err == nil) != c.rescue {
				t.Errorf("rescue-open: %v, want %v", err, c.rescue)
			}
			marker := readMarker(filepath.Join(h.root, "tp_data/udeco", observeMarker))
			if (marker != "") != c.handBack {
				t.Errorf("marker %q", marker)
			}
			// at most one each: impostor, pin suspended, the loss, the rescue request
			if ev := readFile(t, filepath.Join(h.root, "tp_data/udeco", eventsFile)); !c.handBack && strings.Count(ev, "\n") > 4 {
				t.Errorf("an event at every check:\n%s", ev)
			}
		})
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, _ := os.ReadFile(p)
	return string(b)
}

// The same gate on the failed rollback's drop to observe (wifiFailed): an
// impostor at the controller's address, or its pinned MAC present, keeps
// the takeover; only an absent controller is dropped.
func TestWifiFailedReach(t *testing.T) {
	stockOnly(t) // observe, hand-back or stock defaults: not in udeco firmware builds
	for _, c := range []struct {
		name string
		arp  string
		drop bool
	}{
		{"impostor", arpingOut(harnessC, cfeRecoveryMAC), false},
		{"present", arpingOut(harnessC, ucgMAC), false},
		{"unknown", "", false},
		{"absent", arpingOut(harnessC), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := silentAgent(t, 1200, nil)
			h.a.wifi = h.wifi
			withARP(h, c.arp)
			h.a.wifiFailed(context.Background(), "rollback", bcmwifi.ErrNoBaseline)
			if dropped := h.rec.index("restore") >= 0; dropped != c.drop || h.a.takeover.Load() == c.drop {
				t.Errorf("dropped %v takeover %v, want drop %v: %v", dropped, h.a.takeover.Load(), c.drop, h.rec.list())
			}
		})
	}
}

// The crash-loop guard writes the force-observe marker only when the
// controller is absent: an impostor answering for its address (the CFE),
// its pinned MAC present, anything answering with no pin, or a probe that
// could not run, writes none and only slows the start.
func TestCrashLoopReach(t *testing.T) {
	stockOnly(t) // observe, hand-back or stock defaults: not in udeco firmware builds
	var slept []time.Duration
	crashSleep = func(d time.Duration) { slept = append(slept, d) }
	t.Cleanup(func() { crashSleep = time.Sleep })
	for _, c := range []struct {
		name   string
		mac    string // controller_mac
		arp    func(ip string) string
		marker bool
	}{
		{"impostor", ucgMAC, func(ip string) string { return arpingOut(ip, cfeRecoveryMAC) }, false},
		{"present", ucgMAC, func(ip string) string { return arpingOut(ip, ucgMAC) }, false},
		{"no pin, someone answers", "", func(ip string) string { return arpingOut(ip, cfeRecoveryMAC) }, false},
		{"probe could not run", ucgMAC, func(string) string { return "" }, false},
		{"absent", ucgMAC, func(ip string) string { return arpingOut(ip) }, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			stubCrashARP(t, c.arp)
			root := t.TempDir()
			openGate(t, root, "2000.00 1.00")
			cfg := &Config{Takeover: true, InformURL: "http://192.168.0.1:8080/inform", ControllerMAC: c.mac}
			slept = nil
			var why string
			for i := range crashStarts {
				os.WriteFile(filepath.Join(root, "proc/uptime"), []byte(fmt.Sprintf("%d.00 1.00\n", 2000+i+1)), 0o644)
				why = startGuard(cfg, root, "/tp_data/udeco", "/tmp/udeco", time.Now(), t.Logf)
			}
			marker := readMarker(filepath.Join(root, "tp_data/udeco", observeMarker))
			if c.marker {
				if marker == "" || !strings.Contains(why, "crash loop") || len(slept) != 0 {
					t.Errorf("why %q marker %q slept %v", why, marker, slept)
				}
			} else if marker != "" || why != "" || !slices.Equal(slept, []time.Duration{crashBackoff}) {
				t.Errorf("why %q marker %q slept %v", why, marker, slept)
			}
		})
	}
	// the pin on flash wins over controller_mac
	stubCrashARP(t, func(ip string) string { return arpingOut(ip, ucgMAC2) })
	root := t.TempDir()
	if err := writePin(filepath.Join(root, "tp_data/udeco", controllerFile), &ctlPin{IP: "192.168.0.1", MAC: ucgMAC2, From: "reply"}); err == nil {
		t.Fatal("wrote into a missing directory")
	}
	os.MkdirAll(filepath.Join(root, "tp_data/udeco"), 0o700)
	if err := writePin(filepath.Join(root, "tp_data/udeco", controllerFile), &ctlPin{IP: "192.168.0.1", MAC: ucgMAC2, From: "reply"}); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Takeover: true, InformURL: "http://192.168.0.1:8080/inform", ControllerMAC: ucgMAC}
	if st := crashProbe(cfg, root, "/tp_data/udeco", t.Logf); st != ctlPresent {
		t.Errorf("pinned %s answering: %s", ucgMAC2, st)
	}
}

// A reply that decodes with the device key pins the inform host's br-lan
// neighbour entry (once per change, on flash); a reply under the factory
// key, an entry on another device, a missing entry and the CFE's MAC pin
// nothing; a reply via a new MAC re-pins.
func TestControllerPin(t *testing.T) {
	h := newHarness(t, func(c *Config, o *options) { c.Takeover = true })
	a := h.a
	const ip = "192.168.0.1"
	pinned := func() string {
		if p := a.pin.Load(); p != nil {
			return p.IP + " " + p.MAC
		}
		return ""
	}
	file := filepath.Join(h.root, "tp_data/udeco", controllerFile)
	putFile(t, h.root, "proc/net/arp", arpTable(ip, ucgMAC, "br-lan"))
	a.controllerAuthenticated(ip, inform.DefaultKeyHex, "")
	a.controllerAuthenticated(ip, "", "")
	if pinned() != "" {
		t.Fatalf("pinned under the factory key: %s", pinned())
	}
	a.controllerAuthenticated(ip, testKey, "")
	a.controllerAuthenticated(ip, testKey, "")
	if pinned() != ip+" "+ucgMAC || countRingEvents(t, h.root, "controller pinned: ") != 1 {
		t.Fatalf("pin %q, %d events", pinned(), countRingEvents(t, h.root, "controller pinned: "))
	}
	if p := readPin(file); p == nil || p.MAC != ucgMAC || p.From != "reply" {
		t.Errorf("pin file %+v", p)
	}
	for _, tab := range [][]byte{arpTable(ip, cfeRecoveryMAC, "br-lan"), arpTable(ip, ucgMAC2, "eth0"), arpTable("192.168.0.9", ucgMAC2, "br-lan")} {
		putFile(t, h.root, "proc/net/arp", tab)
		a.controllerAuthenticated(ip, testKey, "")
		if pinned() != ip+" "+ucgMAC {
			t.Errorf("re-pinned from %q: %s", tab, pinned())
		}
	}
	putFile(t, h.root, "proc/net/arp", arpTable(ip, ucgMAC2, "br-lan"))
	a.controllerAuthenticated(ip, inform.DefaultKeyHex, "")
	if pinned() != ip+" "+ucgMAC {
		t.Errorf("re-pinned under the factory key: %s", pinned())
	}
	a.controllerAuthenticated(ip, testKey, "")
	if pinned() != ip+" "+ucgMAC2 || countRingEvents(t, h.root, "controller pinned: ") != 2 {
		t.Errorf("not re-pinned: %s", pinned())
	}
	if p := readPin(file); p == nil || p.MAC != ucgMAC2 {
		t.Errorf("pin file %+v", p)
	}
	// an entry that moved during the inform pins nothing
	putFile(t, h.root, "proc/net/arp", arpTable(ip, ucgMAC, "br-lan"))
	a.controllerAuthenticated(ip, testKey, ucgMAC2)
	if pinned() != ip+" "+ucgMAC2 {
		t.Errorf("pinned from an entry that moved: %s", pinned())
	}
	// the next start takes the pin from flash, over controller_mac
	h.cfg.ControllerMAC = ucgMAC
	b, err := newAgent(h.cfg, a.o)
	if err != nil {
		t.Fatal(err)
	}
	if p := b.pin.Load(); p == nil || p.MAC != ucgMAC2 {
		t.Errorf("start pin %+v", p)
	}
}

// End to end: the adoption reply (factory key) pins nothing; the replies
// under the device key the controller gave pin the controller's MAC, and
// every tick makes it a permanent neighbour.
func TestControllerPinAgent(t *testing.T) {
	h, _ := ctlHarness(t, nil)
	putFile(t, h.root, "proc/net/arp", arpTable(harnessC, ucgMAC, "br-lan"))
	h.ctl.queue(adoptReply)
	h.start()
	eventually(t, "pin", func() bool { return h.a.pin.Load() != nil })
	eventually(t, "neighbour step", func() bool { return h.rec.index(neighLine(harnessC, ucgMAC)) >= 0 })
	waitTicks(t, h, 2)
	h.stop()
	if n := h.rec.count(neighLine(harnessC, ucgMAC)); n < 2 {
		t.Errorf("neighbour step in %d ticks", n)
	}
	if n := countRingEvents(t, h.root, "controller pinned: "+harnessC+" at "+ucgMAC); n != 1 {
		t.Errorf("%d pin events", n)
	}
	if hb := strings.TrimSpace(readFile(t, filepath.Join(h.root, "tmp/udeco", heartbeatFile))); hb != "5000" {
		t.Errorf("heartbeat %q", hb)
	}
}

// controller_mac seeds the pin before any reply: the neighbour step from
// the first tick; observe mode writes the heartbeat and changes nothing.
func TestControllerMACSeed(t *testing.T) {
	h := newHarness(t, func(c *Config, o *options) { c.Takeover, c.ControllerMAC = true, strings.ToUpper(ucgMAC) })
	h.a.sys = h.sys
	h.a.ctlPinTick(context.Background())
	if h.rec.index(neighLine(harnessC, ucgMAC)) < 0 {
		t.Errorf("no neighbour step: %v", h.rec.list())
	}

	o := newHarness(t, func(c *Config, o *options) { c.ControllerMAC = ucgMAC })
	o.start()
	eventually(t, "heartbeat", func() bool { return readFile(t, filepath.Join(o.root, "tmp/udeco", heartbeatFile)) == "5000\n" })
	o.stop()
	for _, c := range o.rec.list() {
		t.Errorf("observe mode ran %s", c)
	}
}

// A pin that may be stale (silent for controllerWindow, the pinned MAC
// neither answering nor in the FDB) is lifted, so a replaced controller can
// be reached; the pinned MAC seen again puts it back.
func TestControllerPinSuspend(t *testing.T) {
	h := silentAgent(t, int(controllerWindow.Seconds()), nil)
	a := h.a
	ctx := context.Background()
	withARP(h, arpingOut(harnessC, ucgMAC2))
	a.probe(ctx)
	if !a.pinSuspended.Load() || h.rec.index("run:ip neigh del "+harnessC+" dev br-lan") < 0 {
		t.Fatalf("not suspended: %v", h.rec.list())
	}
	h.rec.mu.Lock()
	h.rec.calls = nil
	h.rec.mu.Unlock()
	a.ctlPinTick(ctx)
	if h.rec.index(neighLine(harnessC, ucgMAC)) >= 0 {
		t.Error("neighbour step while suspended")
	}
	withARP(h, arpingOut(harnessC, ucgMAC))
	a.probe(ctx)
	a.ctlPinTick(ctx)
	if a.pinSuspended.Load() || h.rec.index(neighLine(harnessC, ucgMAC)) < 0 {
		t.Errorf("not back: %v", h.rec.list())
	}
	// silent for less than the window: never suspended
	y := silentAgent(t, int(controllerWindow.Seconds())-1, nil)
	withARP(y, arpingOut(harnessC))
	y.a.probe(ctx)
	if y.a.pinSuspended.Load() {
		t.Error("suspended inside the window")
	}
}

// A wrong pin (a mistyped controller_mac, or an old UCG's MAC while the
// unit informs under the factory key) stays suspended through answered
// informs that went via another MAC: no flapping. An answered inform via
// the pinned MAC ends it, and so does a re-pin.
func TestControllerPinSuspendWrongPin(t *testing.T) {
	h := silentAgent(t, int(controllerWindow.Seconds()), nil) // pinned to ucgMAC (controller_mac)
	a := h.a
	ctx := context.Background()
	withARP(h, arpingOut(harnessC, ucgMAC2)) // the real controller is ucgMAC2
	a.probe(ctx)
	if !a.pinSuspended.Load() {
		t.Fatal("not suspended")
	}
	// informs now reach ucgMAC2 and are answered (pending, factory key)
	putFile(t, h.root, "proc/net/arp", arpTable(harnessC, ucgMAC2, "br-lan"))
	a.informHost, a.informNeigh = harnessC, ucgMAC2
	a.reach.up, a.reach.known = 100000, true
	a.controllerAuthenticated(harnessC, inform.DefaultKeyHex, ucgMAC2)
	a.pinConfirm()
	h.rec.mu.Lock()
	h.rec.calls = nil
	h.rec.mu.Unlock()
	a.ctlPinTick(ctx)
	if !a.pinSuspended.Load() || h.rec.index(neighLine(harnessC, ucgMAC)) >= 0 {
		t.Fatalf("the wrong pin is back after an answer via another MAC: %v", h.rec.list())
	}
	// an answer via the pinned MAC itself ends the suspension
	putFile(t, h.root, "proc/net/arp", arpTable(harnessC, ucgMAC, "br-lan"))
	a.informNeigh = ucgMAC
	a.pinConfirm()
	if a.pinSuspended.Load() {
		t.Error("still suspended after an inform answered via the pinned MAC")
	}
	// a re-pin (a reply under the device key via ucgMAC2) ends it too
	a.pinSuspended.Store(true)
	putFile(t, h.root, "proc/net/arp", arpTable(harnessC, ucgMAC2, "br-lan"))
	a.controllerAuthenticated(harnessC, testKey, ucgMAC2)
	if p := a.pin.Load(); a.pinSuspended.Load() || p == nil || p.MAC != ucgMAC2 {
		t.Errorf("re-pin: suspended %v, pin %+v", a.pinSuspended.Load(), p)
	}
}

// The stale-pin check runs whatever controller_loss says: with it false a
// replaced controller's address is not pinned to the old MAC for good.
func TestControllerPinStaleNoLoss(t *testing.T) {
	off := false
	h := silentAgent(t, 7200, func(c *Config) { c.ControllerLoss = &off })
	a := h.a
	now := time.Unix(1_800_000_000, 0)
	a.o.now = func() time.Time { return now }
	ctx := context.Background()
	withARP(h, arpingOut(harnessC, ucgMAC2))
	if a.controllerLossTick(ctx) || h.rec.count("run:"+arpingLine(harnessC)) != 0 {
		t.Fatalf("controller_loss false probed or handed back: %v", h.rec.list())
	}
	a.ctlStale(ctx, &a.worker.ctl)
	if !a.pinSuspended.Load() {
		t.Fatalf("stale pin not suspended: %v", h.rec.list())
	}
	// at most every ctlStaleEvery, and not once suspended
	a.pinSuspended.Store(false)
	a.ctlStale(ctx, &a.worker.ctl)
	if n := h.rec.count("run:" + arpingLine(harnessC)); n != 1 {
		t.Errorf("%d probes inside ctlStaleEvery", n)
	}
	now = now.Add(ctlStaleEvery)
	a.ctlStale(ctx, &a.worker.ctl)
	if n := h.rec.count("run:" + arpingLine(harnessC)); n != 2 || !a.pinSuspended.Load() {
		t.Errorf("%d probes, suspended %v", n, a.pinSuspended.Load())
	}
	a.ctlStale(ctx, &a.worker.ctl)
	if n := h.rec.count("run:" + arpingLine(harnessC)); n != 2 {
		t.Errorf("probed while suspended: %d", n)
	}
	// within the window: no probe
	y := silentAgent(t, int(controllerWindow.Seconds())-1, func(c *Config) { c.ControllerLoss = &off })
	withARP(y, arpingOut(harnessC, ucgMAC2))
	y.a.ctlStale(ctx, &y.a.worker.ctl)
	if n := y.rec.count("run:" + arpingLine(harnessC)); n != 0 {
		t.Errorf("probed inside the window: %d", n)
	}
}

// A forced observe (takeover configured, the marker in place) re-asserts
// the pin before each inform: an impostor answering ARP for the
// controller's address (a Deco in CFE recovery) cannot keep the unit from
// the inform that ends the observe.
func TestForcedObservePin(t *testing.T) {
	stockOnly(t) // observe, hand-back or stock defaults: not in udeco firmware builds
	h := newHarness(t, func(c *Config, o *options) {
		c.Takeover, c.Apply, c.ControllerMAC = true, true, ucgMAC
		o.forceObserve = "marker /tp_data/udeco/force-observe: test"
	})
	marker := filepath.Join(h.root, "tp_data/udeco", observeMarker)
	if err := writeMarker(marker, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	putFile(t, h.root, "proc/net/arp", arpTable(harnessC, cfeRecoveryMAC, "br-lan"))
	h.start()
	select {
	case err := <-h.done:
		if err != nil {
			t.Fatalf("run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("did not exit once the controller answered")
	}
	h.cancel()
	h.cancel = nil
	if h.rec.index(neighLine(harnessC, ucgMAC)) < 0 {
		t.Errorf("no neighbour step in the forced observe: %v", h.rec.list())
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Errorf("marker still there: %v", err)
	}
}

// arping from no address of br-lan's in the controller's subnet (a 169.254
// fallback, or br-lan holding the controller's address): no reply is
// unknown, never absent, and suspends no pin.
func TestProbeOffLinkSource(t *testing.T) {
	defer func(f func() ([]net.Addr, error)) { brAddrs = f }(brAddrs)
	ipnet := func(s string) net.Addr {
		ip, n, _ := net.ParseCIDR(s)
		n.IP = ip
		return n
	}
	const ip = "192.168.0.1"
	run := funcRunner(func(name string, args ...string) string { return arpingOut(ip) })
	for _, c := range []struct {
		addrs []string
		want  ctlState
	}{
		{[]string{"192.168.0.205/24"}, ctlAbsent},
		{[]string{"169.254.23.0/16", "192.168.3.7/22"}, ctlAbsent},
		{[]string{"169.254.23.0/16"}, ctlUnknown},
		{[]string{"192.168.0.1/22"}, ctlUnknown},
		{[]string{"10.0.0.5/24"}, ctlUnknown},
		{nil, ctlUnknown},
	} {
		var as []net.Addr
		for _, a := range c.addrs {
			as = append(as, ipnet(a))
		}
		brAddrs = func() ([]net.Addr, error) { return as, nil }
		if r := probeController(context.Background(), run, t.TempDir(), ip, ucgMAC); r.state != c.want {
			t.Errorf("br-lan %v: %s, want %s", c.addrs, r.state, c.want)
		}
	}
	brAddrs = func() ([]net.Addr, error) { return nil, errors.New("no br-lan") }
	if r := probeController(context.Background(), run, t.TempDir(), ip, ucgMAC); r.state != ctlAbsent {
		t.Errorf("br-lan unreadable: %s, want absent", r.state)
	}
	// an impostor's lone reply to a probe from 169.254 suspends no pin
	brAddrs = func() ([]net.Addr, error) { return []net.Addr{ipnet("169.254.23.0/16")}, nil }
	h := silentAgent(t, int(controllerWindow.Seconds()), nil)
	withARP(h, arpingOut(harnessC, cfeRecoveryMAC))
	h.a.probe(context.Background())
	if h.a.pinSuspended.Load() {
		t.Error("suspended on an off-link probe")
	}
}

// The rescue SSH is asked for after rescue_after_s of silence, once; the
// agent takes its own request back when the controller answers, and leaves
// one someone else made.
func TestRescueRequest(t *testing.T) {
	h := silentAgent(t, 599, func(c *Config) { c.RescueAfterS = 600 })
	a := h.a
	p := filepath.Join(h.root, "tmp/udeco", rescueOpenFile)
	a.rescueTick()
	if _, err := os.Stat(p); err == nil {
		t.Fatal("requested inside rescue_after_s")
	}
	a.reach.start--
	a.rescueTick()
	a.rescueTick()
	if _, err := os.Stat(p); err != nil || countRingEvents(t, h.root, "rescue SSH requested") != 1 {
		t.Fatalf("request: %v, %d events", err, countRingEvents(t, h.root, "rescue SSH requested"))
	}
	a.reach.up, a.reach.known = 100000, true
	a.rescueTick()
	if _, err := os.Stat(p); err == nil {
		t.Error("the agent's request outlived the answer")
	}
	// the reset button's request (made since) stays
	a.reach.known = false
	a.rescueTick()
	old := time.Now().Add(-time.Hour)
	os.Chtimes(p, old, old)
	a.reach.known = true
	a.rescueTick()
	if _, err := os.Stat(p); err != nil {
		t.Errorf("someone else's request removed: %v", err)
	}
}

// The impostor watch: a pinned controller that answers is probed every
// ctlProbeEvery, and an impostor gets one event an hour.
func TestImpostorWatch(t *testing.T) {
	h := silentAgent(t, 10, nil)
	a := h.a
	now := time.Unix(1_800_000_000, 0)
	a.o.now = func() time.Time { return now }
	a.reach.up, a.reach.known = 100000, true
	withARP(h, arpingOut(harnessC, ucgMAC, cfeRecoveryMAC))
	ctx := context.Background()
	for _, step := range []time.Duration{0, time.Minute, ctlProbeEvery, ctlProbeEvery, impostorEvery} {
		now = now.Add(step)
		setUptime(t, h.root, 100000+int(now.Sub(time.Unix(1_800_000_000, 0)).Seconds()))
		a.reach.up = float64(100000 + int(now.Sub(time.Unix(1_800_000_000, 0)).Seconds()))
		a.ctlWatch(ctx)
	}
	if n := h.rec.count("run:" + arpingLine(harnessC)); n != 4 {
		t.Errorf("%d probes, want 4", n)
	}
	if n := countRingEvents(t, h.root, "impostor at controller IP "); n != 2 {
		t.Errorf("%d impostor events, want 2", n)
	}
}

// The pinned controller is the gateway's MAC topology keeps when it is the
// gateway: an impostor in the ARP table does not move it. A pin suspended
// as maybe stale is not: the ARP table's MAC then.
func TestTopologyGatewayPin(t *testing.T) {
	h := newHarness(t, func(c *Config, o *options) { c.ControllerMAC = ucgMAC; c.InformURL = "http://192.168.0.1:8080/inform" })
	s := &apstate.Snapshot{Gateway: "192.168.0.1", ARP: map[string]string{cfeRecoveryMAC: "192.168.0.1"}}
	h.a.observeReading(s, map[string]any{})
	if gw, _ := h.a.topo.gwMAC.Load().(string); gw != ucgMAC {
		t.Errorf("gateway MAC %q, want the pin %s", gw, ucgMAC)
	}
	h.a.pinSuspended.Store(true)
	s = &apstate.Snapshot{Gateway: "192.168.0.1", ARP: map[string]string{ucgMAC2: "192.168.0.1"}}
	h.a.observeReading(s, map[string]any{})
	if gw, _ := h.a.topo.gwMAC.Load().(string); gw != ucgMAC2 {
		t.Errorf("gateway MAC %q with the pin suspended, want the ARP table's %s", gw, ucgMAC2)
	}
}

// arping's replies as busybox prints them, zero padded or not.
func TestParseARPing(t *testing.T) {
	out := "ARPING to 192.168.0.1 from 192.168.0.205 via br-lan\n" +
		"Unicast reply from 192.168.0.1 [2:66:77:55:55:10] 0.512ms\n" +
		"Unicast reply from 192.168.0.1 [70:A7:41:00:00:01] 0.600ms\n" +
		"Unicast reply from 192.168.0.1 [02:66:77:55:55:10] 0.700ms\n" +
		"Unicast reply from 192.168.0.9 [70:A7:41:00:00:09] 0.700ms\n" +
		"Broadcast reply from 192.168.0.1 [zz] 0.700ms\n" +
		"Sent 2 probe(s) (1 broadcast(s))\nReceived 3 response(s)\n"
	macs, ran := parseARPing(out, "192.168.0.1")
	if !ran || !slices.Equal(macs, []string{cfeRecoveryMAC, ucgMAC}) {
		t.Errorf("%v %v", macs, ran)
	}
	if macs, ran := parseARPing("arping: bind: Cannot assign requested address\n", "192.168.0.1"); ran || len(macs) != 0 {
		t.Errorf("a failed run: %v %v", macs, ran)
	}
	for in, want := range map[string]string{"2:66:77:55:55:10": cfeRecoveryMAC, "70:A7:41:00:00:01": ucgMAC, "1:2:3": "", "100:1:1:1:1:1": "", "a::b:c:d:e": ""} {
		if got := looseMAC(in); got != want {
			t.Errorf("looseMAC(%q) = %q, want %q", in, got, want)
		}
	}
}

// The new keys' checks.
func TestControllerConfigKeys(t *testing.T) {
	stockOnly(t) // observe, hand-back or stock defaults: not in udeco firmware builds
	for _, c := range []struct{ js, err string }{
		{`,"controller_mac":"70:A7:41:00:00:01"`, ``},
		{`,"controller_mac":"x"`, `config: controller_mac "x": want a MAC aa:bb:cc:dd:ee:ff`},
		{`,"controller_mac":"01:00:5e:00:00:01"`, `config: controller_mac "01:00:5e:00:00:01": not a unicast MAC`},
		{`,"controller_mac":"00:00:00:00:00:00"`, `config: controller_mac "00:00:00:00:00:00": not a unicast MAC`},
		{`,"controller_mac":"02:66:77:55:55:10"`, `config: controller_mac "02:66:77:55:55:10": TP-Link's CFE recovery MAC, never the controller's`},
		{`,"controller_loss_action":"handback"`, `config: controller_loss_action needs takeover (observe mode never changes the unit)`},
		{`,"takeover":true,"controller_loss_action":"handback"`, ``},
		{`,"takeover":true,"controller_loss_action":"rescue"`, ``},
		{`,"takeover":true,"controller_loss_action":"observe"`, `config: controller_loss_action "observe": want rescue (the default) or handback`},
		{`,"takeover":true,"controller_loss":false,"controller_loss_action":"handback"`, `config: controller_loss_action needs controller_loss (not false)`},
		{`,"rescue_after_s":600`, `config: rescue_after_s needs takeover (observe mode never changes the unit)`},
		{`,"takeover":true,"rescue_after_s":59`, `config: rescue_after_s 59: want 60-86400 seconds (default 600)`},
		{`,"takeover":true,"rescue_after_s":60`, ``},
		{`,"rescue_port":22`, `config: rescue_port 22: want 1-65535 (default 2022), never 22 nor sshd_port`},
		{`,"rescue_port":2222`, `config: rescue_port 2222: want 1-65535 (default 2022), never 22 nor sshd_port`},
		{`,"rescue_port":70000`, `config: rescue_port 70000: want 1-65535 (default 2022), never 22 nor sshd_port`},
		{`,"rescue_port":2200`, ``},
		{`,"sshd_port":2022`, `config: sshd_port 2022 is rescue_port's default: set rescue_port to another port`},
		{`,"sshd_port":2022,"rescue_port":2023`, ``},
		{`,"rescue_open":"always"`, ``},
		{`,"rescue_open":"auto"`, ``},
		{`,"rescue_open":"never"`, `config: rescue_open "never": want auto (the default) or always`},
		{`,"platform":"jio-mtk","model":"U7LT","controller_mac":"70:a7:41:00:00:01"`, `config: controller_mac is not supported on platform jio-mtk`},
		{`,"platform":"jio-mtk","model":"U7LT","rescue_port":2200`, `config: rescue_port is not supported on platform jio-mtk`},
	} {
		c2, err := parseConfig([]byte("{" + cfgBase + c.js + "}"))
		got := ""
		if err != nil {
			got = err.Error()
		}
		if got != c.err {
			t.Errorf("%s: %q, want %q", c.js, got, c.err)
		}
		if err == nil && strings.Contains(c.js, "controller_mac") && c2.ControllerMAC != ucgMAC {
			t.Errorf("controller_mac read as %q", c2.ControllerMAC)
		}
	}
	c := &Config{}
	if c.controllerLossAction() != lossRescue || c.rescuePort() != defaultRescuePort || c.rescueAfter() != 600*time.Second {
		t.Errorf("defaults: %s %d %s", c.controllerLossAction(), c.rescuePort(), c.rescueAfter())
	}
}

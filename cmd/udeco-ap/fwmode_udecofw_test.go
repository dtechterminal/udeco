// SPDX-License-Identifier: GPL-2.0-or-later

//go:build udecofw

package main

// udeco firmware's agent behaviour (fwmode_udecofw.go, crashloop_udecofw.go,
// factory_udecofw.go, dhcp_udecofw.go, fwled_udecofw.go). None of these
// tests runs the inform loop: each drives one piece of the agent directly.

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dtechterminal/udeco/internal/bcmwifi"
	"github.com/dtechterminal/udeco/internal/decosys"
	"github.com/dtechterminal/udeco/internal/device"
	"github.com/dtechterminal/udeco/internal/dhcpc"
	"github.com/dtechterminal/udeco/internal/inform"
)

// The keys udeco firmware fixes: takeover and apply on, no hand-back, no login lock,
// and SSH adoption on port 22 by default (22 accepted).
func TestFirmwareConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "udeco-ap.json")
	os.WriteFile(p, []byte(`{"inform_url":"http://192.168.0.1:8080/inform","console_ip":"192.168.0.1"}`), 0o600)
	c, err := loadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.SSHDPort != 22 {
		t.Errorf("sshd_port default %d, want 22 on udeco firmware", c.SSHDPort)
	}
	c.ControllerLossAction = lossHandBack // as a stock deployment's config may carry it
	notes := firmwareConfig(c)
	if !c.Takeover || !c.Apply || c.ControllerLossAction != lossRescue || c.loginLock() || len(notes) != 4 {
		t.Errorf("takeover %v apply %v loss action %q login lock %v notes %q", c.Takeover, c.Apply, c.ControllerLossAction, c.loginLock(), notes)
	}
	// a freshly flashed unit: no config file at all, or {}
	for _, body := range []string{"", "{}"} {
		q := filepath.Join(t.TempDir(), "udeco-ap.json")
		if body != "" {
			os.WriteFile(q, []byte(body), 0o600)
		}
		c, err := loadConfig(q)
		if err != nil {
			t.Fatalf("config %q: %v", body, err)
		}
		firmwareConfig(c)
		if !c.Takeover || !c.Apply || c.loginLock() {
			t.Errorf("config %q: takeover %v apply %v login lock %v; want takeover and apply on, no login lock", body, c.Takeover, c.Apply, c.loginLock())
		}
		if err := c.validate(); err != nil {
			t.Errorf("config %q after firmwareConfig: %v", body, err)
		}
	}
	if again := firmwareConfig(c); len(again) != 0 {
		t.Errorf("second pass changed %q", again)
	}
	// "log": "stderr", carried over from a stock deployment: procd sends
	// stderr nowhere, so the log goes to syslog (one more note)
	c.Log = logStderr
	if notes := firmwareConfig(c); c.Log != logSyslog || len(notes) != 1 {
		t.Errorf("log stderr: now %q, notes %q; want syslog and one note", c.Log, notes)
	}
	os.WriteFile(p, []byte(`{"inform_url":"http://192.168.0.1:8080/inform","console_ip":"192.168.0.1","sshd_port":22}`), 0o600)
	if _, err := loadConfig(p); err != nil {
		t.Errorf("sshd_port 22 refused: %v", err)
	}
}

// A config carried over from TP-Link's firmware keeps the stock agent's
// sshd_port 2222: udeco firmware moves it to 22, so Device SSH from the
// Network app works on the usual port. A port chosen on purpose stays.
func TestFirmwareConfigSSHDPort(t *testing.T) {
	for _, tc := range []struct {
		json  string
		want  int
		notes int
	}{
		{`"sshd_port":2222`, 22, 1},
		{`"sshd_port":22`, 22, 0},
		{`"sshd_port":2300`, 2300, 0},
	} {
		p := filepath.Join(t.TempDir(), "udeco-ap.json")
		os.WriteFile(p, []byte(`{"inform_url":"http://192.168.0.1:8080/inform","console_ip":"192.168.0.1","takeover":true,"apply":true,"login_lock":false,`+tc.json+`}`), 0o600)
		c, err := loadConfig(p)
		if err != nil {
			t.Fatalf("%s: %v", tc.json, err)
		}
		notes := firmwareConfig(c)
		if c.SSHDPort != tc.want || len(notes) != tc.notes {
			t.Errorf("%s: sshd_port %d, notes %q; want %d and %d note(s)", tc.json, c.SSHDPort, notes, tc.want, tc.notes)
		}
		if err := c.validate(); err != nil {
			t.Errorf("%s: after firmwareConfig: %v", tc.json, err)
		}
	}
}

// A crash loop backs off 1, 2, 4 ... 60 minutes, reboots once after three
// back-offs (recorded on flash: never again until the record is cleared),
// never forces observe and never writes the force-observe marker; a
// streak ends when the agent ran crashWindow since the last back-off.
func TestFirmwareCrashLoopBackoff(t *testing.T) {
	var slept []time.Duration
	crashSleep = func(d time.Duration) { slept = append(slept, d) }
	reboots := 0
	crashReboot = func() error { reboots++; return nil }
	t.Cleanup(func() { crashSleep = time.Sleep; crashReboot = func() error { return errors.New("test") } })

	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "proc"), 0o755)
	os.MkdirAll(filepath.Join(root, "tp_data/udeco"), 0o700)
	cfg := &Config{Takeover: true}
	up := 2000
	// start is one agent start; the agent crashes two seconds after it
	// (after the guard's back-off, which the uptime counts)
	start := func() string {
		setUptime(t, root, up)
		n := len(slept)
		why := startGuard(cfg, root, "/tp_data/udeco", "/tmp/udeco", time.Now(), t.Logf)
		for _, d := range slept[n:] {
			up += int(d.Seconds())
		}
		up += 2
		if why != "" {
			t.Fatalf("forced %q", why)
		}
		return why
	}
	// untilBackoff crashes until the guard backs off again
	untilBackoff := func() {
		t.Helper()
		n := len(slept)
		for range 50 {
			if start(); len(slept) > n {
				return
			}
		}
		t.Fatalf("no back-off in 50 crashes (slept %v)", slept)
	}
	for i := range crashStarts - 1 {
		if start(); len(slept) != 0 {
			t.Fatalf("start %d: slept %v before a crash loop", i, slept)
		}
	}
	var want []time.Duration
	for i, d := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 16 * time.Minute} {
		untilBackoff()
		want = append(want, d)
		if !slices.Equal(slept, want) {
			t.Fatalf("back-off %d: slept %v, want %v", i, slept, want)
		}
		if wantReboots := min(max(i-2, 0), 1); reboots != wantReboots {
			t.Fatalf("back-off %d: %d reboots, want %d", i, reboots, wantReboots)
		}
	}
	if readMarker(filepath.Join(root, "tp_data/udeco", observeMarker)) != "" {
		t.Fatal("a force-observe marker on udeco firmware")
	}
	if readMarker(filepath.Join(root, "tp_data/udeco", crashRebootFile)) == "" {
		t.Fatal("no crash-reboot record")
	}
	if backoffDelay(10) != time.Hour || backoffDelay(6) != time.Hour || backoffDelay(5) != 32*time.Minute {
		t.Errorf("delays %s %s %s", backoffDelay(10), backoffDelay(6), backoffDelay(5))
	}

	// after the reboot (a new run directory) the streak starts again, and
	// the record keeps it from rebooting a second time
	os.RemoveAll(filepath.Join(root, "tmp"))
	slept, up = nil, 100
	for range 5 {
		untilBackoff()
	}
	if reboots != 1 || !slices.Equal(slept, want) {
		t.Errorf("after the reboot: %d reboots, slept %v, want one reboot in all and %v", reboots, slept, want)
	}

	// a healthy stretch since the last back-off ends the streak
	up += int(crashWindow.Seconds()) + 60
	slept = nil
	untilBackoff()
	if !slices.Equal(slept, []time.Duration{time.Minute}) {
		t.Errorf("after a healthy stretch: slept %v, want a 1 min back-off", slept)
	}
}

// The first answered inform of a run ends a crash streak: the back-off
// level and the reboot record go; releaseObserve never makes the agent
// exit.
func TestFirmwareReleaseObserveClearsStreak(t *testing.T) {
	h := newHarness(t, nil)
	crashCleared.Store(false)
	t.Cleanup(func() { crashCleared.Store(false) })
	putFile(t, h.root, "tp_data/udeco/"+crashRebootFile, []byte("2026-11-30T00:00:00Z crash loop\n"))
	putFile(t, h.root, "tmp/udeco/"+backoffFile, []byte("4 1234.00\n"))
	if h.a.releaseObserve() {
		t.Fatal("releaseObserve asked the agent to exit")
	}
	for _, p := range []string{"tp_data/udeco/" + crashRebootFile, "tmp/udeco/" + backoffFile} {
		if _, err := os.Stat(filepath.Join(h.root, p)); !os.IsNotExist(err) {
			t.Errorf("%s still there: %v", p, err)
		}
	}
	putFile(t, h.root, "tp_data/udeco/"+crashRebootFile, []byte("x\n"))
	h.a.releaseObserve() // once a run
	if _, err := os.Stat(filepath.Join(h.root, "tp_data/udeco/"+crashRebootFile)); err != nil {
		t.Errorf("a second answered inform touched the record: %v", err)
	}
}

// No hand-back exists: a controller absent past controller_loss_s with
// handback configured (bypassing firmwareConfig) and a failed rollback
// with no last-good both keep the takeover, restore nothing of TP-Link's,
// write no force-observe marker and ask for the rescue SSH.
func TestFirmwareNoHandBack(t *testing.T) {
	h := silentAgent(t, 1200, func(c *Config) { c.ControllerLossAction = lossHandBack })
	withARP(h, arpingOut(harnessC))
	if h.a.controllerLossTick(context.Background()) {
		t.Error("controllerLossTick handed the unit back")
	}
	h.a.wifiFailed(context.Background(), "rollback", bcmwifi.ErrNoBaseline)
	if !h.a.takeover.Load() || h.rec.index("restore") >= 0 {
		t.Errorf("takeover %v, calls %v: want the takeover kept and no Restore", h.a.takeover.Load(), h.rec.list())
	}
	if readMarker(filepath.Join(h.root, "tp_data/udeco", observeMarker)) != "" {
		t.Error("force-observe marker written")
	}
	if _, err := os.Stat(h.a.rescuePath()); err != nil {
		t.Errorf("no rescue request: %v", err)
	}
}

// setdefault (Forget) starts the factory default in its own process, with
// the config's path; the session is back on the factory key.
func TestFirmwareSetDefault(t *testing.T) {
	h := newHarness(t, nil)
	var got []string
	spawnFactoryDefault = func(cfgPath, reason string) error { got = append(got, cfgPath, reason); return nil }
	t.Cleanup(func() { spawnFactoryDefault = func(string, string) error { return errors.New("test") } })
	h.a.x = &device.Session{S: device.NewState(h.cfg.InformURL), StateDir: t.TempDir()}
	h.a.x.S.Key, h.a.x.S.Adopted = "a066a066a066a066a066a066a066a066", true
	h.a.firmwareSession()
	o, err := h.a.x.Handle([]byte(`{"_type":"setdefault"}`), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"/tp_data/udeco/udeco-ap.json", "setdefault"}; !slices.Equal(got, want) {
		t.Errorf("spawned %q, want %q", got, want)
	}
	if !o.Reset || h.a.x.S.Key != inform.DefaultKeyHex || h.a.x.S.Adopted {
		t.Errorf("session not reset: %+v", h.a.x.S)
	}
}

// fdRec records the factory default's steps in order.
type fdRec struct {
	mu    sync.Mutex
	steps []string
	fail  map[string]error // a command line's prefix -> its error
}

func (r *fdRec) add(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.steps = append(r.steps, s)
}

func (r *fdRec) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	line := strings.TrimSpace(name + " " + strings.Join(args, " "))
	r.add(line)
	for p, err := range r.fail {
		if strings.HasPrefix(line, p) {
			return nil, err
		}
	}
	return nil, nil
}

func (r *fdRec) index(prefix string) int {
	return slices.IndexFunc(r.steps, func(s string) bool { return strings.HasPrefix(s, prefix) })
}

// The factory default: LED resetting first, the agent stopped, udeco's
// chains and the controller's neighbour entry removed, the session, pin
// and rescue keys erased (events.log and the config kept), sync, TP-Link's
// config_factory, reboot last.
func TestFirmwareFactoryDefault(t *testing.T) {
	root := t.TempDir()
	base := "/tp_data/udeco"
	for p, b := range map[string]string{
		"session/state.json":     "{}",
		"controller.json":        `{"ip":"192.168.0.1","mac":"70:a7:41:00:00:01","from":"reply"}`,
		"rescue_authorized_keys": "ssh-ed25519 AAAA owner",
		"events.log":             "old events\n",
		"udeco-ap.json":          "{}",
		// bcmwifi's last-good: the old site's SSIDs and passphrases
		"state/last-good.json":         `{"ssids":[{"name":"siteA"}]}`,
		"state/last-good.secrets.json": `{"siteA":"passphrase"}`,
		"spectrum.json":                "{}",
		"alive":                        "{}",
	} {
		putFile(t, root, filepath.Join(base, p), []byte(b))
	}
	for _, b := range []string{"usr/sbin/iptables", "usr/sbin/ip6tables"} {
		putFile(t, root, b, []byte("ELF"))
	}
	r := &fdRec{}
	e := fdEnv{root: root, base: base, runDir: "/tmp/udeco", run: r, logf: t.Logf,
		stop: func(context.Context) error { r.add("STOP"); return nil },
		sync: func() { r.add("SYNC") }}
	if err := factoryDefault(context.Background(), e, "button"); err != nil {
		t.Fatal(err)
	}
	s := r.steps
	if len(s) < 6 || s[0] != `ubus call leds off {"state":"done"}` || s[1] != `ubus call leds device {"state":"resetting"}` || s[2] != "STOP" {
		t.Fatalf("steps %q: want the LED, then the stop", s)
	}
	order := []string{"STOP", "ip neigh del 192.168.0.1 dev br-lan", "SYNC", "lua -l luci.model.app_cloudfirm -e " + configFactory, "reboot"}
	last := -1
	for _, o := range order {
		i := r.index(o)
		if i <= last {
			t.Fatalf("steps %q: %q out of order", s, o)
		}
		last = i
	}
	if last != len(s)-1 {
		t.Errorf("steps %q: reboot is not the last", s)
	}
	for p, gone := range map[string]bool{"session": true, "controller.json": true, "rescue_authorized_keys": true,
		"state": true, "spectrum.json": true, "alive": true, "events.log": false, "udeco-ap.json": false} {
		_, err := os.Stat(filepath.Join(root, base, p))
		if gone != os.IsNotExist(err) {
			t.Errorf("%s: gone %v, want %v", p, os.IsNotExist(err), gone)
		}
	}
}

// A best-effort step that fails (the neighbour entry already gone, an LED
// call) is no failed reset; once the reboot is issued nothing is (the
// reset handler must not run its own config_factory meanwhile); without a
// reboot, config_factory's or the reboot's failure is the error.
func TestFirmwareFactoryDefaultErrors(t *testing.T) {
	gone := errors.New("exit status 2: RTNETLINK answers: No such file or directory")
	for _, tc := range []struct {
		name string
		fail map[string]error
		want bool // an error
	}{
		{"best-effort steps fail", map[string]error{"ip neigh del": gone, "ubus": gone}, false},
		{"config_factory fails, the reboot runs", map[string]error{"lua": gone}, false},
		{"config_factory and the reboot fail", map[string]error{"lua": gone, "reboot": gone}, true},
		{"the reboot fails", map[string]error{"reboot": gone}, true},
	} {
		root := t.TempDir()
		base := "/tp_data/udeco"
		putFile(t, root, filepath.Join(base, "controller.json"), []byte(`{"ip":"192.168.0.1","mac":"70:a7:41:00:00:01","from":"reply"}`))
		r := &fdRec{fail: tc.fail}
		e := fdEnv{root: root, base: base, runDir: "/tmp/udeco", run: r, logf: t.Logf,
			stop: func(context.Context) error { return nil }, sync: func() {}}
		err := factoryDefault(context.Background(), e, "button")
		if (err != nil) != tc.want {
			t.Errorf("%s: err %v, want an error %v", tc.name, err, tc.want)
		}
		if r.index("reboot") < 0 {
			t.Errorf("%s: no reboot tried: %q", tc.name, r.steps)
		}
	}
}

// stopAgent stops the agent through its init script and holds its lock;
// with no agent running it runs nothing; an agent that never lets go is
// an error after the wait (the factory default goes on).
func TestFirmwareStopAgent(t *testing.T) {
	root := t.TempDir()
	putFile(t, root, agentInit, []byte("#!/bin/sh\n"))
	run := &fdRec{}
	ctx := context.Background()
	release := func() {
		if heldLock != nil {
			heldLock.release()
			heldLock = nil
		}
	}
	t.Cleanup(release)

	if err := stopAgent(ctx, root, "/tmp/udeco", run, time.Second, t.Logf); err != nil || len(run.steps) != 0 || heldLock == nil {
		t.Fatalf("no agent: err %v steps %q lock %v", err, run.steps, heldLock)
	}
	release()

	l, err := acquireLock(filepath.Join(root, "tmp/udeco"))
	if err != nil {
		t.Fatal(err)
	}
	go func() { time.Sleep(200 * time.Millisecond); l.release() }()
	if err := stopAgent(ctx, root, "/tmp/udeco", run, 3*time.Second, t.Logf); err != nil || heldLock == nil {
		t.Fatalf("err %v lock %v", err, heldLock)
	}
	if !slices.Equal(run.steps, []string{agentInit + " stop"}) {
		t.Errorf("steps %q", run.steps)
	}
	release()

	l2, _ := acquireLock(filepath.Join(root, "tmp/udeco"))
	defer l2.release()
	os.Remove(filepath.Join(root, "tmp/udeco", pidName)) // no PID: no signal to send
	if err := stopAgent(ctx, root, "/tmp/udeco", run, 300*time.Millisecond, t.Logf); err == nil {
		t.Error("an agent that never stops: no error")
	}
}

// The LED follows the UniFi states: nothing of its own while booting,
// pending adoption, connected once adopted and answered, the controller
// loss, and the rescue SSH over both.
func TestFirmwareLED(t *testing.T) {
	h := silentAgent(t, 1200, nil)
	a := h.a
	a.reach.start = 0
	if s := decosys.LEDFor(a.ledInputs()); s != decosys.LEDBooting {
		t.Fatalf("before the gate: %s", s)
	}
	a.reach.start = 100000 - 1200
	if s := decosys.LEDFor(a.ledInputs()); s != decosys.LEDPending {
		t.Fatalf("unadopted: %s", s)
	}
	a.creds.Store(&sshCreds{adopted: true})
	if s := decosys.LEDFor(a.ledInputs()); s != decosys.LEDControllerLost {
		t.Fatalf("adopted, 1200 s silent: %s", s)
	}
	a.reach.mu.Lock()
	a.reach.up, a.reach.known = 100000-5, true
	a.reach.mu.Unlock()
	if s := decosys.LEDFor(a.ledInputs()); s != decosys.LEDConnected {
		t.Fatalf("adopted, answered: %s", s)
	}
	a.rescue.open.Store(true)
	if s := decosys.LEDFor(a.ledInputs()); s != decosys.LEDRescue {
		t.Fatalf("rescue open: %s", s)
	}
	setUpgradeLED(true)
	defer setUpgradeLED(false)
	if s := decosys.LEDFor(a.ledInputs()); s != decosys.LEDUpgrading {
		t.Fatalf("upgrading: %s", s)
	}
	h.rec.list()
	a.ledShow(context.Background(), decosys.LEDPending, decosys.LEDConnected)
	got := h.rec.list()
	want := []string{`run:ubus call leds init {"state":"done"}`, `run:ubus call leds conn {"state":"online"}`}
	if len(got) < 2 || !slices.Equal(got[len(got)-2:], want) {
		t.Errorf("calls %q, want %q at the end", got, want)
	}
}

// fakeDHCPConn is the DHCP client's socket for startDHCP.
type fakeDHCPConn struct {
	mu   sync.Mutex
	sent [][]byte
	gone bool
}

func (c *fakeDHCPConn) Send(b []byte, _, _ net.IP) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = append(c.sent, b)
	return nil
}

func (c *fakeDHCPConn) Recv(d time.Duration) ([]byte, error) {
	c.mu.Lock()
	gone := c.gone
	c.mu.Unlock()
	if gone {
		return nil, errors.New("network is down")
	}
	time.Sleep(d)
	return nil, dhcpc.ErrTimeout
}

func (c *fakeDHCPConn) Close() error { return nil }

func (c *fakeDHCPConn) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.sent)
}

// goneNow makes every receive fail from now on (br-lan rebuilt under the
// socket).
func (c *fakeDHCPConn) goneNow() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gone = true
}

// The agent's DHCP client runs whether or not the image still carries
// smartipd (TP-Link's starts udhcpc only on its daemons' events: rc.2 sat
// with no lease at all), waits while a udhcpc holds br-lan, asks with the
// UniFi vendor class, and is started again on a new socket when it ends.
func TestFirmwareStartDHCP(t *testing.T) {
	h := newHarness(t, nil)
	var mu sync.Mutex
	var conns []*fakeDHCPConn
	dhcpIface = func(string) (*net.Interface, error) {
		return &net.Interface{Name: "br-lan", HardwareAddr: net.HardwareAddr{0xb0, 0xa7, 0xb9, 0x3e, 0x17, 0}}, nil
	}
	dhcpOpen = func(string, net.HardwareAddr) (dhcpc.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		c := &fakeDHCPConn{}
		conns = append(conns, c)
		return c, nil
	}
	dhcpRetry = 20 * time.Millisecond
	t.Cleanup(func() { dhcpIface, dhcpOpen, dhcpRetry = net.InterfaceByName, dhcpc.Open, 10*time.Second })
	conn := func(i int) *fakeDHCPConn {
		mu.Lock()
		defer mu.Unlock()
		if i < len(conns) {
			return conns[i]
		}
		return nil
	}
	waitSent := func(i int) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for c := conn(i); c == nil || c.count() == 0; c = conn(i) {
			if time.Now().After(deadline) {
				t.Fatalf("socket %d: nothing sent", i)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	putFile(t, h.root, "usr/bin/smartipd", []byte("ELF"))
	putFile(t, h.root, "proc/812/cmdline", []byte("udhcpc\x00-p\x00/var/run/udhcpc-br-lan.pid\x00-s\x00/lib/netifd/dhcp.script\x00-f\x00-t\x000\x00-i\x00br-lan\x00"))
	ctx, cancel := context.WithCancel(context.Background())
	h.a.startDHCP(ctx)
	time.Sleep(100 * time.Millisecond)
	if conn(0) != nil {
		t.Fatal("the agent's DHCP client ran beside netifd's udhcpc")
	}
	if a, ok := h.a.dhcpAddr(); ok {
		t.Errorf("decosys's DHCPAddr %q with no client run", a)
	}
	os.RemoveAll(filepath.Join(h.root, "proc/812")) // smartipd stays in the image: no matter
	waitSent(0)
	if a, ok := h.a.dhcpAddr(); !ok || a != "" {
		t.Errorf("decosys's DHCPAddr %q %v, want the client's: no address", a, ok)
	}
	m, err := dhcpc.Parse(conn(0).sent[0])
	if err != nil || m.Type() != dhcpc.MsgDiscover || string(m.Options[60]) != dhcpc.VendorClassUniFi {
		t.Errorf("first message: %v %v", m, err)
	}

	// the socket goes: the run ends and a new one starts on a new socket
	conn(0).goneNow()
	waitSent(1)
	cancel()
	h.a.bg.Wait()
	if slices.ContainsFunc(h.rec.list(), func(s string) bool { return strings.Contains(s, "ip addr") }) {
		t.Errorf("addresses changed with no lease and before the fallback: %v", h.rec.list())
	}
}

// The image's reset handler, when the agent's factory default cannot run,
// erases the same list (factoryErase).
func TestFirmwareResetHandlerErasesTheSameList(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "firmware", "deco-x20", "overlay", "etc", "rc.button", "reset"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range factoryErase {
		if !strings.Contains(string(b), `"$DIR/`+p+`"`) {
			t.Errorf("the reset handler's fallback does not erase %s", p)
		}
	}
}

// A crash-loop back-off waits through crashWait, which serves the rescue
// SSH on the unit (the watchdog starts none while an agent process
// exists): it gets the agent's config and state directory, and the wait.
func TestFirmwareCrashBackoffServesRescue(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "proc"), 0o755)
	os.MkdirAll(filepath.Join(root, "tp_data/udeco"), 0o700)
	type wait struct {
		cfg  *Config
		base string
		d    time.Duration
	}
	var waits []wait
	crashWait = func(cfg *Config, _, base string, d time.Duration, _ func(string, ...any)) {
		waits = append(waits, wait{cfg, base, d})
	}
	saved := crashReboot
	crashReboot = func() error { return nil }
	t.Cleanup(func() { crashWait, crashReboot = crashWaitDefault, saved })
	cfg := &Config{Takeover: true}
	for i := range crashStarts + 1 {
		setUptime(t, root, 2000+2*i)
		startGuard(cfg, root, "/tp_data/udeco", "/tmp/udeco", time.Now(), t.Logf)
	}
	if len(waits) == 0 {
		t.Fatal("a crash loop and no back-off")
	}
	if w := waits[0]; w.cfg != cfg || w.base != "/tp_data/udeco" || w.d != time.Minute {
		t.Errorf("first back-off %+v", w)
	}
}

// The controller the unit informs may SSH-adopt a freshly flashed unit
// (no console_ip) while it is unadopted; no other host, and nobody new
// once adopted.
func TestFirmwareAdoptFrom(t *testing.T) {
	a := &agent{}
	if a.adoptFrom("192.168.0.2") {
		t.Fatal("admitted with no inform host")
	}
	a.ctlHost.Store("192.168.0.2")
	if !a.adoptFrom("192.168.0.2") || a.adoptFrom("192.168.0.9") {
		t.Errorf("unadopted: the inform host %v, another %v", a.adoptFrom("192.168.0.2"), a.adoptFrom("192.168.0.9"))
	}
	a.creds.Store(&sshCreds{adopted: false})
	if !a.adoptFrom("192.168.0.2") {
		t.Error("unadopted (creds known): the inform host refused")
	}
	a.ctlHost.Store("unifi")
	if a.adoptFrom("unifi") {
		t.Error("a name admitted")
	}
	a.ctlHost.Store("192.168.0.2")
	a.creds.Store(&sshCreds{adopted: true})
	if a.adoptFrom("192.168.0.2") {
		t.Error("adopted: the inform host still admitted as the console")
	}
}

// lanIPv4Runner answers `ip -o -4 addr show dev br-lan` with what addrs
// holds and records address changes.
type lanIPv4Runner struct {
	mu    sync.Mutex
	addrs []string
	calls []string
}

func (r *lanIPv4Runner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	line := strings.TrimSpace(name + " " + strings.Join(args, " "))
	switch {
	case line == "ip -o -4 addr show dev br-lan":
		var out strings.Builder
		for _, a := range r.addrs {
			out.WriteString("5: br-lan    inet " + a + " brd 192.168.0.255 scope global br-lan\n")
		}
		return []byte(out.String()), nil
	case strings.HasPrefix(line, "ip addr add "):
		r.calls = append(r.calls, line)
		r.addrs = append(r.addrs, args[2])
	case strings.HasPrefix(line, "ip addr del "):
		r.calls = append(r.calls, line)
		r.addrs = slices.DeleteFunc(r.addrs, func(s string) bool { return s == args[2] })
	}
	return nil, nil
}

func (r *lanIPv4Runner) set(addrs ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.addrs = addrs
}

func (r *lanIPv4Runner) snapshot() ([]string, []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.addrs), slices.Clone(r.calls)
}

// With smartipd (or netifd's udhcpc) holding br-lan's lease, br-lan still
// never stays without IPv4 (I1): the MAC's link-local address goes on after
// dhcpc.DefaultFallbackAfter with none, and off again once a lease is there.
func TestFirmwareLANFallback(t *testing.T) {
	r := &lanIPv4Runner{}
	var mu sync.Mutex
	now := time.Unix(1e9, 0)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		now = now.Add(20 * time.Second)
		return now
	}
	lanFallbackEvery = time.Millisecond
	t.Cleanup(func() { lanFallbackEvery = 15 * time.Second })
	a := &agent{o: options{run: r, now: clock, logf: t.Logf}}
	a.o.logf = t.Logf
	a.events = &eventLog{path: filepath.Join(t.TempDir(), "events.log"), root: "/", clock: time.Now, logf: t.Logf}
	const ll = "169.254.23.1/16"
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.lanFallback(ctx, ll); close(done) }()
	wait := func(what string, ok func(addrs []string) bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for {
			addrs, calls := r.snapshot()
			if ok(addrs) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: addrs %v calls %v", what, addrs, calls)
			}
			time.Sleep(time.Millisecond)
		}
	}
	wait("the fallback on", func(addrs []string) bool { return slices.Equal(addrs, []string{ll}) })
	if a.lanNoRoutable.Load() == nil {
		t.Error("no routable IPv4, but lanNoRoutable is not set (the rescue would not open)")
	}
	r.set(ll, "192.168.0.205/24") // the lease came
	wait("the fallback off", func(addrs []string) bool { return slices.Equal(addrs, []string{"192.168.0.205/24"}) })
	if a.lanNoRoutable.Load() != nil {
		t.Error("a lease, but lanNoRoutable is still set")
	}
	cancel()
	<-done
	if _, calls := r.snapshot(); len(calls) != 2 || calls[0] != "ip addr add "+ll+" brd + dev br-lan" || calls[1] != "ip addr del "+ll+" dev br-lan" {
		t.Errorf("calls %q", calls)
	}
}

// The link-local address already on when the guard starts (an earlier
// agent's, the DHCP client's of an earlier release, the boot watchdog's)
// comes off once a lease is there, whoever put it on; lanNoRoutable is set
// while there is none and cleared with the lease.
func TestFirmwareLANFallbackRemovesInherited(t *testing.T) {
	const ll = "169.254.23.1/16"
	r := &lanIPv4Runner{}
	r.set(ll)
	lanFallbackEvery = time.Millisecond
	t.Cleanup(func() { lanFallbackEvery = 15 * time.Second })
	a := &agent{o: options{run: r, now: time.Now, logf: t.Logf}}
	a.events = &eventLog{path: filepath.Join(t.TempDir(), "events.log"), root: "/", clock: time.Now, logf: t.Logf}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.lanFallback(ctx, ll); close(done) }()
	deadline := time.Now().Add(3 * time.Second)
	for a.lanNoRoutable.Load() == nil {
		if time.Now().After(deadline) {
			t.Fatal("only link-local on br-lan, but lanNoRoutable is not set")
		}
		time.Sleep(time.Millisecond)
	}
	r.set(ll, "192.168.0.232/24") // the lease came
	for {
		addrs, calls := r.snapshot()
		if slices.Equal(addrs, []string{"192.168.0.232/24"}) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the inherited fallback stayed: addrs %v calls %v", addrs, calls)
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	if a.lanNoRoutable.Load() != nil {
		t.Error("a lease, but lanNoRoutable is still set")
	}
	if _, calls := r.snapshot(); !slices.Equal(calls, []string{"ip addr del " + ll + " dev br-lan"}) {
		t.Errorf("calls %q", calls)
	}
}

// br-lan made anew under the DHCP client's socket (netifd: a new ifindex,
// the old socket unhooked and silent) ends the run, also while the client
// waits with nothing to send; dhcpSupervise opens a new socket on it.
func TestFirmwareDHCPReopensOnNewIfindex(t *testing.T) {
	h := newHarness(t, nil)
	var mu sync.Mutex
	index := 7
	var conns []*fakeDHCPConn
	dhcpIface = func(string) (*net.Interface, error) {
		mu.Lock()
		defer mu.Unlock()
		return &net.Interface{Index: index, Name: "br-lan", HardwareAddr: net.HardwareAddr{0xb0, 0xa7, 0xb9, 0x3e, 0x17, 0}}, nil
	}
	dhcpOpen = func(string, net.HardwareAddr) (dhcpc.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		c := &fakeDHCPConn{}
		conns = append(conns, c)
		return c, nil
	}
	dhcpRetry, dhcpIfaceEvery = 20*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() {
		dhcpIface, dhcpOpen, dhcpRetry, dhcpIfaceEvery = net.InterfaceByName, dhcpc.Open, 10*time.Second, 5*time.Second
	})
	opened := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(conns)
	}
	ctx, cancel := context.WithCancel(context.Background())
	sup := make(chan struct{})
	go func() { h.a.dhcpSupervise(ctx); close(sup) }()
	defer func() { cancel(); <-sup }()
	deadline := time.Now().Add(5 * time.Second)
	for opened() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no socket opened")
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if n := opened(); n != 1 {
		t.Fatalf("%d sockets with br-lan unchanged", n)
	}
	mu.Lock()
	index = 12 // netifd made br-lan anew
	mu.Unlock()
	for opened() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("the run went on on the old br-lan's socket")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !strings.Contains(h.logs.all(), "made anew (ifindex 7, now 12)") {
		t.Errorf("no reason logged:\n%s", h.logs.all())
	}
}

// Another host's address (TP-Link's 192.168.0.1 default) is no way to
// reach the unit: the link-local address goes on beside it.
func TestFirmwareLANFallbackForbiddenOnly(t *testing.T) {
	r := &lanIPv4Runner{}
	r.set("192.168.0.1/22")
	var mu sync.Mutex
	now := time.Unix(1e9, 0)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		now = now.Add(20 * time.Second)
		return now
	}
	lanFallbackEvery = time.Millisecond
	t.Cleanup(func() { lanFallbackEvery = 15 * time.Second })
	a := &agent{o: options{run: r, now: clock, logf: t.Logf}}
	a.events = &eventLog{path: filepath.Join(t.TempDir(), "events.log"), root: "/", clock: time.Now, logf: t.Logf}
	const ll = "169.254.23.1/16"
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.lanFallback(ctx, ll); close(done) }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		addrs, _ := r.snapshot()
		if slices.Contains(addrs, ll) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("only 192.168.0.1 on br-lan, no fallback: %v", addrs)
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	if a.lanNoRoutable.Load() == nil {
		t.Error("lanNoRoutable not set")
	}
}

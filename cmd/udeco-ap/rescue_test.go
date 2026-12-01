// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/dtechterminal/udeco/internal/decosys"
	"github.com/dtechterminal/udeco/internal/device"
	"github.com/dtechterminal/udeco/internal/repotest"
	"github.com/dtechterminal/udeco/internal/unit"
)

// rescueSys is fakeSys with decosys's rescue rules (SetRescue).
type rescueSys struct {
	*fakeSys
	port int
	open bool
}

func (s *rescueSys) SetRescue(port int, open bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.port == port && s.open == open {
		return false
	}
	s.port, s.open = port, open
	s.rec.add(fmt.Sprintf("rescue:%d:%v", port, open))
	return true
}

// rescueAgent is a takeover agent at uptime up with decosys's rescue
// rules, no inform answered yet.
func rescueAgent(t *testing.T, up int, mod func(*Config)) (*harness, *rescueSys) {
	h := newHarness(t, func(c *Config, o *options) {
		c.Takeover = true
		if mod != nil {
			mod(c)
		}
	})
	rs := &rescueSys{fakeSys: h.sys}
	h.a.sys = rs
	h.a.takeover.Store(true)
	setUptime(t, h.root, up)
	return h, rs
}

// rescueAt evaluates the rescue at uptime up, with a fresh heartbeat (a
// healthy worker), and applies the fence.
func rescueAt(t *testing.T, h *harness, up int) {
	t.Helper()
	setUptime(t, h.root, up)
	putFile(t, h.root, "tmp/udeco/"+heartbeatFile, []byte(strconv.Itoa(up)+"\n"))
	h.a.rescueEval(float64(up))
	h.a.rescueFence(context.Background(), true)
}

// The silence rule: closed while an inform was answered within
// rescue_after_s (counted from boot when none was), open after it; once
// informs are answered again it closes rescueLinger later, not before.
// The fence follows each change at once (in takeover), and nothing is
// ever handed back.
func TestRescueOpenCloseTiming(t *testing.T) {
	h, rs := rescueAgent(t, 100, nil)
	a := h.a
	rescueAt(t, h, 100)
	if a.rescue.open.Load() || rs.open {
		t.Fatal("open at 100 s of uptime")
	}
	if h.rec.count("rescue:2022:false") != 1 || h.rec.count("ingress:true") != 1 {
		t.Errorf("the closed rules did not go in: %v", h.rec.list())
	}
	rescueAt(t, h, 599)
	if a.rescue.open.Load() {
		t.Fatal("open at 599 s")
	}
	rescueAt(t, h, 600) // a boot stuck before the gate: no inform at all
	if !a.rescue.open.Load() || !rs.open || h.rec.count("ingress:true") != 2 {
		t.Fatalf("not open at 600 s: open %v, fence %v, %v", a.rescue.open.Load(), rs.open, h.rec.list())
	}
	if n := countRingEvents(t, h.root, "rescue SSH open on port 2022"); n != 1 {
		t.Errorf("%d open events", n)
	}
	// informs answered again at 700: open until 700+linger
	a.reach.up, a.reach.known = 700, true
	for _, up := range []int{700, 800, 700 + int(rescueLinger.Seconds()) - 1} {
		rescueAt(t, h, up)
		if !a.rescue.open.Load() {
			t.Fatalf("closed at %d s, %s after informs resumed", up, time.Duration(up-700)*time.Second)
		}
		a.reach.up = float64(up)
	}
	rescueAt(t, h, 700+int(rescueLinger.Seconds()))
	if a.rescue.open.Load() || rs.open {
		t.Fatal("still open rescueLinger after informs resumed")
	}
	if n := countRingEvents(t, h.root, "rescue SSH closed"); n != 1 {
		t.Errorf("%d close events", n)
	}
	// silence again: open again
	rescueAt(t, h, 700+int(rescueLinger.Seconds())+600)
	if !a.rescue.open.Load() {
		t.Error("not open after rescue_after_s of new silence")
	}
	for _, never := range []string{"restore", "handback", "restore-loopguard"} {
		if n := h.rec.count(never); n != 0 {
			t.Errorf("%s ran %d times", never, n)
		}
	}
}

// A reason that comes back inside the linger keeps it open, and the
// linger starts again from when the last reason went.
func TestRescueLingerRestarts(t *testing.T) {
	h, _ := rescueAgent(t, 1000, func(c *Config) { c.RescueAfterS = 300 })
	a := h.a
	rescueAt(t, h, 1000)
	if !a.rescue.open.Load() {
		t.Fatal("not open")
	}
	a.reach.up, a.reach.known = 1000, true
	rescueAt(t, h, 1000) // quiet from 1000
	rescueAt(t, h, 1300) // silent for rescue_after_s again
	a.reach.up = 1310
	rescueAt(t, h, 1310) // quiet from 1310
	a.reach.up = 1600
	rescueAt(t, h, 1000+int(rescueLinger.Seconds())+10)
	if !a.rescue.open.Load() {
		t.Error("closed counting from the first quiet, not the last")
	}
	a.reach.up = 1900
	rescueAt(t, h, 1310+int(rescueLinger.Seconds()))
	if a.rescue.open.Load() {
		t.Error("still open")
	}
}

// deploy/rescue.sh's own reasons open the agent's rescue too, from
// rescueStall of uptime: a boot stuck before /tmp/done_boot, and a stale
// heartbeat (a stuck worker), with informs answered all along.
func TestRescueWatchdogReasons(t *testing.T) {
	h, _ := rescueAgent(t, 100, nil)
	a := h.a
	a.reach.up, a.reach.known = 100, true
	os.Remove(filepath.Join(h.root, rescueDoneBoot))
	rescueAt(t, h, 299)
	if a.rescue.open.Load() {
		t.Fatal("open before rescueStall")
	}
	a.reach.up = 300
	rescueAt(t, h, 300)
	if !a.rescue.open.Load() || countRingEvents(t, h.root, "boot stalled: no /tmp/done_boot at 300 s") != 1 {
		t.Fatal("a stalled boot did not open it")
	}
	// the boot finishes; the heartbeat then goes stale
	putFile(t, h.root, rescueDoneBoot, nil)
	h2, _ := rescueAgent(t, 1000, nil)
	b := h2.a
	b.reach.up, b.reach.known = 1000, true
	setUptime(t, h2.root, 1000)
	putFile(t, h2.root, "tmp/udeco/"+heartbeatFile, []byte("821\n"))
	b.rescueEval(1000)
	if b.rescue.open.Load() {
		t.Fatal("open with a 179 s old heartbeat")
	}
	putFile(t, h2.root, "tmp/udeco/"+heartbeatFile, []byte("820\n"))
	b.rescueEval(1000)
	if !b.rescue.open.Load() || countRingEvents(t, h2.root, "heartbeat is 180 s old") != 1 {
		t.Fatal("a stale heartbeat did not open it")
	}
}

// br-lan without a routable IPv4 for rescueNoAddr (udeco firmware's
// link-local guard: lanNoRoutable) opens the rescue well before the
// silence rule would, so the owner gets in over link-local.
func TestRescueOpenNoRoutable(t *testing.T) {
	h, rs := rescueAgent(t, 100, nil)
	a := h.a
	since := a.o.now().Add(-rescueNoAddr + 5*time.Second)
	a.lanNoRoutable.Store(&since)
	rescueAt(t, h, 100)
	if a.rescue.open.Load() {
		t.Fatalf("open before rescueNoAddr: %v", a.rescueReasons(100))
	}
	since = a.o.now().Add(-rescueNoAddr - 5*time.Second)
	a.lanNoRoutable.Store(&since)
	rescueAt(t, h, 100)
	if !a.rescue.open.Load() || !rs.open {
		t.Fatalf("no routable IPv4 for %s: not open", rescueNoAddr)
	}
	if why := strings.Join(a.rescueReasons(100), "; "); !strings.Contains(why, "br-lan has had no routable IPv4") {
		t.Errorf("reasons: %s", why)
	}
}

// rescue_open always: open from the start and never closed.
func TestRescueOpenAlways(t *testing.T) {
	h, rs := rescueAgent(t, 10, func(c *Config) { c.RescueOpen = rescueOpenAlways })
	a := h.a
	a.reach.up, a.reach.known = 10, true
	for up := 10; up < 10+3*int(rescueLinger.Seconds()); up += 60 {
		a.reach.up = float64(up)
		rescueAt(t, h, up)
		if !a.rescue.open.Load() || !rs.open {
			t.Fatalf("closed at %d s", up)
		}
	}
}

// /tmp/udeco/rescue-open opens the rescue, for rescueFlagTTL from when the
// agent first saw it (uptime, not the file's clock); then the request is
// removed and the rescue closes rescueLinger later. A new request (a new
// mtime) starts the TTL again.
func TestRescueRequestFlag(t *testing.T) {
	h, _ := rescueAgent(t, 1000, nil)
	a := h.a
	a.reach.up, a.reach.known = 1000, true
	flag := filepath.Join(h.root, "tmp/udeco", rescueOpenFile)
	// a request whose mtime is far in the past (the unit's 2025 boot clock)
	putFile(t, h.root, "tmp/udeco/"+rescueOpenFile, nil)
	old := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	os.Chtimes(flag, old, old)
	answered := func(up int) { a.reach.up = float64(up); rescueAt(t, h, up) }
	answered(1000)
	if !a.rescue.open.Load() {
		t.Fatal("a request did not open it")
	}
	ttl := int(rescueFlagTTL.Seconds())
	answered(1000 + ttl - 1)
	if _, err := os.Stat(flag); err != nil || !a.rescue.open.Load() {
		t.Fatalf("request gone before its TTL: %v", err)
	}
	answered(1000 + ttl)
	if _, err := os.Stat(flag); err == nil {
		t.Fatal("request outlived its TTL")
	}
	if n := countRingEvents(t, h.root, "expired after 30m0s"); n != 1 {
		t.Errorf("%d expiry events", n)
	}
	if !a.rescue.open.Load() {
		t.Fatal("closed at once: no linger")
	}
	answered(1000 + ttl + int(rescueLinger.Seconds()))
	if a.rescue.open.Load() {
		t.Fatal("open after the linger")
	}
	// a new request; re-touched (new mtime) inside its TTL: the TTL restarts
	putFile(t, h.root, "tmp/udeco/"+rescueOpenFile, nil)
	start := 1000 + ttl + int(rescueLinger.Seconds()) + 10
	answered(start)
	later := time.Now().Add(time.Minute)
	os.Chtimes(flag, later, later)
	answered(start + ttl - 60)
	answered(start + ttl + 1)
	if _, err := os.Stat(flag); err != nil {
		t.Errorf("a re-touched request expired on the first one's TTL: %v", err)
	}
}

// In observe mode the fence is TP-Link's: the rules are not re-asserted
// (the server's own admission still follows the state).
func TestRescueObserveNoFence(t *testing.T) {
	h, rs := rescueAgent(t, 5000, nil)
	h.a.takeover.Store(false)
	rescueAt(t, h, 5000)
	if !h.a.rescue.open.Load() || !rs.open {
		t.Fatal("not open")
	}
	if n := h.rec.count("ingress:true"); n != 0 {
		t.Errorf("observe mode: the fence was installed %d times", n)
	}
}

func ownerKey(t *testing.T) (ssh.Signer, []byte) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s, ssh.MarshalAuthorizedKey(s.PublicKey())
}

func dialRescue(port int, user string, auth ...ssh.AuthMethod) (*ssh.Client, error) {
	return ssh.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), &ssh.ClientConfig{User: user, Auth: auth,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 3 * time.Second})
}

// The running agent serves the rescue: the owner's key gets a shell while
// the rescue is open, a password never does; and with no keys file there
// is no listener, but one starts once a key is shipped.
func TestRescueAgentServes(t *testing.T) {
	owner, line := ownerKey(t)
	port := 0
	h := newHarness(t, func(c *Config, o *options) {
		port = freePort(t)
		c.RescuePort = port
		o.siteShell = "/bin/sh"
	})
	old := rescueEvery
	rescueEvery = 20 * time.Millisecond
	defer func() { rescueEvery = old }()
	h.start()
	// no keys file: nothing listens
	eventually(t, "no-key event", func() bool { return countRingEvents(t, h.root, "rescue SSH: no key in") == 1 })
	if c, err := dialRescue(port, "root", ssh.PublicKeys(owner)); err == nil {
		c.Close()
		t.Fatal("listening with no keys")
	}
	putFile(t, h.root, "tp_data/udeco/"+rescueKeysFile, line)
	eventually(t, "listener", func() bool { return countRingEvents(t, h.root, "rescue SSH: listening on") == 1 })
	// uptime 5000 s and nothing answered before this run: open
	eventually(t, "open", h.a.rescue.open.Load)
	c, err := dialRescue(port, "anyone", ssh.PublicKeys(owner))
	if err != nil {
		t.Fatalf("owner's key: %v", err)
	}
	s, _ := c.NewSession()
	out, err := s.CombinedOutput("echo ok")
	c.Close()
	if err != nil || strings.TrimSpace(string(out)) != "ok" {
		t.Errorf("shell: %q %v", out, err)
	}
	if c, err := dialRescue(port, "root", ssh.Password("ubnt")); err == nil {
		c.Close()
		t.Error("a password logged in")
	}
	// closed: refused before the handshake. The rescue goroutine, which
	// would open it again at its next pass (its reasons still hold),
	// decides nothing without an uptime: taken away for this, and a few
	// passes waited out so none that read it is still deciding
	up := filepath.Join(h.root, "proc/uptime")
	upText := readFile(t, up)
	os.Remove(up)
	time.Sleep(5 * rescueEvery)
	h.a.rescue.open.Store(false)
	if c, err := dialRescue(port, "root", ssh.PublicKeys(owner)); err == nil {
		c.Close()
		t.Error("logged in while closed")
	}
	h.a.rescue.open.Store(true)
	os.WriteFile(up, []byte(upText), 0o644)
	// the keys file emptied: the listener goes
	putFile(t, h.root, "tp_data/udeco/"+rescueKeysFile, []byte("# no keys\n"))
	eventually(t, "listener gone", func() bool {
		c, err := dialRescue(port, "root", ssh.PublicKeys(owner))
		if err == nil {
			c.Close()
		}
		return err != nil
	})
}

// rescueFirstRec records -rescue-sshd's RescueFirst calls.
type rescueFirstRec struct {
	mu    sync.Mutex
	calls []string
}

func (r *rescueFirstRec) RescueFirst(ctx context.Context, port int, onlyMissing bool) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, fmt.Sprintf("%d:%v", port, onlyMissing))
	return len(r.calls) == 1, nil
}

func (r *rescueFirstRec) get() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...)
}

// udeco-ap -rescue-sshd: the accept first in INPUT (then only put back
// when gone), key-only logins, no listener until a key is there; nothing
// of the agent (no lock, no takeover).
func TestRescueSSHDMode(t *testing.T) {
	owner, line := ownerKey(t)
	root := t.TempDir()
	port := freePort(t)
	old := rescueSSHDEvery
	rescueSSHDEvery = 20 * time.Millisecond
	defer func() { rescueSSHDEvery = old }()
	cfg := defaultConfig()
	cfg.RescuePort = port
	sys := &rescueFirstRec{}
	passes := make(chan *device.RescueSSH, 100)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveRescueSSHD(ctx, rescueSSHDOptions{cfg: cfg, root: root, base: unit.DecoDir, listen: "127.0.0.1", sys: sys,
			logf: t.Logf, ready: func(s *device.RescueSSH) {
				select {
				case passes <- s:
				default:
				}
			}})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	srv := <-passes
	if srv.Addr() != nil {
		t.Fatal("listening with no keys")
	}
	putFile(t, root, "tp_data/udeco/"+rescueKeysFile, line)
	eventually(t, "listener", func() bool { return srv.Addr() != nil })
	c, err := dialRescue(port, "root", ssh.PublicKeys(owner))
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if c, err := dialRescue(port, "root", ssh.Password("root")); err == nil {
		c.Close()
		t.Error("a password logged in")
	}
	calls := sys.get()
	if len(calls) < 2 || calls[0] != fmt.Sprintf("%d:false", port) || calls[1] != fmt.Sprintf("%d:true", port) {
		t.Errorf("RescueFirst calls %v", calls)
	}
	if _, err := os.Stat(filepath.Join(root, unit.RunDir, lockName)); err == nil {
		t.Error("-rescue-sshd took the agent's lock")
	}
	// the event is written once Start has returned, after Addr is set
	eventually(t, "the listening event", func() bool {
		return countRingEvents(t, root, "udeco-ap -rescue-sshd: rescue SSH: listening on") >= 1
	})
	if n := countRingEvents(t, root, "udeco-ap -rescue-sshd: rescue SSH: listening on"); n != 1 {
		t.Errorf("%d listening events", n)
	}
}

// -rescue-sshd's stop (deploy/rescue.sh's close, or its port change): the
// port is free at once, an open session goes on, and serveRescueSSHD
// returns once the last one ended; a second signal (force) or
// rescueSSHDDrainMax ends the wait with a session still open.
func TestRescueSSHDDrain(t *testing.T) {
	owner, line := ownerKey(t)
	old := rescueSSHDEvery
	rescueSSHDEvery = 20 * time.Millisecond
	defer func() { rescueSSHDEvery = old }()
	type run struct {
		port   int
		root   string
		sys    *rescueFirstRec
		cancel context.CancelFunc
		done   chan error
	}
	start := func(t *testing.T, force chan struct{}) *run {
		r := &run{port: freePort(t), root: t.TempDir(), sys: &rescueFirstRec{}, done: make(chan error, 1)}
		putFile(t, r.root, "tp_data/udeco/"+rescueKeysFile, line)
		cfg := defaultConfig()
		cfg.RescuePort = r.port
		var ctx context.Context
		ctx, r.cancel = context.WithCancel(context.Background())
		t.Cleanup(r.cancel)
		var srv atomic.Pointer[device.RescueSSH]
		go func() {
			r.done <- serveRescueSSHD(ctx, rescueSSHDOptions{cfg: cfg, root: r.root, base: unit.DecoDir, listen: "127.0.0.1", sys: r.sys,
				logf: t.Logf, ready: func(s *device.RescueSSH) { srv.Store(s) }, drain: true, force: force})
		}()
		eventually(t, "listener", func() bool { s := srv.Load(); return s != nil && s.Addr() != nil })
		return r
	}
	// alive: the session still answers a request
	alive := func(c *ssh.Client) bool {
		_, _, err := c.SendRequest("keepalive@openssh.com", true, nil)
		return err == nil
	}
	returned := func(t *testing.T, r *run, d time.Duration) bool {
		select {
		case err := <-r.done:
			if err != nil {
				t.Error(err)
			}
			return true
		case <-time.After(d):
			return false
		}
	}

	t.Run("last session ends", func(t *testing.T) {
		r := start(t, nil)
		if c, err := dialRescue(r.port, "root", ssh.PublicKeys(owner)); err != nil {
			t.Fatal(err)
		} else {
			c.Close()
		}
		// a session that ended before the stop keeps nothing up
		c, err := dialRescue(r.port, "root", ssh.PublicKeys(owner))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		r.cancel()
		// the port is free at once: a new server binds it
		eventually(t, "port free", func() bool {
			ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(r.port)))
			if err == nil {
				ln.Close()
			}
			return err == nil
		})
		calls := len(r.sys.get())
		if returned(t, r, 200*time.Millisecond) {
			t.Fatal("returned with a session open")
		}
		if !alive(c) {
			t.Fatal("the open session was cut by the stop")
		}
		if got := len(r.sys.get()); got != calls {
			t.Errorf("the accept put back %d time(s) while draining", got-calls)
		}
		if n := countRingEvents(t, r.root, "udeco-ap -rescue-sshd: stopped: not listening on 127.0.0.1:"+strconv.Itoa(r.port)+" any more; 1 open connection(s) go on"); n != 1 {
			t.Errorf("%d drain events", n)
		}
		c.Close()
		if !returned(t, r, 5*time.Second) {
			t.Fatal("still running after the last session ended")
		}
	})

	t.Run("no session", func(t *testing.T) {
		r := start(t, nil)
		r.cancel()
		if !returned(t, r, 5*time.Second) {
			t.Fatal("did not return")
		}
		if n := countRingEvents(t, r.root, "udeco-ap -rescue-sshd: stopped"); n != 0 {
			t.Errorf("%d stop events with no session", n)
		}
	})

	t.Run("second signal", func(t *testing.T) {
		force := make(chan struct{})
		r := start(t, force)
		c, err := dialRescue(r.port, "root", ssh.PublicKeys(owner))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		r.cancel()
		if returned(t, r, 200*time.Millisecond) {
			t.Fatal("returned with a session open")
		}
		close(force)
		if !returned(t, r, 5*time.Second) {
			t.Fatal("a second signal did not end the wait")
		}
	})

	// a key taken out of the file while the server drains still ends that
	// key's session at once, as it does while it listens
	t.Run("key removed", func(t *testing.T) {
		r := start(t, nil)
		c, err := dialRescue(r.port, "root", ssh.PublicKeys(owner))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		r.cancel()
		if returned(t, r, 200*time.Millisecond) {
			t.Fatal("returned with a session open")
		}
		putFile(t, r.root, "tp_data/udeco/"+rescueKeysFile, nil)
		eventually(t, "the removed key's session ended", func() bool { return !alive(c) })
		if !returned(t, r, 5*time.Second) {
			t.Fatal("still draining after its last session was ended")
		}
		eventually(t, "the listener stays closed", func() bool {
			ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(r.port)))
			if err == nil {
				ln.Close()
			}
			return err == nil
		})
	})

	t.Run("cap", func(t *testing.T) {
		oldMax := rescueSSHDDrainMax
		rescueSSHDDrainMax = 300 * time.Millisecond
		defer func() { rescueSSHDDrainMax = oldMax }()
		r := start(t, nil)
		c, err := dialRescue(r.port, "root", ssh.PublicKeys(owner))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		r.cancel()
		if !returned(t, r, 5*time.Second) {
			t.Fatal("still waiting past rescueSSHDDrainMax")
		}
		eventually(t, "the cap's event", func() bool {
			return countRingEvents(t, r.root, "udeco-ap -rescue-sshd: 1 connection(s) still open after") == 1
		})
	})
}

// A SIGTERM the watch did not send (the owner's kill): the server, still
// in deploy/rescue.sh's pid file, takes itself out as the watch's drain
// would, or the watch would keep it as its live server and start none
// that listens. One the watch stopped (the pid file names another server
// or none) changes nothing.
func TestRescueSSHDUntrack(t *testing.T) {
	run := func(t *testing.T, root string, pid int) {
		t.Helper()
		cfg := defaultConfig()
		cfg.RescuePort = freePort(t)
		ctx, cancel := context.WithCancel(context.Background())
		first := make(chan struct{}, 1)
		done := make(chan error, 1)
		go func() {
			done <- serveRescueSSHD(ctx, rescueSSHDOptions{cfg: cfg, root: root, base: unit.DecoDir, listen: "127.0.0.1",
				sys: &rescueFirstRec{}, logf: t.Logf, drain: true, pid: pid,
				ready: func(*device.RescueSSH) {
					select {
					case first <- struct{}{}:
					default:
					}
				}})
		}()
		<-first
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("did not return")
		}
	}
	files := func(root string) map[string]string {
		m := map[string]string{}
		for _, n := range []string{rescueSSHDPidFile, rescueSSHDPortFile, rescueSSHDDrainingFile, rescueSSHDLogFile, rescueSSHDDrainedLog} {
			if b, err := os.ReadFile(filepath.Join(root, unit.RunDir, n)); err == nil {
				m[n] = string(b)
			}
		}
		return m
	}
	tracked := func(t *testing.T, pid string) string {
		root := t.TempDir()
		putFile(t, root, "proc/uptime", []byte("1500.42 900.00\n"))
		putFile(t, root, "tmp/udeco/"+rescueSSHDPidFile, []byte(pid+"\n"))
		putFile(t, root, "tmp/udeco/"+rescueSSHDPortFile, []byte("2023\n"))
		putFile(t, root, "tmp/udeco/"+rescueSSHDDrainingFile, []byte("77 1000\n"))
		putFile(t, root, "tmp/udeco/"+rescueSSHDLogFile, []byte("server 4242 log\n"))
		return root
	}

	t.Run("stopped from outside", func(t *testing.T) {
		root := tracked(t, "4242")
		run(t, root, 4242)
		want := map[string]string{rescueSSHDDrainingFile: "77 1000\n4242 1500\n", rescueSSHDDrainedLog: "server 4242 log\n"}
		if got := files(root); !maps.Equal(got, want) {
			t.Errorf("run directory %q, want %q", got, want)
		}
	})
	t.Run("stopped by the watch", func(t *testing.T) {
		root := tracked(t, "5151")
		before := files(root)
		run(t, root, 4242)
		if got := files(root); !maps.Equal(got, before) {
			t.Errorf("run directory %q, want it as it was: %q", got, before)
		}
	})
}

// A config the agent refuses still gives -rescue-sshd its rescue_port.
func TestRescueSSHDConfig(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.json")
	os.WriteFile(p, []byte(`{"rescue_port": 2200, "no_such_key": 1}`), 0o600)
	if c := rescueSSHDConfig(p, t.Logf); c.rescuePort() != 2200 {
		t.Errorf("port %d", c.rescuePort())
	}
	// another key of the wrong type, sshd_port quoted: rescue_port stays
	os.WriteFile(p, []byte(`{"platform": 1, "rescue_port": 2200, "sshd_port": "2200"}`), 0o600)
	if c := rescueSSHDConfig(p, t.Logf); c.rescuePort() != 2200 {
		t.Errorf("mistyped keys beside it: port %d", c.rescuePort())
	}
	// a quoted rescue_port is absent, as the agent refuses it
	os.WriteFile(p, []byte(`{"rescue_port": "2200"}`), 0o600)
	if c := rescueSSHDConfig(p, t.Logf); c.rescuePort() != defaultRescuePort {
		t.Errorf("quoted: port %d", c.rescuePort())
	}
	os.WriteFile(p, []byte(`{"rescue_port": 22, "x": 1}`), 0o600)
	if c := rescueSSHDConfig(p, t.Logf); c.rescuePort() != defaultRescuePort {
		t.Errorf("port 22 taken: %d", c.rescuePort())
	}
	if c := rescueSSHDConfig(filepath.Join(dir, "none"), t.Logf); c.rescuePort() != defaultRescuePort {
		t.Errorf("no config: port %d", c.rescuePort())
	}
}

// deploy/rescue.sh and the agent agree: the default port, the keys file,
// the accept rules (decosys.RescueAccept), the request flag, and how it
// starts the agent's rescue server.
func TestRescueShAgreesWithAgent(t *testing.T) {
	text := repotest.Read(t, rescueSh)
	for _, c := range []struct{ name, want string }{
		{"PORT", strconv.Itoa(defaultRescuePort)},
		{"STALL", strconv.Itoa(int(rescueStall.Seconds()))},
		{"SILENT", strconv.Itoa(int(rescueHBSilent.Seconds()))},
		{"DONE", rescueDoneBoot},
		{"NOADDR", strconv.Itoa(int(rescueNoAddr.Seconds()))},
		// a draining server's own cap ends it first
		{"DRAIN", strconv.Itoa(int((rescueSSHDDrainMax + time.Minute).Seconds()))},
	} {
		if got := repotest.ShellVar(t, text, c.name); got != c.want {
			t.Errorf("%s %s=%s, the agent's is %s", rescueSh, c.name, got, c.want)
		}
	}
	// the files rescueSSHDUntrack writes as the watch's drain does
	for _, w := range []string{"$b -rescue-sshd $arg -config $C </dev/null >$A/" + rescueSSHDLogFile + " 2>&1",
		"echo $! >$A/" + rescueSSHDPidFile, "echo $want >$A/" + rescueSSHDPortFile,
		`echo "$1 ${now:-0}" >>$A/` + rescueSSHDDrainingFile, "mv -f $A/" + rescueSSHDLogFile + " $A/" + rescueSSHDDrainedLog,
		"rm -f $A/" + rescueSSHDPidFile + " $A/" + rescueSSHDPortFile,
		// a close forgets what the servers noted (serveRescueSSHD)
		" $A/" + rescueSSHDNotedFile + ".* ",
		// the agent's heartbeat (ctlid.go), whose absence opens the rescue
		// and removes the login lock
		"h=$(cat $A/" + heartbeatFile + " 2>/dev/null)"} {
		if !strings.Contains(text, w) {
			t.Errorf("%s does not have %q", rescueSh, w)
		}
	}
	if !strings.Contains(text, "\nA=${UDECO_A:-"+unit.RunDir+"} ") {
		t.Errorf("%s's run directory A is not the agent's, %s", rescueSh, unit.RunDir)
	}
	// the config: the agent's default next to its state, else the image's
	// (conf; the firmware's init script picks it the same way:
	// tools/deco-fw/test_overlay.py)
	if c := repotest.ShellFunc(t, text, "conf"); !strings.Contains(c, "\tC=$D/"+unit.ConfigFile+"\n") ||
		!strings.Contains(c, "[ -f $C ] || [ ! -f $IMAGE_CONF ] || C=$IMAGE_CONF") {
		t.Errorf("%s conf() does not pick $D/%s, else the image's:\n%s", rescueSh, unit.ConfigFile, c)
	}
	for _, w := range []string{"$D/" + rescueKeysFile, "$A/" + rescueOpenFile, "conf\n\t$b -rescue-sshd $arg -config $C", `arg="-rescue-port $want"`} {
		if !strings.Contains(text, w) {
			t.Errorf("%s does not have %q", rescueSh, w)
		}
	}
	acc := repotest.ShellFunc(t, text, "accept")
	for _, v6 := range []bool{false, true} {
		r := decosys.RescueAccept(v6, "$BR", 0)
		spec := strings.Join(r, " ")
		spec = strings.Replace(spec, "-m tcp ", "", 1)
		spec = strings.Replace(spec, "--dport 0", "--dport $1", 1)
		// rescue.sh writes -i before -s
		if v6 {
			spec = strings.Replace(spec, "-s fe80::/10 -i $BR", "-i $BR -s fe80::/10", 1)
		}
		if !strings.Contains(acc, "-I INPUT 1 "+spec) {
			t.Errorf("%s accept() does not insert %q:\n%s", rescueSh, spec, acc)
		}
	}
}

// The rescue's keys are every keys file's (rescueKeyFiles): on udeco
// firmware the image's baked file first, which a factory default cannot
// remove, then the config directory's; a key in both counts once, and a
// change to either is read again.
func TestRescueKeysFromEveryFile(t *testing.T) {
	files := rescueKeyFiles("/r", "/tp_data/udeco")
	if files[len(files)-1] != "/r/tp_data/udeco/"+rescueKeysFile || (len(files) == 2) != (imageRescueKeysFile != "") ||
		(len(files) == 2 && files[0] != filepath.Join("/r", imageRescueKeysFile)) {
		t.Fatalf("rescueKeyFiles = %q (image file %q)", files, imageRescueKeysFile)
	}
	d := t.TempDir()
	image, conf := filepath.Join(d, "image_keys"), filepath.Join(d, "conf_keys")
	_, a := ownerKey(t)
	_, b := ownerKey(t)
	os.WriteFile(image, a, 0o644)
	os.WriteFile(conf, append(append([]byte{}, a...), b...), 0o600)
	srv := &device.RescueSSH{Listen: "127.0.0.1:0", HostKey: filepath.Join(d, device.SSHHostKeyFile), Logf: t.Logf}
	defer srv.Close()
	var rk rescueKeysRead
	var noted string
	var events []string
	event := func(m string) { events = append(events, m) }
	serveRescueKeys(srv, []string{image, conf}, &rk, &noted, event, t.Logf)
	if n := srv.Keys(); n != 2 || srv.Addr() == nil {
		t.Fatalf("%d keys, listening %v; want 2 and a listener (events %q)", n, srv.Addr(), events)
	}
	os.Remove(conf) // a factory default: the image's key stays
	serveRescueKeys(srv, []string{image, conf}, &rk, &noted, event, t.Logf)
	if n := srv.Keys(); n != 1 || srv.Addr() == nil {
		t.Errorf("after the config's keys went: %d keys, listening %v; want the image's 1", n, srv.Addr())
	}
}

// The rescue event's listener state: keys loaded while the port is still
// held (by the boot watchdog's own rescue server) is not "no key".
func TestRescueListeningWhilePortBusy(t *testing.T) {
	d := t.TempDir()
	keys := filepath.Join(d, "keys")
	_, k := ownerKey(t)
	os.WriteFile(keys, k, 0o600)
	busy, err := net.Listen("tcp", "127.0.0.1:0") // the watchdog's server
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	srv := &device.RescueSSH{Listen: busy.Addr().String(), HostKey: filepath.Join(d, device.SSHHostKeyFile), Logf: t.Logf}
	defer srv.Close()
	var rk rescueKeysRead
	var noted string
	var events []string
	serveRescueKeys(srv, []string{keys}, &rk, &noted, func(m string) { events = append(events, m) }, t.Logf)
	if srv.Addr() != nil {
		t.Fatal("listening on a busy port")
	}
	a := &agent{}
	a.rescue.srv = srv
	if s := a.rescueListening(); !strings.Contains(s, "1 key(s) loaded") || strings.Contains(s, "no key") {
		t.Errorf("rescueListening = %q, want keys loaded, not 'no key'", s)
	}
	a.rescue.srv = nil
	if s := a.rescueListening(); !strings.HasPrefix(s, "not listening: no key in") {
		t.Errorf("without a server: %q", s)
	}
}

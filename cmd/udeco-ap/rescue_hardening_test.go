// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dtechterminal/udeco/internal/device"
	"github.com/dtechterminal/udeco/internal/unit"
	"golang.org/x/crypto/ssh"
)

// runRescueSSHD runs serveRescueSSHD on root until it has listened (or
// noted why not) once, then stops it (no drain) and returns.
func runRescueSSHD(t *testing.T, root string, port int, handOff func(*device.RescueSSH, func(), func(string))) {
	t.Helper()
	cfg := defaultConfig()
	cfg.RescuePort = port
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	passes := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		done <- serveRescueSSHD(ctx, rescueSSHDOptions{cfg: cfg, root: root, base: unit.DecoDir, listen: "127.0.0.1",
			sys: &rescueFirstRec{}, logf: t.Logf, handOff: handOff, ready: func(*device.RescueSSH) {
				select {
				case passes <- struct{}{}:
				default:
				}
			}})
	}()
	select {
	case <-passes:
	case <-time.After(5 * time.Second):
		t.Fatal("no pass")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A -rescue-sshd that deploy/rescue.sh starts again on every pass (one
// that keeps ending) writes its listener's state to the ring on flash
// once, not once per start: the state noted is kept in the run directory
// (RAM) per port. A change of state is still written, and once the watch
// forgets the notes (its close), the next server writes again.
func TestRescueSSHDRestartIsQuiet(t *testing.T) {
	_, line := ownerKey(t)
	root := t.TempDir()
	putFile(t, root, "tp_data/udeco/"+rescueKeysFile, line)
	port := freePort(t)
	listening := "udeco-ap -rescue-sshd: rescue SSH: listening on"
	for range 3 {
		runRescueSSHD(t, root, port, nil)
	}
	if n := countRingEvents(t, root, listening); n != 1 {
		t.Errorf("%d listening events for 3 starts on one port, want 1", n)
	}
	noted := filepath.Join(root, unit.RunDir, rescueSSHDNotedFile+"."+strconv.Itoa(port))
	if b, _ := os.ReadFile(noted); strings.TrimSpace(string(b)) != "on" {
		t.Errorf("%s holds %q", noted, b)
	}
	// another state: written
	putFile(t, root, "tp_data/udeco/"+rescueKeysFile, []byte("# none\n"))
	runRescueSSHD(t, root, port, nil)
	runRescueSSHD(t, root, port, nil)
	if n := countRingEvents(t, root, "udeco-ap -rescue-sshd: rescue SSH: no key in"); n != 1 {
		t.Errorf("%d no-key events, want 1", n)
	}
	// the watch's close forgets the notes: the next opening's first
	// server writes its state again
	putFile(t, root, "tp_data/udeco/"+rescueKeysFile, line)
	os.Remove(noted)
	runRescueSSHD(t, root, port, nil)
	if n := countRingEvents(t, root, listening); n != 2 {
		t.Errorf("%d listening events after the notes were removed, want 2", n)
	}
}

// A keys file that cannot be read is not taken for "no key": the keys,
// the listener and the sessions stay, the failure is logged once, and the
// file is read again on every pass, so the keys come back without the
// file's size or mtime changing.
func TestRescueKeysReadFailureKeepsKeys(t *testing.T) {
	_, line := ownerKey(t)
	d := t.TempDir()
	p := filepath.Join(d, rescueKeysFile)
	os.WriteFile(p, line, 0o600)
	srv := &device.RescueSSH{Listen: "127.0.0.1:0", HostKey: filepath.Join(d, device.SSHHostKeyFile), Logf: t.Logf}
	defer srv.Close()
	var rk rescueKeysRead
	var noted string
	var events, logged []string
	event := func(m string) { events = append(events, m) }
	logf := func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }
	serveRescueKeys(srv, []string{p}, &rk, &noted, event, logf)
	if srv.Keys() != 1 || srv.Addr() == nil {
		t.Fatalf("%d keys, listening %v", srv.Keys(), srv.Addr())
	}
	// unreadable: a directory where the file was (read fails: EISDIR)
	os.Remove(p)
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		serveRescueKeys(srv, []string{p}, &rk, &noted, event, logf)
	}
	if srv.Keys() != 1 || srv.Addr() == nil {
		t.Errorf("after a failed read: %d keys, listening %v; want the key kept and the listener up (events %q)", srv.Keys(), srv.Addr(), events)
	}
	if n := countLogged(logged, "keys stay as they were"); n != 1 {
		t.Errorf("the failure logged %d times, want once: %q", n, logged)
	}
	// readable again, with no key: read at the next pass
	os.Remove(p)
	os.WriteFile(p, []byte("# none\n"), 0o600)
	serveRescueKeys(srv, []string{p}, &rk, &noted, event, logf)
	if srv.Keys() != 0 || srv.Addr() != nil {
		t.Errorf("the readable file again: %d keys, listening %v", srv.Keys(), srv.Addr())
	}
}

func countLogged(logged []string, s string) int {
	n := 0
	for _, l := range logged {
		if strings.Contains(l, s) {
			n++
		}
	}
	return n
}

// The image's key logs in whatever /tp_data's file does: a fresh server
// (the watchdog's -rescue-sshd, the agent's start) whose second file
// cannot be read still listens with the first file's key, and reads the
// second again every pass, so its keys join once it reads.
func TestRescueKeysUnreadableFileKeepsTheOthers(t *testing.T) {
	_, a := ownerKey(t)
	_, b := ownerKey(t)
	d := t.TempDir()
	image, conf := filepath.Join(d, "image_keys"), filepath.Join(d, "conf_keys")
	os.WriteFile(image, a, 0o644)
	if err := os.Mkdir(conf, 0o700); err != nil { // read fails: EISDIR
		t.Fatal(err)
	}
	paths := []string{image, conf}
	srv := &device.RescueSSH{Listen: "127.0.0.1:0", HostKey: filepath.Join(d, device.SSHHostKeyFile), Logf: t.Logf}
	defer srv.Close()
	var rk rescueKeysRead
	var noted string
	var events, logged []string
	event := func(m string) { events = append(events, m) }
	logf := func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }
	for range 3 {
		serveRescueKeys(srv, paths, &rk, &noted, event, logf)
	}
	if srv.Keys() != 1 || srv.Addr() == nil {
		t.Fatalf("fresh server, %s unreadable: %d keys, listening %v; want the image's 1 key and a listener (events %q)", conf, srv.Keys(), srv.Addr(), events)
	}
	if n := countLogged(logged, "keys stay as they were"); n != 1 {
		t.Errorf("the failure logged %d times, want once: %q", n, logged)
	}
	// the second file reads: its keys join at the next pass
	os.Remove(conf)
	os.WriteFile(conf, append(append([]byte{}, a...), b...), 0o600)
	serveRescueKeys(srv, paths, &rk, &noted, event, logf)
	if srv.Keys() != 2 || srv.Addr() == nil {
		t.Errorf("after %s read: %d keys, listening %v; want 2", conf, srv.Keys(), srv.Addr())
	}
	// unreadable again: the keys of its last good read stay
	os.Remove(conf)
	os.Mkdir(conf, 0o700)
	serveRescueKeys(srv, paths, &rk, &noted, event, logf)
	if srv.Keys() != 2 || srv.Addr() == nil {
		t.Errorf("%s unreadable again: %d keys, listening %v; want its keys kept", conf, srv.Keys(), srv.Addr())
	}
	// the image's file goes: the other's keys stay
	os.Remove(image)
	serveRescueKeys(srv, paths, &rk, &noted, event, logf)
	if srv.Keys() != 2 || srv.Addr() == nil {
		t.Errorf("image file gone, %s unreadable: %d keys, listening %v; want 2", conf, srv.Keys(), srv.Addr())
	}
}

// A session opened during the crash-loop back-off goes on in the process,
// which runs on as the agent: keepBackoffRescue keeps it under the keys
// files (a key taken out ends it), the updater sees it, and it is ended
// rescueSSHDDrainMax after the wait at the latest.
func TestBackoffRescueSessionsStayUnderTheKeys(t *testing.T) {
	owner, line := ownerKey(t)
	old := rescueSSHDEvery
	rescueSSHDEvery = 20 * time.Millisecond
	defer func() { rescueSSHDEvery = old }()
	alive := func(c *ssh.Client) bool {
		_, _, err := c.SendRequest("keepalive@openssh.com", true, nil)
		return err == nil
	}
	// back-off serves on port and a session logs in; then the wait ends
	backoff := func(t *testing.T) (string, *ssh.Client) {
		root := t.TempDir()
		putFile(t, root, "tp_data/udeco/"+rescueKeysFile, line)
		port := freePort(t)
		cfg := defaultConfig()
		cfg.RescuePort = port
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var srv *device.RescueSSH
		var mu sync.Mutex
		done := make(chan error, 1)
		go func() {
			done <- serveRescueSSHD(ctx, rescueSSHDOptions{cfg: cfg, root: root, base: unit.DecoDir, listen: "127.0.0.1",
				sys: &rescueFirstRec{}, logf: t.Logf, ready: func(s *device.RescueSSH) { mu.Lock(); srv = s; mu.Unlock() },
				handOff: func(s *device.RescueSSH, keys func(), event func(string)) { keepBackoffRescue(s, keys, event, t.Logf) }})
		}()
		eventually(t, "listener", func() bool { mu.Lock(); defer mu.Unlock(); return srv != nil && srv.Addr() != nil })
		c, err := dialRescue(port, "root", ssh.PublicKeys(owner))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the back-off's server did not return at the end of the wait")
		}
		if !alive(c) {
			t.Fatal("the back-off's session was cut when the wait ended")
		}
		if s := backoffRescue.Load(); s == nil || s.LoggedIn() != 1 {
			t.Fatal("the back-off's session is not counted for the updater")
		}
		return root, c
	}

	t.Run("key removed", func(t *testing.T) {
		root, c := backoff(t)
		putFile(t, root, "tp_data/udeco/"+rescueKeysFile, []byte("# none\n"))
		eventually(t, "the removed key's session ended", func() bool { return !alive(c) })
		eventually(t, "the server forgotten", func() bool { return backoffRescue.Load() == nil })
	})

	t.Run("cap", func(t *testing.T) {
		oldMax := rescueSSHDDrainMax
		rescueSSHDDrainMax = 300 * time.Millisecond
		defer func() { rescueSSHDDrainMax = oldMax }()
		_, c := backoff(t)
		eventually(t, "the session ended at the cap", func() bool { return !alive(c) })
		eventually(t, "the server forgotten", func() bool { return backoffRescue.Load() == nil })
	})
}

// The agent's updater refuses while a back-off session is logged in.
func TestUpdateReadyWaitsForBackoffSession(t *testing.T) {
	owner, _ := ownerKey(t)
	srv := &device.RescueSSH{Listen: "127.0.0.1:0", HostKey: filepath.Join(t.TempDir(), device.SSHHostKeyFile), Logf: t.Logf,
		Site: device.SiteOptions{Shell: "/bin/sh", Home: t.TempDir()}}
	srv.SetKeys([]ssh.PublicKey{owner.PublicKey()})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	c, err := dialRescue(srv.Addr().(*net.TCPAddr).Port, "root", ssh.PublicKeys(owner))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	backoffRescue.Store(srv)
	defer backoffRescue.Store(nil)
	a := &agent{o: options{root: t.TempDir()}}
	a.upd.adopted.Store(true)
	a.upd.authAt.Store(time.Now().UnixNano())
	if err := a.updateReady(); err == nil || !strings.Contains(err.Error(), "crash-loop back-off") {
		t.Errorf("updateReady with a back-off session: %v", err)
	}
}

// The ring's writers are several processes (the agent, a -rescue-sshd,
// deploy/rescue.sh): each appends its line, so none is lost to another's
// rewrite, and the trim runs under the lock in the run directory. Two
// writers with their own file descriptors (two processes, as far as flock
// goes) past the cap: every line whole, each writer's newest lines all
// there in order, the ring under eventMax, no temporary file left.
func TestEventRingAppendsAndTrimsUnderLock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tp_data/udeco", eventsFile)
	lock := filepath.Join(dir, unit.RunDir, eventsLockFile)
	os.MkdirAll(filepath.Dir(path), 0o700)
	// another writer's line, as deploy/rescue.sh appends it
	os.WriteFile(path, []byte("unsynced up=1 rescue: open: test\n"), 0o600)
	mk := func() *eventLog {
		return &eventLog{path: path, lock: lock, root: dir, clock: time.Now, logf: func(string, ...any) {}}
	}
	w := []*eventLog{mk(), mk()}
	w[0].add("first")
	if b, _ := os.ReadFile(path); !strings.HasPrefix(string(b), "unsynced up=1 rescue: open: test\n") || !strings.HasSuffix(string(b), " first\n") {
		t.Fatalf("the other writer's line went: %q", b)
	}
	// near the cap, so the writers' lines cross it once and all stay
	var fill strings.Builder
	for i := 0; fill.Len() < eventMax-4096; i++ {
		fmt.Fprintf(&fill, "unsynced up=1 rescue: filler %d %s\n", i, strings.Repeat("f", 100))
	}
	f, _ := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	f.WriteString(fill.String())
	f.Close()
	const per = 200
	var wg sync.WaitGroup
	for i, e := range w {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range per {
				e.add(fmt.Sprintf("writer %d event %d %s", i, n, strings.Repeat("x", 120)))
			}
		}()
	}
	wg.Wait()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > eventMax {
		t.Errorf("ring %d bytes, over %d", len(b), eventMax)
	}
	re := regexp.MustCompile(`^\S+ up=\d+ writer ([01]) event (\d+) x{120}$`)
	filler := regexp.MustCompile(`^unsynced up=1 rescue: filler \d+ f{100}$`)
	last := map[string]int{"0": -1, "1": -1}
	for _, l := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		if filler.MatchString(l) {
			continue
		}
		m := re.FindStringSubmatch(l)
		if m == nil {
			t.Fatalf("a broken or foreign line: %q", l)
		}
		n, _ := strconv.Atoi(m[2])
		if last[m[1]] >= 0 && n != last[m[1]]+1 {
			t.Errorf("writer %s: event %d after %d (a line lost)", m[1], n, last[m[1]])
		}
		last[m[1]] = n
	}
	if last["0"] != per-1 || last["1"] != per-1 {
		t.Errorf("newest events %v, want %d each", last, per-1)
	}
	ents, _ := os.ReadDir(filepath.Dir(path))
	if len(ents) != 1 {
		t.Errorf("beside the ring: %d entries", len(ents)-1)
	}
	if _, err := os.Stat(lock); err != nil {
		t.Errorf("no lock file in the run directory: %v", err)
	}
}

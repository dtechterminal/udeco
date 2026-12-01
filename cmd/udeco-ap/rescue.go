// SPDX-License-Identifier: GPL-2.0-or-later

package main

// The rescue SSH (Deco): the owner's key-only way into a remote unit whose
// controller, agent or TP-Link boot is stuck. On site only a power cycle
// and the reset button are available, so this is how a unit gets mended
// without a trip.
//
//   - the server is internal/device's RescueSSH (the site shell of
//     sitessh.go): public-key logins only, with a key from
//     /tp_data/udeco/rescue_authorized_keys (deploy/deco-ap.sh --rescue-keys
//     ships it); passwords and keyboard-interactive are always refused.
//     With the file missing or holding no key it does not listen at all
//     (an event says so), and it starts once a key is there;
//   - it listens on [::]:rescue_port (2022 by default; never 22 nor
//     sshd_port), from the start of the run, before the boot gate, in
//     observe mode too;
//   - open or closed: the agent's state decides each new connection, and
//     in takeover the inbound fence follows it (decosys SetRescue): closed
//     drops new connections to the port; open accepts them from br-lan
//     (IPv6 from fe80::/10 only) ahead of every drop of udeco's. Open
//     while one of these holds:
//   - rescue_open "always";
//   - no inform answered for rescue_after_s (600 s), counted on
//     /proc/uptime from the last answered inform of this boot (reach.go),
//     or from boot when none was (a boot stuck before the gate counts);
//   - /tmp/udeco/rescue-open exists (a short press of the reset button,
//     deploy/rescue.sh, the agent's own request: ctlid.go), for at most
//     rescueFlagTTL from when the agent first saw it (on uptime: a
//     stepped clock cannot shorten or stretch it); then it is removed;
//   - br-lan without a routable IPv4 for rescueNoAddr (udeco firmware's
//     link-local guard, dhcp_udecofw.go: a.lanNoRoutable);
//   - deploy/rescue.sh's own reasons, from 300 s of uptime: no
//     /tmp/done_boot (TP-Link's boot is stuck), or the agent's heartbeat
//     /tmp/udeco/hb 180 s old (its Wi-Fi worker is stuck: the watchdog
//     sees an agent and starts no server, so this one must open).
//   - it closes rescueLinger after the last reason went (informs answered
//     again, the request gone), unless rescue_open is always. An open
//     session is never cut by a close;
//   - it never hands anything back: no HandBack, no Restore, no observe.
//
// `udeco-ap -rescue-sshd` (deploy/rescue.sh starts it while no agent
// runs) serves the same rescue alone: no lock, no takeover, no Enforce; it
// puts the rescue port's accept first in INPUT (ahead of a dead agent's
// fence and login lock) and keeps it there, and serves while it runs.
// SIGTERM stops its listener at once (the port is free for the next
// server) and it exits once its open sessions ended, at most
// rescueSSHDDrainMax later; a second SIGTERM or SIGINT exits at once.
// Meanwhile it still reads the keys: one taken out ends its sessions. A
// SIGTERM the watch did not send also takes it out of the watch's pid
// file (rescueSSHDUntrack), so the watch starts a server that listens.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/dtechterminal/udeco/internal/decosys"
	"github.com/dtechterminal/udeco/internal/device"
	"github.com/dtechterminal/udeco/internal/unit"
	"golang.org/x/crypto/ssh"
)

const (
	// rescueKeysFile, next to the config: the owner's public keys
	// (deploy/deco-ap.sh KEYS, deploy/rescue.sh $D/rescue_authorized_keys).
	rescueKeysFile = "rescue_authorized_keys"
	// rescueFlagTTL: how long a rescue-open request holds the rescue open.
	rescueFlagTTL = 30 * time.Minute
	// rescueLinger: the rescue stays open this long after its last reason
	// went.
	rescueLinger = 10 * time.Minute
	// rescueStall, rescueHBSilent, rescueDoneBoot: deploy/rescue.sh's
	// STALL, SILENT and DONE, its reasons the agent shares: a boot stuck
	// before TP-Link's done_boot, and the agent's own heartbeat gone stale
	// (a stuck Wi-Fi worker: the watchdog sees an agent running and starts
	// no server of its own, so the agent's must open)
	rescueStall    = 300 * time.Second
	rescueHBSilent = 180 * time.Second
	rescueDoneBoot = "/tmp/done_boot"
	// rescueNoAddr: br-lan without a routable IPv4 this long (udeco
	// firmware's link-local guard: agent.lanNoRoutable) opens the rescue,
	// as deploy/rescue.sh's NOADDR does: the owner reaches it over the
	// link-local address (169.254.x.y or fe80::)
	rescueNoAddr = 300 * time.Second
	// rescueAuthTimeout: a rescue connection must log in this soon (a key
	// login takes well under a second); a connection that has not logged
	// in holds a slot until then (device.RescueSSH also gives the oldest
	// such slot to a new connection when all are taken)
	rescueAuthTimeout = 10 * time.Second
)

var (
	// rescueEvery: the rescue's own check (keys, reasons, fence). Its own
	// goroutine: a stuck Wi-Fi worker must not keep the owner out.
	rescueEvery = 15 * time.Second
	// rescueSSHDEvery: -rescue-sshd's check (keys, the INPUT accept).
	rescueSSHDEvery = 30 * time.Second
	// rescueSSHDDrainMax: how long a stopped -rescue-sshd waits at most
	// for its open sessions (drainRescueSSHD; deploy/rescue.sh's DRAIN is
	// this and a minute).
	rescueSSHDDrainMax = time.Hour
)

// rescueSetter is decosys's rescue port rules (ingress.go).
type rescueSetter interface {
	SetRescue(port int, open bool) bool
}

// rescueState is the agent's rescue (rescueStart, then the rescue
// goroutine alone; open is also read by the server's accept goroutine).
type rescueState struct {
	open    atomic.Bool
	why     string    // the reasons last logged
	quiet   bool      // open, and no reason holds since quietAt
	quietAt float64   // uptime
	flagMod time.Time // rescue-open's mtime when first seen
	flagAt  float64   // the uptime it was first seen at
	srv     *device.RescueSSH
	keys    rescueKeysRead
	noted   string // the listener state last put in the event log
}

// rescueKeyFiles are the keys files the rescue server reads, in order:
// on udeco firmware the image's own (imageRescueKeysFile, baked in by
// tools/deco-fw/build.sh --rescue-keys: a factory default cannot remove
// it), then the one next to the config.
func rescueKeyFiles(root, base string) []string {
	var out []string
	if imageRescueKeysFile != "" {
		out = append(out, filepath.Join(root, imageRescueKeysFile))
	}
	return append(out, filepath.Join(root, base, rescueKeysFile))
}

// rescueSilence is how long no inform has been answered this boot (from
// boot when none was): the open rule's silence. Unlike silentFor it counts
// an earlier run's silence and the boot gate's: opening a key-only door
// early costs nothing, a door that stays shut on a stuck boot costs a trip.
func (a *agent) rescueSilence(up float64) time.Duration {
	r := &a.reach
	r.mu.Lock()
	defer r.mu.Unlock()
	from := 0.0
	if r.known && r.up <= up {
		from = r.up
	}
	return time.Duration((up - from) * float64(time.Second))
}

// rescueReasons is why the rescue is open now (none: no reason). A
// request older than rescueFlagTTL is removed here.
func (a *agent) rescueReasons(up float64) []string {
	st := &a.rescue
	var why []string
	if a.cfg.RescueOpen == rescueOpenAlways {
		why = append(why, "rescue_open "+rescueOpenAlways)
	}
	p := a.rescuePath()
	if fi, err := os.Stat(p); err == nil {
		if !fi.ModTime().Equal(st.flagMod) || up < st.flagAt {
			st.flagMod, st.flagAt = fi.ModTime(), up
		}
		if age := time.Duration((up - st.flagAt) * float64(time.Second)); age >= rescueFlagTTL {
			if err := os.Remove(p); err == nil || errors.Is(err, os.ErrNotExist) {
				a.event(fmt.Sprintf("rescue SSH: the request %s expired after %s: removed", filepath.Join(a.o.runDir, rescueOpenFile), rescueFlagTTL))
			}
			st.flagMod = time.Time{}
		} else {
			why = append(why, "requested ("+filepath.Join(a.o.runDir, rescueOpenFile)+")")
		}
	} else {
		st.flagMod = time.Time{}
	}
	if s := a.rescueSilence(up); s >= a.cfg.rescueAfter() {
		why = append(why, fmt.Sprintf("no inform answered for %s (rescue_after_s %d)", s.Round(time.Second), int(a.cfg.rescueAfter().Seconds())))
	}
	if since := a.lanNoRoutable.Load(); since != nil {
		if d := a.o.now().Sub(*since); d >= rescueNoAddr {
			why = append(why, fmt.Sprintf("%s has had no routable IPv4 for %s (reach it over link-local)", ctlDev, d.Round(time.Second)))
		}
	}
	if up >= rescueStall.Seconds() {
		if _, err := os.Stat(a.dev(rescueDoneBoot)); errors.Is(err, os.ErrNotExist) {
			why = append(why, fmt.Sprintf("boot stalled: no %s at %.0f s of uptime", rescueDoneBoot, up))
		}
		hb := "no heartbeat"
		if b, err := os.ReadFile(a.dev(filepath.Join(a.o.runDir, heartbeatFile))); err == nil {
			if v, err := strconv.ParseFloat(strings.TrimSpace(string(b)), 64); err == nil {
				hb = ""
				if up-v >= rescueHBSilent.Seconds() {
					hb = fmt.Sprintf("the agent's heartbeat is %.0f s old", up-v)
				}
			}
		}
		if hb != "" {
			why = append(why, hb+" (a stuck worker)")
		}
	}
	return why
}

// rescueEval decides open or closed at uptime up and reports whether it
// changed.
func (a *agent) rescueEval(up float64) bool {
	st := &a.rescue
	why := strings.Join(a.rescueReasons(up), "; ")
	was := st.open.Load()
	switch {
	case why != "":
		st.quiet = false
		if !was {
			st.open.Store(true)
			st.why = why
			a.event(fmt.Sprintf("rescue SSH open on port %d (%s): %s", a.cfg.rescuePort(), a.rescueListening(), why))
			return true
		}
		if why != st.why {
			st.why = why
			a.logf("rescue SSH: open: %s", why)
		}
	case was && !st.quiet:
		st.quiet, st.quietAt = true, up
		a.logf("rescue SSH: no reason to stay open any more; closing in %s", rescueLinger)
	case was && up-st.quietAt >= rescueLinger.Seconds():
		st.open.Store(false)
		st.quiet, st.why = false, ""
		a.event(fmt.Sprintf("rescue SSH closed on port %d: no reason to be open for %s (open sessions stay)", a.cfg.rescuePort(), rescueLinger))
		return true
	}
	return false
}

// rescueListening describes the listener for an event.
// With keys loaded but no listener, the port could not be bound yet (the
// boot watchdog's own server, udeco-ap -rescue-sshd, may still hold it
// and serve the same keys): that is not "no key".
func (a *agent) rescueListening() string {
	s := a.rescue.srv
	switch {
	case s != nil && s.Addr() != nil:
		return "listening, key-only"
	case s != nil && s.Keys() > 0:
		return fmt.Sprintf("not listening here yet: %d key(s) loaded, the port re-tried every %s (the boot watchdog's rescue server may still hold it)", s.Keys(), rescueEvery)
	}
	return "not listening: no key in " + strings.Join(rescueKeyFiles("/", a.o.base), " and ")
}

// rescueFence tells decosys the port and state; apply re-asserts the fence
// at once (takeover only: in observe mode the fence is TP-Link's).
func (a *agent) rescueFence(ctx context.Context, apply bool) {
	s, ok := a.sys.(rescueSetter)
	if !ok || a.cfg.jio() {
		return
	}
	open := a.rescue.open.Load()
	if !s.SetRescue(a.cfg.rescuePort(), open) || !apply || !a.takeover.Load() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := a.sys.Ingress(ctx, true); err != nil {
		a.logf("rescue SSH: inbound fence: %v (re-tried every tick)", err)
	}
}

// rescueKeys reads the keys file when it changed and hands the keys to
// the server, starting or stopping its listener (the rescue goroutine).
func (a *agent) rescueKeys() {
	st := &a.rescue
	if st.srv == nil {
		host := a.o.sshListen
		if host == "" {
			host = "::"
		}
		st.srv = &device.RescueSSH{Listen: net.JoinHostPort(host, strconv.Itoa(a.cfg.rescuePort())),
			HostKey: filepath.Join(a.sessDir, device.SSHHostKeyFile), Admit: st.open.Load, Logf: a.logf,
			Site: device.SiteOptions{Shell: a.o.siteShell, Home: a.dev("/root"), Path: agentPATH, MaxConns: 4,
				AuthTimeout: rescueAuthTimeout, IdleTimeout: 30 * time.Minute}}
	}
	serveRescueKeys(st.srv, rescueKeyFiles(a.o.root, a.o.base), &st.keys, &st.noted, a.event, a.logf)
}

// serveRescueKeys is the keys files' part of the agent and of
// -rescue-sshd: the keys are every file's (rescueKeyFiles), each read
// again when it changed (readRescueKeys, rk); the listener runs while
// there is a key and is re-tried while it cannot bind. A change of the
// listener's state is one event (noted).
func serveRescueKeys(srv *device.RescueSSH, paths []string, rk *rescueKeysRead, noted *string, event func(string), logf func(string, ...any)) {
	readRescueKeys(srv, paths, rk, logf)
	path := strings.Join(paths, " and ")
	note := func(state, msg string) {
		if *noted != state {
			*noted = state
			event(msg)
		}
	}
	listening := srv.Addr() != nil
	switch n := srv.Keys(); {
	case n == 0 && listening:
		srv.Close()
		note("nokeys", "rescue SSH: no key in "+path+" any more: not listening")
	case n == 0:
		note("nokeys", "rescue SSH: no key in "+path+" (missing or empty): not listening (key-only: nothing could log in)")
	case !listening:
		if err := srv.Start(); err != nil {
			note("err "+err.Error(), fmt.Sprintf("rescue SSH: listening on %s: %v (re-tried every %s)", srv.Listen, err, rescueEvery))
			return
		}
		note("on", fmt.Sprintf("rescue SSH: listening on %s, key-only (%d key(s) from %s)", srv.Listen, n, path))
	}
}

// rescueKeysRead is what readRescueKeys last read, per keys file; the
// zero value reads every file.
type rescueKeysRead struct {
	files map[string]*rescueKeysOf
}

// rescueKeysOf is one keys file's part of rescueKeysRead.
type rescueKeysOf struct {
	stat   string // size and mtime at the last good read ("-" missing)
	read   bool   // keys are the file's at stat
	keys   []ssh.PublicKey
	failed string // the read failure last logged
}

// readRescueKeys hands srv the keys of every file when one changed (its
// size or mtime); a key gone ends its sessions (RescueSSH.SetKeys). It
// never starts the listener: a draining -rescue-sshd reads the keys too
// (drainRescueSSHD).
//
// A file that cannot be read (anything but missing: EIO on flash, EMFILE,
// ENOMEM) keeps the keys of its last good read, none on a fresh server,
// and is read again every pass until it reads (a failure taken as "no
// key" would close the listener until the file changed). The other files
// count as ever: the image's key logs in whatever /tp_data's file does.
// The same failure is logged once.
func readRescueKeys(srv *device.RescueSSH, paths []string, rk *rescueKeysRead, logf func(string, ...any)) {
	if rk.files == nil {
		rk.files = map[string]*rescueKeysOf{}
	}
	changed := false
	for _, p := range paths {
		f := rk.files[p]
		if f == nil {
			// a fresh server takes its keys even when no file reads
			f = &rescueKeysOf{}
			rk.files[p] = f
			changed = true
		}
		cur := "-"
		if fi, err := os.Stat(p); err == nil {
			cur = fmt.Sprintf("%d %d", fi.Size(), fi.ModTime().UnixNano())
		}
		if f.read && cur == f.stat {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			if f.failed != err.Error() {
				f.failed = err.Error()
				logf("rescue SSH: %s: %v (its keys stay as they were; read again every pass)", p, err)
			}
			f.read = false
			continue
		}
		keys, skipped := device.ParseRescueKeys(b)
		for _, s := range skipped {
			logf("rescue SSH: %s %s: skipped", p, s)
		}
		*f = rescueKeysOf{stat: cur, read: true, keys: keys}
		changed = true
	}
	if !changed {
		return
	}
	var all []ssh.PublicKey
	seen := map[string]bool{}
	for _, p := range paths {
		for _, k := range rk.files[p].keys {
			if m := string(k.Marshal()); !seen[m] {
				seen[m] = true
				all = append(all, k)
			}
		}
	}
	srv.SetKeys(all)
}

// rescueStart is the rescue's first pass (run, before phase 1: the
// listener and the open state are there before anything can stall).
func (a *agent) rescueStart() {
	if a.cfg.jio() {
		return
	}
	a.rescueKeys()
	a.heartbeat() // this run's, before the heartbeat reason reads it (ctlid.go)
	if up, err := readUptime(a.o.root); err == nil {
		a.rescueEval(up)
	}
}

// rescueLoop is the rescue's goroutine: keys, open or closed, the fence.
func (a *agent) rescueLoop(ctx context.Context) {
	if a.cfg.jio() {
		return
	}
	st := &a.rescue
	defer func() {
		if st.srv != nil {
			st.srv.Close()
		}
	}()
	a.rescueFence(ctx, true)
	t := time.NewTicker(rescueEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		a.rescueKeys()
		if up, err := readUptime(a.o.root); err == nil {
			a.rescueEval(up)
		}
		a.rescueFence(ctx, true)
	}
}

// ---------------------------------------------------------- -rescue-sshd

// rescueSSHDConfig is the config as -rescue-sshd needs it: the agent's
// config when it loads, else rescue_port alone from its JSON (a config the
// agent refuses must not keep the owner out too).
func rescueSSHDConfig(path string, logf func(string, ...any)) *Config {
	cfg, err := loadConfig(path)
	if err == nil {
		return cfg
	}
	logf("udeco-ap -rescue-sshd: %v: serving with rescue_port alone", err)
	cfg = defaultConfig()
	b, rerr := os.ReadFile(path)
	if rerr != nil {
		return cfg
	}
	// each key on its own: another key of the wrong type must not cost
	// rescue_port, and a number key quoted or not a whole number counts as
	// absent, as deploy/rescue.sh's cfgnum reads it
	keys := rawKeys(b)
	var p string
	if json.Unmarshal(keys["platform"], &p) == nil {
		cfg.Platform = p
	}
	var rescue, sshd int
	if json.Unmarshal(keys["rescue_port"], &rescue) != nil {
		rescue = 0
	}
	if json.Unmarshal(keys["sshd_port"], &sshd) != nil {
		sshd = 0
	}
	if rescue > 0 && rescue <= 65535 && rescue != 22 && rescue != sshd {
		cfg.RescuePort = rescue
	}
	return cfg
}

// rawKeys is the top-level keys of a JSON object, each value raw, as far
// as the JSON reads: a key given again wins, and a config cut short or
// broken keeps the keys ahead of the break (deploy/rescue.sh reads them
// with sed, whatever follows).
func rawKeys(b []byte) map[string]json.RawMessage {
	keys := map[string]json.RawMessage{}
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return keys
	}
	for dec.More() {
		t, err := dec.Token()
		k, ok := t.(string)
		if err != nil || !ok {
			break
		}
		var v json.RawMessage
		if dec.Decode(&v) != nil {
			break
		}
		keys[k] = v
	}
	return keys
}

// rescueSSHD is `udeco-ap -rescue-sshd`: the rescue SSH alone, until
// SIGTERM, then until its open sessions ended (drainRescueSSHD) or a
// second SIGTERM or SIGINT. No lock (the agent's is not taken), no
// takeover, no Enforce. port (-rescue-port, 0: none) replaces rescue_port:
// deploy/rescue.sh's link-local rescue runs beside an agent that listens
// on rescue_port.
func rescueSSHD(cfgPath string, port int) error {
	cfg := rescueSSHDConfig(cfgPath, log.Printf)
	if cfg.jio() {
		return errors.New("-rescue-sshd: the rescue SSH is for the Deco")
	}
	if port != 0 {
		if port < 1 || port > 65535 || port == 22 || port == cfg.SSHDPort {
			return fmt.Errorf("-rescue-port %d: want 1-65535, never 22 nor sshd_port", port)
		}
		cfg.RescuePort = port
	}
	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigs)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	force := make(chan struct{})
	go func() {
		<-sigs
		cancel()
		<-sigs
		close(force)
	}()
	base := stateBase(cfgPath)
	sys := decosys.New(decosys.Options{Root: "/", Run: execRunner{timeout: 30 * time.Second}, Logf: log.Printf})
	return serveRescueSSHD(ctx, rescueSSHDOptions{cfg: cfg, root: "/", base: base, sys: sys, logf: log.Printf, drain: true, force: force})
}

// rescueSSHDOptions are -rescue-sshd's edges (tests replace them).
type rescueSSHDOptions struct {
	cfg        *Config
	root, base string
	listen     string // bind host; "" = ::
	sys        interface {
		RescueFirst(ctx context.Context, port int, onlyMissing bool) (bool, error)
	}
	logf  func(string, ...any)
	ready func(*device.RescueSSH) // tests: called after each pass
	// drain (-rescue-sshd): once ctx ended, wait for the open sessions
	// (drainRescueSSHD) instead of returning at once; force, closed by a
	// second SIGTERM or SIGINT, ends that wait. The crash-loop back-off
	// (crashWait) does not drain: its process runs on as the agent, and the
	// sessions with it: it hands the server to keepBackoffRescue instead.
	drain bool
	force <-chan struct{}
	// handOff (without drain): once ctx ended, given the server (its
	// listener closed), its keys' re-read and its event writer
	handOff func(srv *device.RescueSSH, keys func(), event func(string))
	// pid: this server's pid as deploy/rescue.sh's pid file names it
	// (rescueSSHDUntrack; 0: os.Getpid)
	pid int
}

// serveRescueSSHD runs -rescue-sshd until ctx ends (and, with o.drain,
// its sessions did).
func serveRescueSSHD(ctx context.Context, o rescueSSHDOptions) error {
	port := o.cfg.rescuePort()
	sessDir := filepath.Join(o.root, o.base, sessionSub)
	if err := os.MkdirAll(sessDir, 0o700); err != nil {
		o.logf("udeco-ap -rescue-sshd: %s: %v", sessDir, err)
	}
	host := o.listen
	if host == "" {
		host = "::"
	}
	srv := &device.RescueSSH{Listen: net.JoinHostPort(host, strconv.Itoa(port)), HostKey: filepath.Join(sessDir, device.SSHHostKeyFile),
		Logf: o.logf, Site: device.SiteOptions{Home: filepath.Join(o.root, "root"), Path: agentPATH, MaxConns: 4,
			AuthTimeout: rescueAuthTimeout, IdleTimeout: 30 * time.Minute}}
	defer srv.Close()
	run := filepath.Join(o.root, unit.RunDir)
	ev := &eventLog{path: filepath.Join(o.root, o.base, eventsFile), lock: filepath.Join(run, eventsLockFile), root: o.root, clock: time.Now, logf: o.logf}
	var evMu sync.Mutex
	event := func(m string) {
		evMu.Lock()
		defer evMu.Unlock()
		ev.add("udeco-ap -rescue-sshd: " + m)
	}
	keys := rescueKeyFiles(o.root, o.base)
	// noted starts from what an earlier server on this port noted this
	// boot (RAM): deploy/rescue.sh starts a server that keeps ending again
	// on every pass, and each must not write the same state to the ring
	// on flash again (deploy/rescue.sh forgets them when the rescue closes)
	notedPath := filepath.Join(run, fmt.Sprintf("%s.%d", rescueSSHDNotedFile, port))
	var rk rescueKeysRead
	noted := ""
	if b, err := os.ReadFile(notedPath); err == nil {
		noted = strings.TrimSpace(string(b))
		if noted != "" {
			o.logf("udeco-ap -rescue-sshd: an earlier server on tcp %d noted %q: that state again is not written to the event log", port, noted)
		}
	}
	first := true
	t := time.NewTicker(rescueSSHDEvery)
	defer t.Stop()
	for {
		// first: the accept goes first in INPUT; later: only put back
		// when it is gone (TP-Link's firewall reload flushes INPUT)
		if changed, err := o.sys.RescueFirst(ctx, port, !first); err != nil {
			o.logf("udeco-ap -rescue-sshd: tcp %d accept: %v", port, err)
		} else if changed {
			o.logf("udeco-ap -rescue-sshd: tcp %d accepted on %s first in INPUT", port, unit.LANBridge)
		}
		first = false
		was := noted
		serveRescueKeys(srv, keys, &rk, &noted, event, o.logf)
		if noted != was {
			os.MkdirAll(run, 0o700)
			if err := os.WriteFile(notedPath, []byte(noted+"\n"), 0o600); err != nil {
				o.logf("udeco-ap -rescue-sshd: %v", err)
			}
		}
		if o.ready != nil {
			o.ready(srv)
		}
		select {
		case <-ctx.Done():
			rekey := func() { readRescueKeys(srv, keys, &rk, o.logf) }
			if o.drain {
				pid := o.pid
				if pid == 0 {
					pid = os.Getpid()
				}
				rescueSSHDUntrack(o.root, pid, o.logf)
				drainRescueSSHD(srv, o.force, rekey, event, o.logf)
			} else if o.handOff != nil {
				srv.Close()
				o.handOff(srv, rekey, event)
			}
			return nil
		case <-t.C:
		}
	}
}

// backoffRescue is the crash-loop back-off's rescue server (crashWait)
// while sessions it opened go on: the process runs on as the agent, whose
// own server is another one. keepBackoffRescue keeps reading the keys for
// it, so a key taken out still ends its sessions, and the updater
// (update.go updateReady) counts its logged-in sessions too.
var backoffRescue atomic.Pointer[device.RescueSSH]

// keepBackoffRescue takes over srv, the back-off's server with its
// listener closed, when connections are still open on it: until they
// ended, keys (readRescueKeys) runs every rescueSSHDEvery, and the open
// ones are ended rescueSSHDDrainMax after the wait at the latest, as a
// stopped -rescue-sshd's would be (drainRescueSSHD). With none open it
// does nothing.
func keepBackoffRescue(srv *device.RescueSSH, keys func(), event func(string), logf func(string, ...any)) {
	select {
	case <-srv.Idle():
		return
	default:
	}
	backoffRescue.Store(srv)
	go func() {
		defer backoffRescue.CompareAndSwap(srv, nil)
		drainRescueSSHD(srv, nil, keys, event, logf)
		srv.EndSessions(fmt.Sprintf("open %s after the crash-loop back-off", rescueSSHDDrainMax))
	}()
}

// deploy/rescue.sh's files about the server it started, in the run
// directory: its pid and port while it is the watch's, the stopped ones
// still running ("<pid> <uptime s>" lines), and its log and the last
// drained one's. rescueSSHDNotedFile + ".<port>" is the listener state the
// last server on that port wrote to the event ring (serveRescueSSHD;
// deploy/rescue.sh removes them when the rescue closes).
const (
	rescueSSHDNotedFile    = "rescue-sshd.noted"
	rescueSSHDPidFile      = "rescue-sshd.pid"
	rescueSSHDPortFile     = "rescue-sshd.port"
	rescueSSHDDrainingFile = "rescue-sshd.draining"
	rescueSSHDLogFile      = "rescue-sshd.log"
	rescueSSHDDrainedLog   = "rescue-sshd.drained.log"
)

// rescueSSHDUntrack is the watch's drain (deploy/rescue.sh drain) done by
// a server that a SIGTERM from elsewhere stopped (the owner's kill): while
// the watch's pid file names it, the watch would take it for its live
// server and start none on the port, though it no longer listens. So it
// puts itself in rescue-sshd.draining (with the uptime: the watch kills it
// DRAIN s later), moves its log aside (the next server's starts empty) and
// removes the pid and port files. A stop the watch made did all that
// before its SIGTERM: the pid file names another server or none, and this
// does nothing. A line lost to the watch rewriting the draining file at
// the same moment only loses the watch's kill: rescueSSHDDrainMax still
// ends the server.
func rescueSSHDUntrack(root string, pid int, logf func(string, ...any)) {
	dir := filepath.Join(root, unit.RunDir)
	b, err := os.ReadFile(filepath.Join(dir, rescueSSHDPidFile))
	if err != nil || strings.TrimSpace(string(b)) != strconv.Itoa(pid) {
		return
	}
	up := 0
	if u, err := readUptime(root); err == nil {
		up = int(u)
	}
	f, err := os.OpenFile(filepath.Join(dir, rescueSSHDDrainingFile), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err == nil {
		_, err = fmt.Fprintf(f, "%d %d\n", pid, up)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		logf("udeco-ap -rescue-sshd: %v", err)
	}
	if err := os.Rename(filepath.Join(dir, rescueSSHDLogFile), filepath.Join(dir, rescueSSHDDrainedLog)); err != nil && !errors.Is(err, os.ErrNotExist) {
		logf("udeco-ap -rescue-sshd: %v", err)
	}
	for _, n := range []string{rescueSSHDPidFile, rescueSSHDPortFile} {
		if err := os.Remove(filepath.Join(dir, n)); err != nil && !errors.Is(err, os.ErrNotExist) {
			logf("udeco-ap -rescue-sshd: %v", err)
		}
	}
	logf("udeco-ap -rescue-sshd: stopped from outside the watch: out of its pid file (the watch starts a new server)")
}

// drainRescueSSHD is -rescue-sshd's stop (deploy/rescue.sh's on a close or
// a port change): the listener goes at once, so the port is free for the
// server the watch starts next, or for the agent's; the open sessions go
// on until they end (an idle one after the site IdleTimeout, 30 min), at
// most rescueSSHDDrainMax, or until force. The INPUT accept is not put
// back any more, nor taken out: it is the port's rule, which
// deploy/rescue.sh's accept and a new server on the same port share, and
// the sessions are established connections. keys (readRescueKeys) runs
// every rescueSSHDEvery meanwhile: a key taken out of the files still ends
// its sessions at once.
func drainRescueSSHD(srv *device.RescueSSH, force <-chan struct{}, keys func(), event func(string), logf func(string, ...any)) {
	srv.Close()
	idle := srv.Idle()
	select {
	case <-idle:
		return
	default:
	}
	event(fmt.Sprintf("stopped: not listening on %s any more; %d open connection(s) go on until they end (at most %s)", srv.Listen, srv.Open(), rescueSSHDDrainMax))
	limit := time.NewTimer(rescueSSHDDrainMax)
	defer limit.Stop()
	t := time.NewTicker(rescueSSHDEvery)
	defer t.Stop()
	for {
		select {
		case <-idle:
			logf("udeco-ap -rescue-sshd: the last open connection ended")
			return
		case <-limit.C:
			event(fmt.Sprintf("%d connection(s) still open after %s: ended", srv.Open(), rescueSSHDDrainMax))
			return
		case <-force:
			event(fmt.Sprintf("stopped again: %d open connection(s) ended", srv.Open()))
			return
		case <-t.C:
			if keys != nil {
				keys()
			}
		}
	}
}

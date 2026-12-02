// SPDX-License-Identifier: GPL-2.0-or-later

package main

// The agent's self-update (internal/fwupdate) and the controller's
// upgrade command:
//
//   - every update_check_s (21600 s by default, with ±10 % jitter; the
//     first check 10-15 min after the start) while update_channel is
//     stable, the agent asks GitHub's API for update_repo's latest release
//     (no token, the ETag kept, the rate limit's reset honoured) and takes
//     the bundle for this device and build: the agent gzip on stock
//     firmware (update_stock.go), the whole image on udeco firmware
//     (update_udecofw.go). The manifest and its signature come first and
//     are verified against the release key embedded in the build
//     (firmware/deco-x20/release-signing.pub; the placeholder refuses
//     everything); then the version (never a downgrade or a reinstall,
//     min_from_version honoured, never a version a trial rolled back);
//     then the payload, into /tmp only with MemAvailable at least twice
//     its size and 20 MB, held to the manifest as it streams in;
//   - the network is opened for one check only: GitHub's four hosts are
//     resolved through the lease's DNS servers, else the gateway (never
//     the system resolver), the egress fence gets one tcp/443 hole per
//     address (decosys SetEgressAllowUpdate) and loses them when the check
//     ends, and every connection is dialled to those addresses, TLS
//     verified with Go's verifier against the system's CAs or, on a unit
//     without any (the stock rootfs has none), fwupdate's embedded roots;
//   - the controller's upgrade command (device.Session.OnUpgrade): a URL
//     that names a udeco bundle by its canonical name, on GitHub or a LAN
//     address, is fetched and installed the same way; anything else (the
//     UI's normal upgrade sends Ubiquiti's image) is never downloaded at
//     all: it gets the session's faked upgrade (the offered version is
//     reported from then on, so the controller stops offering it;
//     firmware-design.md section 8);
//   - nothing runs while the unit is not adopted, no reply under the
//     device key came in the last 10 min (the controller is absent), the
//     boot is not complete (/tmp/done_boot), a rescue SSH session is
//     logged in, memory is short (R4), the clock is unset (TLS), or
//     another update is in progress (a staged or trial agent included);
//     each is asked before the network is opened and again before the
//     install. Platform jio-mtk has no bundle: nothing runs there.

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	decox20 "github.com/dtechterminal/udeco/firmware/deco-x20"
	"github.com/dtechterminal/udeco/internal/device"
	"github.com/dtechterminal/udeco/internal/discovery"
	"github.com/dtechterminal/udeco/internal/fwbundle"
	"github.com/dtechterminal/udeco/internal/fwupdate"
	"github.com/dtechterminal/udeco/internal/inform"
)

// The values of update_channel and update_flash, and update_repo's
// default.
const (
	updateStable      = "stable"
	updateOff         = "off"
	updateFlashAuto   = "auto"
	updateFlashNotify = "notify"
	defaultUpdateRepo = "dtechterminal/udeco"
)

// update_check_s: how often the latest release is checked.
var updateCheckKey = secondsKey{name: "update_check_s", min: 3600, max: 604800, def: 21600}

const (
	// updateAuthWindow: an update needs a reply under the device key this
	// recent (the controller present and the unit healthy).
	updateAuthWindow = 10 * time.Minute
	// updateFirst: the first check after a start, plus up to updateSpread.
	updateFirst  = 10 * time.Minute
	updateSpread = 5 * time.Minute
	// updateTimeout bounds one check, the payload's download included.
	updateTimeout = 15 * time.Minute
	// updateSub is the download directory under the run directory (RAM).
	updateSub = "update"
)

// errUpdateRestart ends the run so the launcher starts the staged agent.
var errUpdateRestart = errors.New("update: restarting into the staged agent")

// updateChannel is update_channel ("" is stable).
func (c *Config) updateChannel() string {
	if c.UpdateChannel == "" {
		return updateStable
	}
	return c.UpdateChannel
}

// updateRepo is update_repo, or this project's repository.
func (c *Config) updateRepo() string {
	if c.UpdateRepo == "" {
		return defaultUpdateRepo
	}
	return c.UpdateRepo
}

// updateFlashMode is update_flash, or this build's default
// (defaultUpdateFlash: auto on stock firmware, notify on udeco firmware).
func (c *Config) updateFlashMode() string {
	if c.UpdateFlash == "" {
		return defaultUpdateFlash
	}
	return c.UpdateFlash
}

// updateFlash: a release check installs what verifies (update_flash
// auto); notify and off only report it.
func (c *Config) updateFlash() bool { return c.updateFlashMode() == updateFlashAuto }

// updateOnCommand: the controller's upgrade command installs a signed
// udeco bundle (update_flash auto or notify: the user asked for it); off
// refuses it too.
func (c *Config) updateOnCommand() bool { return c.updateFlashMode() != updateOff }

// checkUpdate is validate's check of the update keys.
func (c *Config) checkUpdate() error {
	switch c.UpdateChannel {
	case "", updateStable, updateOff:
	default:
		return fmt.Errorf("config: update_channel %q: want %s or %s", c.UpdateChannel, updateStable, updateOff)
	}
	if c.UpdateRepo != "" && fwupdate.CheckRepo(c.UpdateRepo) != nil {
		return fmt.Errorf("config: update_repo %q: want owner/name of a GitHub repository", c.UpdateRepo)
	}
	switch c.UpdateFlash {
	case "", updateFlashAuto, updateFlashNotify, updateOff:
	default:
		return fmt.Errorf("config: update_flash %q: want %s, %s or %s", c.UpdateFlash, updateFlashAuto, updateFlashNotify, updateOff)
	}
	return updateCheckKey.check(c.UpdateCheckS)
}

// updateOptions are the self-update's edges (tests).
type updateOptions struct {
	// net replaces the unit's network; nil: the unit's own, and only when
	// the agent runs on the unit itself (root "/"): a test never reaches
	// GitHub or the LAN.
	net *fwupdate.Net
	// key replaces the embedded release key.
	key []byte
	// version replaces the running version.
	version string
	// first, every replace updateFirst and update_check_s (no jitter).
	first, every time.Duration
	mem          func() (int64, error)
	free         func(string) (int64, error)
}

// updateState is the agent's self-update.
type updateState struct {
	u      *fwupdate.Updater // nil: none on this unit or run
	ctx    context.Context
	stop   context.CancelCauseFunc
	inst   fwupdate.Installer
	gw     atomic.Value // string: the gateway (the resolver of last resort)
	busy   atomic.Bool  // an upgrade command's fetch runs
	notMu  sync.Mutex
	noted  string // the last result put in the event log
	readyN string // the last not-ready reason logged
	// loop goroutine only
	adopted   atomic.Bool
	authAt    atomic.Int64 // UnixNano of the last reply under the device key (0: none)
	committed bool         // the trial commit was looked at this run
}

// startUpdates builds the updater, hooks the upgrade command into the
// session and starts the release poller (run, after setup).
func (a *agent) startUpdates(ctx context.Context, stop context.CancelCauseFunc) {
	if a.cfg.jio() {
		return
	}
	a.upd.ctx, a.upd.stop = ctx, stop
	a.x.OnUpgrade = updateHook{a} // the refusals need no updater
	u, err := a.newUpdater()
	if err != nil {
		a.logf("update: off: %v", err)
		return
	}
	if u == nil {
		return // a test's root without a test network
	}
	a.upd.u = u
	if a.cfg.updateChannel() == updateOff {
		a.logf("update: update_channel %s: no release check (the controller's upgrade command still takes a signed udeco bundle)", updateOff)
		return
	}
	a.bg.Add(1)
	go func() { defer a.bg.Done(); a.updateLoop(ctx) }()
}

// newUpdater is the updater for this build (nil, nil: no network for it).
func (a *agent) newUpdater() (*fwupdate.Updater, error) {
	n := a.o.update.net
	if n == nil {
		if a.o.root != "/" {
			return nil, nil
		}
		n = &fwupdate.Net{Resolve: a.updateResolve, Fence: updateFence{a}}
	}
	key := a.o.update.key
	if key == nil {
		key = decox20.ReleaseSigningPub
	}
	mem := a.o.update.mem
	if mem == nil {
		mem = func() (int64, error) { return fwupdate.MemAvailable(a.o.root) }
	}
	a.upd.inst = a.updateInstaller()
	return fwupdate.New(fwupdate.Options{
		Device: fwbundle.DeviceDecoX20, Kind: updateKind, Repo: a.cfg.updateRepo(), Key: key,
		Current: a.runningVersion,
		Failed:  func() string { return fwupdate.FailedVersion(a.dev(a.o.base)) },
		Ready:   a.updateReady, Net: n, TmpDir: a.dev(filepath.Join(a.o.runDir, updateSub)),
		MemAvailable: mem, Install: a.upd.inst, Flash: a.cfg.updateFlash(), InstallOnCommand: a.cfg.updateOnCommand(),
	})
}

// updateLoop is the release poller.
func (a *agent) updateLoop(ctx context.Context) {
	first, every := a.o.update.first, a.o.update.every
	if first == 0 {
		first = updateFirst + time.Duration(rand.Int64N(int64(updateSpread)))
	}
	t := time.NewTimer(first)
	defer t.Stop()
	tick := time.NewTicker(time.Minute) // the firmware trial's boot-health check
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			a.updateTrialTick()
			continue
		case <-t.C:
		}
		cctx, cancel := context.WithTimeout(ctx, updateTimeout)
		r, err := a.upd.u.Check(cctx)
		cancel()
		a.updateReport("release check", r, err)
		next := every
		if next == 0 {
			d := updateCheckKey.of(a.cfg.UpdateCheckS)
			next = d - d/10 + time.Duration(rand.Int64N(int64(d/5)+1))
		}
		t.Reset(next)
	}
}

// updateReport logs a check's result, and puts it in the event log (the
// controller's remote syslog gets the agent's log too) when it changed;
// a refusal for now (not ready) is a log line only. A staged agent ends
// the run.
func (a *agent) updateReport(what string, r fwupdate.Result, err error) {
	st := &a.upd
	st.notMu.Lock()
	defer st.notMu.Unlock()
	msg := r.Msg
	if msg == "" && err != nil {
		msg = err.Error()
	}
	switch {
	case errors.Is(err, fwupdate.ErrNotReady), errors.Is(err, fwupdate.ErrBusy):
		if msg != st.readyN {
			st.readyN = msg
			a.logf("update: %s: %s", what, msg)
		}
		return
	case err == nil && r.State == fwupdate.StateCurrent:
		a.logf("update: %s: %s", what, msg)
		st.noted = ""
		return
	}
	st.readyN = ""
	line := fmt.Sprintf("update: %s: %s", what, msg)
	if line != st.noted {
		st.noted = line
		a.event(line)
	} else {
		a.logf("%s", line)
	}
	if err == nil && r.Restart && st.stop != nil {
		st.stop(errUpdateRestart)
	}
}

// updateReady is fwupdate's Ready: whether an update may run now.
func (a *agent) updateReady() error {
	st := &a.upd
	if !st.adopted.Load() {
		return errors.New("the unit is not adopted")
	}
	at := st.authAt.Load()
	if at == 0 || time.Since(time.Unix(0, at)) > updateAuthWindow {
		return fmt.Errorf("no reply under the device key in the last %s (the controller is absent)", updateAuthWindow)
	}
	if srv := a.rescue.srv; srv != nil && srv.LoggedIn() > 0 {
		return errors.New("a rescue SSH session is open")
	}
	if srv := backoffRescue.Load(); srv != nil && srv.LoggedIn() > 0 {
		return errors.New("a rescue SSH session from the crash-loop back-off is open")
	}
	if _, err := os.Stat(a.dev(rescueDoneBoot)); err != nil {
		return fmt.Errorf("the boot is not complete (no %s)", rescueDoneBoot)
	}
	if a.shed.Load() {
		return errors.New("memory is short (R4)")
	}
	if a.o.now().Before(device.ClockSane) {
		return errors.New("the clock is not set (TLS needs it)")
	}
	return a.updateBlocked()
}

// updateInformed follows each handled reply (informOnce, loop
// goroutine): one under the device key keeps the update's health window
// open and commits a trial of the running version.
func (a *agent) updateInformed(key string) {
	st := &a.upd
	st.adopted.Store(a.x.S.Adopted)
	if gw := a.x.Dev.Gateway; gw != "" {
		st.gw.Store(gw)
	}
	if key == "" || strings.EqualFold(key, inform.DefaultKeyHex) {
		return
	}
	st.authAt.Store(time.Now().UnixNano())
	if st.committed || st.inst == nil {
		return
	}
	v, err := a.runningVersion()
	if err != nil {
		st.committed = true
		return
	}
	if err := a.updateCommit(v); err != nil {
		a.logf("update: committing the trial of %s: %v (tried again at the next reply)", v, err)
		return
	}
	st.committed = true
}

// updateHook is the session's OnUpgrade.
type updateHook struct{ a *agent }

// Upgrade takes the controller's upgrade command (loop goroutine; it
// never blocks: the fetch runs on its own goroutine).
func (h updateHook) Upgrade(version, raw string) (bool, []string) {
	a, st := h.a, &h.a.upd
	host := upgradeHost(raw)
	if err := fwupdate.CheckSource(fwbundle.DeviceDecoX20, updateKind, raw); errors.Is(err, fwupdate.ErrHostNotAllowed) {
		return true, []string{fmt.Sprintf("UPGRADE to %q (from host %s) refused: a udeco bundle's name, but only GitHub's release hosts (https) and a LAN address are fetched from; nothing downloaded", version, host)}
	} else if err != nil {
		if !updateRefuseOthers {
			return false, nil // stock firmware: the faked upgrade, as before
		}
		return true, []string{fmt.Sprintf("UPGRADE to %q (from host %s) refused: not a signed udeco %s bundle; nothing downloaded; still reporting version %s",
			version, host, updateKind, a.x.S.Version)}
	}
	if st.u == nil {
		return true, []string{fmt.Sprintf("UPGRADE to %q (from host %s) refused: no update network in this run; nothing downloaded", version, host)}
	}
	if !a.cfg.updateOnCommand() {
		return true, []string{fmt.Sprintf("UPGRADE to %q (from host %s) refused: update_flash is %s on this unit; nothing downloaded", version, host, updateOff)}
	}
	if err := a.updateReady(); err != nil {
		return true, []string{fmt.Sprintf("UPGRADE to %q (from host %s) refused for now: %v; nothing downloaded", version, host, err)}
	}
	if !st.busy.CompareAndSwap(false, true) {
		return true, []string{fmt.Sprintf("UPGRADE to %q (from host %s) refused: another update is in progress", version, host)}
	}
	a.bg.Add(1)
	go func() {
		defer a.bg.Done()
		defer st.busy.Store(false)
		ctx, cancel := context.WithTimeout(st.ctx, updateTimeout)
		defer cancel()
		r, err := st.u.Fetch(ctx, raw)
		a.updateReport("upgrade command", r, err)
	}()
	return true, []string{fmt.Sprintf("UPGRADE to %q (from host %s): a udeco bundle by its name; fetching its manifest and signature, verified before anything else", version, host)}
}

// upgradeHost is the host of an upgrade URL, for the log (never the
// whole URL: it may carry a token).
func upgradeHost(raw string) string {
	h := raw
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	h, _, _ = strings.Cut(h, "/")
	if i := strings.LastIndexByte(h, '@'); i >= 0 {
		h = h[i+1:]
	}
	return h
}

// updateResolve resolves a name for a check through the lease's DNS
// servers, else the gateway; never the system resolver.
func (a *agent) updateResolve(ctx context.Context, host string) ([]netip.Addr, error) {
	var servers []net.IP
	if l, err := discovery.ReadLease(a.dev(filepath.Join(a.o.runDir, discovery.LeaseFile))); err == nil && l != nil {
		for _, s := range l.DNS {
			if ip := net.ParseIP(s).To4(); ip != nil {
				servers = append(servers, ip)
			}
		}
	}
	if len(servers) == 0 {
		if gw, _ := a.upd.gw.Load().(string); net.ParseIP(gw).To4() != nil {
			servers = append(servers, net.ParseIP(gw).To4())
		}
	}
	lookup := a.o.find.lookup
	if lookup == nil {
		lookup = lookupVia
	}
	ips, err := lookup(ctx, servers, host)
	var out []netip.Addr
	for _, ip := range ips {
		if ad, ok := netip.AddrFromSlice(ip.To4()); ok {
			out = append(out, ad)
		}
	}
	return out, err
}

// updateFence is the egress firewall's hole for a check.
type updateFence struct{ a *agent }

// updateAllower is decosys's update hole (egressupdate.go).
type updateAllower interface {
	SetEgressAllowUpdate(ips []string) bool
}

func (f updateFence) Allow(ctx context.Context, ips []netip.Addr) error {
	a := f.a
	e, ok := a.sys.(updateAllower)
	if !ok {
		return nil // no firewall of the agent's (observe mode, jio-mtk)
	}
	var s []string
	for _, ip := range ips {
		s = append(s, ip.String())
	}
	if e.SetEgressAllowUpdate(s) && a.cfg.Egress && a.takeover.Load() {
		return a.sys.Egress(ctx, true)
	}
	return nil
}

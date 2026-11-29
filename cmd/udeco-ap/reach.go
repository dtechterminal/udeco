// SPDX-License-Identifier: GPL-2.0-or-later

package main

// Controller reach: the agent never gives the unit back while it can talk
// to the controller. An answered inform (informOnce's good: a reply that
// decoded and was handled, or the pending 404 before adoption) within
// controllerWindow means the controller is reachable, and then
//
//   - an apply or health failure never hands the unit back to the vendor
//     nor drops to observe (wifiFailed): Wi-Fi is rolled back to last-good
//     by bcmwifi/mtkwifi, the agent keeps the takeover and the failed
//     system_cfg stays unacknowledged, so the controller provisions again;
//   - the crash-loop guard writes no force-observe marker (startGuard): it
//     slows the restarts instead (crashBackoff);
//   - the Garage's gateway guard writes none either (deploy/jio-start.sh
//     reads informOKFile).
//
// A controller silent for much longer than that (controller_loss_s, 900 s
// by default, never under controllerWindow) is the one case where a Deco in
// takeover gives itself back to TP-Link on its own (ctlloss.go).
//
// A force-observe marker holds the agent in observe only until the
// controller answers: the first answered inform moves it aside
// (force-observe.cleared-<unix s>) and the agent exits, so its supervisor
// starts it again in takeover (releaseObserve).

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// controllerWindow: an inform answered within this long means the
	// controller is reachable (no hand-back, no drop to observe, no
	// force-observe marker); only a controller silent for all of it allows
	// them. deploy/jio-start.sh's INFORM_WINDOW is the same.
	controllerWindow = 600 * time.Second
	// informOKFile, in the run directory (RAM): the /proc/uptime second of
	// the last answered inform, for the next start of this boot (the
	// crash-loop guard) and the Garage's gateway guard.
	informOKFile = "inform-ok"
	// informOKEvery: the file is rewritten at most this often (s).
	informOKEvery = 30
)

// crashBackoff is how long a start in a crash loop waits while the
// controller answered within controllerWindow (instead of observing).
var (
	crashBackoff = time.Minute
	crashSleep   = time.Sleep // tests replace it
)

type reachState struct {
	mu      sync.Mutex
	up      float64 // /proc/uptime of the last answered inform
	known   bool
	written float64 // up last written to informOKFile
	// start: /proc/uptime when this run's boot gate opened (its informs
	// began); 0: not yet (silentFor)
	start float64
}

func (a *agent) informOKPath() string { return a.dev(filepath.Join(a.o.runDir, informOKFile)) }

// readInformOK is the uptime informOKFile holds (false: none).
func readInformOK(path string) (float64, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(string(b)), 64)
	return v, err == nil
}

// answeredWithin: an inform answered at okUp is within w of up.
func answeredWithin(up, okUp float64, w time.Duration) bool {
	return w > 0 && up >= okUp && up-okUp < w.Seconds()
}

// loadReach takes the last answered inform of an earlier run of this boot
// (newAgent).
func (a *agent) loadReach() {
	ok, found := readInformOK(a.informOKPath())
	up, err := readUptime(a.o.root)
	if !found || err != nil || ok > up {
		return
	}
	a.reach.up, a.reach.known, a.reach.written = ok, true, ok
}

// informAnswered records an answered inform (loop goroutine).
func (a *agent) informAnswered() {
	up, err := readUptime(a.o.root)
	if err != nil {
		return
	}
	r := &a.reach
	r.mu.Lock()
	defer r.mu.Unlock()
	r.up, r.known = up, true
	if up-r.written < informOKEvery && r.written != 0 && up >= r.written {
		return
	}
	r.written = up
	p := a.informOKPath()
	os.MkdirAll(filepath.Dir(p), 0o700)
	os.WriteFile(p, []byte(strconv.FormatFloat(up, 'f', 0, 64)+"\n"), 0o600)
}

// reachWindow is controllerWindow, or the tests' (options.reachWindow < 0:
// the controller never counts as reachable).
func (a *agent) reachWindow() time.Duration {
	if a.o.reachWindow != 0 {
		return a.o.reachWindow
	}
	return controllerWindow
}

// controllerAnswered reports whether an inform was answered within the
// window (this run, or an earlier one of this boot).
func (a *agent) controllerAnswered() bool {
	up, err := readUptime(a.o.root)
	if err != nil {
		return false
	}
	r := &a.reach
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.known && answeredWithin(up, r.up, a.reachWindow())
}

// markReachStart records when this run's informs begin (run, once the
// boot gate is open): silentFor counts from there at the earliest.
func (a *agent) markReachStart() {
	up, err := readUptime(a.o.root)
	if err != nil {
		return
	}
	a.reach.mu.Lock()
	a.reach.start = up
	a.reach.mu.Unlock()
}

// silentFor is how long the controller has been silent as this run saw it:
// since the last answered inform (this run, or an earlier one of this
// boot) or, when there is none or it is older than this run's informs,
// since those began. An earlier run's silence does not count: a restarted
// agent tries the controller itself before it calls it lost. false: not
// known (no uptime, or the informs have not begun), which is never silence.
func (a *agent) silentFor() (time.Duration, bool) {
	up, err := readUptime(a.o.root)
	if err != nil {
		return 0, false
	}
	r := &a.reach
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.start == 0 {
		return 0, false
	}
	from := r.start
	if r.known && r.up > from {
		from = r.up
	}
	if up < from {
		return 0, false
	}
	return time.Duration((up - from) * float64(time.Second)), true
}

// controllerSilent: no inform answered within controllerWindow
// (controllerAnswered) and none for at least w as this run saw it
// (silentFor). Never true while the controller counts as reachable.
func (a *agent) controllerSilent(w time.Duration) (time.Duration, bool) {
	if a.controllerAnswered() {
		return 0, false
	}
	s, ok := a.silentFor()
	return s, ok && s >= w
}

// recentInform is controllerAnswered for the crash-loop guard, from the
// run directory alone; ago is how long ago it was.
func recentInform(root, runDir string, up float64) (ok bool, ago float64) {
	t, found := readInformOK(filepath.Join(root, runDir, informOKFile))
	if !found {
		return false, 0
	}
	return answeredWithin(up, t, controllerWindow), up - t
}

// releaseObserve ends a forced observe once the controller answers (loop
// goroutine, after an answered inform): with takeover configured and the
// force-observe marker in place, the marker is moved aside and true is
// returned: the agent exits and its supervisor starts it in takeover (a
// live switch would have to build every takeover handle mid-run). A marker
// that cannot be moved keeps the agent observing (an exit would only bring
// it back to observe: a restart loop).
func (a *agent) releaseObserve() bool {
	if !a.cfg.Takeover || a.takeover.Load() || a.o.holdObserve {
		return false
	}
	m := a.dev(filepath.Join(a.o.base, observeMarker))
	why := readMarker(m)
	if why == "" {
		return false
	}
	aside := fmt.Sprintf("%s.cleared-%d", m, a.o.now().Unix())
	if err := os.Rename(m, aside); err != nil {
		if !a.releaseFailed {
			a.logf("the controller answers, but moving %s aside failed: %v (observe mode stays)", m, err)
			a.releaseFailed = true
		}
		return false
	}
	a.event(fmt.Sprintf("the controller answers: %s (%s) moved to %s; exiting so the agent starts again in takeover mode",
		filepath.Join(a.o.base, observeMarker), why, filepath.Base(aside)))
	return true
}

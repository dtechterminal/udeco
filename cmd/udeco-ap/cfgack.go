// SPDX-License-Identifier: GPL-2.0-or-later

package main

// When the controller's configuration counts as received (cfgversion), and
// who may SSH-adopt once the unit is adopted.
//
// cfgversion (device.Session.DeferCfgAck): the inform reports a new
// cfgversion only after its system_cfg is live: in takeover mode after the
// Wi-Fi apply succeeded (or the plan found it already live), in observe mode
// after the plan was logged. After a failed apply the previous cfgversion
// stays, so the controller provisions again. A system_cfg that failed is
// retried once more when the controller sends it again ("force provision",
// or its own resend), and by the agent itself after cfgRetryDelays
// (retryFailedCfg) while it is still the saved one: a failure that does
// not repeat (seen once on a unit right after adoption, its channel left
// as it was until the agent restarted) must not leave the controller's
// Wi-Fi off the unit for good. bcmwifi.ForgetFailed lets each retry
// through. Each failure is an event, with when the next retry comes.

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/dtechterminal/udeco/internal/device"
	"github.com/dtechterminal/udeco/internal/translate"
)

type cfgState int

const (
	cfgNone    cfgState = iota
	cfgPending          // handed to the worker, not live yet
	cfgOK               // live (takeover) or logged (observe)
	cfgFailed           // the apply failed: not live
)

// cfgTrack is the outcome of the system_cfg handed last (loop and worker).
type cfgTrack struct {
	mu      sync.Mutex
	hash    [sha256.Size]byte
	state   cfgState
	retried [sha256.Size]byte // the failed system_cfg retried once already
	// the failures of one system_cfg in a row (retryFailedCfg)
	failSum [sha256.Size]byte
	fails   int
	failAt  time.Time
}

// cfgRetryDelays are the waits before the agent retries a system_cfg that
// failed, by the number of failures so far; the last one repeats.
var cfgRetryDelays = []time.Duration{5 * time.Minute, 15 * time.Minute, 30 * time.Minute, 60 * time.Minute}

func cfgRetryDelay(fails int) time.Duration {
	return cfgRetryDelays[min(max(fails, 1), len(cfgRetryDelays))-1]
}

func (t *cfgTrack) set(h [sha256.Size]byte, st cfgState) {
	t.mu.Lock()
	t.hash, t.state = h, st
	if st == cfgOK || h != t.failSum {
		t.failSum, t.fails = [sha256.Size]byte{}, 0
	}
	t.mu.Unlock()
}

// failed records a failure of h at now; it returns the failures of h in a
// row so far.
func (t *cfgTrack) failed(h [sha256.Size]byte, now time.Time) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.failSum != h {
		t.failSum, t.fails = h, 0
	}
	t.fails++
	t.failAt = now
	t.hash, t.state = h, cfgFailed
	return t.fails
}

// retryDue reports whether h failed last and its retry is due at now.
func (t *cfgTrack) retryDue(h [sha256.Size]byte, now time.Time) (fails int, due bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.hash != h || t.state != cfgFailed || t.failSum != h {
		return t.fails, false
	}
	return t.fails, now.Sub(t.failAt) >= cfgRetryDelay(t.fails)
}

func (t *cfgTrack) get(h [sha256.Size]byte) cfgState {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.hash != h {
		return cfgNone
	}
	return t.state
}

// newProvision captures a system_cfg for provisioning (loop goroutine).
func (a *agent) newProvision(why string, b []byte, h [sha256.Size]byte) provision {
	return provision{why: why, systemCfg: string(b), hash: fmt.Sprintf("%x", h[:6]), sum: h,
		cfgVersion: a.x.WantedCfgVersion(), blocked: append([]string{}, a.x.S.Blocked...)}
}

// cfgDone records a provision's outcome; a live one acknowledges its
// cfgversion.
func (a *agent) cfgDone(pv provision, ok bool) {
	if !ok {
		n := a.cfgs.failed(pv.sum, a.o.now())
		a.logf("cfgversion %s not acknowledged: the controller keeps provisioning until a system_cfg is live", pv.cfgVersion)
		if a.takeover.Load() {
			a.event(fmt.Sprintf("wifi: system_cfg %s (cfgversion %s) is not live (failure %d in a row; the error is in the log): retried in %s unless a new one comes",
				pv.hash, pv.cfgVersion, n, cfgRetryDelay(n)))
		}
		return
	}
	a.cfgs.set(pv.sum, cfgOK)
	a.ackCfg(pv.cfgVersion)
}

// ackCfg hands a live cfgversion to the inform loop (any goroutine).
func (a *agent) ackCfg(cv string) {
	if cv == "" {
		return
	}
	select {
	case a.acks <- cv:
	default:
		a.logf("cfgversion %s: acknowledgement queue full", cv)
	}
	a.wakeLoop()
}

// drainAcks applies the acknowledgements before an inform (loop goroutine).
func (a *agent) drainAcks() {
	for {
		select {
		case cv := <-a.acks:
			if a.x.AckCfgVersion(cv) {
				a.logf("cfgversion %s acknowledged: its configuration is live", cv)
				if err := a.x.S.Save(a.statePath); err != nil {
					a.logf("saving state: %v", err)
				}
			}
		default:
			return
		}
	}
}

// onReply decides what a controller reply means for provisioning (loop
// goroutine): a new system_cfg is provisioned; a cfgversion for the
// system_cfg already live is acknowledged at once; a resent system_cfg that
// failed is retried once.
func (a *agent) onReply(o device.Outcome) {
	if !a.x.S.Adopted || o.Reset || (!o.SystemCfg && o.CfgVersion == "") {
		return
	}
	b, err := os.ReadFile(a.sysCfgPath)
	if err != nil || len(b) == 0 {
		return // nothing to apply yet: the controller sends system_cfg next
	}
	h := sha256.Sum256(b)
	if h != a.cfgHash {
		a.provisionIfNew("cfgversion " + a.x.WantedCfgVersion())
		return
	}
	switch a.cfgs.get(h) {
	case cfgOK:
		a.ackCfg(a.x.WantedCfgVersion())
	case cfgFailed:
		a.cfgs.mu.Lock()
		retry := o.SystemCfg && a.cfgs.retried != h && a.takeover.Load()
		if retry {
			a.cfgs.retried = h
		}
		a.cfgs.mu.Unlock()
		if !retry {
			return
		}
		pv := a.newProvision("resent by the controller (force provision): retried once", b, h)
		a.cfgs.set(h, cfgPending)
		a.logf("wifi: the controller sent system_cfg %s again after it failed: retrying it once", pv.hash)
		a.submit("retry "+pv.hash, func(ctx context.Context) {
			a.wifi.ForgetFailed()
			a.provision(ctx, pv)
		})
	}
}

// retryFailedCfg retries the saved system_cfg when it is the one that
// failed last and its backoff (cfgRetryDelay) has run out (loop goroutine,
// after each inform): the controller need not send it again.
func (a *agent) retryFailedCfg() {
	if !a.x.S.Adopted || !a.takeover.Load() {
		return
	}
	b, err := os.ReadFile(a.sysCfgPath)
	if err != nil || len(b) == 0 {
		return
	}
	h := sha256.Sum256(b)
	if h != a.cfgHash {
		return // a new one: provisionIfNew handles it
	}
	n, due := a.cfgs.retryDue(h, a.o.now())
	if !due {
		return
	}
	pv := a.newProvision(fmt.Sprintf("retry after %d failure(s)", n), b, h)
	a.cfgs.set(h, cfgPending)
	a.logf("wifi: system_cfg %s failed %d time(s): retrying it after %s", pv.hash, n, cfgRetryDelay(n))
	a.submit("retry "+pv.hash, func(ctx context.Context) {
		a.wifi.ForgetFailed()
		a.provision(ctx, pv)
	})
}

// sshCreds is what ssh-adopt checks: before adoption any password (the
// console uses the factory login; the source is console_ip only); once
// adopted only a site device user (system_cfg users.N) with its password.
type sshCreds struct {
	adopted bool
	users   []translate.User
}

// refreshCreds re-reads the adoption state and the saved system_cfg's users
// (loop goroutine).
func (a *agent) refreshCreds() {
	c := &sshCreds{adopted: a.x.S.Adopted}
	var in translate.Intent
	if b, err := os.ReadFile(a.sysCfgPath); err == nil && c.adopted {
		in, _ = translate.IntentFromCfg(string(b))
		c.users = in.Users
	}
	a.creds.Store(c)
	a.siteFromCfg(c.adopted, in)      // site SSH logins follow it at once (sitessh.go)
	a.lockFromCfg(c.adopted, in.SSHD) // and the login lock at the loop's next look (loginlock.go)
}

// sshAuth is SSHAdopt.Auth (SSH goroutines). Adopted and no site user
// known yet: refused (R12).
func (a *agent) sshAuth(user string, pw []byte) bool {
	c := a.creds.Load()
	if c == nil || !c.adopted {
		return true
	}
	for _, u := range c.users {
		if u.Name == user && device.VerifyCrypt(u.Hash, string(pw)) {
			return true
		}
	}
	return false
}

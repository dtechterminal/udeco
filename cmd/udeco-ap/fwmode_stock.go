// SPDX-License-Identifier: GPL-2.0-or-later

//go:build !udecofw

package main

// The stock-firmware deployment (the default build): udeco runs on
// TP-Link's firmware and can give the unit back to it. These are the
// pieces udeco firmware builds (build tag udecofw, fwmode_udecofw.go,
// docs/deco/firmware-design.md §5) do not have: the forced observe
// (startGuard's crash-loop marker, releaseObserve), the hand-back to
// TP-Link (dropToObserve, lossHandBack) and setdefault resetting the
// session only.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/dtechterminal/udeco/internal/bcmwifi"
	"github.com/dtechterminal/udeco/internal/decosys"
)

// firmwareBuild: a udeco firmware build (build tag udecofw).
const firmwareBuild = false

// defaultSSHDPort is sshd_port's default: TP-Link's dropbear holds 22.
const defaultSSHDPort = decosys.DefaultSSHDPort

// firmwareCLI runs udeco firmware's command-line modes; none here.
func firmwareCLI(string) bool { return false }

// firmwareConfig fixes the keys udeco firmware does not let vary; none
// here.
func firmwareConfig(*Config) []string { return nil }

// firmwareStart, firmwareSession: udeco firmware's own DHCP client, LED
// and setdefault hook; none here (smartipd and TP-Link's LED jobs run).
func (a *agent) firmwareStart(context.Context) {}

func (a *agent) firmwareSession() {}

// afterSetDefault follows a controller setdefault (loop goroutine): the
// session is back on the factory key, the unit's Wi-Fi is left as it is.
func (a *agent) afterSetDefault() {
	a.logf("setdefault: removed from the controller; informing as a new device, the unit's Wi-Fi is left as it is")
	a.radioNamesAfterReset()
	a.modelAfterReset()
}

// startGuard records this start and returns why the agent must observe
// ("" = it may take over): a crash loop (which also writes the persistent
// marker, when takeover is configured) or the marker an earlier run left.
// A crash loop after an inform the controller answered within
// controllerWindow forces nothing: the start waits crashBackoff instead.
// Nor does one while the controller can be reached (HARD rule: an impostor
// answering ARP for its address takes the informs while the UCG is up):
// the marker is written only when the probe finds it absent (crashProbe,
// ctlid.go), and only with takeover configured.
func startGuard(cfg *Config, root, base, runDir string, now time.Time, logf func(string, ...any)) string {
	marker := filepath.Join(root, base, observeMarker)
	up, err := readUptime(root)
	if err != nil {
		logf("udeco-ap: uptime: %v (crash-loop guard off for this start)", err)
	} else if loop, err := recordStart(filepath.Join(root, runDir, startsFile), up); err != nil {
		logf("udeco-ap: start log: %v", err)
	} else if loop {
		why := fmt.Sprintf("crash loop: %d starts within %s", crashStarts, crashWindow)
		// an earlier run reached the controller lately: no observe, no
		// marker (reach.go), only slower restarts
		if ok, ago := recentInform(root, runDir, up); ok {
			logf("udeco-ap: %s, but the controller answered an inform %.0f s ago (within %s): no forced observe; starting after %s",
				why, ago, controllerWindow, crashBackoff)
			crashSleep(crashBackoff)
		} else if st := guardReach(cfg, root, base, marker, logf); st != ctlAbsent {
			logf("udeco-ap: %s and no inform answered within %s, but the controller is %s (ARP, br-lan FDB): no forced observe; starting after %s",
				why, controllerWindow, st, crashBackoff)
			crashSleep(crashBackoff)
		} else {
			if cfg.Takeover && readMarker(marker) == "" {
				if err := writeMarker(marker, why, now); err != nil {
					logf("udeco-ap: writing %s: %v", marker, err)
				}
			}
			return why
		}
	}
	if m := readMarker(marker); m != "" {
		return "marker " + filepath.Join(base, observeMarker) + ": " + m
	}
	return ""
}

// guardReach is the controller's reach for a crash loop with no recent
// answered inform: absent without a probe when nothing would be written
// anyway (observe configured, or a marker already in place).
func guardReach(cfg *Config, root, base, marker string, logf func(string, ...any)) ctlState {
	if !cfg.Takeover || readMarker(marker) != "" {
		return ctlAbsent
	}
	return crashProbe(cfg, root, base, logf)
}

// dropToObserve gives the unit back to TP-Link and stops changing it. The
// marker next to the config (/tp_data, persistent) keeps a restarted agent
// in observe mode, across reboots too, until it is removed (boot.go).
func (a *agent) dropToObserve(ctx context.Context, why string) {
	m := filepath.Join(a.o.base, observeMarker)
	a.event(fmt.Sprintf("!!!!! Wi-Fi is back with TP-Link (%s): restoring TP-Link's services and dropping to OBSERVE mode until %s is removed !!!!!", why, m))
	a.takeover.Store(false)
	a.ctlShown.Store(false) // the hand-back puts the LED's conn state back (bcmwifi)
	a.portsRestore(ctx)     // the LAN ports back on the untagged LAN (ports.go)
	a.siteApply()           // site SSH logins end with the takeover (sitessh.go)
	a.worker.applied, a.worker.pending, a.worker.full = nil, nil, nil
	a.ftDrop() // no more FT-SAE key holders to announce (ftsae.go)
	a.policy.Store(nil)
	a.radsecStop()             // TP-Link's hostapd does not use the RadSec proxy (radsec.go)
	a.lockRelease("hand-back") // root logins open again (loginlock.go; Restore removes it too)
	// Restore also puts TP-Link's QoS back and removes the inbound fence:
	// the unit is TP-Link's again (the reset-button wrapper stays: a long
	// hold still removes udeco first, decosys button.go)
	if err := a.sys.Restore(ctx); err != nil {
		a.logf("decosys: restore: %v (reboot the unit for a clean stock state)", err)
	}
	// jio-mtk: the vendor daemons that set the front LED stay stopped, and
	// observe mode runs no LED job, so a Locate blink would never end: the
	// LED goes back to the controller's last led_enabled (led.go)
	if a.cfg.jio() {
		a.led(ctx, bcmwifi.LEDLocateOff)
	}
	// the hand-back turned the flow cache on; this retries a failure
	a.restoreFlowCache(ctx, a.wifi)
	// Restore put the loop guard's ports back (and removed the record):
	// the loop goroutine forgets them at its next reading
	a.loopReload.Store(true)
	if err := writeMarker(a.dev(m), why, a.o.now()); err != nil {
		a.logf("writing %s: %v (a restarted agent would take over again)", m, err)
	}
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

// wifiHandBack is bcmwifi's hand-back to TP-Link alone (no last-good).
type wifiHandBack interface {
	HandBack(ctx context.Context) error
}

// lossHandBack is controllerLossTick's hand-back (worker; the probe
// found the controller absent and controller_loss_action is handback).
// true: the unit was handed back.
func (a *agent) lossHandBack(ctx context.Context, w time.Duration, why string) bool {
	// the probe took a while: the silence is checked again at the moment
	// of acting
	if _, lost := a.controllerSilent(w); !lost {
		return false
	}
	a.event("controller loss: " + why + ": handing the unit back to TP-Link (controller_loss_action " + lossHandBack + "); the first answered inform brings the takeover back")
	// Wi-Fi first (nothing to give back when the agent serves none: no
	// apply yet, or the vendor's radios after a failed one)
	if hb, ok := a.wifi.(wifiHandBack); ok && a.wifiOwned() {
		err := a.wifiChange(func() error { return hb.HandBack(ctx) })
		a.o.col.Invalidate()
		if err != nil {
			a.logf("wifi: hand-back to TP-Link: %v (reboot the unit for a clean stock state)", err)
		}
	}
	a.dropToObserve(ctx, why)
	return true
}

// setUpgradeLED: the upgrading LED is udeco firmware's (fwled_udecofw.go).
func setUpgradeLED(bool) {}

// imageRescueKeysFile: none on stock firmware: the keys are the config
// directory's only (rescue.go).
const imageRescueKeysFile = ""

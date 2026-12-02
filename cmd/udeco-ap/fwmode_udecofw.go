// SPDX-License-Identifier: GPL-2.0-or-later

//go:build udecofw

package main

// udeco firmware (build tag udecofw, docs/deco/firmware-design.md §4-7):
// the agent is the unit's own software, baked into the image at
// /usr/sbin/udeco-ap, and there is no TP-Link stack to observe or to hand
// the unit back to (I3). Compared with the stock-firmware deployment
// (fwmode_stock.go):
//
//   - no observe mode: takeover and apply are always on (firmwareConfig), no
//     force-observe marker is ever written or read, releaseObserve only
//     ends a crash streak;
//   - no hand-back: dropToObserve and lossHandBack keep the takeover on
//     whatever Wi-Fi the radios run (last-good when there is one) and ask
//     for the rescue SSH; controller_loss_action handback is refused
//     (rescue instead). decosys has no TP-Link stop lists in this build
//     (internal/decosys services_udecofw.go), so Restore restarts nothing;
//   - a crash loop backs off exponentially (crashloop_udecofw.go);
//   - setdefault (Forget) and the reset button are one factory default
//     (factory_udecofw.go);
//   - SSH adoption on port 22 (sshd_port's default): TP-Link's dropbear is
//     not in production images; the login lock, which guards TP-Link's
//     root logins on 22, is off;
//   - br-lan's address comes from the agent's own DHCP client
//     (dhcp_udecofw.go) once smartipd is not in the image, and the LED
//     follows the UniFi states (fwled_udecofw.go).

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/dtechterminal/udeco/internal/decosys"
)

// firmwareBuild: a udeco firmware build (build tag udecofw).
const firmwareBuild = true

// defaultSSHDPort is sshd_port's default: port 22, as on a UniFi AP.
const defaultSSHDPort = 22

// firmwareConfig fixes the keys udeco firmware does not let vary, after
// the config loaded (each change is a line for the start log): takeover
// and apply on, no hand-back, no login lock, and SSH on port 22 for a
// config carried over from TP-Link's firmware.
func firmwareConfig(c *Config) []string {
	var notes []string
	if c.SSHDPort == decosys.DefaultSSHDPort {
		// the stock deployment's default (TP-Link's dropbear held 22),
		// carried over in the config a unit kept on /tp_data when it was
		// flashed: Device SSH from the Network app and plain ssh found
		// nothing on 22 (all three Decos, 2026-12-02). 22 is the agent's on
		// udeco firmware; another port chosen on purpose is kept.
		c.SSHDPort = defaultSSHDPort
		notes = append(notes, fmt.Sprintf("sshd_port %d: TP-Link firmware's default, carried over; port 22 on udeco firmware (Device SSH as on a UniFi AP)", decosys.DefaultSSHDPort))
	}
	if !c.Takeover {
		c.Takeover = true
		notes = append(notes, "takeover: always on in udeco firmware (there is no TP-Link stack to observe)")
	}
	if !c.Apply {
		// a fresh unit has no config ({} or none): without apply every
		// system_cfg would only be planned and logged, and no UniFi SSID
		// would ever come up
		c.Apply = true
		notes = append(notes, "apply: always on in udeco firmware (the controller's Wi-Fi is applied, never only planned)")
	}
	if c.ControllerLossAction == lossHandBack {
		c.ControllerLossAction = lossRescue
		notes = append(notes, "controller_loss_action "+lossHandBack+": not in udeco firmware (no TP-Link to hand back to): "+lossRescue)
	}
	if c.Log == logStderr {
		// procd gives the agent's stdout and stderr to /dev/null unless
		// the instance asks for them, so a log there is lost: three units
		// carried "stderr" over from the stock deployment (whose launcher
		// kept it) and logged nothing at all. The init script now passes
		// stderr to logd for a crash's trace; the log itself goes to syslog.
		c.Log = logSyslog
		notes = append(notes, "log: "+logStderr+" goes nowhere under procd on udeco firmware: "+logSyslog)
	}
	if c.LoginLock == nil || *c.LoginLock {
		off := false
		c.LoginLock = &off
		notes = append(notes, "login_lock: off in udeco firmware (port 22 is the agent's SSH; TP-Link's dropbear is not in the image)")
	}
	return notes
}

// afterSetDefault follows a controller setdefault (loop goroutine): the
// session hook (firmwareSession) has started the factory default.
func (a *agent) afterSetDefault() {
	a.logf("setdefault: removed from the controller; factory default under way (the unit reboots into pending adoption)")
}

// firmwareSession makes a controller setdefault a factory default of the
// unit (the session hook; setup built the session).
func (a *agent) firmwareSession() {
	if a.x != nil {
		a.x.OnSetDefault = fwSetDefault{a}
	}
}

type fwSetDefault struct{ a *agent }

// SetDefault starts the factory default in its own process (it stops this
// agent first, factory_udecofw.go) and returns at once.
func (h fwSetDefault) SetDefault() {
	h.a.event("setdefault: the controller forgot the unit: factory default (session, controller pin and rescue keys erased, TP-Link's config_factory, reboot)")
	if err := spawnFactoryDefault(filepath.Join(h.a.o.base, configFileName), "setdefault"); err != nil {
		h.a.logf("setdefault: starting the factory default: %v (the session is reset; reset the unit with the button)", err)
	}
}

// firmwareStart starts the DHCP client and the LED (run, before the boot
// gate: br-lan needs its address whatever the boot does, I1).
func (a *agent) firmwareStart(ctx context.Context) {
	if a.cfg.jio() {
		return
	}
	a.startDHCP(ctx)
	if !a.takeover.Load() || !a.cfg.Apply {
		// observe and a dry run change nothing on the unit, the LED
		// included: only a test agent gets here (firmwareConfig turns
		// takeover and apply on, and startGuard never forces observe)
		return
	}
	a.bg.Add(1)
	go func() { defer a.bg.Done(); a.ledLoop(ctx) }()
}

// dropToObserve is where the stock deployment gives the unit back to
// TP-Link. udeco firmware has nothing to give it back to (I3): the
// takeover stays, the radios keep what they run (last-good when bcmwifi
// had one), the next provision applies again, and the rescue SSH is asked
// for (worker goroutine).
func (a *agent) dropToObserve(_ context.Context, why string) {
	a.event(fmt.Sprintf("wifi: %s: no hand-back on udeco firmware (there is no TP-Link stack): the takeover stays and the next provision applies again; rescue SSH requested", why))
	a.requestRescue(why)
}

// lossHandBack never hands back on udeco firmware (firmwareConfig refuses
// controller_loss_action handback; this is the same answer should it be
// reached): the takeover stays on last-good, the rescue SSH is asked for.
func (a *agent) lossHandBack(_ context.Context, _ time.Duration, why string) bool {
	a.requestRescue(why)
	a.noteLoss(ctlAbsent, "controller loss: "+why+": udeco firmware keeps serving last-good (no hand-back exists), rescue SSH requested")
	return false
}

// crashCleared: this run has ended the crash streak (releaseObserve).
var crashCleared atomic.Bool

// releaseObserve has no forced observe to end on udeco firmware. The first
// answered inform of a run ends a crash streak instead: the back-off level
// and the crash-reboot record go, so a later crash loop backs off from 1
// minute and may reboot once again (crashloop_udecofw.go). false: the
// agent never exits for it.
func (a *agent) releaseObserve() bool {
	if crashCleared.Swap(true) {
		return false
	}
	os.Remove(a.dev(filepath.Join(a.o.runDir, backoffFile)))
	p := a.dev(filepath.Join(a.o.base, crashRebootFile))
	if _, err := os.Stat(p); err == nil {
		if err := os.Remove(p); err != nil {
			a.logf("crash loop: removing %s: %v", p, err)
		} else {
			a.event("the controller answers: the crash-loop reboot record is cleared")
		}
	}
	return false
}

// imageRescueKeysFile: the image's rescue keys (firmware/deco-x20/overlay/etc/udeco/
// rescue_authorized_keys, tools/deco-fw/build.sh --rescue-keys): read before
// the config directory's, and kept by a factory default (rescue.go).
const imageRescueKeysFile = "/etc/udeco/rescue_authorized_keys"

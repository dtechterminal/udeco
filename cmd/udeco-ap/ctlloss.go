// SPDX-License-Identifier: GPL-2.0-or-later

package main

// Controller loss (Deco, takeover). The takeover stops TP-Link's own
// recovery (awnd, wanDetection, conn-indicator, ...), and the agent never
// gives the unit back while it can reach the controller (reach.go). A
// controller that stays unreachable, though, left the Decos running a
// takeover nothing could steer, with the LED on its last state: a fibre
// outage at the UCG once ended with every unit's Ethernet PHYs off for good
// (smartipd, decosys phy.go) until a factory reset. So:
//
//   - LED: with no inform answered for controllerWindow (as this run saw
//     it: controllerSilent) the conn state goes "offline", TP-Link's
//     steady red (bcmwifi ControllerLost); the uplink-loss blink wins over
//     it, LED off and locate win over both (the leds daemon's own
//     priorities, uplinkled.go). The first answered inform puts "online"
//     back (a job from the loop goroutine, not the next tick);
//   - with no inform answered for controller_loss_s (900 s by default,
//     never under controllerWindow) the controller is probed (ctlid.go:
//     arping and br-lan's FDB). Present, an impostor answering for its
//     address (a Deco's CFE recovery took the informs while the UCG was
//     up) or a probe that could not run: the takeover stays, an event per
//     change of state. Absent: controller_loss_action. lossRescue (the
//     default) keeps the takeover on last-good (Enforce's PHY repair keeps
//     running, the LED shows the loss) and asks for the rescue SSH;
//     lossHandBack hands the unit back to TP-Link (bcmwifi HandBack:
//     TP-Link's hostapd and BSSes; dropToObserve: decosys Restore, which
//     restarts TP-Link's services and removes the login lock, the inbound
//     fence and the egress firewall) and the agent observes, the reason in
//     the force-observe marker. Observe mode keeps informing, and the first
//     answered inform moves the marker aside and restarts the agent in
//     takeover (releaseObserve), after a reboot too (the marker is on
//     flash, startGuard).
//
// The rule that the agent never hands the unit back while it can talk to
// the controller holds by construction:
//
//   - the hand-back needs controllerSilent, false whenever
//     controllerAnswered is (an inform answered within controllerWindow,
//     this run or an earlier one of this boot), and its window is never
//     shorter than controllerWindow (controllerLossAfter, and the key's
//     minimum); and it needs the probe to find the controller absent
//     (controllerReach), and controller_loss_action handback;
//   - the silence is this run's own (silentFor): it counts from the last
//     answered inform or from this run's boot gate, whichever is later, on
//     /proc/uptime (a stepped wall clock cannot fake it), and unknown
//     uptime is never silence;
//   - it is evaluated on the Wi-Fi worker at the moment of acting, as the
//     first thing the hand-back does, never from a decision taken earlier;
//   - the Wi-Fi worker is where every other change of the unit runs, so no
//     apply runs beside it, and none while a TP-Link upgrade or rebuild is
//     in flight (tick: only with no hold).
//
// "Answered" (informOnce's good) is a reply that decodes with the device
// key and is handled, or, before adoption, an HTTP 404 or an empty 200 from
// the inform URL. The unit cannot answer itself: nothing on the X20 listens
// on the inform port (:8080); the agent informs only once the boot gate is
// open (R1, 120 s of uptime and the boot scripts done), long after smartipd
// removed the boot-time 192.168.0.1 alias (B5, about 20 s after lan comes
// up); and decosys deletes that alias whenever it comes back (R8a).
//
// controller_loss false keeps the takeover whatever the controller does
// (the LED still shows it). Deco only: the Garage has its own gateway guard
// (deploy/jio-start.sh), and the keys are refused on jio-mtk.

import (
	"context"
	"fmt"
	"time"
)

// ctlLED is bcmwifi's controller-loss LED.
type ctlLED interface {
	ControllerLost(ctx context.Context, lost bool) error
}

// controllerLossTick is the controller-loss check (worker goroutine, tick,
// no hold). true: the unit was handed back.
func (a *agent) controllerLossTick(ctx context.Context) bool {
	if !a.cfg.controllerLoss() || !a.takeover.Load() {
		return false
	}
	w := a.cfg.controllerLossAfter()
	// the decision is this check, right before acting (no earlier result
	// is reused): an inform answered meanwhile (loop goroutine) stops it
	s, lost := a.controllerSilent(w)
	if !lost {
		a.worker.ctl.lossNoted = ""
		return false
	}
	// HARD rule: no hand-back while the controller can be reached. The
	// silence alone is not enough: an impostor answering ARP for its
	// address (a Deco's CFE recovery) takes the informs while the UCG is
	// up (ctlid.go)
	st, r := a.controllerReach(ctx)
	silence := fmt.Sprintf("no inform answered for %s (controller_loss_s %d)", s.Round(time.Second), int(w.Seconds()))
	if st != ctlAbsent {
		a.noteLoss(st, fmt.Sprintf("controller silent: %s, but %s (ARP replies from %v, pinned MAC in the FDB %v): keeping the takeover, never a hand-back while the controller can be reached",
			silence, st, r.responders, r.inFDB))
		return false
	}
	why := "controller unreachable: " + silence + ", nothing answers ARP for its address"
	if a.cfg.controllerLossAction() != lossHandBack {
		a.requestRescue(why)
		a.noteLoss(st, "controller loss: "+why+": controller_loss_action "+lossRescue+": keeping the takeover on last-good (the PHY repair keeps running, the LED shows the loss), rescue SSH requested; no hand-back")
		return false
	}
	// the hand-back itself (ctlloss_stock.go) is not in udeco firmware
	// builds, which refuse controller_loss_action handback (fwmode_udecofw.go)
	return a.lossHandBack(ctx, w, why)
}

// noteLoss puts a controller-loss state in the event log once per change
// (worker; the check runs every tick).
func (a *agent) noteLoss(st ctlState, msg string) {
	if a.worker.ctl.lossNoted == string(st) {
		return
	}
	a.worker.ctl.lossNoted = string(st)
	a.event(msg)
}

// controllerLEDTick shows the controller's reach on the LED (worker
// goroutine: the tick, and a job after the first answered inform).
func (a *agent) controllerLEDTick(ctx context.Context) {
	l, ok := a.wifi.(ctlLED)
	if !ok || a.cfg.jio() || !a.takeover.Load() {
		return
	}
	s, lost := a.controllerSilent(max(a.reachWindow(), 0))
	if lost == a.ctlShown.Load() {
		return
	}
	if err := l.ControllerLost(ctx, lost); err != nil {
		return // logged by bcmwifi; the next tick tries again
	}
	a.ctlShown.Store(lost)
	if lost {
		a.event(fmt.Sprintf("controller unreachable: no inform answered for %s: LED steady red (conn offline)", s.Round(time.Second)))
	} else {
		a.logf("the controller answers again: LED back from the controller-loss red")
	}
}

// controllerBack clears the controller-loss LED at once after an answered
// inform (loop goroutine).
func (a *agent) controllerBack() {
	if a.ctlShown.Load() && a.takeover.Load() {
		a.submit("led controller", a.controllerLEDTick)
	}
}

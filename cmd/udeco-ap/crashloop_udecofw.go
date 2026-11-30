// SPDX-License-Identifier: GPL-2.0-or-later

//go:build udecofw

package main

// The crash-loop guard on udeco firmware (firmware-design.md §5): there is
// no observe mode to fall back to, so a crash loop (crashStarts starts
// within crashWindow, boot.go recordStart) only slows the restarts down:
//
//   - back-off n (0, 1, 2, ...) waits backoffBase << n, at most backoffMax
//     (1, 2, 4 ... 60 minutes), before the agent starts; Wi-Fi meanwhile
//     keeps what the radios run (hostapd is not the agent's process: the
//     last-good configuration stays up);
//   - after crashRebootAfter back-offs that did not end the loop, the unit
//     reboots once (crashRebootFile, on flash, records it so the next boot
//     does not reboot again), then the back-off goes on;
//   - a streak ends when the agent ran healthily for crashWindow since the
//     last back-off, or at the first answered inform (releaseObserve,
//     which also clears the reboot record);
//   - every start counts, whatever ended the previous run: a crash, a
//     resource-limit exit (errResources, R4) or a kill. procd respawns the
//     agent (/etc/init.d/udeco: respawn 3600 5 0), so the guard's sleep is
//     what slows a loop down; procd sees a running process meanwhile;
//   - the back-off serves the rescue SSH while it waits (crashWait): the
//     waiting agent is a udeco-ap process, so the boot watchdog
//     (deploy/rescue.sh rescue_sshd) starts no rescue server of its own,
//     and a crash loop is exactly when the owner needs the way in. SIGTERM
//     (procd's stop, the factory default's) ends the wait and the process.
//
// Never a marker, never observe, never a hand-back: startGuard returns ""
// in this build.

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/dtechterminal/udeco/internal/atomicfile"
	"github.com/dtechterminal/udeco/internal/decosys"
	"github.com/dtechterminal/udeco/internal/device"
)

const (
	backoffBase      = time.Minute
	backoffMax       = time.Hour
	crashRebootAfter = 3
	// backoffFile, in the run directory (RAM: a reboot starts a new
	// streak): "<level> <uptime the last back-off ended>".
	backoffFile = "crash-backoff"
	// crashRebootFile, next to the config (flash, inert data): the crash
	// loop's one reboot happened ("<RFC 3339> <why>").
	crashRebootFile = "crash-reboot"
)

// crashReboot reboots the unit (tests replace it).
var crashReboot = func() error { return exec.Command("reboot").Run() }

// backoffDelay is back-off n's wait.
func backoffDelay(n int) time.Duration {
	if n >= 6 {
		return backoffMax
	}
	return min(backoffBase<<n, backoffMax)
}

func readBackoff(path string) (level int, at float64) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, 0
	}
	f := strings.Fields(string(b))
	if len(f) != 2 {
		return 0, 0
	}
	level, _ = strconv.Atoi(f[0])
	at, _ = strconv.ParseFloat(f[1], 64)
	return max(level, 0), at
}

func writeBackoff(path string, level int, at float64) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return atomicfile.Write(path, path+".tmp", []byte(fmt.Sprintf("%d %.2f\n", level, at)), 0o600)
}

// startGuard records this start and, in a crash loop, backs off (and once
// reboots). It never forces observe: "" always.
func startGuard(cfg *Config, root, base, runDir string, now time.Time, logf func(string, ...any)) string {
	up, err := readUptime(root)
	if err != nil {
		logf("udeco-ap: uptime: %v (crash-loop guard off for this start)", err)
		return ""
	}
	loop, err := recordStart(filepath.Join(root, runDir, startsFile), up)
	if err != nil {
		logf("udeco-ap: start log: %v", err)
		return ""
	}
	if !loop {
		return ""
	}
	bf := filepath.Join(root, runDir, backoffFile)
	level, at := readBackoff(bf)
	if level > 0 && up-at > crashWindow.Seconds() {
		logf("udeco-ap: crash loop again, but the agent ran %.0f s since the last back-off: a new streak", up-at)
		level = 0
	}
	why := fmt.Sprintf("crash loop: %d starts within %s", crashStarts, crashWindow)
	if level >= crashRebootAfter {
		rec := filepath.Join(root, base, crashRebootFile)
		if readMarker(rec) == "" {
			msg := fmt.Sprintf("%s after %d back-offs: rebooting once (%s records it; the back-off goes on after the reboot)", why, level, filepath.Join(base, crashRebootFile))
			if err := writeMarker(rec, why, now); err != nil {
				// no record: no reboot (it could repeat on every boot)
				logf("udeco-ap: %s: writing %s: %v: no reboot", why, rec, err)
			} else {
				logf("udeco-ap: %s", msg)
				if err := crashReboot(); err != nil {
					logf("udeco-ap: reboot: %v", err)
				}
			}
		}
	}
	d := backoffDelay(level)
	logf("udeco-ap: %s: back-off %d, starting after %s; Wi-Fi keeps what it runs (no observe mode, no hand-back on udeco firmware); the rescue SSH is served meanwhile", why, level+1, d)
	crashWait(cfg, root, base, d, logf)
	if err := writeBackoff(bf, level+1, up+d.Seconds()); err != nil {
		logf("udeco-ap: %s: %v", bf, err)
	}
	return ""
}

// crashWait is a back-off's wait. On the unit it serves the rescue SSH for
// the whole wait, as `udeco-ap -rescue-sshd` does (rescue.go
// serveRescueSSHD: key-only, the rescue port's accept first in INPUT); the
// server stops listening before the agent starts its own, and a session
// still open on it stays under its keys (keepBackoffRescue). SIGTERM or
// SIGINT during the wait ends the process, as it did while it slept.
// Tests (root not "/") only sleep (crashSleep), or replace crashWait.
var crashWait = crashWaitDefault

func crashWaitDefault(cfg *Config, root, base string, d time.Duration, logf func(string, ...any)) {
	if root != "/" || cfg == nil || cfg.jio() {
		crashSleep(d)
		return
	}
	sig, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(sig, d)
	defer cancel()
	sys := decosys.New(decosys.Options{Root: root, Run: execRunner{timeout: 30 * time.Second}, Logf: logf})
	// sessions opened meanwhile go on in this process, which runs on as
	// the agent: keepBackoffRescue still ends them when their key is taken
	// out, and the updater waits for them
	handOff := func(srv *device.RescueSSH, keys func(), event func(string)) {
		keepBackoffRescue(srv, keys, event, logf)
	}
	if err := serveRescueSSHD(ctx, rescueSSHDOptions{cfg: cfg, root: root, base: base, sys: sys, logf: logf, handOff: handOff}); err != nil {
		logf("udeco-ap: crash-loop back-off: rescue SSH: %v", err)
		<-ctx.Done() // the wait still runs its full length
	}
	if sig.Err() != nil {
		logf("udeco-ap: stopped during the crash-loop back-off")
		os.Exit(0)
	}
}

// SPDX-License-Identifier: GPL-2.0-or-later

//go:build udecofw

package main

// The factory default on udeco firmware (firmware-design.md §6): one
// function, factoryDefault, for both triggers:
//
//   - the controller's setdefault (Forget in the UI): the session hook
//     (fwSetDefault) starts `udeco-ap -factory-default -reason setdefault`
//     in its own session and returns;
//   - the reset button held 5 s: the image's /etc/rc.button/reset runs
//     `/usr/sbin/udeco-ap -factory-default -reason button`.
//
// It runs in its own process because its second step stops the agent:
//
//  1. the LED shows "resetting" (the leds daemon's device resetting, as
//     TP-Link's own reset handler; the LED off is cleared first);
//  2. the agent is stopped (/etc/init.d/udeco stop, so procd does not
//     respawn it; SIGTERM by PID file when there is no init script) and
//     its single-instance lock is taken and held until the reboot, so no
//     second agent starts meanwhile; that ends the Wi-Fi apply loop. Then
//     udeco's firewall chains (UDECO-IN, the egress chain, the login lock)
//     and the controller's permanent neighbour entry go;
//  3. the session directory, controller.json (the pin), the rescue keys,
//     bcmwifi's last-good Wi-Fi (state/: the site's SSIDs and
//     passphrases, which a later failed apply would roll back to), the
//     spectrum scan and the alive record in /tp_data are deleted (factoryErase),
//     then sync; events.log stays (its cap is the event log's own), and the
//     baked-in rescue keys and the agent binary are in the squashfs;
//  4. TP-Link's own factory call resets user-config, NVRAM and UCI to the
//     image's defaults (udeco's defaults are baked into them);
//  5. reboot (when config_factory did not already).
//
// The unit comes back in factory default, pending adoption. A step that
// fails is logged and the next one runs: a half-done reset that still
// reboots is better than a unit left stopped. Once the reboot is issued
// the factory default has succeeded (exit 0) whatever an earlier step
// logged: the reset handler's own fallback (a second config_factory) must
// not run while the unit shuts down. Without a reboot, the failures of the
// steps that matter (the erase, config_factory, the reboot) are the error;
// the LED, firewall and neighbour steps are best effort and never are.

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/dtechterminal/udeco/internal/decosys"
	"github.com/dtechterminal/udeco/internal/unit"
)

var (
	factoryDefaultFlag = flag.Bool("factory-default", false, "udeco firmware: factory default (LED resetting, stop the agent, erase the session, TP-Link's config_factory, reboot)")
	factoryReasonFlag  = flag.String("reason", "button", "with -factory-default: what asked for it (logged)")
)

const (
	// configFileName is the agent's config next to its state.
	configFileName = unit.ConfigFile
	// agentInit is the image's procd service for the agent.
	agentInit = "/etc/init.d/udeco"
	// configFactory is TP-Link's own factory call (stock
	// /etc/rc.button/reset).
	configFactory = "luci.model.app_cloudfirm.config_factory()"
)

// fdEnv is factoryDefault's environment; tests replace the edges.
type fdEnv struct {
	root, base, runDir string // root-relative device paths, as options
	run                runner
	logf               func(string, ...any)
	// stop stops the agent and waits until it is gone (stopAgent)
	stop func(ctx context.Context) error
	sync func()
}

func (e fdEnv) dev(p string) string { return filepath.Join(e.root, p) }

// factoryDefault resets the unit to its factory default and reboots it.
func factoryDefault(ctx context.Context, e fdEnv, why string) error {
	e.logf("factory default (%s): LED resetting, stopping the agent, erasing the session, TP-Link's config_factory, reboot", why)
	var errs []error
	// note: a best-effort step's failure, logged only
	note := func(what string, err error) {
		if err != nil {
			e.logf("factory default: %s: %v (going on)", what, err)
		}
	}
	// must: a step the reset is made of; its failure is the error unless
	// the reboot was issued
	must := func(what string, err error) {
		if err != nil {
			note(what, err)
			errs = append(errs, fmt.Errorf("%s: %w", what, err))
		}
	}
	led := func() {
		for _, c := range decosys.LEDCalls(decosys.LEDBooting, decosys.LEDResetting) {
			_, err := e.run.Run(ctx, "ubus", c...)
			note("LED", err)
		}
	}
	// 1
	led()
	// 2
	note("stopping the agent", e.stop(ctx))
	led() // the agent's stop path puts the conn state back
	sys := decosys.New(decosys.Options{Root: e.root, Run: e.run, Logf: e.logf})
	note("removing the inbound fence", sys.Ingress(ctx, false))
	note("removing the egress firewall", sys.Egress(ctx, false))
	if err := sys.LoginLock(ctx, false); !errors.Is(err, decosys.ErrNoIptables) {
		note("removing the login lock", err)
	}
	if ip := pinnedIP(e.dev(filepath.Join(e.base, controllerFile))); ip != "" {
		_, err := e.run.Run(ctx, "ip", "neigh", "del", ip, "dev", ctlDev)
		note("removing the controller's neighbour entry", err)
	}
	// 3
	for _, p := range factoryErase {
		if err := os.RemoveAll(e.dev(filepath.Join(e.base, p))); err != nil {
			must("erasing "+filepath.Join(e.base, p), err)
		}
	}
	e.sync()
	// 4
	_, err := e.run.Run(ctx, "lua", "-l", "luci.model.app_cloudfirm", "-e", configFactory)
	must("config_factory", err)
	// 5
	if _, err = e.run.Run(ctx, "reboot"); err == nil {
		if len(errs) > 0 {
			e.logf("factory default: rebooting, after: %v", errors.Join(errs...))
		}
		return nil
	}
	must("reboot", err)
	return errors.Join(errs...)
}

// factoryErase is what a factory default deletes in the state directory
// (the reset handler's fallback deletes the same list): the session, the
// controller pin, the rescue keys, bcmwifi's last-good Wi-Fi (the site's
// SSIDs and passphrases), the spectrum scan and the alive record.
// events.log stays.
var factoryErase = []string{sessionSub, controllerFile, rescueKeysFile, wifiStateSub, spectrumFile, aliveFile}

// pinnedIP is the controller's address in controller.json ("" none).
func pinnedIP(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var p ctlPin
	if json.Unmarshal(b, &p) != nil || p.IP == "" {
		return ""
	}
	return p.IP
}

// stopAgent stops the running agent and holds its lock until the process
// ends (the reboot): through the image's init script when there is one,
// else SIGTERM to the PID file's process, SIGKILL after wait.
func stopAgent(ctx context.Context, root, runDir string, run runner, wait time.Duration, logf func(string, ...any)) error {
	rd := filepath.Join(root, runDir)
	if l, err := acquireLock(rd); err == nil {
		heldLock = l // no agent ran
		return nil
	}
	pid := 0
	if b, err := os.ReadFile(filepath.Join(rd, pidName)); err == nil {
		pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
	}
	if _, err := os.Stat(filepath.Join(root, agentInit)); err == nil {
		if _, err := run.Run(ctx, agentInit, "stop"); err != nil {
			logf("factory default: %s stop: %v", agentInit, err)
		}
	} else if pid > 1 {
		syscall.Kill(pid, syscall.SIGTERM)
	}
	end := time.Now().Add(wait)
	killed := false
	for {
		if l, err := acquireLock(rd); err == nil {
			heldLock = l
			return nil
		}
		if time.Now().After(end) {
			if killed || pid <= 1 {
				return fmt.Errorf("the agent still holds %s after %s", filepath.Join(rd, lockName), wait)
			}
			logf("factory default: the agent (pid %d) did not stop in %s: SIGKILL", pid, wait)
			syscall.Kill(pid, syscall.SIGKILL)
			killed, end = true, time.Now().Add(5*time.Second)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// heldLock is the agent's lock the factory default holds until the reboot.
var heldLock *instanceLock

// firmwareCLI runs `udeco-ap -factory-default` (true: it ran; the process
// ends after it).
func firmwareCLI(cfgPath string) bool {
	if !*factoryDefaultFlag {
		return false
	}
	run := execRunner{timeout: 2 * time.Minute} // config_factory takes a while
	e := fdEnv{root: "/", base: stateBase(cfgPath), runDir: unit.RunDir, run: run, logf: log.Printf,
		stop: func(ctx context.Context) error {
			return stopAgent(ctx, "/", unit.RunDir, run, 20*time.Second, log.Printf)
		},
		sync: func() { syscall.Sync() }}
	if err := factoryDefault(context.Background(), e, *factoryReasonFlag); err != nil {
		log.Printf("udeco-ap: factory default: %v", err)
		os.Exit(1)
	}
	return true
}

// spawnFactoryDefault starts `udeco-ap -factory-default` in its own session
// (it outlives the agent it stops). Tests replace it.
var spawnFactoryDefault = func(cfgPath, reason string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "-factory-default", "-reason", reason, "-config", cfgPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

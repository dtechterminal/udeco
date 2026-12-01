// SPDX-License-Identifier: GPL-2.0-or-later

// udeco-ap runs on a rooted TP-Link Deco X20 and presents the unit to UniFi
// Network as a U6-Lite (UAL6) with its own MAC and IP
// (docs/deco/agent-design.md). Usage:
//
//	udeco-ap [-config /tp_data/udeco/udeco-ap.json]
//	udeco-ap -rescue-sshd [-rescue-port N] [-config /tp_data/udeco/udeco-ap.json]
//
// -rescue-sshd serves the key-only rescue SSH alone (rescue.go): no lock,
// no takeover, no Enforce. deploy/rescue.sh starts it while no agent runs.
//
// udeco firmware builds (tag udecofw, fwmode_udecofw.go) also take
// `udeco-ap -factory-default [-reason button]`: the factory default of the
// reset button and of the controller's setdefault (factory_udecofw.go).
//
// Modes: observe (takeover=false, the default) reads the unit with
// internal/wl and informs; nothing on the unit changes, and controller
// actions and the controller's Wi-Fi plan are only logged. Takeover lets
// internal/decosys stop TP-Link's software (and, with egress, firewall the
// unit's own traffic), then internal/bcmwifi brings up the controller's
// Wi-Fi (apply=true; apply=false only logs the plans) and carries out
// locate, LED, kick, block, scans and restart.
//
// Safety: SSH adoption listens on sshd_port (decosys.DefaultSSHDPort unless
// the config names another) and only accepts console_ip; port 22 (the
// unit's dropbear, used by TP-Link's mesh) is never touched. SIGTERM stops informing and leaves Wi-Fi as it is (rate limits
// and the flow cache off for them included; flowcache.go). When an apply
// or rollback leaves Wi-Fi with TP-Link, TP-Link's services are restored and
// the agent observes until the marker /tp_data/udeco/force-observe is
// removed (it survives reboots); so does a crash loop (5 starts in 10
// minutes), each only while the controller is absent (no inform answered
// for 10 minutes and nothing answering ARP for it: ctlid.go). Firmware
// upgrades are acknowledged and faked, never downloaded.
// Passphrases and keys are never logged.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/dtechterminal/udeco/internal/unit"
)

func main() {
	cfgPath := flag.String("config", DefaultConfigPath, "agent config (JSON)")
	rescue := flag.Bool("rescue-sshd", false, "serve only the key-only rescue SSH (no takeover, no Enforce)")
	rescuePort := flag.Int("rescue-port", 0, "with -rescue-sshd: listen on this port instead of rescue_port (the boot watchdog's link-local rescue beside a running agent)")
	flag.Parse()
	os.Setenv("PATH", agentPATH)
	log.SetFlags(log.Ldate | log.Ltime)
	if firmwareCLI(*cfgPath) { // udeco firmware's -factory-default (fwmode_udecofw.go)
		return
	}
	if *rescue {
		if err := rescueSSHD(*cfgPath, *rescuePort); err != nil {
			log.Fatalf("udeco-ap: %v", err)
		}
		return
	}

	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("udeco-ap: %v", err)
	}
	// udeco firmware's fixed keys (fwmode_udecofw.go), before the log is
	// set up: one of them is the log's destination
	fwNotes := firmwareConfig(cfg)
	setupLog(cfg.Log, os.Stderr)
	for _, d := range cfg.deprecations() {
		log.Printf("udeco-ap: %s", d)
	}
	for _, d := range fwNotes {
		log.Printf("udeco-ap: %s", d)
	}
	if cfg.jio() {
		os.Setenv("PATH", jioPATH)
	}
	if err := run(cfg, stateBase(*cfgPath)); err != nil && !errors.Is(err, context.Canceled) {
		log.Printf("udeco-ap: %v", err)
		os.Exit(1)
	}
}

func run(cfg *Config, base string) error {
	lock, err := acquireLock(unit.RunDir)
	if errors.Is(err, errRunning) {
		log.Printf("udeco-ap: %v; exiting", err)
		os.Exit(1) // R6: a second start exits non-zero
	}
	if err != nil {
		return fmt.Errorf("lock: %w", err)
	}
	defer lock.release()
	log.Printf("udeco-ap: %s", applyLimits("/proc"))

	o := options{root: "/", base: base, runDir: unit.RunDir, logf: log.Printf}
	o.forceObserve = startGuard(cfg, "/", base, unit.RunDir, time.Now(), log.Printf)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	a, err := newAgent(cfg, o)
	if err != nil {
		return err
	}
	return a.run(ctx)
}

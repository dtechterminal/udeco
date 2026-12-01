// SPDX-License-Identifier: GPL-2.0-or-later

//go:build udecofw

package decosys

// udeco firmware (docs/deco/firmware-design.md §4): the image is the
// agent's, not TP-Link's. Most of TP-Link's services are stripped from it
// (firmware/deco-x20/strip.txt), but phase 1 keeps some, until a bench
// unit shows the image runs without them (strip.txt's VERIFY), and some of
// those change the radios, the clients or the LED under the agent: a UniFi
// AP has no foreign daemon doing that. Enforce stops exactly those, as the
// stock deployment's takeover does (services_stock.go has the reasons), and
// nothing else: management, cloud, IoT and the web UI are not in the
// image. wan (wanDetection) starts at boot and moves the Ethernet ports
// into br-lan once it has decided the unit is an AP; by the time the boot
// gate opens that is done (and phy_restore has powered the PHYs up), so it
// is stopped with the rest, as the stock deployment's takeover does: a
// later run would only move a port through br-wan again.
//
// Every target is noRestore: Restore starts none of them again (there is
// no TP-Link stack to hand back to, I3), and kill targets never restart
// anyway. The procd triggers that rebuild Wi-Fi or reboot on a config
// change go too; nothing re-registers them.
var (
	phaseFirst []target

	phaseRestarters = []target{
		{init: "awn", procs: []string{"awnd"}, procd: true, noRestore: true,
			why: "bounces radios, changes chanspec, runs repacd restart and wifi reload"},
		{init: "sync-server", procs: []string{"sync-server"}, procd: true, noRestore: true,
			why: "mesh config sync; runs sync-check and hotplug-call"},
	}
	phaseDaemons = []target{
		{init: "start_nrd", procs: []string{"start_nrd", "bcm_nrd_check_acs"}, kill: true,
			why: "loops until it can run nrd restart"},
		{init: "nrd", procs: []string{"nrd"}, procd: true, noRestore: true, why: "band steering: deauths and driver MAC deny lists"},
		{init: "wpsd", procs: []string{"wpsd"}, procd: true, noRestore: true, why: "WPS; reloads on wifi config"},
		{init: "conn-indicator", procs: []string{"conn-indicator"}, procd: true, noRestore: true, why: "probes the internet, drives the LED"},
		{init: "server-probe", procs: []string{"server-probe"}, procd: true, noRestore: true, why: "WAN probe"},
		{init: "tsched", procs: []string{"tsched"}, procd: true, noRestore: true, why: "scheduler: LED night mode, reboot schedule, flash writes"},
		{init: "wan", procs: []string{"wanDetection"}, noRestore: true, why: "WAN port detection: moves the Ethernet ports through br-wan; restarts imsnoop/iptv"},
	}
	phaseKills = []target{
		// Keep /tmp/acsd2_channel_select_done: without it bcm_service would
		// start acsd2 again.
		{init: "acsd2", procs: []string{"acsd2"}, kill: true, why: "moves channels at runtime"},
		{init: "sync-check", procs: []string{"sync-check"}, kill: true, why: "runs repacd start"},
		{init: "tddp", procs: []string{"tddp"}, kill: true, why: "TP-Link debug protocol listener"},
		{init: "update_dst_from_ap", procs: []string{"update_dst_from_ap"}, kill: true,
			why: "polls the master for the time zone forever"},
	}

	// the same procd config triggers as the stock deployment's
	// (services_stock.go): wifi's reload runs repacd restart, sysmode's
	// reboots on a mode change, leds_night_mode undoes a UniFi LED off
	triggerServices = []string{"wifi", "sysmode", "guest_eth", "guest-schedule", "guest-bandwidth",
		"leds_night_mode", "time_settings"}
)

// manageResetButton: udeco firmware ships its own /etc/rc.button/reset
// (firmware/deco-x20/overlay; a hold runs the factory default, a press
// opens the rescue), so the agent never installs the stock deployment's
// wrapper over it (button.go resetNeeded).
const manageResetButton = false

// dhcpOwnsLAN: on udeco firmware every address on br-lan has one owner in
// the agent: the lease is its DHCP client's (internal/dhcpc), the
// link-local fallback its lanFallback's. netifd runs proto none and
// smartipd is stripped, so nothing else puts a routable address there,
// and B5's 192.168.0.1/22, the stock reason for deleting what lies outside
// the LAN, is not re-added by netifd. addrSteps (watch.go) deletes only
// forbidden addresses (the gateway's, the controller's, TPLinkDefaultIP):
// the client adds a new lease before it deletes the old one, so another
// address can be a new lease in another subnet that the agent has not
// been told about yet, and deleting it would leave the unit on link-local
// until the next renew.
const dhcpOwnsLAN = true

// stockBootHook: udeco firmware starts the agent and the boot watchdog
// from the image's own rc.d links (/etc/init.d/udeco and udeco-rescue,
// procd respawns both), and udeco-defaults deletes the stock deployment's
// hooks at every boot (firewall includes and cron lines under /data or
// /tp_data, I6). So the crontab step never adds the persist line and drops
// every line that runs from /data or /tp_data (cron.go), and the hook
// watch reports a missing rc.d link or a stock hook that came back
// (watch.go).
const stockBootHook = false

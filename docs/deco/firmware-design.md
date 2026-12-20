# udeco firmware: the Deco X20 V2 as a real UniFi AP

Status: built for phase 1. Three X20 V2 units have run udeco firmware since 2026-12-01 (v0.3.9's last release candidate, and the releases since); the first image to run on a unit was rc.2 (Bedroom, section 3.1). Section 14 lists what was built, what is built but gated off, and what is not built; "As built" notes in the sections below record where the build differs from the design. It builds on the owner's firmware plan (gist `udeco-firmware-plan.md`, which covers the image format, checksums, strip list and partition map) and on what the 2026-11-29 outage taught us. Where this document and the gist disagree, section 1 lists each difference and why.

## 0. Goal and invariants

The unit should be indistinguishable from a UniFi AP to the UniFi Network app across the whole device lifecycle:

**factory default → pending adoption → adopting → provisioning → connected → (disconnected: keeps serving) → upgrading → forgotten / reset → pending adoption**

Invariants. Each one has an acceptance test in section 12.

| # | Invariant | Why |
|---|---|---|
| I1 | Nothing on the boot path can block the rc.d chain, leave the Ethernet PHYs powered down, or leave br-lan without an IPv4 address. | The outage: a foreground include at S45 kept S84 (phyLinkUp) and S99 (done_boot) from ever running. |
| I2 | The reset button works from the moment its handler can run, whatever state the boot or the agent is in. | It was gated on `/tmp/done_boot`. |
| I3 | Once the unit has been adopted, it never stops serving its last-good configuration because the controller is silent. There is no TP-Link stack to hand back to. | The owner's hard rule. A UniFi AP keeps serving when the controller is down. |
| I4 | The unit trusts a controller only by its authenticated replies. An address alone is not enough: a bootloader can answer ARP for 192.168.0.1. | The CFE ARP hijack. |
| I5 | Break-glass access is the owner's SSH public key only. There is no telnet, no root password and no open shell. | Telnet 20023 with `/bin/sh` is open on the patched units today. |
| I6 | A CFE flash of stock firmware returns the unit to 100 % stock. udeco keeps only inert data in `/tp_data`: no executables and no hooks in user-config. | The gist's rule 8, kept as it is. A unit that ran the stock-firmware deployment before it was flashed keeps that deployment's files (section 2, State), so a CFE flash of stock brings that deployment back with it. |
| I7 | Only a udeco image signed with the udeco key is ever flashed. Ubiquiti images are never flashed. | The controller will push UAL6 firmware. |

## 1. Differences from the gist

| Gist | This design | Reason |
|---|---|---|
| Its own discovery: a UDP broadcast on a port to be decided, plus mDNS `_udeco._tcp`, with a "udeco controller" on the UCG. | UniFi's own discovery and adoption (section 3). The controller is the stock UniFi Network app. | The UI then shows "Pending adoption" by itself; nothing has to be written on the UCG. |
| `emergency_root` (S01) deletes udeco on every boot. | Dropped. The agent lives in the read-only rootfs and starts as a procd service; the image puts nothing in `/tp_data` to remove. A boot watchdog takes its place (section 7). | Deleting udeco on every boot is the custom image's emergency fix, not a design. |
| `persist_root` (S46): telnetd `-l /bin/sh`, `SysAccountLogin on`, tmpsvr security off. | Dropped in every build. Every build gets the key-only rescue SSH instead (section 9); development builds also keep TP-Link's dropbear, key-only. | I5. Telnet gives an unauthenticated root shell to the whole LAN and the Wi-Fi. |
| "Root password set at build time as fallback." | No password, in any build. | I5. A password baked into the image is the same on every unit. |
| Reset: kill the agent, remove state.json, `jffs2reset -y`, reboot. | The same idea, as a UniFi factory default (section 6). The user-config reset uses TP-Link's own call. | Stock resets with `lua … app_cloudfirm.config_factory()` (`etc/rc.button/reset`). Whether `jffs2reset` applies to the X20's user-config is unverified. |
| Reset on stock firmware with udeco deployed (the branch `fix/deco-controller-loss` work) removes udeco and runs TP-Link's reset. | Kept for the stock-firmware deployment only. On udeco firmware, reset is a factory default into pending adoption. | Two products: stock plus udeco must be able to go back to TP-Link; udeco firmware has no TP-Link to go back to. |
| Updates: `mtd write` to the inactive slot, then swap the CFE slot (to be investigated). | The UniFi `upgrade` command, accepting only a signed udeco image. No flash write until A/B selection is proven on hardware (section 8). | I7. A half-understood slot switch is a brick. |
| `repacd`/`wifi` are kept and required for SSID bring-up. | Phase 1 keeps them. udeco already drives the Broadcom radios and its own hostapd (`internal/bcmwifi`), so phase 3 tests stripping them. | The agent should own Wi-Fi alone, as on a UniFi AP. |
| `phy_restore` (S12) powers the PHYs back up right after phyLinkDown. | Kept, and udeco's PHY sweep covers it at runtime (section 7). | Defence in depth for I1. |

## 2. Roles in the rootfs

| Piece | Path | Starts | Notes |
|---|---|---|---|
| Agent | `/usr/sbin/udeco-ap` (squashfs) | procd service `/etc/init.d/udeco` with `procd_set_param respawn 3600 5 0` | Never from a firewall include. The init script's `start()` only queues the procd instance and returns at once (I1). |
| Boot watchdog | `/usr/sbin/udeco-rescue` (shell, squashfs) | `/etc/init.d/udeco-rescue` at S13, as its own procd instance | It is `deploy/rescue.sh`, made into `/usr/sbin/udeco-rescue` at build time by `tools/deco-fw/gen-rescue.sh` with checked substitutions. It does not depend on the Go binary. As built it starts at S13, not at the agent's S90: a watchdog that starts after a stalled boot step never sees the stall. |
| Reset handler | `/etc/rc.button/reset` (squashfs) | procd button hotplug | The udeco handler with no done_boot gate and hold timing in ms (`internal/decosys/reset.sh`), rewritten for the firmware semantics in section 6. Firmware builds of the agent never install the stock deployment's wrapper over it (`internal/decosys/services_udecofw.go`, `manageResetButton`). |
| PHY restore | `/etc/init.d/phy_restore` (S12) | rc.d | From the gist. It uses phyLinkUp's own power-up calls, in the background. The build drops stock's `phyLinkDown_again` rc.d link (S26), which would power the PHYs down again until S84. |
| Network defaults | `/etc/init.d/udeco-defaults` (S24), `/etc/udeco/uci-defaults` | rc.d, before network (S25) | Sets sysmode AP and `network.lan.proto=none` (the agent's own DHCP client holds the lease, section 3.1) in the RAM copy of UCI at every boot. TP-Link keeps its settings encrypted in user-config, so the image re-asserts udeco's values instead of baking them in (open question 6). Each line of `uci-defaults` is its own uci call, so a delete of an option the unit lacks fails only that line. It also deletes, in RAM, every firewall include whose script is under `/data` or `/tp_data`, and every cron line that runs one. A unit flashed from the stock deployment still has that deployment's `/data/persist_shell.sh` include in user-config, which S45firewall would otherwise run to start the stock agent from `/tp_data`. The agent keeps it that way. Firmware builds of its crontab step never add the stock deployment's persist line and drop every cron line that runs from `/data` or `/tp_data`; none of them goes to the TP-Link backup that Restore writes back. Its boot-hook watch (`hook`) reports a missing `/etc/rc.d/S90udeco` or `/etc/rc.d/S13udeco-rescue` link, or a stock hook that came back, instead of asking for the stock include (`internal/decosys/services_udecofw.go`, `stockBootHook`). |
| Lease hand-off | `/etc/udhcpc.user` | sourced by netifd's `dhcp.script` | A fallback: lan is `proto none`, so netifd runs no udhcpc and the agent's own client writes `/tmp/udeco/lease.json`. Should a config still run a netifd udhcpc on lan, this writes its lease there (section 3.1). |
| State | `/tp_data/udeco/{session/,controller.json,events.log}` | n/a | Inert data only (I6): firmware builds of the agent write no executable there, and nothing on udeco firmware runs one from there. Nothing checks for or removes one either. A unit flashed from the stock-firmware deployment keeps that deployment's files on flash (`/tp_data/udeco/udeco-ap`, `udeco-ap.gz`, `start.sh`, `rescue.sh`, `reset.sh`, and `/data/persist_shell.sh` with `/data/dropbear`); they stay inert only because `udeco-defaults` deletes, in RAM at every boot, the firewall include and cron lines that would run them. udeco's factory default (section 6) does not erase them, so a CFE flash back to stock runs that deployment again unless they were removed by hand first. |
| Owner rescue keys | `/etc/udeco/rescue_authorized_keys` (squashfs) plus an optional `/tp_data/udeco/rescue_authorized_keys` | n/a | The baked-in keys are the floor that a factory reset cannot remove. `tools/deco-fw/build.sh --rescue-keys FILE` installs them; without it the file is a placeholder that admits no one. The release pipeline bakes in `firmware/deco-x20/rescue_authorized_keys.pub`, the owner's committed public keys, and a tag fails while that file holds none (`tools/deco-fw/ci-build.sh`). The agent and `udeco-ap -rescue-sshd` read both files (`cmd/udeco-ap/rescue.go`, `rescueKeyFiles`). |

## 3. Discovery and finding the controller

A UniFi AP in factory default:
1. gets an address over DHCP on br-lan;
2. announces itself with UniFi L2 discovery;
3. informs to `http://unifi:8080/inform` with the factory key.

The controller lists it as pending adoption.

**3.1 Address.** In factory default and in managed mode alike, br-lan runs udeco's own DHCP client: R20, which replaces smartipd. It sets address and lease only; it never adds routes or DNS beyond what the agent needs. If there is no lease after 60 s, the unit uses `169.254.x.y/16` from the MAC (I1) and keeps retrying. It never holds 192.168.0.1: `watch.go`'s rule stays. On udeco firmware that address watch (`addrSteps`, `dhcpOwnsLAN`) deletes only forbidden addresses from br-lan (the gateway's, the controller's and 192.168.0.1), never one outside the old LAN as on stock: the client adds a new lease before it removes the old one, so such an address can be the new lease. After a delete it re-adds the lease only when the lease shared the deleted address's prefix (the kernel dropped it as a secondary).

As built (`internal/dhcpc`, `cmd/udeco-ap/dhcp_udecofw.go`), from v0.3.9-rc.3: the agent's client always holds the lease. The image has no smartipd (`strip.txt`), and `udeco-defaults` sets `network.lan.proto=none`, so netifd brings br-lan up with no address and runs no udhcpc. rc.2 kept smartipd and the client deferred to it; on Bedroom (2026-11-30) smartipd never started udhcpc, because it starts one only on events from TP-Link's daemons, so the unit sent no DHCP at all and never informed. Without a lease in AP mode, smartipd would also turn on a DHCP server of its own on 192.168.0.1. The client writes the lease to `/tmp/udeco/lease.json` (`internal/discovery` `LeaseInfo`) at every bind and renew. The image's `/etc/udhcpc.user` still writes it for a netifd udhcpc, should a config run one; the agent's client waits while one holds br-lan.

Link-local, when DHCP dies (I1). Each layer works without the others:
- **Supervised client.** `dhcpSupervise` starts the client again 10 s after it ends for any reason except the agent's stop: br-lan missing at start, a socket that will not open, a panic, or a socket that is gone. netifd rebuilding br-lan gives it a new ifindex and leaves the packet socket on the old one, which fails one receive and then only times out; so every 5 s the run compares br-lan's ifindex with the one its socket was opened on and ends when br-lan is gone or new, and `dhcpc` ends `Run` after 5 receive errors or 5 send errors in a row. Before rc.3 the client logged forever and never heard a reply again. An end is an event in `events.log` (flash) when it starts a streak or changes the reason, or after a run that lasted 10 min; the same reason again is a log line, with one event an hour counting the ends logged only, and no more than 3 end events an hour (`dhcpEnds`), so a fault that ends a run every ~70 s (br-lan administratively down fails every send) does not rewrite the ring all day. Reasons are compared with their numbers taken out (`dhcpEndClass`: br-lan made anew carries a new ifindex each time), and a kind of reason not yet written that hour is written once over the cap, so a panic after three br-lan rebuilds still reaches flash. Every bind and renew adds the leased address again ("File exists" is the usual, quiet answer), so a lease inherited from `lease.json` or renewed after its address went is put back on br-lan.
- **Link-local guard.** `lanFallback` runs whoever holds the lease and whatever state the client is in. Once br-lan has had no routable IPv4 for 60 s, it puts the MAC's `169.254.x.y/16` on br-lan, and takes it off once a routable address has been there for two readings, whoever put it on (an earlier agent, the boot watchdog, decosys). It is the address's one owner: the agent's client is given no link-local address, and keeps a lost lease's address until a new lease replaces it. It records that address in `/tmp/udeco/lease.json.held` (the CIDR alone, which discovery does not read), so a client run that starts after the agent or the client restarted still removes it once a new lease is on; otherwise a new lease in another subnet would leave both on br-lan, and the stale one could become the unit's address. Routable means not link-local and not another host's address: TP-Link's 192.168.0.1 or the controller's. The fallback is never the unit's address: the inform reports, and decosys is told, br-lan's first routable IPv4.
- **Agent rescue.** With no routable IPv4 for 300 s, the agent opens its rescue SSH (`rescueNoAddr`, port 2022). The egress fence allows `169.254.0.0/16`, as it allows `fe80::/10`.
- **Boot watchdog.** `udeco-rescue` (`deploy/rescue.sh`) opens on the same condition (`NOADDR`). It puts the link-local address on, tries DHCP once every 300 s (a lease takes the link-local address off again; the try is one-shot and nothing renews its address while the agent is down, so when the agent holds no `/tmp/udeco/lease.json` the watchdog records the address in `/tmp/udeco/lease.json.held`, and the agent's client takes it over once it runs: its first bind keeps it when the server gives the same address and removes it otherwise), and, with the agent alive, runs its own `udeco-ap -rescue-sshd -rescue-port 2023` beside the agent's server (the next port up when `rescue_port` or `sshd_port` is 2023). That gives a way in over `169.254.x.y` or `fe80::` that does not depend on the agent's rescue decision; on rc.2, the agent's decision never opened. When the agent stops or starts, or a lease closes the rescue, the watchdog drains that server rather than killing it: its listener closes at once and it exits once the owner's sessions end (at most 1 h), so the session used to repair the unit is not cut. A key taken out of the keys file still ends its sessions while it drains, and its log moves to `/tmp/udeco/rescue-sshd.drained.log`, so the next server's log, whose tail goes into an event when that server ends, is its own. A server stopped by a SIGTERM from elsewhere takes itself out of the watchdog's pid file, so the watchdog starts one that listens; `deploy/deco-ap.sh` stops only the agents. The watchdog reads the config the agent reads, picked as `/etc/init.d/udeco` picks it (`/tp_data/udeco/udeco-ap.json`, else the image's `/etc/udeco/udeco-ap.json` from `build.sh --config`), for `rescue_port`, `rescue_open`, `sshd_port`, `inform_url` and `console_ip`, and passes it to its server with `-config`.

The agent's client adds a default route when there is none, so the updater has a way out. That goes beyond "address and lease only".

**3.2 L2 discovery (new, `internal/discovery`).**
- Send the UniFi discovery TLV announcement (UDP 10001) on br-lan: every 10 s while unadopted, and as a reply to discovery requests at any time.
- Announce the same identity the inform payload reports: MAC, IP, model UAL6, firmware version, hostname, uptime.
- Port the TLV format from an existing open implementation or from captures of a real UAL6. Take nothing from Ubiquiti binaries.
- A test compares udeco's packet with a captured UAL6 announcement field by field.

As built (`internal/discovery`, `cmd/udeco-ap/ctlfind.go`): the agent replies to v1 and v2 probes from LAN sources, rate-limited, and announces with v2 command 0x06 every 10 s while unadopted, to br-lan's directed broadcast and 233.89.188.1. The TLV format comes from public sources only, as the package doc lists them. The golden tests are built from those sources: no UAL6 capture exists yet, so the comparison with a real UAL6 is still to be done (open question 4). The socket opens only on the unit itself. A test agent never opens UDP 10001, and its announcements go back to its own socket.

**3.3 Which inform URL, in priority order.**
1. **Adopted:** the inform URL in the session (set by `setparam` or `set-inform`).
2. **DHCP option 43** (UniFi sub-option 1, the controller IP) from udeco's own client.
3. **DNS:** `unifi` resolved through the DHCP-supplied resolver.
4. **The last controller seen through L2 discovery replies,** if any.
5. **`config.inform_url`**, which defaults to `http://unifi:8080/inform`. Firmware builds no longer default to `192.168.0.1`.

As built (`cmd/udeco-ap/ctlfind.go`, firmware builds only; the stock deployment keeps its session URL and an IPv4 `inform_url`):
- Names are resolved only through the lease's DNS servers. With no lease, no lookup is made. The inform client itself never resolves a name (`cmd/udeco-ap/post.go`).
- Unadopted, a source left unanswered 3 times in a row gives way to the next one.
- Adopted, the session URL is used while the controller answers. Only after the reach window of silence does every other inform try a source on another host. That URL becomes the session's only if its reply decodes with the device key (I4).

**3.4 Controller pinning (I4).** The `ctlid.go` work on `fix/deco-controller-loss` moves in as it is:
- **Pin only after an authenticated reply:** the {IP, MAC} pin is learned only from a reply that decodes with the device key.
- **Keep it in the ARP table:** a permanent neighbour entry holds the pinned MAC, and anything else answering for that IP is logged as an impostor.
- **Track presence:** the controller is classed as answering, present, impersonated or absent.
- **Before adoption, the factory key proves nothing.** Pending informs go to whatever the URL resolves to, as on a real AP. Adoption itself is the trust step, done from the UI.

## 4. Adoption

This is the same as a UniFi AP; most of it exists in `internal/device/session.go` and `cmd/udeco-ap/agent.go`.

- **L3 adopt.** The UI's Adopt makes the controller answer the next factory-key inform with `setparam` (authkey, cfgversion, mgmt_cfg). This exists: `Session.setparam` takes a new key only while it is still on the factory key. After the first reply under the device key, the agent never falls back to the factory key (`agent.go:1246`). It saves state, pins the controller and provisions.
- **SSH adopt.** Port **22**: the firmware owns port 22, because TP-Link's dropbear is stripped from production builds.
  - **Unadopted:** the default device credentials give the adopt shell from `internal/device/sshadopt.go`. It understands `set-inform`/`mca-cli-op set-inform` and `info`, and is not a real shell.
  - **Adopted:** the site's Device SSH Authentication credentials, when the site enables them, through `sitessh.go`.
  - **Port 2222** goes away in firmware builds; it existed only because TP-Link's dropbear held 22.
  - **As built:** a freshly flashed unit has no config, so it starts on the firmware defaults (`cmd/udeco-ap/config.go`, `loadConfig`): `inform_url` `http://unifi:8080/inform`, `sshd_port` 22, no `console_ip`, and takeover and apply forced on (`firmwareConfig`, which also turns `"log": "stderr"` into `syslog`: procd sends the agent's stderr to logd only for a crash's trace, `procd_set_param stderr 1`). While the unit is unadopted, the adopt SSH admits the host its informs go to, besides `console_ip`, with any password and for `set-adopt`/`set-inform` only (`cmd/udeco-ap/agent.go`, `adoptFrom`). So the controller's SSH adopt after Adopt in the UI works, as well as the L3 adopt. Once adopted, it admits nobody new. Admitting the whole LAN with the default credentials, as a UniFi AP does, stays undecided (open question 13). The state is always in `/tp_data/udeco`, even when the agent reads the image's `/etc/udeco/udeco-ap.json`.
- **Provisioning.** This is today's takeover path: `system_cfg` goes through the Wi-Fi plan, is applied and verified, and is rolled back to last-good on failure (`wifi.go:458-498`). With no TP-Link services to stop, there is no foreign-state enforcement, so most of `decosys/services.go` drops out of firmware builds behind a build tag. As built: phase 1 still keeps TP-Link daemons that change the radios, the clients or the LED (awnd, sync-server, nrd, wpsd, conn-indicator, server-probe, tsched, plus acsd2 and sync-check as processes and the procd Wi-Fi triggers). The firmware stop list (`internal/decosys/services_udecofw.go`) stops exactly those, as the stock takeover does, and never starts them again.

## 5. Managed operation

The existing reply types and actions carry over unchanged:
- **Reply types:** `noop`, `setparam`, `cmd`, `reboot`.
- **Actions:** locate, kick, block and unblock, scans, spectrum and quick scans, guest auth, rate update.
- **Unchanged features:** stats, spectrum, roaming, band steering, min-RSSI, PPSK, RADIUS/RadSec, SNMP, LLDP, syslog.

These change in firmware builds:

| Area | Firmware behaviour |
|---|---|
| Observe mode | Gone. The unit is always in takeover, because there is nothing else to observe. |
| Crash loop | Exponential back-off (1, 2, 4 … 60 min) with the last-good Wi-Fi left running. It never writes an observe marker and never hands back. After 3 failed back-offs it reboots once, and then repeats the back-off. As built (`cmd/udeco-ap/crashloop_udecofw.go`): the one reboot is recorded in `/tp_data/udeco/crash-reboot` and not repeated until an inform is answered. The waiting agent serves the rescue SSH for the whole back-off (`crashWait`, as `udeco-ap -rescue-sshd`), because the boot watchdog starts no rescue server while a udeco-ap process exists. A session opened during the wait goes on in the agent that starts after it: its keys are still read (a key taken out ends it), the updater counts it, and it is ended 1 h after the wait at the latest (`keepBackoffRescue`). |
| Controller loss | Keep serving last-good indefinitely (I3). LED as a UniFi AP that has lost its controller. After `rescue_after_s` the rescue SSH opens. `HandBack`, `Restore` and `dropToObserve` are compiled out of firmware builds. As built: the agent's hand-back, observe and guard paths are in `cmd/udeco-ap/fwmode_stock.go` (stock builds only), and their firmware replacements in `cmd/udeco-ap/fwmode_udecofw.go` keep the takeover and request the rescue. `internal/bcmwifi` runs with `NoHandBack`: a rollback with no last-good that comes up leaves the radios as they are (`ErrNoHandBack`) and never restarts TP-Link's hostapd, and `HandBack` does nothing. TP-Link's stop list in firmware builds holds only the daemons a phase-1 image keeps that would change the radios, and none is restarted (`internal/decosys/services_udecofw.go`). An alternative inform URL tried while the controller is lost counts as answered only with a reply under the device key. An empty 200 does not count. |
| Resource limit | As today, the agent exits and procd respawns it, but the respawn is counted with the back-off above, never as observe. |
| `setdefault` (Forget in the UI) | A real factory default (section 6). Today it only resets the key (`session.go:654`). |
| `upgrade` | A real, signed udeco upgrade (section 8). Today it is faked (`session.go:627`). |

## 6. Factory default (reset button or `setdefault`)

| Trigger | Action |
|---|---|
| Button held ≥ 5000 ms (timed by the handler itself; works mid-boot, I2) | Factory default. |
| Button pressed < 5000 ms | Opens the rescue SSH for 30 min and blinks locate for 10 s. Nothing is erased. |
| Controller `setdefault` | Factory default. |

Factory default:
1. LED shows "resetting".
2. Stop the agent's Wi-Fi apply loop. Stop the agent with SIGTERM; its stop path removes the udeco firewall chains and the neighbour pin.
3. Delete `/tp_data/udeco/session/`, `controller.json`, any `/tp_data/udeco/rescue_authorized_keys`, and bcmwifi's last-good Wi-Fi (`state/`, the site's SSIDs and passphrases) with `spectrum.json` and `alive`, then `sync`. Keep `events.log` with its 64 KiB cap; it is the only post-mortem.
4. Reset user-config with TP-Link's own factory call (`config_factory()`), so NVRAM and UCI go back to the image defaults. udeco's defaults are baked into the image's default UCI, so this lands on udeco defaults, not TP-Link's.
5. Reboot. The unit comes back in factory default and pending adoption (section 3).

The agent binary and the baked rescue keys survive, because they're in the squashfs. The unit's host keys are regenerated, as on a UniFi AP.

As built: there is one implementation, `factoryDefault` in `cmd/udeco-ap/factory_udecofw.go`, run as `udeco-ap -factory-default -reason button|setdefault`. Both triggers use it:
- **setdefault:** the session hook starts it in its own session.
- **Button:** the image's reset handler runs it, and does the same steps itself only when the binary is missing or fails.

It also removes UDECO-IN, the egress chain, the login lock and the controller's neighbour entry directly, instead of relying on the stopped agent. Those steps and the LED are best effort, so their failures are only logged. Once the reboot is issued the factory default exits 0, so the handler never starts a second `config_factory()` while the unit shuts down. A short press opens the rescue for 30 min. The 10 s locate blink is not built.

## 7. Boot and supervision (I1)

- **Agent start.** `/etc/init.d/udeco` registers the procd instance and returns. The boot chain never waits for the agent.
- **Ethernet.** `phy_restore` (S12) powers the PHYs up right after phyLinkDown. The agent's PHY sweep (from `fix/deco-controller-loss`) powers up any profile port that has no carrier and its PHY off, with no log trigger and no boot hold beyond 600 s.
- **Boot watchdog (`udeco-rescue`).** It runs independently of the agent. If `/tmp/done_boot` is missing after 300 s, or the agent heartbeat (`/tmp/udeco/hb`) is older than 180 s, it:
  - powers the PHYs up;
  - makes sure br-lan has an IPv4 address (DHCP, otherwise 169.254);
  - opens the rescue port;
  - writes `events.log`.

  It never touches Wi-Fi.
- **Bounded auto-reboot.** If the boot is still stalled at 900 s and no rescue session is open, reboot once. A RAM-and-flash counter in `/tp_data/udeco/bootfail` caps this at 2 per hour. **Not built:** the watchdog (`deploy/rescue.sh`) never reboots. The only automatic reboot is the agent's single crash-loop reboot (section 5).
- **No hardware watchdog.** `CONFIG_WATCHDOG` is unset and the bootfs is never modified, so everything above is software-only. Section 13 has the risk.

## 8. Firmware upgrade (I7)

The UniFi `upgrade` command carries a URL and a version.
- **The UI's normal upgrade button** sends Ubiquiti's UAL6 image. The agent recognises it as not a udeco image and never downloads past the header. It reports "upgrade not applicable" in the event stream and keeps reporting its real version. To keep the controller from looping, the reported version tracks a udeco version scheme that the controller treats as current.

  Observed (Network 11.1.61): the controller offers an upgrade whenever the reported version is below its firmware feed's for the model, and its nightly auto-upgrade sends it. Refusing the command keeps the prompt. So the command gets the faked upgrade: the offered version is reported from then on, and the prompt goes.
- **A udeco upgrade** comes from the UI's custom-URL upgrade, or from the controller-side tool. The URL points at a udeco update bundle:
  - an image;
  - a manifest with model, version and SHA-256;
  - an ed25519 signature over the manifest, made with the udeco release key, whose public half is baked into the rootfs.

  The agent downloads to `/tmp` only after checking free RAM, which needs about 2× the image. It verifies the signature and hash, then writes.
- **The write path is gated on hardware proof:**
  - **Phase A (until A/B is understood):** no on-unit flash writes. Upgrades happen by CFE recovery only, and the agent only reports.
  - **Phase B (once CFE's slot selection is documented and tested on a bench unit):** write `rootfs_update` and `bootfs_update` (inactive), verify by reading back, flip the slot flag, then reboot.
  - **Boot-health commit:** the new slot counts as good only after an authenticated inform within 10 min of boot. Until then, a second boot falls back.
- **Never:** `mtd write` to the active slot, `nvrammanager -u` (it is RSA-checked, for stock only), or anything from a URL whose signature doesn't verify.

**As built** (`cmd/udeco-ap/update.go`, `internal/fwupdate`; config keys `update_channel`, `update_repo`, `update_check_s`, `update_flash`):
- **Upgrade command.** A URL is taken only when its last path element is the canonical name of this device's udeco bundle (`udeco-fw-deco-x20-<version>.bin`, its `.manifest.json` or its `.sig`; the agent gzip on stock firmware) and its host is GitHub (HTTPS) or a literal LAN IPv4 address. The manifest (at most 64 KiB) and the signature come first and are verified against the release key embedded in the agent (`firmware/deco-x20/release-signing.pub`; the placeholder refuses everything); the image is fetched only after that, to `/tmp`, held to the manifest's size and SHA-256 as it streams in. Any other URL, Ubiquiti's UAL6 image included, is never fetched at all, not even its header: it gets the session's faked upgrade on both builds: an event, the offered version reported from then on, and a faked reboot (TP-Link's firmware is untouched). rc.7 and earlier firmware refused it and kept the running version, and the Network app kept offering the upgrade.
- **The upgrade prompt (observed 2026-12-01, Network 11.1.61):** Bedroom re-adopted as a U6MP reported the catalogue's 7.0.103, below the feed's 8.8.16, so the app showed the upgrade and auto-upgrade (hour 3) sent it; the Decos reporting 6.7.60 (above the UAL6 feed's 6.7.58, from the stock-era faked upgrade) showed none. Hence the faked upgrade on firmware too.
- **GitHub releases.** Every `update_check_s` (21600 s, ±10 %) while `update_channel` is `stable`: `GET https://api.github.com/repos/<update_repo>/releases/latest`, anonymous, `User-Agent: udeco-ap`, the ETag kept (a 304 costs no rate limit), a 403/429 waits for the reset. The release's assets for this device and build are taken as above; a version not newer than the running one, below the bundle's `min_from_version`, or one the launcher rolled back, is skipped. The four hosts (`api.github.com`, `github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`) are resolved through the lease's DNS servers or the gateway, and the egress firewall gets one tcp/443 hole per address for that check only. TLS is Go's own verification, against the system's CAs or, on the stock rootfs, which has no CA store, the agent's embedded roots (`internal/fwupdate/roots.pem`: the USERTrust/Sectigo, ISRG and DigiCert roots GitHub's chains end in).
- **Gate.** Nothing is fetched or installed unless the unit is adopted, a reply under the device key came in the last 10 min, `/tmp/done_boot` exists, no rescue SSH session is logged in, memory is not short (R4), the clock is set, and no other update is in progress; each is asked before the network is opened and again before the install.
- **The installer (2026-12-02): the stock `bcm_flasher`.** `internal/fwupdate/flasher.go` (`FlasherInstaller`) writes a verified image with the stock firmware's own `/sbin/bcm_flasher <image> 26607636 6164` (size and offset from `fwbundle.FlasherArgs`: the bootfs start, through the WFI CRC and 16 bytes of its metadata). It writes the slot that did not boot and bumps CFE's sequence, as the stock updater does, so udeco switches no slot itself; every udeco update of the owner's units since 2026-12-01 went this way by hand. Only `Image flash complete` in its output counts; then a trial record is written and the unit reboots. The image's first reply under the device key confirms it (event); a unit that comes back on another version records that version as failed, never offered again. bcm_flasher keeps no way back: an image that boots but never reaches the controller stays (rescue SSH, recovery mode).
- **The user decides (`update_flash`):** `notify`, udeco firmware's default: a verified newer release is put in the event log with its download link and nothing is downloaded; the controller's upgrade command (the Network app's custom firmware upgrade with that link) installs it. `auto`: the release check installs it. `off`: never installed, the upgrade command refused. On stock firmware the default stays `auto` (an agent swap the launcher rolls back).
- **The own A/B writer stays off:** `abSlotSwitchVerified` is `false` in `internal/fwupdate/ab.go`. The agent installs with `FlasherInstaller` (above), not with it. Up to v0.3.11, `FirmwareInstaller` (a `Reporter`) was the installer: a verified update was reported as `update <version> available: flash via CFE recovery` and the image was not downloaded; it is still in `ab.go` but no build uses it. The Phase B writer exists and is tested against a fake MTD (bad blocks skipped, every block read back, the active slot's partitions and any mounted partition refused, the trial recorded before the slot switch, the commit on the first reply under the device key, a revert after 10 min without one), but the slot switch itself (`UnprovenSlots`) refuses until CFE's selection is documented.
- **Release pipeline** (`.github/workflows/build.yml`, job `firmware`; `tools/deco-fw/ci-build.sh`, `tools/deco-fw/build.sh`, `cmd/udeco-fwsign`, `internal/fwbundle`):
  - The stock image is downloaded at build time from TP-Link's official URL in `firmware/deco-x20/stock.lock` and checked against the SHA-256 pinned there. It is never stored in the repository. A repo variable `STOCK_FW_URL` can override the URL; the pin still holds.
  - The job builds the agent with tag `udecofw`, builds the image, and runs `udeco-fwsign manifest`, which checks the image as CFE does: the size field, TP-Link's MD5 and the WFI CRC. The bootfs must be a known stock one.
  - It signs the manifests with the secret `UDECO_FW_SIGNING_KEY`, on a tag only: a branch push, a manual run of any branch and a pull request build unsigned bundles, which no unit installs. A tag fails without that secret, or when a signature does not verify against the committed `firmware/deco-x20/release-signing.pub`.
  - A tag also fails while `firmware/deco-x20/rescue_authorized_keys.pub` holds no key line, because the image would carry no rescue key.
  - A `v*` tag publishes, for each device:
    - `udeco-fw-deco-x20-<version>.bin` (the CFE-flashable image), its `.manifest.json` and its `.manifest.json.sig`;
    - `udeco-ap-deco-x20-armv7.gz` with its own manifest and `.sig`, for stock-firmware deployments.
  - The files go to the tag's release in this repository. When the repo variable `FIRMWARE_RELEASE_REPO` names another repository, the `udeco-fw-*` files go to a release there instead, using `FIRMWARE_RELEASE_TOKEN`. The agent bundle holds no TP-Link code and always stays in this repository's release, where stock-firmware units poll for it.
  - `tools/deco-fw/genkey.sh` makes the key pair. A build whose `release-signing.pub` is the placeholder refuses every update, and no tag can be released from it. The real key is committed, and releases are signed since v0.3.9.
  - Tags with a pre-release suffix are published as GitHub pre-releases, which `releases/latest` skips.
  - The updater polls anonymously, so it cannot poll a private `FIRMWARE_RELEASE_REPO`. Images published there are flashed by hand (CFE recovery).
- **Stock firmware** takes the agent gzip instead: it is staged next to the running agent (`udeco-ap.gz.new`, `udeco-ap.md5.new`, then `update-ready`), the agent exits, and the launcher swaps it in with no agent running, keeping the previous agent as `.prev`. The new agent is on trial until its first reply under the device key; the launcher rolls back to `.prev` 10 min after it first saw the trial, or at a 4th start without that reply, and the version goes to `update-failed`, never taken again.

## 9. Break-glass access without the controller (I5)

The `fix/deco-controller-loss` rescue SSH carries over:
- key-only; a connection must log in within 10 s, and with every slot taken the oldest one not logged in makes room, so silent connections cannot keep the owner out;
- the Go server reuses `internal/device` code;
- a dedicated port, default 2022;
- IPv4 plus IPv6 link-local;
- the fence allows it only when open.

Open conditions:
- `rescue_after_s` (600 s) without an authenticated reply;
- a stalled boot;
- a silent agent;
- a short button press;
- no routable IPv4 on br-lan for 5 min (`rescueNoAddr` in `cmd/udeco-ap/rescue.go`, `NOADDR` in `deploy/rescue.sh`; section 3.1); the rescue is then reached over link-local, on 2022 and, beside a running agent, on the boot watchdog's own server on 2023.

As built, no carrier is not a reason of its own (section 14, Not built). A pulled uplink keeps its leased address, so the rescue opens after `rescue_after_s` of controller silence; meanwhile, unless `uplink_ssid_down` is false, the SSIDs go down 5 s after the uplink's carrier did (`cmd/udeco-ap/uplink.go`), so the Wi-Fi way in below is gone too until the carrier is back.

Ways in, all key-only:
- the unit's DHCP address;
- IPv6 link-local, which needs no DHCP and isn't affected by a hijacked .1;
- 169.254.x.y;
- its Wi-Fi (the KVM can join its SSID);
- a short press to force it open.

TP-Link's dropbear, telnet and tmpsvr are not in production images. Development images may keep TP-Link's dropbear key-only with `-s` (password login off), never telnet.

As built: `tools/deco-fw/build.sh` removes TP-Link's dropbear (production), telnetd, tmpsvr and its cron check, uhttpd and `tddp` (TP-Link's UDP debug service). `--dev` keeps TP-Link's dropbear with `-s -g` (key-only). Both keys files are read (section 2).

## 10. LEDs (UniFi semantics on Deco colours)

| UniFi state | UniFi LED | Deco LED (ubus `leds`) |
|---|---|---|
| Booting / upgrading | flashing white | yellow pulse |
| Factory default, pending adoption | steady white | white, if the board has it; otherwise slow blue pulse |
| Adopted, connected | steady blue | green |
| Controller lost (serving last-good) | blue, flashing every few s | green, slow blink |
| Locate | flashing blue | fast blink |
| Rescue open | (none) | red, slow blink |
| Resetting | (none) | stock "resetting" state |

The available `leds` states come from `etc/init.d/led`, `leds` and `bcmwifi/led*`, and need checking on the board. The controller's LED override and LED-off setting win over all of these except "resetting".

As built (`internal/decosys/led.go`): only calls named in the stock `leds` daemon are used.

| State | Call |
|---|---|
| Resetting | `device resetting` |
| Upgrading | `device upgrading` |
| Pending adoption | `init unbound` (unverified on a unit) |
| Connected | `conn online` |
| Controller lost | `conn offline` (red steady) |
| Locate | `zigbee identifying` |
| Rescue open | `conn ap-lost` (red blink) |

Every call except pending adoption has been seen working on a unit or is made by stock scripts. The green slow blink for controller loss and the red slow blink for rescue are not available as verified patterns.

## 11. Rootfs

- **Strip list:** the gist's KEEP, STRIP and VERIFY lists stand for phase 1.
- **Also strip** in production: `tmpsvr`, TP-Link's `dropbear` and anything that listens on TCP or UDP besides udeco (`netstat -ltnup` must show only udeco's sockets, DHCP and NTP).
- **Phase 3 candidates once udeco owns Wi-Fi alone:** `awn`, `nrd`, `sync-server`, `repacd`, `wpsd`. smartipd, replaced by the own DHCP client (R20), is stripped already in phase 1 (from v0.3.9-rc.3, section 3.1).
- **Build:** `deco_fw_tool.py`. Fix the gist's `used_ebs` defect before the stripped rootfs gets below 175 LEBs.

As built (`tools/deco-fw/`, `firmware/deco-x20/strip.txt`):
- **used_ebs.** The squashfs volume is a static UBI volume. `deco_fw_tool.py` now reads the layout from the EC and VID headers and checks every PEB as Linux UBI's attach does on each verify, and it writes nothing when verify fails.
- **Layout.** The default layout pads the squashfs so all 175 LEBs stay mapped, as stock has them. `--layout unmap` frees the unused PEBs, but stock has no free PEB, so it is unproven whether CFE's NAND write leaves them usable.
- **Strip.** Removing init scripts alone frees almost nothing (stock has 57 KiB free). The strip also removes the stripped services' daemons and data, the web UI, and about 20 libraries that nothing left links to; `elfdeps` fails a strip that leaves a binary without a library it needs.
- **Size.** A production image leaves about 2.5 MB free in the volume.
- **Reproducible.** Two builds from the same agent and `SOURCE_DATE_EPOCH` are byte-identical.
- **Not checked yet:** `netstat` on a production image. Kept services such as awn, sync-server, nrd and server-probe may listen.

## 12. Acceptance tests (bench unit first)

None of these has been run: no bench unit has been flashed yet. Only rc.2 has run on a unit (Bedroom, a unit in service, section 3.1), before any of them. Each is to be run before another unit in service gets an image.

| Test | Pass when |
|---|---|
| Pull power 20× at random points | It comes back every time with link, a lease and an inform within 3 min. |
| DHCP blocked for the unit, then let through (the agent's own client holds the lease from rc.3, section 3.1) | A lease within 60 s of boot; blocked, counted from the agent's first reading without a routable IPv4 (not from boot), `169.254.x.y` on after 60 s and the rescue open on 2022 and 2023 by 315 s; let through, the lease back, the link-local address off and the 2023 server drained. |
| Agent binary replaced by `exit 1` | The boot completes (done_boot), the PHYs are up, there's an IPv4, and rescue SSH answers through the boot watchdog. |
| Boot script that sleeps 900 s | Rescue opens by 315 s and the PHYs are up. One auto-reboot happens, no more than 2 per hour. |
| Controller off for 24 h | Clients keep being served throughout, rescue opens at 600 s, and it reconnects and closes 10 min after the controller returns. No hand-back is possible: the code isn't in the build. |
| A second unit in CFE (claims .1) for 15 min | The others keep informing through the pin, an impostor event is logged, and nothing changes on them. |
| Button 120 ms / 4999 ms / 5000 ms, mid-boot and running | Rescue only / rescue only / factory default to pending adoption. Works before done_boot. |
| `setdefault` from the UI (Forget) | The unit comes back pending adoption and adopts again. |
| UI upgrade to a UAL6 image | Refused and logged; no download past the header; the controller doesn't loop. |
| Custom-URL upgrade with a bad signature / a good one | Refused / applied (phase B only). The health commit works, and a broken image falls back. |
| CFE flash of stock | 100 % stock, with no udeco process or hook (I6). For a unit that ran the stock-firmware deployment, only once that deployment's files were removed first (section 2, State). |
| `netstat -ltnup` on a production image | Only udeco's sockets, plus DHCP and NTP clients. |

## 13. Open questions and risks

1. **A/B slot selection in CFE.** The whole on-unit upgrade path (phase B) depends on it. Read the CFE environment or NVRAM on a bench unit; don't guess.
2. **No hardware watchdog.** A kernel hang needs a power-cycle. Maybe enable the Broadcom watchdog from userspace, if the driver exposes one without a kernel change.
3. *(Resolved: a unit that refuses its upgrades keeps the prompt and gets auto-upgrade's command every night; the command now gets the faked upgrade, section 8.)*
4. **L2 discovery packet fidelity.** It needs a capture from a real UAL6.
5. **`config_factory()` with the stripped services.** It must still reset UCI and NVRAM when cloud and other services are missing.
6. **Whether the X20's user-config can carry udeco defaults** through the image's default UCI, or whether udeco must re-assert them on first boot.
7. **The LED colour set available on the X20 board.**
8. **Whether the RAM-only network defaults hold** against TP-Link's config saves (section 2, `udeco-defaults`): `proto=none` must survive to S25, or netifd runs a udhcpc the agent's client then waits on.
9. *(Resolved: a factory default now erases bcmwifi's last-good state, section 6.)*
10. **PHY power-up path.** `deploy/rescue.sh` powers the PHYs up with `ethctl phy-power up` only. For a BCM54991 PHY, stock uses `write45 … >/proc/driver/phy/cmd`, which `phy_restore` uses. Whether the X20's ports are BCM54991 is unverified.
11. **Factory default from procd's button context.** The agent stops itself through `/etc/init.d/udeco stop` from a setsid child; whether procd leaves that child alone is to be checked on a bench unit.
12. **The version a release build reports** (the prompt: resolved, section 8): the stock agent reads it from its Go build info, the firmware agent from `/etc/udeco/build`. Neither has been checked on a real release artifact.
13. **SSH adoption without a console.** Should the firmware's adopt SSH on 22 take the default credentials from any LAN address, as a UniFi AP does? It admits `console_ip` and, while unadopted, the host the unit informs (section 4). Whether the UCG always SSHes from that address is to be checked against a live controller.
14. **TP-Link's Wi-Fi before the first provision.** The image keeps `wifi` and repacd, so at boot, and until the first `system_cfg` applies, the radios run TP-Link's hostapd with whatever TP-Link's default Wi-Fi config holds. A UniFi AP in factory default serves no user SSIDs. That config is not in the rootfs (TP-Link keeps it encrypted in its default config), so what a pending unit broadcasts is unknown. Check it on a bench unit, then lower TP-Link's BSSes at agent start while unadopted, or strip their bring-up. Until then, the firmware stop list stops awnd's and repacd's reloads at the first Enforce.

## 14. Build status

Built and tested on the host (`go test ./...` and `go test -tags udecofw ./...`, the Python tests in `tools/deco-fw`; CI's test job runs all three, with both builds' `go vet`, before any image is built):
- the image builder, overlay and strip list (section 11), CI's firmware job and release assets (section 8);
- the signed bundle format and signing tool (`internal/fwbundle`, `cmd/udeco-fwsign`);
- the firmware-mode agent behind build tag `udecofw`: no observe and no hand-back, the crash loop, the factory default, sshd on 22, the LED map, the DHCP client, L2 discovery, inform URL resolution (sections 3-6, 10);
- the updater (`internal/fwupdate`, `cmd/udeco-ap/update.go`): GitHub release polling, the signature and hash checks, the gate, the stock deployment's agent swap with trial and rollback, and on udeco firmware the image install with the stock `bcm_flasher` (`FlasherInstaller`, since v0.3.12; `update_flash` `notify` by default), with its confirmation at the first reply under the device key (section 8). The release key is real and releases are signed. The `bcm_flasher` call has updated the owner's units by hand since 2026-12-01; the install from the Network app's custom firmware upgrade has not yet been seen end to end.

Built but gated off:
- **udeco's own A/B slot writer (phase B).** `abSlotSwitchVerified` is `false` (`internal/fwupdate/ab.go`) and `UnprovenSlots` refuses the slot switch. `bcm_flasher` makes it unnecessary for now: it writes the slot that did not boot and bumps CFE's sequence itself.

Not built:
- the watchdog's bounded auto-reboot (section 7);
- no carrier as a rescue open reason (section 9);
- a check that removes, or refuses to run, executables a stock-firmware deployment left in `/tp_data` or `/data` (section 2, State);
- the locate blink on a short press (section 6);
- the UAL6 version-prompt scheme (section 8);
- phase 3 strip (section 11).

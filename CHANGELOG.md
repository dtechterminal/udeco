# Changelog

Each release has a section `## vX.Y.Z (YYYY-MM-DD)`. The release workflow
publishes that section as the GitHub release's notes, next to the builds
(`.github/release-notes.sh` prints it). A release without its section here
fails.

How sure each feature is:

- **Verified:** seen working on the real units with the UniFi controller.
- **Built:** written and tested in code, device commands checked on a unit,
  but not yet proven end to end.
- **Partial:** works, with a named gap.
- **Not possible:** this hardware or its software can't do it.

## Unreleased

## v0.3.13 (2026-12-03)

Two fixes for the Deco X20, both found comparing it with real UniFi APs:
the neighbour networks in the Network app's AirView, and the clients'
uplink rate.

A unit on v0.3.12 installs it from the Network app: the custom firmware
upgrade with the link to `udeco-fw-deco-x20-v0.3.13.bin` (its event log
gives the link). Earlier versions take it by hand, the way they took
v0.3.12 ([how to flash it](https://github.com/dtechterminal/udeco/blob/v0.3.13/docs/deco/flashing.md)).
**Deco X20 V2 only**, and it **needs a UniFi Network controller**.

### Deco X20

- **Built: neighbour networks on every channel, as a real AP reports
  them.** AirView's Broadcasts chart showed one 5 GHz network out of the 75
  the controller had seen that day. The controller lists a neighbour only
  for about an hour after an AP heard it, and the Decos listened on their
  own channel only, where on 5 GHz there was often nobody. Now every
  `offscan_s` (180 s) each radio also listens for 110 ms on one other
  channel, the channels where networks were heard every other time, and
  informs at once after a listen that heard something, as a real AP does
  after a scan. The controller's nightly `11k-scan` job, skipped until
  now, runs a full rotation of both bands. A band whose clients move more
  than about 0.5 Mbit/s waits; DFS channels are only listened on. On
  Bedroom (2026-12-03) the live list went from 7 to 16 networks on
  2.4 GHz and from 0 to every 5 GHz network it can hear (3); each listen
  delayed one client reply to 100-500 ms, nothing lost. The listen on the
  own channel is 220 ms now (110 ms missed some 2.4 GHz networks).
- **Fixed: idle clients still showed 6 Mbps (or 1 Mbps) uplink.** v0.3.11
  used a data rate seen in the last 10 min, but the driver shows only the
  last frame's rate, and an idle client's last frame is nearly always a
  keep-alive at a basic rate. The agent now reads the driver's
  per-client receive report (`wl rx_report`) at every inform, which lists
  the data frames since the last read and their rate, and keeps the last
  data rate for as long as the client stays associated, as a UniFi AP
  does. On Bedroom a 2.4 GHz device went from 1 to 65 Mbps; the 5 GHz
  phone and laptop show 325 Mbps.

### Downloads

| File | For | Install with |
|---|---|---|
| `udeco-fw-deco-x20-v0.3.13.bin` | TP-Link Deco X20 V2: udeco firmware, replacing TP-Link's | the Network app's custom firmware upgrade (from v0.3.12), or recovery mode / `bcm_flasher` ([docs/deco/flashing.md](https://github.com/dtechterminal/udeco/blob/v0.3.13/docs/deco/flashing.md)) |
| `udeco-ap-deco-x20-linux-armv7` and `.gz` | TP-Link Deco X20 V2 kept on TP-Link's firmware (Broadcom, armv7) | `deploy/deco-ap.sh` |
| `udeco-ap-jio-jcow414-linux-mipsle` and `.gz` | JioFiber JCOW414 (MediaTek, mipsle) | `deploy/jio-ap.sh` |
| `mt7603roam-jio-jcow414.ko.gz` | optional: the JCOW414's 2.4 GHz driver with WPA3, 802.11r/k/v and per-client TX retries | `deploy/jio-ap.sh --driver FILE` |
| `udeco_rl-jio-jcow414.ko.gz` | optional: the JCOW414's speed-limit module (`"rate_limits": true`) | `deploy/jio-ap.sh --rate-limit-module FILE` |
| `udeco_txstat-jio-jcow414.ko.gz` | optional: the JCOW414's 5 GHz per-client TX retries | `deploy/jio-ap.sh --txstat-module FILE` |

## v0.3.12 (2026-12-02)

Two fixes for Decos on udeco firmware: updates can now be installed from
the Network app, when you choose, and Device SSH answers on port 22.

The image (`udeco-fw-deco-x20-v0.3.12.bin`) goes on by hand once, the way
earlier versions did: recovery mode, or `bcm_flasher` from a shell (see
[how to flash it](https://github.com/dtechterminal/udeco/blob/v0.3.12/docs/deco/flashing.md)).
Later releases can then be installed from the Network app. **Deco X20 V2
only**, and it **needs a UniFi Network controller**.

### Deco X20

- **Built: updates from the Network app, when you choose.** A unit on
  udeco firmware used to only report a new release ("flash via CFE
  recovery"), so every update meant recovery mode or a manual flash over
  SSH. Now its event log says `update <version> available` with the
  image's download link, and the Network app's custom firmware upgrade
  with that link installs it: the image is checked against the release
  signature, written with the stock firmware's own `bcm_flasher` (the way
  the units have been updated by hand), and the unit reboots into it.
  Nothing installs by itself unless `update_flash` is `auto`; `off` never
  installs. See [Updates](docs/deco/flashing.md#afterwards).
- **Fixed: Device SSH answered on port 2222, not 22, on udeco firmware.**
  A unit flashed from TP-Link's firmware kept its stock config, whose
  `sshd_port` was 2222 (TP-Link's own SSH server held 22 then). So the
  Network app's Device SSH, with its password and keys, worked only on
  2222, and plain `ssh` to the AP found nothing. udeco firmware now moves
  a carried-over 2222 to 22 at start-up and logs it; a port set on purpose
  is kept. Bedroom moved to 22 by hand on 2026-12-02 (Device SSH login
  for the site user on 22 verified from the LAN).

### Downloads

| File | For | Install with |
|---|---|---|
| `udeco-fw-deco-x20-v0.3.12.bin` | TP-Link Deco X20 V2: udeco firmware, replacing TP-Link's | the Deco's recovery mode, or `bcm_flasher` ([docs/deco/flashing.md](https://github.com/dtechterminal/udeco/blob/v0.3.12/docs/deco/flashing.md)) |
| `udeco-ap-deco-x20-linux-armv7` and `.gz` | TP-Link Deco X20 V2 kept on TP-Link's firmware (Broadcom, armv7) | `deploy/deco-ap.sh` |
| `udeco-ap-jio-jcow414-linux-mipsle` and `.gz` | JioFiber JCOW414 (MediaTek, mipsle) | `deploy/jio-ap.sh` |
| `mt7603roam-jio-jcow414.ko.gz` | optional: the JCOW414's 2.4 GHz driver with WPA3, 802.11r/k/v and per-client TX retries | `deploy/jio-ap.sh --driver FILE` |
| `udeco_rl-jio-jcow414.ko.gz` | optional: the JCOW414's speed-limit module (`"rate_limits": true`) | `deploy/jio-ap.sh --rate-limit-module FILE` |
| `udeco_txstat-jio-jcow414.ko.gz` | optional: the JCOW414's 5 GHz per-client TX retries | `deploy/jio-ap.sh --txstat-module FILE` |

## v0.3.11 (2026-12-02)

Per-client TX retries now work on the Garage (JioFiber JCOW414) on both
bands, with an optional new kernel module for 5 GHz. Three fixes for the
Deco X20: other APs of the site in the neighbour scan, the clients'
uplink rate, and 5 GHz channels in the Environment scan.

The udeco firmware image (`udeco-fw-deco-x20-v0.3.11.bin`) carries the
Deco fixes. Read [how to flash it](https://github.com/dtechterminal/udeco/blob/v0.3.11/docs/deco/flashing.md)
first: **Deco X20 V2 only**, and it **needs a UniFi Network controller**.
A unit on v0.3.9 or v0.3.10 takes it the same way, through recovery
mode.

### Deco X20

- **Other APs of the site were left out of the neighbour scan (Built).**
  A neighbour on one of the site's SSIDs was reported only when its BSSID
  matched a MAC in the unit's ARP table. Decos rarely speak IP to each
  other or to the other APs, so on a 5 GHz channel shared only with other
  APs of the site (two Decos on 161) `scan_table` went out empty between
  nightly scans, and the controller's AP-to-AP readings (AP deployment
  density) went stale. The match now also uses the MACs the bridge learned
  from the wire (its FDB). A sibling seen under several MACs is still
  reported, with `is_unifi`/`serialno` only when one device is certain.
- **Every client's uplink rate read 6 Mbps (Built).** The Broadcom driver
  gives only the rate of the last frame a client sent. An idle or dozing
  phone or laptop last sent a power-save or management frame, and those go
  at a basic rate (6 Mbps on 5 GHz), so UniFi showed nearly every Deco
  client at 6 Mbps uplink whatever its link: a tenant's laptop moving 55
  Mbps showed 6. An 802.11n/ac/ax client never sends data at a legacy rate,
  so for one of those a legacy reading now gives way to its last data-frame
  rate seen within 10 minutes. With none seen yet, and for 11a/b/g-only
  clients, the driver's value is reported as before.
- **5 GHz channels dropped out of the Environment scan for good (Built).**
  When the driver gave an empty (all-zero) reading for a channel, udeco
  left that channel out of every later scan until it restarted. The X20 can
  measure those channels (149-165, DFS), so each Deco's 5 GHz Environment
  scan lost a different set of them for good: Bedroom showed 161 but none
  of 149-157. An empty reading now drops the channel from that one scan
  only, and the next scan measures it again. A channel whose reading did
  not update in the second pass (153 on Bedroom) used to throw away the
  whole 5 GHz scan; now it only loses its own row for that scan, as DFS
  channels already did.

### JioFiber JCOW414 ("the Garage")

- **Verified:** per-client TX retries on 2.4 GHz with the rebuilt
  `mt7603roam` driver. Its new `iwpriv ra0 show staretry` prints each
  client's transmit attempts and failed attempts (the hardware's
  per-station counts, which the driver reads every 500 ms, summed since
  the association). The agent reports them as UniFi's TX retries.
- **Verified:** per-client TX retries on 5 GHz with the new optional
  `udeco_txstat` kernel module (`udeco_txstat-jio-jcow414.ko.gz`,
  installed with `deploy/jio-ap.sh --txstat-module`). The MT7663 driver is
  built into Jio's kernel and keeps only each client's successes. The
  module asks the radio's firmware for each client's attempts and failures
  with the driver's own query, and patches nothing. It refuses to load on
  any other kernel. `start.sh` loads it once a boot and never again after a
  failed load. 5 GHz clients now also report their TX packets. On the
  unit, a 5 GHz test client at −76 dBm under load showed 6.1 % TX retries
  in UniFi. The module was loaded by hand; the boot loader has not run on
  the unit yet.
- **Fixed:** clients on Jio's own 2.4 GHz driver, and on 5 GHz without the
  module, reported a measured 0 % TX retries. Those drivers have no
  per-client counts, so their clients now report none, and UniFi shows no
  value.

To get both on a Garage: `deploy/jio-ap.sh --driver
mt7603roam-jio-jcow414.ko.gz --txstat-module
udeco_txstat-jio-jcow414.ko.gz`, then reboot it (the boot script swaps in
the 2.4 GHz driver and loads the 5 GHz module). The unit's
`/flash2/udeco/start.sh` must be this release's `deploy/jio-start.sh` for
the 5 GHz module to load at boot.

### Downloads

| File | For | Install with |
|---|---|---|
| `udeco-fw-deco-x20-v0.3.11.bin` | TP-Link Deco X20 V2: udeco firmware, replacing TP-Link's | the Deco's recovery mode ([docs/deco/flashing.md](https://github.com/dtechterminal/udeco/blob/v0.3.11/docs/deco/flashing.md)) |
| `udeco-ap-deco-x20-linux-armv7` and `.gz` | TP-Link Deco X20 V2 kept on TP-Link's firmware (Broadcom, armv7) | `deploy/deco-ap.sh` |
| `udeco-ap-jio-jcow414-linux-mipsle` and `.gz` | JioFiber JCOW414 (MediaTek, mipsle) | `deploy/jio-ap.sh` |
| `mt7603roam-jio-jcow414.ko.gz` | optional: the JCOW414's 2.4 GHz driver with WPA3, 802.11r/k/v and per-client TX retries | `deploy/jio-ap.sh --driver FILE` |
| `udeco_rl-jio-jcow414.ko.gz` | optional: the JCOW414's speed-limit module (`"rate_limits": true`) | `deploy/jio-ap.sh --rate-limit-module FILE` |
| `udeco_txstat-jio-jcow414.ko.gz` | optional: the JCOW414's 5 GHz per-client TX retries | `deploy/jio-ap.sh --txstat-module FILE` |

## v0.3.10 (2026-12-01)

Bug fixes for udeco firmware, found on the units after v0.3.9. Read
[how to flash it](https://github.com/dtechterminal/udeco/blob/v0.3.10/docs/deco/flashing.md)
first: **Deco X20 V2 only**, and it **needs a UniFi Network controller**
(the unit has no Wi-Fi of its own until one adopts it). A unit on v0.3.9
takes this image the same way, through recovery mode. The image covers
only the boot and root filesystems, not `/tp_data`, where the unit keeps
its adoption, config and rescue keys.

Three bugs found on the units after v0.3.9, fixed:

- **udeco firmware logged nothing.** A config carried over from the stock
  deployment with `"log": "stderr"` sent the agent's log to `/dev/null`:
  procd gives a service's output nowhere unless asked. On udeco firmware
  the log now always goes to syslog (`logread`), and the init script hands
  stderr to logd so a crash's trace is kept too.
- **A failed Wi-Fi apply could stay unnoticed for good.** On Ankur's Room a
  channel change right after adoption failed once; the agent rolled back
  to its last working Wi-Fi and refused that same config until the
  controller sent a different one, so the 2.4 GHz radio stayed on channel 1
  (set: 11) for 25 minutes, with no event, until the agent restarted. Now
  each failure is an event (with its error), and the agent retries the
  saved config by itself after 5, 15, 30 and then every 60 minutes. The
  root cause of that first failure was not recorded (the log went to
  `/dev/null`) and did not happen again in a repeat on Bedroom.
- **The rescue SSH event blamed missing keys** when its keys were loaded
  and the port was still held by the boot watchdog's own rescue server.

### Downloads

| File | For | Install with |
|---|---|---|
| `udeco-fw-deco-x20-v0.3.10.bin` | TP-Link Deco X20 V2: udeco firmware, replacing TP-Link's | the Deco's recovery mode ([docs/deco/flashing.md](https://github.com/dtechterminal/udeco/blob/v0.3.10/docs/deco/flashing.md)) |
| `udeco-ap-deco-x20-linux-armv7` and `.gz` | TP-Link Deco X20 V2 kept on TP-Link's firmware (Broadcom, armv7) | `deploy/deco-ap.sh` |
| `udeco-ap-jio-jcow414-linux-mipsle` and `.gz` | JioFiber JCOW414 (MediaTek, mipsle) | `deploy/jio-ap.sh` |
| `mt7603roam-jio-jcow414.ko.gz` | optional: the JCOW414's 2.4 GHz driver with WPA3 and 802.11r/k/v | `deploy/jio-ap.sh --driver FILE` |
| `udeco_rl-jio-jcow414.ko.gz` | optional: the JCOW414's speed-limit module (`"rate_limits": true`) | `deploy/jio-ap.sh --rate-limit-module FILE` |

## v0.3.9 (2026-12-01)

**The first udeco firmware release.** `udeco-fw-deco-x20-v0.3.9.bin`
replaces TP-Link's firmware on a Deco X20 and makes it a UniFi access
point. Read [how to flash it](https://github.com/dtechterminal/udeco/blob/v0.3.9/docs/deco/flashing.md)
first:

- **Deco X20 V2 only.** Do not flash any other hardware version or model.
- **It needs a UniFi Network controller.** The unit has no Wi-Fi of its
  own, no web page and no TP-Link app support until a controller adopts it.
  Every unit needs an Ethernet uplink: TP-Link's wireless mesh is gone.
- **Flash it through the Deco's recovery mode:** hold the reset button
  while plugging the power in until the LED blinks green, then upload the
  image at http://192.168.0.1 from a computer cabled straight to the Deco.
- The image holds no one's SSH keys; add yours after adoption (the guide
  says how). It contains TP-Link's proprietary kernel, drivers and most of
  its root filesystem.

Tested on three Deco X20 V2 units (TP-Link 1.3.0 Build 20250912 base) with
UniFi Network 11.1.50 on a UniFi Cloud Gateway.


A gateway outage can no longer leave the Decos dark and stuck in takeover.

- **Before:** when the UCG lost its fibre, TP-Link's smartipd (kept as the
  unit's DHCP client) failed its DHCP check on the master and powered the
  Ethernet PHYs off (`ethctl ethX phy-power down`). Under the takeover
  nothing powered them up again (awnd and TP-Link's other recovery are
  stopped), across reboots too, until a factory reset. The agent only
  reported it. With no uplink port ever learnt, the uplink-loss hold never
  fired, so the SSIDs stayed up with no backhaul. The LED kept the last
  state conn-indicator had set (steady green). And a Deco never handed
  itself back to TP-Link on a lost controller alone.
- **Now:**
  - Once no `ethctl … phy-power` runs and no boot script or upgrade is in
    flight, a port smartipd powered down (its log line or its ethctl child)
    that still has no carrier 30 s later and that `ethctl <port>
    phy-power` reports powered down gets `ethctl <port> phy-power up`, at
    most once per port every 5 min (an ALERT and an event).
  - A boot script that never returns holds that repair, and the stop of
    tmpsvr and dropbear :20001, only until 600 s of uptime (the boot
    gate's give-up), not for good. With no smartipd line at all, a port
    with no carrier whose PHY `ethctl` reports powered down (and that the
    loop guard did not take out) is found by a sweep, at most once per
    port every 5 min, and powered up after the same 30 s.
  - When the gateway's or controller's address is the last IPv4 on
    br-lan, the address watch first gets another one (a one-shot DHCP
    lease that only adds the address and does not tell smartipd, else
    169.254.x.y/16 from the last two bytes of br-lan's MAC) and only then
    deletes it; with no replacement the address stays, so the unit never
    ends with no IPv4.
  - The reset button can no longer be gated by a stalled boot. Its handler
    (`internal/decosys/reset.sh`, the one source: the launcher installs it
    at boot, the agent in phase 1 and every Enforce) never waits for
    `/tmp/done_boot`, the agent or `/tp_data`. A hold of 5 s (5000 ms from
    the uptime at the press, else the kernel's SEEN, which is ms; the old
    wrapper compared it with 5) removes everything of udeco (processes,
    UDECO-* chains, permanent neighbours, its persist-file and cron lines,
    `/tp_data/udeco` and its RAM directories), puts TP-Link's script back
    and runs it as a press (its factory reset, with done_boot made for it),
    then reboots if the unit is still up 20 s later. The persist-file and
    cron lines go first and each flash change is synced at once, so a
    power cycle during the cleanup cannot bring udeco back; a removal run
    by hand as `/tp_data/udeco/reset.sh` no longer kills itself; a failed
    TP-Link script is logged with "hold the button again". A shorter press
    only asks for the rescue SSH. A hand-back keeps the wrapper.
  - A key-only rescue SSH on `rescue_port` (2022): the agent serves it from
    the start of its run (before the boot gate, in observe mode too) with
    the owner's keys from `/tp_data/udeco/rescue_authorized_keys`, and
    nothing else logs in (no password, no keyboard-interactive; no key, no
    listener). It is open after `rescue_after_s` (600 s) with no inform
    answered (from boot when none was), while `/tmp/udeco/rescue-open`
    exists (at most 30 min), on the watchdog's reasons (no done_boot or a
    180 s old heartbeat at 300 s of uptime) or with `rescue_open`
    `always`, and closes
    10 min after the last reason went; an open session stays. In takeover
    UDECO-IN follows: the port's ACCEPT from br-lan (IPv6 from fe80::/10)
    first while open, its DROP behind ESTABLISHED. `udeco-ap -rescue-sshd`
    serves it alone (no takeover, no Enforce) with the port's accept first
    in INPUT, for `deploy/rescue.sh` while no agent runs.
  - The launcher can no longer stop TP-Link's boot. `/data/persist_shell.sh`
    runs in the foreground of S45firewall (its firewall include), and a
    launcher line there without `&` ran a launcher that ended in `exec
    udeco-ap`: S45 never returned, so S84 wanDetection never powered the
    Ethernet PHYs up and `/tmp/done_boot` never appeared (TP-Link's reset
    script does nothing without it). `start.sh` now returns at once however
    it is run; its detached run installs the reset wrapper, starts the
    rescue watchdog and starts the agent in the background. The deploy
    rewrites every line of the persist file that runs the launcher (older
    forms, foreground, duplicates) to the one supervise line, every other
    line byte for byte the same, and does not start the agent unless the
    file ends with exactly that line; `--edit-persist` now only adds a
    first line.
  - New `deploy/rescue.sh` (shipped as `/tp_data/udeco/rescue.sh`), a
    busybox watchdog that needs nothing of the agent. Every 15 s it
    installs the reset wrapper again, and while `/tmp/udeco/rescue-open`
    exists, `rescue_open` is `always`, the boot is stalled (300 s of uptime
    without done_boot), the agent's heartbeat `/tmp/udeco/hb` is missing
    or 180 s old, or br-lan has had no routable IPv4 for 300 s, it opens. Once done_boot exists or 600 s have passed
    (`decosys.BootHoldMax`, whatever the reason), it takes other hosts'
    addresses off br-lan (TP-Link's lan default 192.168.0.1/22, the inform
    host, console_ip, the default gateway: holding one, the unit answers
    ARP for the UCG), only after adding 169.254.x.y/16 when br-lan has no
    other address, powers up the Ethernet PHYs ethctl reports down (never
    while br-lan still holds such an address), and tries DHCP every 5 min
    while br-lan has no address but a 169.254 one (TP-Link's udhcpc with an
    empty PATH, so it cannot tell smartipd). It removes a dead or silent
    agent's login lock, accepts
    the rescue port (`rescue_port`, 2022) on br-lan (IPv6 from fe80::/10
    only) and, with no agent running, starts `udeco-ap -rescue-sshd`; with
    an agent running and no routable IPv4 the only reason, it starts that
    server on tcp 2023 beside the agent's (see "br-lan's address on udeco
    firmware" below). Each open and close is one line in events.log. `deploy/deco-ap.sh
    --rescue-keys FILE` ships the owner's public keys (plain
    `ssh-ed25519`, `ecdsa-sha2-*` or `ssh-rsa` lines, at least one) as
    `/tp_data/udeco/rescue_authorized_keys`.
  - With no uplink port known, no carrier on any Ethernet port counts as a
    lost uplink (same timers, waits and `uplink_ssid_down` key).
  - No inform answered for 10 min turns the LED steady red (TP-Link's
    conn `offline`); the uplink-loss blink, LED off and locate win over it,
    and the next answered inform puts it back.
  - New keys `controller_loss` (default true) and `controller_loss_s`
    (900 s; 600-86400), Deco takeover only, refused on jio-mtk: no inform
    answered for that long hands the unit back to TP-Link (its Wi-Fi,
    services and recovery; the login lock and both fences come down) and
    drops to observe with the reason in `force-observe`. Observe mode keeps
    informing, and the first answered inform brings the takeover back,
    after a reboot too. Never while an inform was answered within 600 s;
    the silence counts from the later of the last answer and this run's
    boot gate.
  - The agent no longer takes inform silence alone for a lost controller.
    While a Deco sits in CFE recovery its bootloader answers ARP for
    192.168.0.1 (02:66:77:55:55:10), so the other units' informs went to
    it ("connection refused") while the UCG was up, and both the hand-back
    and the crash-loop guard's `force-observe` marker could fire. Now:
    - after a reply that decodes with the device key the agent pins the
      inform host's br-lan neighbour entry (`/tp_data/udeco/controller.json`;
      new key `controller_mac` sets it before the first one, and
      `deploy/deco-ap.sh --controller-mac` writes that key into a config
      that has none) and makes it a permanent neighbour at every tick, and
      before every inform of a forced observe (takeover configured, the
      marker in place), so the inform that ends it gets past an impostor.
      The pinned MAC is the gateway MAC for the guest policy and the
      uplink, and the console's sshd_port accept also wants it (`-m mac
      --mac-source`) when the controller is console_ip and iptables has
      the mac match;
    - a pin whose MAC is not seen after 600 s of silence is suspended
      (whatever `controller_loss` says), so a replaced UCG can be reached;
      only that MAC seen again (ARP, the FDB, an inform answered via it)
      or a re-pin ends the suspension, never an answered inform alone, and
      a suspended pin is no gateway or console MAC;
    - `arping` and br-lan's FDB tell a controller that is present, an
      impostor at its address (an event, once an hour per MAC) and one that
      is absent. Only an absent one allows a hand-back, the drop to observe
      after a failed rollback, or the crash-loop marker. A probe sent from
      no br-lan address in the controller's subnet (only 169.254, or the
      controller's own address) is unknown, never absent;
    - new key `controller_loss_action`: `rescue` (the default) keeps the
      takeover on last-good with an absent controller and asks for the
      rescue SSH; `handback` hands back as `controller_loss` did;
    - new keys `rescue_after_s` (600 s; 60-86400: the silence before the
      agent asks for the rescue SSH, `/tmp/udeco/rescue-open`, taken back
      at the next answer), `rescue_port` (2022) and `rescue_open` (`auto`
      or `always`), Deco only. The agent writes its heartbeat
      `/tmp/udeco/hb` at every worker job and tick.

**Built:** tested in code (fake ethctl and /proc, the reach rules with a
fake controller, the LED states); not yet seen through a gateway outage on
a unit.

Releases carry a signed udeco firmware bundle for the Deco X20.

- A new CI job builds the image from the stock TP-Link firmware. The
  stock image is downloaded at build time and pinned by its SHA-256, so it
  is never in the repository.
- A `v*` tag then publishes six assets:
  - `udeco-fw-deco-x20-<tag>.bin`: the whole image, flashable through
    CFE's recovery page;
  - `udeco-ap-deco-x20-armv7.gz`: the agent for a unit kept on stock
    firmware;
  - for each of those two, a `.manifest.json` (device, version, size,
    SHA-256; for the image, the rootfs hash and the stock bootfs hash; for
    the agent, the md5 of the unpacked binary);
  - for each manifest, a `.manifest.json.sig` (ed25519, made with the
    release key).
- New `internal/fwbundle` is the format and its strict check, used by the
  units to verify an update and by the pipeline to make one. New
  `cmd/udeco-fwsign` makes, signs and verifies bundles.
  `tools/deco-fw/genkey.sh` makes the release key.
- A tag fails without the secret `UDECO_FW_SIGNING_KEY`, or when the
  committed public key isn't that secret's other half. The repository's
  key file is a placeholder until the owner generates the key, and while
  it is, every update is refused.
- The variable `FIRMWARE_RELEASE_REPO` (default: this repository) sends
  the firmware assets to another repository, with the secret
  `FIRMWARE_RELEASE_TOKEN`. A tag with a pre-release suffix is now
  published as a GitHub pre-release. See
  [packaging/deco](packaging/deco/README.md#firmware-releases).

**Built:** tested in code (round trips, tampering, wrong keys, truncated
images, downgrades), and the image checks were run against the stock 1.3.0
image. No release has been made with it yet.

The Decos now update themselves from GitHub releases.

- The agent checks the latest release of `update_repo`
  (`dtechterminal/udeco` by default) every `update_check_s` (6 h, with
  jitter), anonymously, keeping the ETag and honouring the rate limit.
  The egress firewall opens tcp/443 to GitHub's resolved addresses for
  that check only. TLS uses the system's CAs or, on the stock rootfs
  (which has none), roots built into the agent.
- A release is taken only when its manifest verifies against the release
  key built into the agent, and never as a downgrade. The payload goes to
  `/tmp` only with twice its size plus 20 MB of memory available, and it
  is checked against the manifest as it streams in. Nothing runs unless
  the unit is adopted, the controller answered under the device key in the
  last 10 min, the boot is complete, no rescue SSH session is open and no
  other update is under way.
- **Stock firmware:** the new agent is staged next to the old one, and
  the launcher swaps it in while no agent runs. It rolls back to the
  previous agent if the new one has no answer from the controller within
  10 min, or needs a 4th start. A version rolled back is never taken
  again.
- **udeco firmware:** the update is reported as "update <version>
  available: flash via CFE recovery" once its signed manifest verifies.
  The image is not downloaded: nothing on the unit could use it, and in
  `/tmp` (ramfs) it would hold 26-64 MB of RAM until reboot. The on-unit A/B
  writer is built and tested against a fake flash, but it stays off
  (`abSlotSwitchVerified`) until CFE's slot selection is proven on a
  bench unit.
- **The controller's upgrade command:** it installs a signed udeco bundle
  named by its URL. On udeco firmware, Ubiquiti's UAL6 image is refused
  without a byte being downloaded, and the unit keeps reporting its own
  version. On stock firmware it is faked as before.
- New config keys: `update_channel` (`stable` or `off`), `update_repo`,
  `update_check_s` and `update_flash` (`auto` or `off`: report only).

**Built:** tested in code (a fake GitHub API, signature, key, placeholder
key, downgrade and low-memory refusals, the egress holes, the launcher's
swap and rollbacks in a shell, the A/B writer on a fake MTD); not yet run
on a unit, and no signed release exists to take.

The firmware image is now built: the stock X20 1.3.0 rootfs, stripped,
with the agent in it (`tools/deco-fw`, `firmware/deco-x20`).

- **Image tool.** `tools/deco-fw/deco_fw_tool.py` (from the owner's gist)
  now reads the UBI layout from the headers. It checks every PEB as Linux
  UBI does on attach.
  - It fixes the gist's `used_ebs` defect. The squashfs volume is a static
    one, and the image keeps all 175 of its LEBs mapped by default.
  - It gains `verify`, which runs every check build runs on any image.
  - It gains `elfdeps`, which fails a strip that breaks a shared library.
  - `fixcrc` on stock is byte-identical.
- **Removed from the rootfs:** the gist's STRIP services, their daemons and
  the libraries nothing needs any more. Every TP-Link listener goes too:
  telnet, tmpsvr, tddp, uhttpd, and in production TP-Link's dropbear.
- **Added to the rootfs:**
  - the agent as a procd service (S90, respawned);
  - the boot watchdog `/usr/sbin/udeco-rescue` (S13, made from
    `deploy/rescue.sh`);
  - `phy_restore` (S12, PHYs up after phyLinkDown);
  - AP-mode defaults in RAM, with lan `proto none` (the agent's own DHCP
    client holds br-lan's lease) and no 192.168.0.1 (S24);
  - a firmware reset handler: a 5 s hold is a factory default through
    TP-Link's `config_factory()`; a shorter press opens the rescue SSH for
    30 min.
- `tools/deco-fw/build.sh` checks the stock pin and the agent's
  architecture, and fails on a broken tree before anything is written.
  Builds are reproducible. `tools/deco-fw/ci-build.sh` is the CI entry: it
  downloads TP-Link's official zip, then builds the `udecofw` agent and the
  image.

**Built:** tested in code (a synthetic UBI image, the stock image when
`DECO_STOCK_BIN` is set, the reset handler on a fake root), and
cross-checked with ubi_reader. Of the images, only rc.2 has run on a unit
(Bedroom: see "br-lan's address on udeco firmware" below). The KEEP and
VERIFY services, and which of them listen, are to be checked on a bench
unit.

On udeco firmware, a unit finds its controller the way a UniFi AP does
(firmware design §3.2-§3.4).

- **L2 discovery.** New `internal/discovery` speaks UniFi discovery on UDP
  10001. It answers a v1 probe (`01 00 00 00`) or a v2 probe at any time,
  only from the LAN and rate-limited. While unadopted, it announces the
  unit every 10 s to br-lan's broadcast address and to 233.89.188.1. Both
  carry the inform's identity: the MAC, IP, UAL6, version, hostname,
  uptime and the default flag. The format comes from Wireshark's UBDP
  dissector, nmap's `ubiquiti-discovery` script and public captures. It
  has golden and fuzz tests, but no UAL6 capture to compare against yet.
- **Which inform URL.** The agent picks the URL before each inform
  (`cmd/udeco-ap/ctlfind.go`), in this order:
  1. the session's URL (a setparam or set-inform);
  2. DHCP option 43, sub-option 1, from the lease the firmware's DHCP
     client writes to `/tmp/udeco/lease.json` (`discovery.LeaseInfo`);
  3. `unifi` through the lease's resolvers;
  4. the source of the last discovery request;
  5. `inform_url`.

  Unadopted, a source that leaves 3 informs in a row unanswered gives way
  to the next. The URL that adopts the unit becomes the session's.
  Adopted, the unit uses its session's URL. Only once the controller has
  been silent for 600 s does every other inform try another source. That
  source becomes the session's URL only when its reply decodes with the
  device key (I4).
- In firmware builds (tag `udecofw`), `inform_url` defaults to
  `http://unifi:8080/inform` and may name a host. The stock deployment is
  unchanged: it informs the session's URL, runs no discovery and still
  requires an IPv4 `inform_url`.

**Built:** tested in code (each source, the order, the failover, an
impostor answering under the factory key, adoption via option 43 end to
end). Not yet seen against the UniFi Network app.

The agent built for udeco firmware (tag `udecofw`) behaves like a UniFi
AP's own software (firmware design §4-§7, §10). The default build, for
units on stock firmware, is unchanged.

- **No observe mode and no hand-back.** Takeover is always on. The
  force-observe marker is never written, and `controller_loss_action
  handback` becomes `rescue`. A failed apply with no last-good, or a
  controller that stays absent, keeps the takeover and asks for the rescue
  SSH. `dropToObserve`, `HandBack` and decosys `Restore`'s TP-Link restarts
  are not in the build (`internal/decosys` `services_udecofw.go`).
- **Crash loop.** A crash loop backs off 1, 2, 4 … 60 min, and Wi-Fi keeps
  running meanwhile. After 3 back-offs the unit reboots once; a record in
  `/tp_data/udeco/crash-reboot` stops a second reboot until an inform is
  answered. Every start counts, a resource-limit exit included.
- **Factory default.** A controller `setdefault` (Forget) and
  `udeco-ap -factory-default` both run one function. It sets the LED to
  resetting and stops the agent through `/etc/init.d/udeco`, then removes
  udeco's chains and the controller's neighbour entry. It deletes the
  session, `controller.json` and the rescue keys in `/tp_data` (keeping
  `events.log`), syncs, runs TP-Link's `config_factory()` and reboots.
  New `device.Session` hooks (`OnSetDefault`, `OnUpgrade`) carry the
  controller's setdefault and upgrade to the firmware's code.
- **SSH adoption on port 22.** `sshd_port` defaults to 22 and may be 22.
  The login lock, which guards TP-Link's root logins on 22, is off.
- **Own DHCP client.** New `internal/dhcpc` handles br-lan's lease, with
  renew, rebind and expiry. It writes the lease, with option 43 and the
  DNS servers, to `/tmp/udeco/lease.json` in the form `discovery.LeaseInfo`
  reads, plus `opt43_hex`, `lease_s` and `obtained`. It sets nothing else
  but a default route when there is none. It never takes the gateway's,
  the controller's or 192.168.0.1 (decosys `ForbiddenUnitAddr`, the rule
  `watch.go` applies). A new address goes on before the old one goes, so
  br-lan always keeps an IPv4. It holds the lease on every udeco image
  (smartipd stripped, lan `proto none`: see "br-lan's address on udeco
  firmware" below), and waits only while a udhcpc already runs on br-lan.
- **LED.** decosys `LEDFor`/`LEDCalls` map the UniFi states onto the Deco's
  leds daemon:
  - pending adoption: `init unbound` (not yet verified on a unit);
  - connected: `conn online`;
  - controller lost: `conn offline`;
  - rescue open: `conn ap-lost`;
  - upgrading: `device upgrading`;
  - resetting: `device resetting`;
  - locate: unchanged.

**Built:** tested in code under both builds (`go test -tags udecofw`):
a fake DHCP server, the back-off sequence, the factory default's order on
a fake root, and the LED states. Not yet run on a unit.

The firmware pieces now work as one (firmware design §14 lists what is
built, gated and not built).

- **A freshly flashed unit starts.** With no config file, the firmware
  agent starts on its defaults (`inform_url` `http://unifi:8080/inform`,
  `sshd_port` 22) instead of exiting at once under procd's respawn. It
  needs no `console_ip`. Its state is in `/tp_data/udeco`
  even when it reads the image's `/etc/udeco/udeco-ap.json`. The stock
  deployment still requires both keys.
- **One factory default.** The image's reset handler runs
  `udeco-ap -factory-default -reason button`, the same function as the
  controller's setdefault. It does the steps itself only when that binary
  is missing or fails.
- **The image's reset handler stays.** Firmware builds of the agent never
  install the stock deployment's reset wrapper over it, in phase 1 or at
  any Enforce.
- **Baked rescue keys.** The agent and `udeco-ap -rescue-sshd` read the
  image's `/etc/udeco/rescue_authorized_keys` as well as
  `/tp_data/udeco/rescue_authorized_keys`, so a factory default leaves the
  owner's baked keys working.
- **The lease under netifd.** Should a config still run netifd's udhcpc
  on lan (the image sets `proto none`, so it runs none), the image's
  `/etc/udhcpc.user` writes that lease to `/tmp/udeco/lease.json`, and the
  agent's own client waits while that udhcpc holds br-lan.
  `discovery.ReadLease` now also takes option 43 as `opt43_hex`.
- **No name lookups outside the lease.** The inform client never resolves
  a host name (only the lease's DNS servers do, in ctlfind). Off the unit,
  as in tests, discovery announcements go only to the agent's own socket.
- **CI.** The firmware job no longer builds an unused stock agent. Before
  the first tag, its version is `v0.0.1-0.dev.<run>`, which
  `udeco-fwsign` accepts (see "CI runs every test suite" below for the
  dev version after a tag).

**Built:** tested in code (the hook's lease read back by `ReadLease`, the
handler with a working and a failing agent, both key files, the missing
config in both builds), and an image
built locally from the pinned stock zip with the `udecofw` agent, then
signed and verified with a throwaway key. Not yet flashed to a unit.

Review fixes to the firmware and its release pipeline, before any unit
runs it:

- **The controller's Wi-Fi is applied.** Firmware builds force `apply` on
  with takeover. A freshly flashed unit's `{}` config left it off, so every
  `system_cfg` was only logged and no UniFi SSID came up.
- **No hand-back in bcmwifi either.** Firmware builds run bcmwifi with
  `NoHandBack`. A failed first apply with no last-good leaves the radios
  as they are (`ErrNoHandBack`), and never restarts TP-Link's hostapd with
  TP-Link's SSIDs.
- **TP-Link's Wi-Fi daemons are stopped.** Phase-1 images keep awnd,
  sync-server, nrd, wpsd, conn-indicator, server-probe, tsched, acsd2 and
  the procd Wi-Fi triggers. They change the radios, deauth clients and set
  the LED under the agent. The firmware stop list stops those, as the stock
  takeover does, and never starts them again. Management, cloud and wan are
  left alone.
- **Moving a unit from the stock deployment.** The deployment's firewall
  include for `/data/persist_shell.sh` survives a CFE flash in TP-Link's
  user-config. It would have started the stock agent from `/tp_data` at
  S45, ahead of the image's own. `udeco-defaults` now deletes, in RAM, every
  firewall include and cron line that runs a script from `/data` or
  `/tp_data`. Each `uci-defaults` line is also its own uci call now, so a
  delete of a missing option no longer stops later lines.
- **Rescue SSH during a crash-loop back-off.** The waiting agent serves the
  rescue SSH for the whole back-off. The watchdog starts no rescue server
  while a udeco-ap process exists, so for up to an hour at a time nothing
  listened.
- **br-lan keeps an IPv4.** The agent's link-local guard (`lanFallback`)
  adds the MAC's `169.254.x.y/16` after 60 s with no routable IPv4, and
  removes it once a routable address is back, whoever holds the lease. It
  is that address's only owner (see "br-lan's address on udeco firmware"
  below).
- **SSH adoption.** While unadopted, the firmware's adopt SSH on 22 also
  admits the host the unit informs (set-adopt and set-inform only), so a
  unit with no `console_ip` can be adopted the way Network 10.6 does it.
- **An empty reply is no controller.** While adopted and the controller is
  lost, an alternative inform URL that answers with an empty 200 no longer
  counts as the controller answering. Any LAN host could have reset the
  controller-loss state that way.
- **Factory default.** It also erases bcmwifi's last-good Wi-Fi (`state/`,
  the old site's SSIDs and passphrases), `spectrum.json` and `alive`. A
  failed LED or neighbour step no longer counts as a failed reset. Once the
  reboot is issued it exits 0, so the reset handler never runs a second
  `config_factory()` during shutdown.
- **CI.**
  - Only a tag is signed. A branch push or a manual run of any branch was
    signed with the release key before.
  - Every image bakes in the owner's committed
    `firmware/deco-x20/rescue_authorized_keys.pub`, and a tag fails while
    that file holds no key.
  - With `FIRMWARE_RELEASE_REPO` set to another repository, only the
    `udeco-fw-*` files go there. The agent bundle stays in this
    repository's release, where stock-firmware units poll for it.

**Built:** tested in code under both builds, plus the overlay scripts
under `sh` with a fake uci. Not yet run on a unit. What TP-Link's Wi-Fi
broadcasts before the first provision is still unknown (firmware design
open question 14).

br-lan's address on udeco firmware (firmware design §3.1):

- **Before (rc.2):** the image kept TP-Link's smartipd and the agent's DHCP
  client stayed off beside it. smartipd starts udhcpc only on events from
  TP-Link's daemons, so on Bedroom (2026-11-30) the unit sent no DHCP at
  all and never informed, and with the agent alive no rescue opened.
- **Now:**
  - **The agent's client always holds the lease.** smartipd is stripped
    (`strip.txt`; with no lease in AP mode it would also have started a
    DHCP server of its own on 192.168.0.1), and `udeco-defaults` sets
    `network.lan.proto=none`, so netifd brings br-lan up with no address
    and runs no udhcpc. The client waits only while a udhcpc already runs
    on br-lan.
  - **The client is supervised.** `dhcpSupervise` starts it again 10 s
    after it ends for any reason but the agent's stop: br-lan missing, a
    socket that will not open, 5 receive or 5 send errors in a row, a
    panic. Every 5 s a run checks br-lan's ifindex and ends when netifd
    has removed or rebuilt br-lan; before, its socket stayed on the old
    interface and it never heard a reply again. Every bind and renew puts
    the leased address back on br-lan. An end is an event in `events.log`
    only when it starts a streak or changes the reason, at most 3 an hour,
    so a client that keeps failing does not rewrite the flash all day.
  - **Link-local guard.** `lanFallback`, whoever holds the lease, puts the
    MAC's `169.254.x.y/16` on br-lan after 60 s without a routable IPv4
    (not link-local, not 192.168.0.1, not the controller's) and takes it
    off once a routable one is back, whoever put it on. It is that
    address's only owner. A lost lease's address stays until a new lease
    replaces it, recorded in `/tmp/udeco/lease.json.held` so a restarted
    client still removes it. The inform never reports the link-local
    address as the unit's.
  - **Rescue with no address.** After 300 s without a routable IPv4 the
    agent opens its rescue SSH on `rescue_port` (2022), and the egress
    fence lets `169.254.0.0/16` through as it does `fe80::/10`. The boot
    watchdog opens on the same condition: it puts the link-local address
    on, tries DHCP every 300 s and, with the agent running, serves its own
    key-only `udeco-ap -rescue-sshd` on tcp 2023 (the next port up when
    `rescue_port` or `sshd_port` is 2023) beside the agent's, so the way
    in over `169.254.<MAC byte 5>.<MAC byte 6>` or `fe80::` does not hang
    on the agent's own rescue decision. When the agent stops or starts, or
    a lease closes the rescue, that server is drained: its listener closes
    at once and open sessions go on until they end (at most 1 h).

**Built:** tested in code under both builds (a fake DHCP server, br-lan
rebuilt under the client, the guard's add and remove, the watchdog's 2023
server and its drain in a shell). Not yet run on a unit: the first bench
run must show a lease within 60 s, and the link-local address with the
rescue on 2022 and 2023 while DHCP is blocked.

CI runs every test suite:

- The test job, which every other job needs, now also runs `go vet` and
  `go test` with `-tags udecofw`, and the Python tests of `tools/deco-fw`
  (with squashfs-tools, so the squashfs round trips run). The firmware
  agent's own tests and the image tool's and the overlay's tests never
  ran in CI before, though a tag built, signed and published that image.
- A firmware build that is not a tag is versioned above the last tag and
  below every release after it: `v0.3.9-rc.3.dev.<run>` after
  `v0.3.9-rc.3`, `v0.3.10-0.dev.<run>` after `v0.3.9`. Before,
  `v0.3.9-rc.3-dev.<run>` sorted above `v0.3.9-rc.4`, so a unit on that
  image refused rc.4 from the controller's upgrade command as not newer,
  and `v0.3.9-dev.<run>` sorted below `v0.3.9`, so a unit on newer dev
  code was offered the older release. A local build
  (`tools/deco-fw/ci-build.sh` or `build.sh` without `--version`) takes
  the same version from `tools/deco-fw/dev-version.sh`, numbered by the
  commits since the tag, with `.dirty` for uncommitted changes; its
  `git describe` default had the same two faults (`v0.3.9-rc.3-2-g<hash>`
  above rc.4, `v0.3.8-2-g<hash>` below v0.3.8). Outside a git checkout
  (a source tarball) or in a shallow clone with no tag, `dev-version.sh`
  fails rather than give `v0.0.1-0.dev.N`, which sorts below every
  release: `ci-build.sh` stops, and `build.sh` writes `unknown`, to which
  the updater takes no update.

**Built:** `TestCIRunsEveryTestSuite` and `TestCIDevVersionOrder` (the
version step's own script, against `internal/fwbundle`'s order) hold
both. Not yet run on GitHub.

Review fixes to the rescue SSH, the boot watchdog and the event log:

- **The watchdog reads the agent's config.** On udeco firmware with no
  `/tp_data/udeco/udeco-ap.json`, the agent reads the image's
  `/etc/udeco/udeco-ap.json` (`build.sh --config`) and the watchdog read
  none: it served and reported 2022 while the agent listened on the
  image's `rescue_port`, ignored its `rescue_open` and `console_ip`, and
  could put its link-local server on the agent's port. It now picks the
  file as `/etc/init.d/udeco` does and passes it to `-rescue-sshd`.
- **The reported rescue port is the served one.** A `rescue_port` of 22 or
  equal to `sshd_port`, which the agent refuses, made the watchdog accept
  and report that port while its server listened on 2022.
- **Fewer flash writes from a server that keeps ending.** Each restart of
  the watchdog's `-rescue-sshd` wrote its "listening" line to `events.log`
  again (up to 240 an hour). A server now writes its state only when it
  differs from what the last one on that port noted this boot
  (`/tmp/udeco/rescue-sshd.noted.<port>`). The watchdog's own "ended"
  event is written again only after a server has run for an hour, so one
  that dies every other pass is one line, not ~120 an hour.
- **One rescue port for the watchdog, the server and the agent.** A quoted
  `rescue_port` (`"2023"`) or a mistyped other key (`"platform": 1`) made
  the watchdog open and report a port the server, which fell back to 2022,
  did not serve. Number keys are now read as bare whole numbers only, and
  the server decodes each key on its own.
- **No event lost between writers.** The agent, a `-rescue-sshd` and the
  watchdog each rewrote `events.log` through one shared `events.log.tmp`,
  so one could drop another's line or rename a half-written file. Each now
  appends its line, and the trim runs under a flock on
  `/tmp/udeco/events.lock`.
- **A resource alarm is one event while it holds** (both builds). Its
  text carries the live kB figures, and each reading whose figures moved
  wrote another `RESOURCE ALARM` to `events.log`, up to one a minute.
- **The watchdog's DHCP address has an owner.** Its one-shot lease, which
  nothing renews, is recorded in `/tmp/udeco/lease.json.held` when the
  agent holds no lease, so the agent's client removes it at its first bind
  when the new lease is another address, also when the file appears while
  the client runs without a lease.
- **udeco firmware takes over about 30 s sooner after a boot.** The boot
  gate held the agent (no inform, no Wi-Fi of the controller's) until
  120 s of uptime, a margin for TP-Link's whole stock boot. On udeco
  firmware TP-Link's markers are all there about 78 s into boot (measured
  on Bedroom: `done_boot` at 42 s, `wifi_set_done` and the end of the boot
  chain at 72 s, `acsd2_channel_select_done` at 78 s), so the firmware build opens on the markers and the end of
  the boot chain once 3 checks in a row (15 s) agree, with a 30 s floor;
  the stock deployment keeps 120 s. Two reboots of Bedroom: the gate opened at
  93 s and 92 s (124 s before) and Wi-Fi came up at 98 s and 97 s (130 s). The gate's open event now names the
  uptime each marker was first seen at, so every boot measures itself.
  wanDetection, whose boot work (the Ethernet ports into br-lan) is done
  by then, is stopped with TP-Link's other daemons, as on stock firmware.
- **The Deco's second Ethernet port as a UniFi port, with port VLANs.**
  The Network app draws an AP's ports only for the in-wall models (the
  U6-Mesh-Pro's two are not drawn, and its 5 GHz shows as 4x4). With
  `"model": "U6IW"` and `"lan_port": "eth0"` (or `eth1`: the jack the
  uplink is not in) a Deco reports as a U6 In-Wall: that port is front
  port 1 with its link, speed, counters and wired clients, ports 2-4 are
  absent and the uplink is the rear port 5. With `"ports_unlocked": [1]`
  and Enable Port VLAN on, the controller's port profile applies to it as
  on the Garage AP (internal/jioports, now driven by a port layout; the
  Deco's bridging is internal/bcmwifi ports.go): a native VLAN moves the
  port into br-v<vid> beside the uplink's <uplink>.<vid>, a tagged VLAN
  adds <port>.<vid>, disabled takes it out of every bridge, and each change
  is reverted unless an inform reaches the controller within
  `ports_confirm_s`. The uplink is never changed: a port the agent tracks
  as the uplink gets no setting, and is put back in br-lan if the uplink
  moved onto it while it was on a VLAN. A port the loop guard holds out
  of br-lan is left alone, and the loop guard ignores ports outside
  br-lan. The Wi-Fi plan keeps the ports' VLAN bridges and the tagged
  devices they want (any other <port>.<vid> is removed, as one made while
  that port was briefly the uplink), and puts a port back in br-lan
  before it deletes a bridge (an apply, the hand-back). The radios match the Deco as well as the U6-Lite does
  (2x2, 20/25 dBm). The X20 has no 160 MHz: its driver refuses `bw_cap`
  0xf and every 160 MHz chanspec (checked on Bedroom).
- **No standing "upgrade available" in the Network app.** On udeco
  firmware the controller's upgrade command for Ubiquiti's image (the UI
  button, or auto-upgrade every night) was refused, and the reported
  version stayed below the controller's firmware feed, so the prompt
  never went. It now gets the faked upgrade the stock deployment always
  had: nothing is downloaded, the offered version is reported from then
  on, a reboot is faked. A udeco bundle's URL is fetched and verified as
  before.
- **The controller sees the Deco's second Ethernet port.** The inform
  carried one wired port, so UniFi never showed the second RJ45 or what
  is plugged into it. It now sends a port table of both ports, as a
  two-port UniFi AP does: "Main" is the uplink, "Secondary" the other,
  with link, speed, counters and its wired clients. UniFi draws a
  device's ports from its model, and the U6-Lite has one, so the port
  shows only with `"model": "U6MP"` (U6-Mesh-Pro: Wi-Fi 6, 2x2, two
  ports) in the unit's config; the transmit power claimed stays the
  U6-Lite's. The controller takes the model at adoption: Forget the AP and
  adopt it again after the change. Neither model offers per-port VLANs.
- **A clock step does not end rescue sessions.** A Deco boots at its
  build date, and NTP moves its clock ~14 months on once a lease comes
  back. The session idle check compared wall-clock stamps, so every open
  rescue session was closed as "idle for 30m0s" at that moment (rc.5 on
  Bedroom, 2026-12-01, during a drained server's session), just when the
  owner may be in one. It now uses the monotonic clock.
- **A bound lease stays on br-lan.** netifd flushes br-lan's addresses and
  routes each time it sets up `lan` again without making br-lan anew; at
  boot TP-Link's switch to RE mode does that three times in the 30 s after
  the first lease (rc.4 on Bedroom, 2026-12-01: leased at 44 s, flushed,
  then link-local only, with the client waiting for T1 12 h later). The
  client now checks every 10 s while bound and puts its address and
  default route back.
- **A new lease in the old one's subnet stays on br-lan.** The Deco's
  kernel has `promote_secondaries=0`: deleting an address takes every
  later address in its network with its mask. The client's bind adds the
  new lease and then deletes the old, so a lease moving within the /24
  (after a NAK, or an inherited lease file) left br-lan without IPv4 until
  the next renew. The agent now sets `promote_secondaries=1` on br-lan (and
  `all`, `default`) at each client start, and the client puts the new
  lease straight back if a delete took it anyway.
- **The address watch puts back only the client's current lease.** On
  udeco firmware, removing a forbidden address could put back a lease the
  client had just replaced, which then stayed for good: the re-add matched
  any containing prefix (a /22 around a /24). It now re-adds only a true
  kernel secondary (same network, same mask) that is still the client's
  address, which the client publishes before it deletes the old one.
- **A new kind of DHCP client end is always an event.** The 3-an-hour cap
  counted every distinct reason text, and br-lan rebuilds carry ifindex
  numbers, so after a few rebuilds a panic reached only the RAM log.
  Reasons now compare by kind (numbers ignored); a kind not seen in the
  hour is written once even with the cap reached.
- **Back-off sessions stay under the keys.** A rescue session opened during
  a crash-loop back-off went on in the agent with nothing reading the keys
  for it: a key taken out did not end it, and the updater did not see it.
  Now the keys are read for it, the updater waits for it, and it is ended
  1 h after the wait at the latest.
- **Silent connections cannot lock the owner out.** A client holding every
  rescue slot without logging in kept the owner's key out. A connection now
  has 10 s to log in. With every slot taken, a connection not logged in is
  closed for the new one, drawn at random from the source that holds the
  most of them, so a host that reconnects every dropped connection at once
  evicts its own and not the owner's handshake (oldest-first eviction let
  it reach the owner's within a few reconnects).
- **A keys file read error is not "no keys".** An I/O error reading
  `rescue_authorized_keys` closed the listener until the file changed. Keys
  are now kept per file: an unreadable file keeps what it last gave (none
  on a fresh server) and is read again on every pass, and every readable
  file still counts, so an unreadable `/tp_data` copy no longer drops the
  image's key.

**Built:** tested in code: the watchdog's `port()`, `llcidr` and config
choice against the agent's (stock and the generated `udeco-rescue`), the
held file, the event writers' lock, a restarted server's events, a keys
read failure with two key files, the back-off session's key removal and
cap, pre-login eviction against a reconnecting host, a flapping server,
quoted and mistyped config keys, the kernel's secondary rule, and end
events by kind. Not yet run on a unit.

### Downloads

| File | For | Install with |
|---|---|---|
| `udeco-fw-deco-x20-v0.3.9.bin` | TP-Link Deco X20 V2: udeco firmware, replacing TP-Link's | the Deco's recovery mode ([docs/deco/flashing.md](https://github.com/dtechterminal/udeco/blob/v0.3.9/docs/deco/flashing.md)) |
| `udeco-ap-deco-x20-linux-armv7` and `.gz` | TP-Link Deco X20 V2 kept on TP-Link's firmware (Broadcom, armv7) | `deploy/deco-ap.sh` |
| `udeco-ap-jio-jcow414-linux-mipsle` and `.gz` | JioFiber JCOW414 (MediaTek, mipsle) | `deploy/jio-ap.sh` |
| `mt7603roam-jio-jcow414.ko.gz` | optional: the JCOW414's 2.4 GHz driver with WPA3 and 802.11r/k/v | `deploy/jio-ap.sh --driver FILE` |
| `udeco_rl-jio-jcow414.ko.gz` | optional: the JCOW414's speed-limit module (`"rate_limits": true`) | `deploy/jio-ap.sh --rate-limit-module FILE` |

## v0.3.8 (2026-11-29)

A power cut can no longer stop the Garage agent for good.

- **Cause:** the state files were replaced through a temporary file and a
  rename, with no fsync. On the Garage's UBIFS (`/flash2`) a power cut a
  few minutes after a save brought back every file written then with zero
  bytes: `state.json`, `system_cfg.txt`, its history copies and
  `last-good*.json`. The agent then exited at every start
  (`state ...: unexpected end of JSON input`), the crash-loop guard forced
  observe mode, which loads the same file and exited too, so the unit never
  informed. Every start also appended `OBSERVE MODE FORCED` to the event
  log on flash, every 10 s.
- **Fix:** every state file written through `atomicfile` (and the two
  writers with their own rename) is fsynced before the rename and its
  directory after it; `system_cfg.txt` and its history are written that way
  too (they were rewritten in place). `state.json` keeps the copy it
  replaced as `state.json.bak` (a hard link). An empty or unreadable
  `state.json` is logged as an event, moved aside to
  `state.json.corrupt-<time>` and replaced by the backup, or, with no
  usable backup, the agent starts as a new unit instead of exiting. An
  empty `system_cfg.txt` comes back from its history copy of the same
  cfgversion and size, or is removed; an empty `last-good*.json` counts as
  no last-good. The forced-observe event reaches the event log once a boot
  (every start still logs it).

The agents no longer give a unit back while they can reach the controller
(both platforms).

- **Before:** an apply or health-check failure that no last-good could fix
  handed the unit back to TP-Link or Jio and wrote `force-observe`, and a
  crash loop wrote it too. The marker kept the agent in observe mode until
  someone removed it by hand, even with the controller answering.
- **Now:** while an inform was answered in the last 600 s (this run or an
  earlier one of the boot: `/tmp/udeco/inform-ok`), an apply or rollback
  failure keeps the takeover. Wi-Fi is rolled back to last-good. If no
  last-good comes up, the radios run the vendor's Wi-Fi until the next
  provision, and the failed system_cfg stays unacknowledged, so the
  controller provisions again. A crash loop after such an inform writes no
  marker, and each start waits 60 s instead. The Garage's gateway guard
  writes no marker either (`INFORM_WINDOW`). A marker only holds the agent
  in observe mode until the controller answers. The first answered inform
  moves it aside (`force-observe.cleared-<time>`), logs an event, and ends
  the agent, which then starts again in takeover mode. Handing back still
  happens when the controller has been silent for the whole 600 s.

**Built:** tested in code (zero-length files, the crash-loop event, the
reach rules with a fake controller and the guard script); not yet seen
through a power cut or a failed apply on a unit.

### Downloads

| File | For | Install with |
|---|---|---|
| `udeco-ap-deco-x20-linux-armv7` and `.gz` | TP-Link Deco X20 V2 (Broadcom, armv7) | `deploy/deco-ap.sh` |
| `udeco-ap-jio-jcow414-linux-mipsle` and `.gz` | JioFiber JCOW414 (MediaTek, mipsle) | `deploy/jio-ap.sh` |
| `mt7603roam-jio-jcow414.ko.gz` | optional: the JCOW414's 2.4 GHz driver with WPA3 and 802.11r/k/v | `deploy/jio-ap.sh --driver FILE` |
| `udeco_rl-jio-jcow414.ko.gz` | optional: the JCOW414's speed-limit module (`"rate_limits": true`) | `deploy/jio-ap.sh --rate-limit-module FILE` |

## v0.3.7 (2026-11-26)

Locking a client to an access point no longer restarts Wi-Fi on the
Decos.

- **Cause:** a lock change reaches every AP as a new deny list, and the
  Deco agent is meant to apply a change like that live, through hostapd's
  control socket. On a radio serving WPA3 fast roaming (FT-SAE), every
  plan also writes the RRB receive shim. The live-update check refused any
  file it doesn't own before it checked whether that file had changed, so
  the unchanged shim sent every lock change to a full restart. Hostapd
  restarted on both radios of every Deco, and each lock dropped every
  client on them.
- **Fix:** unchanged files are skipped first, so only a real change
  outside the station lists forces a restart.

**Verified** on the three Decos: moving a lock between two APs updated
both deny lists live (`DENY_ACL ADD_MAC` / `DEL_MAC`), with no hostapd
restart and no clients dropped. The Garage applied lock changes live
already.

### Downloads

| File | For | Install with |
|---|---|---|
| `udeco-ap-deco-x20-linux-armv7` and `.gz` | TP-Link Deco X20 V2 (Broadcom, armv7) | `deploy/deco-ap.sh` |
| `udeco-ap-jio-jcow414-linux-mipsle` and `.gz` | JioFiber JCOW414 (MediaTek, mipsle) | `deploy/jio-ap.sh` |
| `mt7603roam-jio-jcow414.ko.gz` | optional: the JCOW414's 2.4 GHz driver with WPA3 and 802.11r/k/v | `deploy/jio-ap.sh --driver FILE` |
| `udeco_rl-jio-jcow414.ko.gz` | optional: the JCOW414's speed-limit module (`"rate_limits": true`) | `deploy/jio-ap.sh --rate-limit-module FILE` |

## v0.3.6 (2026-11-25)

Nightly Channel Optimization now plans with real interference data from
every AP.

- **Cause:** before it places channels, Radio AI runs a quick scan on
  each AP that claims the quick-scan capability (`wifi_caps2` 0x80, the
  bit the real U6-Pro sets). The agent never claimed it, so the
  controller logged "no quick-scan-capable eligible AP" and fell back to
  "legacy placement (no interference-aware occupancy)", even though the
  agent runs `cmd quick-scan` fine.
- **Fix:** the agent claims the bit whenever it runs the controller's
  scans (takeover mode with RF scanning), like `RF_SCAN`.

**Verified** with a forced Radio AI preview (`FULL_SCAN`, both bands,
not applied) on 2026-11-25: all four APs (the Garage and three Decos)
ran the quick scan and the per-band `scan_band` scan, and the controller
"scanned 4/4 eligible AP(s) … captured occupancy" on both bands. With that
data it kept every channel as it is (2.4 GHz fitness 11.05 -> 11.14, not
worth a change; 5 GHz unchanged).

### Downloads

| File | For | Install with |
|---|---|---|
| `udeco-ap-deco-x20-linux-armv7` and `.gz` | TP-Link Deco X20 V2 (Broadcom, armv7) | `deploy/deco-ap.sh` |
| `udeco-ap-jio-jcow414-linux-mipsle` and `.gz` | JioFiber JCOW414 (MediaTek, mipsle) | `deploy/jio-ap.sh` |
| `mt7603roam-jio-jcow414.ko.gz` | optional: the JCOW414's 2.4 GHz driver with WPA3 and 802.11r/k/v | `deploy/jio-ap.sh --driver FILE` |
| `udeco_rl-jio-jcow414.ko.gz` | optional: the JCOW414's speed-limit module (`"rate_limits": true`) | `deploy/jio-ap.sh --rate-limit-module FILE` |

## v0.3.5 (2026-11-25)

The controller's Nightly Channel Optimization now gets scan data from
every AP (the Garage and the Decos).

- **Cause:** at 03:00 the controller sends `cmd scan_band` (with `band`
  `ng` or `na`) to each AP, one band at a time, and scores the APs about
  a minute later. The agent didn't know that command and ignored it, so
  the run had no fresh scan data and chose channels from client activity
  alone. On 2026-11-25 it moved Hallway's 2.4 GHz from 1 to 11 and
  Bedroom's from 6 to 1 that way.
- **Fix:** `scan_band` now runs a neighbour scan of that band and informs
  when it is done.

**Built** (deployed on all four APs, no radio restarted; proven by the
next 03:00 run).

### Downloads

| File | For | Install with |
|---|---|---|
| `udeco-ap-deco-x20-linux-armv7` and `.gz` | TP-Link Deco X20 V2 (Broadcom, armv7) | `deploy/deco-ap.sh` |
| `udeco-ap-jio-jcow414-linux-mipsle` and `.gz` | JioFiber JCOW414 (MediaTek, mipsle) | `deploy/jio-ap.sh` |
| `mt7603roam-jio-jcow414.ko.gz` | optional: the JCOW414's 2.4 GHz driver with WPA3 and 802.11r/k/v | `deploy/jio-ap.sh --driver FILE` |
| `udeco_rl-jio-jcow414.ko.gz` | optional: the JCOW414's speed-limit module (`"rate_limits": true`) | `deploy/jio-ap.sh --rate-limit-module FILE` |

## v0.3.4 (2026-11-25)

Fixes the cause of the Garage's 5 GHz radio getting stuck so that its
scans stopped (the UniFi Environment page then showed only the home
channel's neighbours, until a radio restart).

- **Cause:** the MT7663 driver ages some of its 802.11r key holder
  entries at random (it never initialises the flag that decides it). When
  an entry aged while its client was still connected, the driver
  disconnected the client in a way that left the radio's control state
  machine waiting forever, and from then on it refused every scan.
- **Fix:** the agent installs its 5 GHz FT keys with a driver lifetime
  that never runs out while the radio is up (it still tracks each key's
  real 12 h lifetime itself), and sets `PMKCachePeriod` on 5 GHz to 90
  days instead of 12 h, since the driver uses it as the lifetime of the
  entries it makes itself. Side effect: a 5 GHz client can resume with
  its cached PMK for 90 days.
- **Upgrade:** the new profile restarts the 5 GHz radio once, so its
  clients reconnect (about 7 s). An agent upgrade whose only change is a
  profile default now notices it: before, the same plan hash kept the old
  profile live.
- Keys pushed to or answered for the Decos carry at most 12 h, not the
  driver's 90 days.

**Built** (deployed on the Garage: the new profile is live and both bands
scan; whether the stuck state stays away takes days to show). Not yet
measured: how long a 5 GHz client stalls during a scan.

### Downloads

| File | For | Install with |
|---|---|---|
| `udeco-ap-deco-x20-linux-armv7` and `.gz` | TP-Link Deco X20 V2 (Broadcom, armv7) | `deploy/deco-ap.sh` |
| `udeco-ap-jio-jcow414-linux-mipsle` and `.gz` | JioFiber JCOW414 (MediaTek, mipsle) | `deploy/jio-ap.sh` |
| `mt7603roam-jio-jcow414.ko.gz` | optional: the JCOW414's 2.4 GHz driver with WPA3 and 802.11r/k/v | `deploy/jio-ap.sh --driver FILE` |
| `udeco_rl-jio-jcow414.ko.gz` | optional: the JCOW414's speed-limit module (`"rate_limits": true`) | `deploy/jio-ap.sh --rate-limit-module FILE` |

## v0.3.3 (2026-11-25)

The Garage now measures every channel of both bands, so the UniFi
Environment page shows its 2.4 GHz and 5 GHz charts. Before this release
it showed neither: the 5 GHz radio had no channel measurement, and the
2.4 GHz sweep had never once completed on the unit.

### Downloads

| File | For | Install with |
|---|---|---|
| `udeco-ap-deco-x20-linux-armv7` and `.gz` | TP-Link Deco X20 V2 (Broadcom, armv7) | `deploy/deco-ap.sh` |
| `udeco-ap-jio-jcow414-linux-mipsle` and `.gz` | JioFiber JCOW414 (MediaTek, mipsle) | `deploy/jio-ap.sh` |
| `mt7603roam-jio-jcow414.ko.gz` | optional: the JCOW414's 2.4 GHz driver with WPA3 and 802.11r/k/v | `deploy/jio-ap.sh --driver FILE` |
| `udeco_rl-jio-jcow414.ko.gz` | optional: the JCOW414's speed-limit module (`"rate_limits": true`) | `deploy/jio-ap.sh --rate-limit-module FILE` |
| `SHA256SUMS` | checksums of all six files | |

### JioFiber JCOW414 (`"site_survey": true`)

- **Verified, 5 GHz channel measurement:** the MT7663 visits each
  channel the agent serves through the driver's own off-channel request
  (OID 0x955), 200 ms each, one a second. The driver reports each visit's
  busy time in an event, and the agent waits for that event before it
  trusts the visit. Rows at 20, 40 and 80 MHz; the band takes about 12 s.
  The radio stays on its own channel and keeps its clients
  ([spectrum-design](docs/deco/spectrum-design.md#mt7663-off-channel-visit-jio-mtk-2026-11-24)).
- **Verified, 2.4 GHz sweep fixed:** every visit used to be rejected. To
  catch another scan taking a visit over, the sweep read the whole kernel
  log just before the dwell could end. On the unit that read takes
  21-135 ms, so it always finished too late to tell, and no 2.4 GHz table
  was ever made. The sweep now uses the kernel's own timestamps on the
  visit's start and end lines (`/dev/kmsg`). A visit that ends too soon
  after its start was taken over and is retried.
- **Verified:** after the 5 GHz visits the driver keeps rewriting its
  neighbours' signal levels, so the site survey after the visits never
  looked finished and ran to the band's 1-minute limit. It now counts as
  finished once the list of neighbours stops changing.
- **Verified:** a 5 GHz visit the driver cuts short is retried once.
  Only a channel cut short twice is left unmeasured (DFS channel 52
  always is).
- **Seen once, not fixed:** on 2026-11-24 the 5 GHz driver got stuck. It
  dropped every channel visit and every site survey, so the controller
  saw only channel 149's neighbours for most of the day. Restarting the
  5 GHz radio cleared it. A 5 GHz scan now fails with a message naming
  this. The agent does not restart the radio itself, because that drops
  its clients. The cause is not known.
- A failed spectrum band now logs why each rejected visit was rejected.

### Seen on the controller

- **Verified (2026-11-25, 01:07 IST):** a spectrum scan from UniFi left
  the Garage with 18 rows at 2.4 GHz (11 at 20 MHz, 7 at 40) and 15 at
  5 GHz (9, 4 and 2), both dated from that scan. The controller's nightly
  scan (Nightly Channel Optimization, 03:00) had been off on this site; it
  was turned on on 2026-11-24.

## v0.3.2 (2026-11-23)

802.11r for WPA3 (FT-SAE) now exchanges its keys between the APs. Before
this release no FT-SAE key holder message ever arrived where it was sent:
the Garage's frames were malformed, and the Decos dropped every one sent
to them. An FT-SAE roam therefore always fell back to a full SAE join.
FT-PSK was not affected: it derives its keys locally.

### Downloads

| File | For | Install with |
|---|---|---|
| `udeco-ap-deco-x20-linux-armv7` and `.gz` | TP-Link Deco X20 V2 (Broadcom, armv7) | `deploy/deco-ap.sh` |
| `udeco-ap-jio-jcow414-linux-mipsle` and `.gz` | JioFiber JCOW414 (MediaTek, mipsle) | `deploy/jio-ap.sh` |
| `mt7603roam-jio-jcow414.ko.gz` | optional: the JCOW414's 2.4 GHz driver with WPA3 and 802.11r/k/v | `deploy/jio-ap.sh --driver FILE` |
| `udeco_rl-jio-jcow414.ko.gz` | optional: the JCOW414's speed-limit module (`"rate_limits": true`) | `deploy/jio-ap.sh --rate-limit-module FILE` |
| `SHA256SUMS` | checksums of all six files | |

### Deco X20

- **Verified:** the X20's bridge (TP-Link's `tpbr`) drops every unicast
  frame of EtherType 0x88b7, the one hostapd's key holder messages use,
  before it reaches `br-lan`. So no Deco received a PMK-R1 push, pull,
  response or sequence message, from another Deco or from the Garage.
  While a unit serves FT-SAE, the agent now hands those frames to hostapd
  past the bridge:
  - a broute chain, `UDECO-RRB`, takes 0x88b7 frames for the unit's FT-SAE
    BSSIDs only;
  - hostapd is started with a small preload, `udeco_rrb.so`, which lets
    its key holder socket receive on the unit's ports and still send out
    `br-lan`. The preload is built reproducibly from
    `tools/deco-rrbshim`, embedded in the agent, and checked by CI. The
    stock `/sbin/hostapd` is kept.

  hostapd restarts once per radio to load it. Each client reconnects
  within seconds. Without the chain or the preload, FT-SAE falls back to a
  full SAE join, as before
  ([ft-sae](docs/deco/features/ft-sae.md#receiving-key-holder-frames-internalbcmwifirrbgo-2026-11-23)).
- **Verified on all three units:** both radios run hostapd with the
  preload, and the chain holds both FT-SAE BSSIDs. After a WPA3 client's
  FT-SAE join at one Deco, its pushes reached the other Decos' hostapds
  and the Garage, whose driver installed the keys.

### JioFiber JCOW414

- **Verified:** the Garage's key holder frames now carry hostapd's two
  protocol octets after the OUI (`00 01`). Without them the Decos' hostapd
  ignored every frame the Garage sent, and the Garage counted the Decos'
  frames as malformed. The test vectors had been built from the same wrong
  layout. A PMK-R1 pull from the Garage to a Deco now goes through the full
  exchange: pull, SEQ_REQ, SEQ_RESP and response, with the nonce matching.

### Seen with a real client

- **Verified (2026-11-23, 19:30–19:38 IST):** a household client joined
  with FT-SAE and roamed between Hallway (.204) and Bedroom (.232) on
  5 GHz by FT at least four times. Each time hostapd logged
  `authentication OK (FT)` and `FT authentication already completed - do
  not start 4-way handshake`, and associated in the same second. Before
  this release every such move was a full SAE join. After the first roam
  the client stayed on the new AP for over 6 minutes.
- **Not yet seen:** an FT roam to or from the Garage. Its keys arrive and
  are installed in its driver, but no client has roamed there since. The
  GL KVM's AIC8800 is no test client: it does an FT-SAE first join but not
  an FT roam (on a roam its firmware leaves the AP and sends a plain SAE
  join).

## v0.3.1 (2026-11-23)

The JioFiber JCOW414's rebuilt 2.4 GHz driver and its speed-limit module
are now released next to the agent, as optional downloads. The agent runs
without either.

### Downloads

| File | For | Install with |
|---|---|---|
| `udeco-ap-deco-x20-linux-armv7` and `.gz` | TP-Link Deco X20 V2 (Broadcom, armv7) | `deploy/deco-ap.sh` |
| `udeco-ap-jio-jcow414-linux-mipsle` and `.gz` | JioFiber JCOW414 (MediaTek, mipsle) | `deploy/jio-ap.sh` |
| `mt7603roam-jio-jcow414.ko.gz` | optional: the JCOW414's 2.4 GHz driver with WPA3 and 802.11r/k/v | `deploy/jio-ap.sh --driver FILE` |
| `udeco_rl-jio-jcow414.ko.gz` | optional: the JCOW414's speed-limit module (`"rate_limits": true`) | `deploy/jio-ap.sh --rate-limit-module FILE` |
| `SHA256SUMS` | checksums of all six files | |

### JioFiber JCOW414

- **Verified:** both modules build reproducibly from public sources
  (`tools/econet-kernel/build-modules.sh`: kernel.org's 3.18.21 with the
  unit's config and `sk_buff` layout, padavan-ng's MediaTek MT7603 4.1.2.0
  at a pinned commit, `tools/mt7603/mt7603roam.patch`). CI's build and a
  local one of the same commit are byte-identical. The driver has the same
  code as the one the unit has run since v0.3.0 (only its build time
  differs), and the speed-limit module is the same bytes as the one tested
  on the unit. The driver source is MediaTek's, under MediaTek's notices,
  not this repository's GPL ([tools/mt7603](tools/mt7603/README.md)).
- **Verified:** `deploy/jio-ap.sh --driver FILE` and `--rate-limit-module
  FILE` install them on the unit (checked for the unit's kernel, md5
  checked on the unit, the old file kept as `.prev`). The driver replaces
  Jio's from the next reboot. A CI build installed this way loaded at
  boot, with WPA3 and 802.11r on 2.4 GHz.
- **Changed:** the config key `garage_ft` is now `ft`. `garage_ft` is
  still read, with a line in the agent's log asking for the rename (seen
  on the unit). A unit going back to v0.3.0 needs `garage_ft` again.

## v0.3.0 (2026-11-23)

The JioFiber JCOW414 release: its feature list moves close to the Deco
X20's, including WPA3 on 2.4 GHz and 802.11r roaming between the JioFiber
and the Decos. The Deco agent is unchanged apart from helpers the JioFiber
now shares with it.

### Downloads

| File | For | Install with |
|---|---|---|
| `udeco-ap-deco-x20-linux-armv7` and `.gz` | TP-Link Deco X20 V2 (Broadcom, armv7) | `deploy/deco-ap.sh` |
| `udeco-ap-jio-jcow414-linux-mipsle` and `.gz` | JioFiber JCOW414 (MediaTek, mipsle) | `deploy/jio-ap.sh` |
| `SHA256SUMS` | checksums of all four files | |

### JioFiber JCOW414: WPA3 on 2.4 GHz

- **Verified:** WPA2/WPA3 transition and WPA3 (SAE) on 2.4 GHz with a
  rebuilt MT7603 driver (padavan's MediaTek 4.1.2.0 source with SAE and
  PMF, built for this kernel). `deploy/jio-start.sh` swaps it in at boot
  from `/flash2/udeco/mt7603wpa3.ko.gz`; without that file the vendor
  driver stays. The driver itself is not shipped here.
- **Verified:** the boot swap survives the vendor's event daemon holding
  the old driver (it is stopped first; 3 tries a boot, then the swap turns
  itself off), and the supervisor survives the SIGTERM a Jio process sends
  its process group about 300 s after boot.
- **Verified:** the 2.4 GHz off-channel scan is back with the rebuilt
  driver, so RF scans cover 2.4 GHz again.

### JioFiber JCOW414: roaming with the Decos (`"garage_ft": true`)

Off by default. On, the JioFiber serves the controller's 802.11r in the
Decos' mobility domains and exchanges roaming keys with them.

- **Verified:** both radios advertise FT-PSK and FT-SAE in the Decos'
  mobility domains; the unit learns every Deco key holder from their
  signed announcements, and announces its own.
- **Verified:** the closed 5 GHz driver's key channel: the agent asks it
  for a client's PMK-R1 for a Deco and gets one that matches hostapd's
  derivation byte for byte.
- **Verified:** WPA2 (FT-PSK) keys for roams from each Deco back to the
  JioFiber are pre-installed in the 5 GHz driver when a client joins.
- **Built:** FT-SAE key push and pull with the Decos' hostapd (RRB), FT on
  2.4 GHz through the rebuilt driver, 802.11v band steering and the
  Roaming Assistant, and 802.11k neighbour reports from the drivers' scan
  tables. A fast roam between the JioFiber and a Deco has not been
  observed yet: the test client available could not do FT.
- **Partial:** a WPA2-only network gets no pre-installed keys on 5 GHz
  (the Decos announce key holders only for networks with FT-SAE): those
  roams to the JioFiber are full associations.

### JioFiber JCOW414: other new features

- **Verified:** per-client speed limits (`"rate_limits": true`, off by
  default) through a small policer module (`tools/udeco_rl`, GPL; build it
  with its `build.sh` and put it at `/flash2/udeco/udeco_rl.ko.gz`), on
  both bands; it flushes the hardware NAT cache so existing flows are
  limited too.
- **Verified:** Lock to AP and block lists are rewritten when the driver
  was reloaded or a radio restarted behind the agent (seen after a manual
  driver swap left a locked client on the JioFiber).
- **Built:** WPA2/WPA3-Enterprise through Jio's `rtdot1xd`, the mDNS
  bridge, connection-timing events, IGMP/MLD snooping on the agent's VLAN
  bridges, the BPDU filter, multicast inspection, and SNMP interface types.
- **Not possible on this hardware:** Hotspot 2.0, Target Wake Time,
  Intelligent DHCP, RADIUS MAC authentication, private PSK and
  RADIUS-assigned VLANs.

## v0.2.0 (2026-11-21)

The first udeco release. udeco makes TP-Link Deco X20 mesh units, and a
JioFiber JCOW414 router, show up in a UniFi Network controller as UniFi
access points. You then manage their Wi-Fi from UniFi like any UniFi AP.
Everything the agent does today is listed below.

### Downloads

| File | For | Install with |
|---|---|---|
| `udeco-ap-deco-x20-linux-armv7` and `.gz` | TP-Link Deco X20 V2 (Broadcom, armv7) | `deploy/deco-ap.sh` |
| `udeco-ap-jio-jcow414-linux-mipsle` and `.gz` | JioFiber JCOW414 (MediaTek, mipsle) | `deploy/jio-ap.sh` |
| `SHA256SUMS` | checksums of all four files | |

The deploy scripts build these same files from the same commit (the build
is reproducible), so a deploy's md5 matches the download's. You need root
SSH (Deco) or telnet (JioFiber) on the unit; getting it is not covered.

### What to expect

- The unit appears in UniFi as a **U6-Lite** (Deco) or a **UAP-AC-Lite /
  UAP-IW-HD** (JioFiber). Adopt it like any UniFi AP.
- After a reboot the Deco runs TP-Link's own Wi-Fi for about 2 minutes,
  then the agent takes over. Clients see one short drop at takeover.
- TP-Link's mesh, app and cloud stop working on taken-over units: every
  unit must be wired to your network, and you manage it only from UniFi.
- Firmware upgrades from UniFi are ignored; no Ubiquiti firmware is ever
  flashed.
- Remove the launcher and reboot, and the unit is stock TP-Link again.
- Tested on: three Deco X20 V2 (TP-Link firmware 1.3.0 Build 20250912)
  wired, UniFi Network 11.1.50 on a UniFi Cloud Gateway; one JCOW414. Other
  models and firmware are untested.

### Deco X20: management

- **Verified:** adoption, provisioning, Forget and re-adoption (no Wi-Fi
  restart on re-adoption).
- **Verified:** live stats following the controller's 1 s / 10 s inform
  interval.
- **Built:** `inform_every_s` (5-60 s, off by default) reports more often
  than the controller's ~30 s pacing for unwatched APs (Verified on the
  JioFiber at 10 s; not yet run on a Deco).
- **Verified:** restart from UniFi (back in UniFi about 3 minutes later).
- **Verified:** Locate and LED on/off (green; UniFi's LED colour is not
  carried).
- **Verified:** topology: UniFi shows the switch port the unit is on (LLDP).
- **Verified:** site SSH keys and site logins pushed from UniFi.
- **Verified:** login lock: while UniFi's Device SSH Authentication is off
  and the controller answers, new root logins to the unit are refused; they
  open after 10 minutes without the controller, or when Device SSH is
  turned on.
- **Verified:** encrypted remote syslog to the controller.
- **Built:** SNMP and an mDNS bridge (both off by default).

### Deco X20: Wi-Fi networks and security

- **Verified:** open and WPA2-Personal networks, with PMF optional or
  required.
- **Verified:** WPA2/WPA3 transition and WPA3 (SAE) with `"wpa3": true`.
- **Verified:** hidden networks, enabling and disabling networks, a VLAN per
  network, networks per AP group, MAC allow/deny lists, and Wi-Fi schedules.
- **Built:** WPA2/WPA3 Enterprise, RADIUS MAC authentication, private PSK
  and Hotspot 2.0. A network whose RADIUS server is unusable is refused,
  never brought up open.
- **Not possible:** Enhanced Open (OWE) and RADIUS-assigned VLANs (this
  hostapd has neither); such networks are refused.

### Deco X20: roaming and client tuning

- **Verified:** 802.11k neighbour reports listing the other units, and
  802.11v.
- **Built:** 802.11r fast roaming for WPA2 (FT-PSK) and WPA3 (FT-SAE). The
  units share roaming keys with signed announcements on the LAN. Phones join
  with it on; a fast roam between units has not been observed yet.
- **Verified:** client isolation, proxy ARP, multicast-to-unicast, DTIM and
  U-APSD settings, and Intelligent DHCP (DHCP replies sent unicast).
- **Built:** BSS Load element, BPDU filter, IGMP/MLD snooping on the
  agent's VLAN bridges, Target Wake Time (on by default, as on a U6 Pro).
- **Built:** band steering and max clients per radio.
- **Built:** Restrict to 5 GHz: dual-band clients seen on 5 GHz in the last
  hour are asked to leave 2.4 GHz; clients never seen on 5 GHz are never
  refused.
- **Built:** Minimum RSSI: a client below the controller's minimum for 3
  readings is asked to roam, then disconnected with a 30 s ban on that AP.
- **Built:** minimum data rates (off by default; it restarts the radio).

### Deco X20: radios

- **Verified:** channel, width (80 MHz on 5 GHz), transmit power, custom
  power without a radio restart, and U6 Pro radio defaults (implicit
  beamforming off, receiver desense off).
- **Built:** low/medium/high power presets, matching a U6 Pro.
- **Built:** auto channel: picked once when the radio restarts anyway; 2.4
  GHz uses 1, 6 or 11; 5 GHz never picks DFS; blocked channels are never
  used.
- **Verified:** country tables, including per-radio tables
  (`driver_country_bands`). The tested units run Broadcom's `#a` table on
  5 GHz for Wi-Fi 6 rates on 36-144 and 149-161; under it the agent
  refuses 120-128 (weather radar).
- **Verified:** DFS channels with the driver's channel availability check
  under a country table that has DFS; radar moves are followed and reported
  to UniFi (a real radar move has not been seen).
- **Verified:** neighbour and rogue-AP list, refreshed every minute.
- **Partial:** spectrum scan: 2.4 GHz complete; 5 GHz covers 36-48 only.

### Deco X20: clients

- **Verified:** client list with signal, rates, traffic and Wi-Fi
  generation; no clients flapping between APs.
- **Verified:** connect and leave events; a client that leaves disappears
  from UniFi at once.
- **Verified:** per-client TX retries; reconnect, block and unblock; lock a
  client to an AP (live, no hostapd restart).
- **Verified:** per-client speed limits (user groups). While any limit is
  set, the unit turns off its hardware flow cache, which costs some
  throughput.
- **Built:** network and user-group speed limits.
- **Built:** connection-timing events (association, authentication, DHCP,
  DNS timings, as UniFi APs report them), and a gratuitous ARP when a
  client joins so switches learn it at once.

### Deco X20: guests

- **Verified:** guests reach the gateway and internet but never LAN hosts.
- **Verified:** the gateway-hosted guest portal: before login a guest gets
  DHCP, DNS and the portal only; authorise opens the internet.
- **Built:** guest isolation across APs.
- **Not possible:** automatic captive-portal redirect (this ebtables has no
  redirect target); guests open the portal page themselves.

### Deco X20: stats, uplink and safety

- **Verified:** channel utilisation, CPU, memory, uptime, load, Wi-Fi
  Experience, wired uplink and its traffic.
- **Built:** networks go down when the uplink cable has no link for 5 s
  (and back after 10 s of link), so clients move to another AP; the LED
  blinks red meanwhile.
- **Built-in safety:** a failed apply retries the last good config, then
  hands Wi-Fi back to TP-Link with every network restored and stops
  changing anything (observe mode). TP-Link's app and web ports are closed;
  the unit's own internet access is blocked except to the controller. An
  unexplained reboot is recorded in `events.log`.

### JioFiber JCOW414

Run with `"platform": "jio-mtk"`; adopted as a UAP-AC-Lite (`U7LT`) or, with
`"model": "UHDIW"`, a UAP-IW-HD with LAN ports.

- **Verified:** adoption and provisioning; networks per AP group with WPA2
  and VLANs; channel, width and power; client list and stats; login lock
  (telnet and SSH). Jio's own services are stopped; telnet is kept.
- **Verified:** downlink watchdog: a 2.4 GHz client that stops answering
  while dozing (seen with a Tuya pump) is disconnected so it reconnects
  (seen live). In this release it checks every 5 s between informs, which
  has not yet caught a real stall.
- **Verified:** DTIM period per radio over the controller's
  (`driver_dtim_bands`, 2 on 2.4 GHz on the tested unit).
- **Partial:** WPA3 on 5 GHz only (the 2.4 GHz driver has no SAE); no SAE
  client seen yet.
- **Built:** U6 parity on this hardware: Minimum RSSI, WPS off, group rekey
  and PMK cache, 2.4 GHz auto channel on 1/6/11, multicast enhancement, tx
  power reported in dBm, implicit beamforming and 20/40 coexistence off,
  networks down on uplink loss (except one management network), immediate
  leave events, stable BSSIDs per network (`bss_pinning`), guest networks
  with the portal, proxy ARP, DFS on 52-64 (`dfs`), gratuitous ARP on join.
- **Built:** RF scans from UniFi (`site_survey`): neighbour list on both
  bands and per-channel utilisation charts on 2.4 GHz.
- **Built:** LAN port VLANs as a UAP-IW-HD, with a port monitor that undoes
  any port change that cuts the unit off from the controller.
- **Built:** gateway guard: a new build that loses the gateway rolls back
  to the previous build after 180 s, and the unit reboots after 480 s.
- **Not on this platform:** speed limits.

### Tooling

- `deploy/deco-ap.sh` and `deploy/jio-ap.sh`: build, read-only preflight
  checks, md5-checked install, launcher, and a one-line rollback.
- GitHub Actions: tests every push and builds one agent per device; tagged
  releases publish the builds with these notes.
- The Go module is `github.com/dtechterminal/udeco`. The OpenWrt code,
  tools and packaging inherited from unifi-openwrt (the project udeco was
  forked from) are removed; its UniFi protocol notes stay in
  `docs/internals.md`.

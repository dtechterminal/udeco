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

**Built:** tested in code (fake ethctl and /proc, the reach rules with a
fake controller, the LED states); not yet seen through a gateway outage on
a unit.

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

# udeco

Firmware that turns a TP-Link Deco X20 V2 into a UniFi access point.

A UniFi Network controller adopts a unit running udeco as a UniFi Wi-Fi 6
AP, configures it and shows its clients, radios and stats like those of its
own APs. TP-Link's app, cloud and mesh are gone; the unit's only manager is
the controller.

The unit can report as one of three models (`model`, see
[Reported model](#reported-model)):

- **U6 In-Wall** (`U6IW`): the one to use. The Network app draws the Deco's
  second Ethernet port as the AP's front port 1, with its link, speed,
  wired clients and port VLANs. The tested units run as U6IW since 1 Dec
  2026.
- **U6-Lite** (`UAL6`): the default, so a freshly flashed unit first shows
  up as a U6 Lite. No ports are drawn.
- **U6-Mesh-Pro** (`U6MP`): reports both ports, but the Network app draws
  neither and shows its 5 GHz as 4×4.

There are two ways to run it on a Deco X20 V2:

| | udeco firmware (recommended) | Agent on TP-Link's firmware |
|---|---|---|
| What goes on the unit | A whole image, `udeco-fw-deco-x20-<version>.bin`, that replaces TP-Link's firmware | The `udeco-ap` binary in `/tp_data/udeco`, next to TP-Link's firmware |
| How it gets there | The Deco's recovery mode, over Ethernet. No root shell needed. | `deploy/deco-ap.sh` over root SSH, which you have to get yourself |
| TP-Link's stack | Stripped from the image | Stays installed; stopped while the agent runs, and back if it is removed or gives up |
| Finding the controller | DHCP, option 43, DNS `unifi`, UniFi L2 discovery, as a UniFi AP | A configured `inform_url` |
| Updates | Signed udeco images, installed from the Network app's custom firmware upgrade | Signed agent swaps from GitHub releases, rolled back on failure |
| Undo | Flash TP-Link's image through recovery mode | `rm /tp_data/udeco/start.sh` and reboot |

Both run the same agent: `udeco-ap`, a Go program that drives the Deco's
Broadcom `wl` driver and hostapd and speaks the UniFi inform protocol. The
firmware runs it as the unit's own software, built with the tag `udecofw`.

The same agent also runs a JioFiber JCOW414 router as a plain UniFi AP, on
the router's own firmware
([second platform](#second-platform-jiofiber-jcow414)).

The TP-Link RE200 v5 range extender has a firmware of its own, a small program
without Linux: [firmware/re200v5](firmware/re200v5/README.md).

> **Tested setup.** Three Deco X20 V2 units on wired backhaul, adopted into
> UniFi Network 11.1 (11.1.50, later 11.1.61) on a UniFi Cloud Gateway, as
> U6-Lites until 1 Dec 2026 and as U6 In-Walls since. They
> ran the agent on TP-Link's firmware 1.3.0 Build 20250912 (kernel 4.1,
> Broadcom `wl`, hostapd 2.9) until 1 Dec 2026, and udeco firmware since
> then. The feature tables were first checked on all three against release
> `d9dd8fe` (19 Nov 2026), on TP-Link's firmware; a row checked later, or on
> a later build, carries its own date. Other Deco models, other X20 hardware
> versions and other TP-Link firmware versions are untested.

## Quick start: flash udeco firmware

Read [Flashing udeco firmware](docs/deco/flashing.md) before you start. In
short:

1. Check the label: **Deco X20 V2 only.** The image is built from TP-Link's
   X20 V2 firmware and has never run on anything else.
2. Have a **UniFi Network controller** on the LAN. udeco firmware has no web
   page and no Wi-Fi of its own: until a controller adopts it, the unit
   broadcasts nothing.
3. Give every unit an **Ethernet uplink**. There is no wireless mesh.
4. Download `udeco-fw-deco-x20-<version>.bin` and `SHA256SUMS` from the
   [v0.3.13 release](https://github.com/dtechterminal/udeco/releases/tag/v0.3.13)
   and check them (`sha256sum -c --ignore-missing SHA256SUMS`).
5. Connect a computer straight to the Deco, set it to `192.168.0.2/24`, hold
   reset while powering on until the LED blinks green, open
   `http://192.168.0.1` and upload the image.
6. Plug the Deco into your network. Within about two minutes it shows in
   the controller as a U6 Lite (the default model) pending adoption. Click
   **Adopt**.
7. Add your SSH key for the rescue SSH while Device SSH works
   ([step 5 of the guide](docs/deco/flashing.md#5-add-your-ssh-key-recommended)).
   Release images carry no one's keys.
8. To see the Deco's second port in the Network app, switch the unit to a
   U6 In-Wall ([Reported model](#reported-model)). Doing it before you
   set the unit up costs nothing; later, the re-adoption loses some
   settings.

To go back, upload TP-Link's official X20 V2 image through recovery mode the
same way.

## udeco firmware

The design and its invariants are in the
[firmware design](docs/deco/firmware-design.md); the image build is in
[tools/deco-fw](tools/deco-fw/README.md).

### What is in the image

The image is TP-Link's stock X20 V2 image (1.3.0 Build 20250912), downloaded
from TP-Link at build time and pinned by its SHA-256
(`firmware/deco-x20/stock.lock`), rebuilt:

- **Kept from TP-Link:** the bootloader's image format, the kernel, the
  Broadcom `wl` driver, hostapd 2.9, procd, netifd, the LED daemon and the
  rest of the base system the radios need.
- **Removed** ([strip.txt](firmware/deco-x20/strip.txt)): the cloud, Avira
  security, smart home, parental controls and QoS, the mesh, WAN routing,
  the web UI, smartipd (TP-Link's DHCP client), every TP-Link listener
  (`telnetd`, `tmpsvr`, `tddp`, `uhttpd`, and in release images `dropbear`),
  and the libraries nothing left needs. Some TP-Link daemons that move the
  radios, clients or LED (`awnd`, `nrd`, `wpsd` and a few more) are still in
  the image for now; the agent stops them at takeover and never starts them
  again ([services_udecofw.go](internal/decosys/services_udecofw.go)).
- **Added** ([overlay](firmware/deco-x20/overlay)): the agent at
  `/usr/sbin/udeco-ap` as a procd service, a boot watchdog with its own
  rescue SSH, a reset button handler, an early Ethernet PHY power-up, and
  boot-time UCI defaults (AP mode, br-lan without TP-Link's static
  192.168.0.1) written to RAM only, so flashing stock again gets TP-Link's
  settings back as they were.

A release image leaves about 2.5 MB of the root filesystem volume free. Two
builds from the same agent and `SOURCE_DATE_EPOCH` are byte-identical.

### On the unit

- **Boot.** The rc.d chain never waits for the agent. The agent opens its
  boot gate once TP-Link's boot markers and the end of the boot chain have
  been seen 3 checks in a row (at least 30 s after boot). On Bedroom the
  gate opened at 92-93 s and the controller's Wi-Fi was up at 97-98 s.
- **Address.** br-lan gets its lease from the agent's own DHCP client. With
  no routable address for 60 s, the unit adds a link-local `169.254.x.y`
  taken from its MAC, and keeps retrying DHCP. It never holds 192.168.0.1.
- **Finding the controller.** As a UniFi AP, in this order: the adopted
  session's inform URL, DHCP option 43, the DNS name `unifi`, the last
  controller heard through UniFi L2 discovery, then `inform_url` (default
  `http://unifi:8080/inform`). While unadopted, the unit announces itself
  with L2 discovery every 10 s.
- **Adoption.** The controller's Adopt works over the inform (L3) or over
  SSH on port 22. Once adopted, the unit trusts the controller only through
  replies that decode with the device key, and pins its MAC (see
  [Controller identity](#behaviour-on-the-unit)).
- **Controller loss.** An adopted unit keeps serving its last good
  configuration however long the controller is silent: there is no TP-Link
  stack to hand back to, and `controller_loss_action` `handback` is turned
  into `rescue`. After 10 min of silence the LED turns red and the rescue
  SSH opens.
- **Crashes.** procd restarts the agent. A crash loop backs off (1, 2, 4 …
  up to 60 min between starts), reboots the unit once if it goes on, and
  serves the rescue SSH while it waits. hostapd is not the agent's process,
  so Wi-Fi stays up meanwhile.
- **Access.**
  - *Device SSH:* with Device SSH Authentication on in the controller's
    site settings, `ssh <username>@<deco-ip>` on port 22 gives a root shell
    on an adopted unit. A config carried over from TP-Link's firmware with
    port 2222 is moved to 22 at start-up.
  - *Rescue SSH* on port 2022, keys only: see
    [Rescue SSH](#behaviour-on-the-unit). It reads the keys in
    `/tp_data/udeco/rescue_authorized_keys`, and in an image built for a
    private repository also the owner's keys baked into
    `/etc/udeco/rescue_authorized_keys`.
  - There is no telnet, web page or TP-Link SSH.
- **Reset button.** Held for 5 s: factory default. A short press opens the
  rescue SSH for 30 min.
- **Factory default** (the button, or Forget in the controller): the
  adoption, the controller pin, the last good Wi-Fi, the rescue keys in
  `/tp_data/udeco` and TP-Link's settings partition are wiped, and the unit
  reboots into pending adoption, still on udeco firmware. The config file
  `udeco-ap.json`, `events.log` and any keys baked into the image stay.
- **LED.** UniFi's states on the Deco's colours. Highest priority first:
  resetting and upgrading (TP-Link's own patterns), booting (TP-Link's
  power-on pattern), locate (green blink), rescue SSH open, controller lost
  (steady red), pending adoption, connected (steady green). The
  pending-adoption pattern is not yet verified on a unit. LED off and the
  uplink-loss blink work as in the [Management table](#management).
- **Logs.** `logread` on the unit (the agent always logs to syslog here);
  important events also go to `/tp_data/udeco/events.log`, which survives
  reboots and factory defaults.
- **Config.** None is needed: a freshly flashed unit runs on the defaults.
  `/tp_data/udeco/udeco-ap.json` takes the same keys as on TP-Link's
  firmware ([Configure](#run-the-agent-on-tp-links-firmware)), except that
  `takeover` and `apply` are always on and `login_lock` is always off.

### Reported model

The controller takes an AP's model at adoption and keeps it. To change a
unit's model, on either firmware:

1. Set `model` (and `lan_port` for `U6IW`: `eth0` or `eth1`, the jack the
   uplink is **not** in) in `/tp_data/udeco/udeco-ap.json`, over Device SSH
   or the rescue SSH:

   ```json
   { "model": "U6IW", "lan_port": "eth1" }
   ```

2. Restart the agent (`/etc/init.d/udeco restart` on udeco firmware). While
   the controller still has the old model, the agent logs
   `MODEL NOT CHANGED IN UNIFI` and claims no port VLANs.
3. Forget the AP in the Network app and adopt it again. On udeco firmware
   Forget is a factory default, but the config file survives it, so the
   unit comes back pending adoption as the new model.

The new adoption loses the AP's name, AP group memberships (an SSID limited
to an AP group goes off the air on that unit until it is added back), LED
override and radio settings (the channels are re-picked). Client locks,
client groups and WLANs are kept. Note the AP's settings before you start.

As a U6IW, ports 2-4 show as absent and the uplink as the rear port 5.
With `"ports_unlocked": [1]` and Enable Port VLAN on in the device's
settings, the controller's port profile applies to port 1 (native VLAN,
tagged VLANs, disabled). Each change is reverted unless an inform reaches
the controller within `ports_confirm_s`.

### Updates

Every 6 hours (`update_check_s`, 21600 s, with jitter) the unit checks this
repository's latest GitHub release (`update_repo`, `dtechterminal/udeco`),
anonymously. A newer release counts only if its signed manifest verifies
against the release key built into the agent, and never as a downgrade.

What happens then is `update_flash`:

- `notify` (the default): the event log, and the controller's remote
  syslog, say `update <version> available` with the image's link. Nothing is
  downloaded until you open the AP in the Network app and run its **custom
  firmware upgrade** with that link.
- `auto`: the unit installs it at the check.
- `off`: never installed, and the upgrade command is refused.
  `update_channel` `off` stops the checks.

An install downloads the image to RAM, checks the signature, size, SHA-256
and the image's own contents, writes it with the stock firmware's
`bcm_flasher` to the slot not running, and reboots (about 90 s without
Wi-Fi). The first reply from the controller confirms it in the event log.
`/tp_data/udeco` is kept. An image that boots but never reaches the
controller is not rolled back by itself: use the rescue SSH or recovery
mode. Status: **Built** (since v0.3.12); the units have been updated by
hand with the same `bcm_flasher` call
([manual steps](docs/deco/flashing.md#afterwards)).

The controller's own upgrade offers (Ubiquiti's image for the reported
model) are never downloaded: the unit reports the offered version from then
on and fakes the reboot, so the Network app stops offering it every night.

### Releases and building

A `v*` tag runs [build.yml](.github/workflows/build.yml), which tests both
builds, builds the image from TP-Link's pinned download and publishes:

- `udeco-fw-deco-x20-<tag>.bin`, the firmware image;
- `udeco-ap-deco-x20-armv7.gz`, the agent bundle that units on TP-Link's
  firmware update from;
- a signed manifest for each (`.manifest.json`, `.manifest.json.sig`), made
  with the release key (`firmware/deco-x20/release-signing.pub`; the private
  half is a CI secret) by [udeco-fwsign](cmd/udeco-fwsign);
- the plain agent builds for each device, the JCOW414's kernel modules, and
  `SHA256SUMS`.

Only a tag is signed; branch builds are unsigned and no unit installs them.
The image holds TP-Link's proprietary kernel, drivers and most of its root
filesystem. `FIRMWARE_RELEASE_REPO` can send the image files to a private
repository instead, and an image released there bakes in the owner's rescue
keys from `firmware/deco-x20/rescue_authorized_keys.pub`; an image released
publicly carries no one's keys. The setup, the secrets and the
redistribution question are in
[packaging/deco](packaging/deco/README.md#firmware-releases).

To build an image yourself (Python 3.8+, squashfs-tools, Go):

```sh
GOFLAGS=-tags=udecofw bash deploy/deco-ap.sh --build-only
bash tools/deco-fw/build.sh --rescue-keys ~/.ssh/id_ed25519.pub \
    stock.zip dist/udeco-ap-linux-armv7 out/udeco-fw-deco-x20-dev.bin
```

`build.sh` refuses a stock image that does not match the pin, a strip entry
the image doesn't have, a missing library, a TP-Link listener left behind
and more; see [tools/deco-fw](tools/deco-fw/README.md).

## What works

These tables cover the agent, which is the same on udeco firmware and on
TP-Link's firmware; a row says where the two differ.

Status key:

- **Verified:** working on the units with the controller.
- **Built:** written and unit-tested, with the device commands confirmed on a
  unit, but not proven end to end.
- **Partial:** works, with the gap named.
- **Not yet:** possible, not built.
- **Not possible:** this hardware, driver or hostapd build can't do it.

### Management

| Feature | Status | Notes |
|---|---|---|
| Adopt, provision, Forget, re-adopt | Verified | Config sync uses the cfgversion handshake. On TP-Link's firmware a forgotten unit re-adopts without a Wi-Fi restart; on udeco firmware Forget is a factory default. |
| Live stats | Verified | Follows the controller's 1 s / 10 s inform interval. |
| Restart from UniFi | Verified | udeco firmware: the controller's Wi-Fi is back about 97 s after the reboot. TP-Link's firmware: back on UniFi about 3 minutes after the reboot; the unit runs stock TP-Link Wi-Fi until the agent's boot gate opens (at least 120 s). |
| Locate, LED on/off | Verified | LED on is steady green, also right after a reboot. Off goes dark. Locate blinks green until Unlocate. UniFi's LED colour can't be carried. |
| Topology (LLDP) | Verified | UniFi shows the parent switch port. |
| Device SSH keys and site logins | Verified | Site SSH keys pushed from UniFi let the site user log in; root login stays key-only. On udeco firmware on port 22 (since v0.3.12; verified on Bedroom 2026-12-02). |
| Login lock (root logins) | Verified (TP-Link's firmware only) | While Device SSH Authentication is off and the controller answers, new connections to the unit's root login (Deco :22, Garage :23 and :22) are dropped; open sessions stay. 10 min without a controller reply, Device SSH on, observe mode or the agent's stop opens it again. `"login_lock": false` turns it off ([login-lock](docs/deco/features/login-lock.md)). Live 2026-11-20 on all four APs: locked within 30 s of Device SSH off, an open session kept working, Bedroom opened after 10 min of controller silence and relocked when it answered again, Device SSH on opened them in seconds. The crash path and the Garage launcher removal are not yet seen on a unit. Off on udeco firmware, which has no TP-Link login to guard. |
| Encrypted remote syslog | Verified | The controller's AES-GCM syslog format. |
| Firmware upgrade | Built (udeco bundles only) | Only a udeco bundle signed with the release key is installed: an image on udeco firmware, an agent on TP-Link's firmware ([Updates](#updates)). Ubiquiti firmware is never downloaded or flashed. Signed releases are published since v0.3.9; the install from the Network app has not yet been seen end to end. |
| SNMP, mDNS bridge | Built | Off by default (`mdns_bridge` config key for the bridge). |

### SSIDs and security

| Feature | Status | Notes |
|---|---|---|
| Open, WPA2-Personal | Verified | PMF optional or required. |
| WPA2/WPA3 transition, WPA3 (SAE) | Verified | With `"wpa3": true`, 16 phones and laptops across the three units joined with SAE (AKM 00-0f-ac-8), and WPA2-only clients with PSK. A WPA3-only SSID has not been tried. |
| Hidden SSID, enable/disable | Verified | |
| VLAN per SSID | Verified | One bridge per VLAN on the uplink. |
| SSID per AP group | Verified | An SSID is broadcast only by the APs of its group. |
| MAC allow/deny lists | Verified | The driver's macmode together with hostapd's ACL. |
| WLAN schedules | Verified | An SSID goes off within seconds of its off-window starting. |
| WPA2/WPA3 Enterprise, RADIUS MAC auth, private PSK, Hotspot 2.0 | Built | Not tested against a RADIUS server. An SSID whose server is unusable is refused, never brought up open. The Garage serves WPA2/WPA3-Enterprise only (built, not run on the unit: [garage-parity](docs/deco/features/garage-parity.md) section 27). |
| Enhanced Open (OWE) | Not possible | This hostapd build has no OWE; such an SSID is refused. |
| RADIUS-assigned VLANs | Not possible | No dynamic VLAN support in this hostapd. |

### Roaming and client tuning

| Feature | Status | Notes |
|---|---|---|
| 802.11k, 802.11v | Verified | Neighbour reports list the other units. 802.11k (RRM) is on for every SSID as on a U6 Pro, and 802.11v (WNM) is turned off in the driver where the controller turns BSS transition off. The driver bits are built, not checked on a unit ([radio-parity](docs/deco/features/radio-parity.md)). |
| 802.11r (FT-PSK) | Built | On for every SSID. The units exchange FT key holders over signed announcements on the LAN. A client doing a fast transition has not been observed yet. The Garage joins the same mobility domains with `ft` (off; built, not run on air). |
| 802.11r for WPA3 (FT-SAE) | Verified | On with `wpa3` (`"ft_sae": false` turns it off). The driver beacons the mobility domain byte-swapped, which stopped WPA3 phones joining until it was fixed on 2026-11-20. The X20's bridge drops unicast key holder frames; since v0.3.2 the agent hands them to hostapd past it, and since 2026-11-23 the keys are exchanged between all three Decos and the Garage (verified). A real client's FT-SAE roams between Hallway and Bedroom were seen on 2026-11-23: FT authentication, no 4-way handshake, associated in the same second ([ft-sae](docs/deco/features/ft-sae.md)). No FT roam to or from the Garage seen yet. |
| Client isolation, proxy ARP, multicast-to-unicast, DTIM, U-APSD | Verified | Proxy ARP is now applied on SSIDs without client isolation too, as a U6 Pro does it (Built: [proxy-arp](docs/deco/features/proxy-arp.md)). |
| Intelligent DHCP (unicast DHCP replies) | Verified | `wl dhcp_unicast 1` on every served SSID, as a U6 Pro. The hand-back puts back 0 ([radio-parity](docs/deco/features/radio-parity.md)). Read live 2026-11-20; clients get their leases with it on. |
| BSS Load element | Built | On by default, as a U6 Pro. Off on a radio where the controller sends `qbssload=disabled` for any SSID, with a note when other SSIDs share that radio, because the element is radio-wide in this driver ([radio-parity](docs/deco/features/radio-parity.md)). |
| BPDU filter (bridge group address) | Built | Frames to 01:80:c2:00:00:00 are dropped into and out of every served SSID, in an ebtables chain of the agent's own. The controller's `bga_filter` decides per WLAN ([bga-filter](docs/deco/features/bga-filter.md)). |
| IGMP/MLD snooping | Built | The agent's VLAN bridges snoop as a U6 Pro's bridges do. `br-lan` keeps TP-Link's snooping ([igmp-snooping](docs/deco/features/igmp-snooping.md)). |
| Band steering, max clients | Built | Band steering uses 802.11v nudges. |
| Restrict to 5 GHz | Built | Dual-band clients seen on the SSID's 5 GHz BSS within the hour with a usable signal are asked (802.11v) to leave 2.4 GHz; one that ignores it is kept off 2.4 GHz for a minute, at most once an hour. Clients never seen on 5 GHz are never refused. [no2ghz](docs/deco/features/no2ghz.md) |
| Minimum RSSI | Built | A client below the controller's minimum for 3 readings is asked to leave (802.11v, disassociation imminent), then disconnected with a 30 s ban on that BSS; its leave event says why. [min-rssi](docs/deco/features/min-rssi.md) |
| Minimum data rates | Built | Off by default (`"min_rates": true`). `wl rateset` runs inside a radio down/up, which drops that radio's clients. |
| Target Wake Time (TWT) | Built | On by default (`"twt": false` turns it off), as a U6 Pro. Turned on by hand on one unit: a Pixel's station info then shows TWT capable; an iPhone showed no TWT. |

### Radios and RF

| Feature | Status | Notes |
|---|---|---|
| Channel, width, transmit power | Verified | Includes 80 MHz on 5 GHz. |
| Auto channel | Built | A radio left on auto gets one channel when a provision restarts that radio anyway, for example the takeover at boot. 2.4 GHz uses only 1, 6 or 11. 5 GHz never uses DFS. Channels in the controller's blocked list are never taken. The pick favours the quietest channel by neighbours and spectrum use. It is never re-picked periodically ([auto-channel](docs/deco/features/auto-channel.md)). |
| Country | Verified | 2.4 GHz runs US/0 (24 dBm). 5 GHz runs Broadcom's `#a` table by the user's choice (`driver_country_bands` {"ng":"US","na":"#a"}, verified live 2026-11-20): Wi-Fi 6 at 23.5 dBm on 36-144 and 149-161, but no radar detection, so the agent refuses 120-128 (weather radar; refusal seen live). Every real country but US/0 disables Wi-Fi 6 on this board, and US/0 has no DFS. See [dfs](docs/deco/features/dfs.md). |
| Power presets (low/medium/high) | Verified (custom) / Built (presets) | These match the U6 Pro: Low is the 5 dBm floor, Medium is halfway, and High and Auto are the radio's ceiling. Custom is clamped to that range. All of them apply without a radio restart. UniFi shows the real preset and dBm, not "custom" ([tx-power](docs/deco/features/tx-power.md)). Custom power verified live 2026-11-20 (17 and 14 dBm on 2.4 GHz, no client dropped); the presets have not been set on a unit. |
| Radio driver defaults | Verified | U6 Pro values are used. Implicit beamforming is off, 2.4 GHz has no vendor VHT, power save is off, and the glitch-based receiver desense is off. `"rx_desense": true` keeps TP-Link's desense, and puts it back where an earlier run cleared it. The radio-down settings ride a restart the agent makes anyway ([radio-parity](docs/deco/features/radio-parity.md)). Read on all three units 2026-11-20. |
| Neighbour and rogue-AP list | Built | As a real AP's: every minute a passive listen on each radio's own channel (220 ms); every `offscan_s` (180 s) each radio also listens for 110 ms on one other channel, so each neighbour is reported again within the hour the controller lists it live (the AirView Broadcasts chart shows only those). The controller's nightly 11k-scan job runs a full rotation of both bands. A listen waits while its band's clients move data; a DFS channel is only listened on. Cost measured on Bedroom (v0.3.13): one client reply delayed to 100-500 ms per listen, nothing lost ([offscan.go](cmd/udeco-ap/offscan.go)). A full scan from UniFi still covers every channel at once. |
| Spectrum scan | Partial | 2.4 GHz is complete; 5 GHz covers 36–48. Channels 149–165 are reported as unmeasured, not as clean. |
| DFS channels | Verified | The controller's DFS channel gets 802.11h and the driver's CAC, and the agent leaves the radio alone during the CAC. On radar the driver's move is followed and reported as `EVT_AP_RadarDetected`. A DFS channel needs a country table that has it: US/0 has none, IN/288 runs the CAC and radar detection, and under `#a` the channels are served without either. The controller's nightly dfs-reset goes back once the non-occupancy period is over ([dfs](docs/deco/features/dfs.md)). Live 2026-11-20 under IN/288: CAC timed (60 s on 100 and 132, about 10 min on 116/80), clients served on 100/80 and 132/80. A radar move has not been observed. |

### Clients

| Feature | Status | Notes |
|---|---|---|
| Client list with signal, rates, traffic, Wi-Fi generation | Verified | Only stations the driver reports as associated are listed, so clients don't flap between APs. Uplink rates come from the driver's receive report of data frames (v0.3.13), so an idle client keeps its real rate. |
| Connect and leave events | Verified | A departed client leaves UniFi at once, not after about 5 minutes. |
| Connection-timing events | Built | Success, failure, soft failure and fixup per connection attempt, with the controller's timings and counters, from hostapd's log and sockets and a read-only tap of each client's ARP, DHCP and DNS (IPv4 and IPv6). A client whose DNS goes encrypted gets no event rather than a false failure. `"sta_snoop": false` turns it off. [connection-events](docs/deco/features/connection-events.md) |
| Gratuitous ARP on association | Built | Once a client is authorized and its address is known, the unit announces it on the wired ports so switches learn it at once. `"assoc_garp": false` turns it off. [assoc-garp](docs/deco/features/assoc-garp.md) |
| Per-client TX retries | Verified | Attempts, retries and retry % on each client's page. |
| Reconnect, block, unblock | Verified | |
| Lock client to AP | Verified | Every other unit denies a locked client. Its deny lists are updated live, without a hostapd restart. |
| Per-client speed limits | Verified | A client's own user group. A 512/768 kbit/s limit held at 460/652 kbit/s, and full speed returned when the client went back to the default group. The limit survives restarts and follows the client to any SSID of the unit. On the Garage: see the second platform below. |
| SSID and user-group speed limits | Built | Same shaping path as per-client limits. |

Speed limits have one cost. Flows that the Deco's Broadcom flow cache
accelerates bypass Linux traffic shaping, so a unit turns its flow cache off
while it has any limit, and back on when none are left. Details are in
[client-rate-limit](docs/deco/features/client-rate-limit.md).

### Guest networks

| Feature | Status | Notes |
|---|---|---|
| Guest-to-LAN blocking | Verified | A guest reaches the gateway and the internet, never LAN hosts. |
| Gateway-hosted guest portal | Verified | Before login a guest gets DHCP, DNS and the portal only. Authorise opens the internet within one inform; unauthorise closes it again. |
| Guest isolation across APs | Built | |
| Captive-portal redirect | Not possible | This ebtables has no redirect target (checked on a unit). A guest opens the portal page themselves. |

### Stats and uplink

| Feature | Status | Notes |
|---|---|---|
| Channel utilisation, CPU, memory, uptime, load | Verified | |
| Wi-Fi Experience (AP and client) | Verified | |
| Wired uplink and uplink traffic | Verified | With a UniFi gateway, the controller credits the AP with its clients' traffic. |
| Second Ethernet port as a UniFi port | Built | With `"model": "U6IW"` and `lan_port`, the port the uplink is not in shows as front port 1 with its link, speed and wired clients. The three units have been adopted as U6IW since 2026-12-01, with Enable Port VLAN off, so the port VLAN path has not run ([Reported model](#reported-model)). |
| SSIDs down on uplink loss | Built | No carrier on the uplink port for 5 s takes every SSID down (no radio restart); 10 s of carrier brings them back. Never during an apply. `"uplink_ssid_down": false` turns it off; `"uplink_gateway_down": true` also counts a gateway unanswered for 60 s. The LED blinks red meanwhile (TP-Link's "ap-lost"), dark if the LED is off. [uplink-loss](docs/deco/features/uplink-loss.md) |
| Wireless mesh uplink | Not planned | TP-Link's mesh is not in udeco firmware and is switched off at takeover on TP-Link's; every unit is wired. |

## Hardware

| | Real U6-Lite | Deco X20 V2 |
|---|---|---|
| Wi-Fi | Wi-Fi 6, dual band | Wi-Fi 6, dual band |
| Streams | 2×2 on each band | 2×2 on each band |
| Widest channel | 80 MHz on 5 GHz | 80 MHz on 5 GHz, 40 MHz on 2.4 GHz |
| Transmit power | 20 dBm (2.4 GHz), 25 dBm (5 GHz) | 24 dBm (2.4 GHz), 23.5 dBm (5 GHz) target |
| 5 GHz channels | All for the country, DFS included | All the driver allows for the country table in force, DFS included (the Country and DFS channels rows above say which tables and channels have run) |
| SSIDs per band | 8 | 5 (one driver slot is hostapd's hidden anchor) |
| Ethernet | 1 × GbE | 2 × GbE |
| Power | PoE | DC adapter |
| LED | White/blue ring | Green, red and a blink |

## Behaviour on the unit

Both ways of running the agent:

- **One copy.** A second agent exits at once.
- **Rollback.** A failed apply first retries the last good config. If that
  fails too, the radios keep the last Wi-Fi that worked (on TP-Link's
  firmware, TP-Link's own with every SSID restored) and the agent applies
  the next provision.
- **Controller identity.** After a reply that decodes with the device key
  the agent pins the controller's MAC (`controller.json` next to the
  config; `controller_mac` sets it before the first one) and keeps it as a
  permanent neighbour, so a Deco in CFE recovery, whose bootloader answers
  ARP for 192.168.0.1, cannot take the informs. An `arping` and br-lan's
  FDB tell a controller that is present, an impostor at its address (an
  event) and one that is absent.
- **Controller loss.** With no inform answered for 10 min the LED turns
  steady red (the uplink-loss blink, LED off and locate win over it), and
  green again at the next answer. After `controller_loss_s` (900 s by
  default, never under 10 min) with the controller absent,
  `controller_loss_action` `rescue` (the default) keeps serving and asks for
  the rescue SSH. On TP-Link's firmware only, `handback` instead hands the
  unit back to TP-Link (its Wi-Fi, services and recovery) until the
  controller answers again. Never while the controller answers, is present
  or an impostor answers for its address. `"controller_loss": false` keeps
  the takeover with no action.
- **Rescue SSH.** A key-only SSH on `rescue_port` (2022), with the owner's
  keys from `/tp_data/udeco/rescue_authorized_keys` (on TP-Link's
  firmware, `deploy/deco-ap.sh --rescue-keys FILE` installs them); no
  password login at all, and no listener without a key. Open while no
  inform has been answered for `rescue_after_s` (600 s, from boot when none
  was), while `/tmp/udeco/rescue-open` exists (a short press of the reset
  button; at most 30 min), while the boot or the agent's worker is stuck,
  or with `rescue_open` `always`. It closes 10 min after the last reason
  went; an open session stays. With no agent running, the boot watchdog
  starts `udeco-ap -rescue-sshd`, the same server alone.
  `ssh -p 2022 root@<unit>` (or `root@fe80::…%<if>`).
- **Reboot cause.** `/tp_data/udeco/alive` records whether the last boot
  ended with a clean stop, so an unexplained reboot shows up in
  `events.log`.

On TP-Link's firmware only:

- **Boot gate.** After a reboot the unit runs stock TP-Link Wi-Fi until
  TP-Link's boot has finished (at least 120 s); then the agent takes over.
- **TP-Link services stopped.** The mesh controller, auto channel, cloud,
  app server and Wi-Fi triggers would undo the agent's config, so they are
  stopped. Kept: procd, netifd, crond, dropbear, the LED daemon, `eapd`,
  `apsd`.
- **Fences.** TP-Link's app and web ports (20001–20003, 80, 443) are
  dropped inbound. With `egress`, a firewall blocks the unit's own traffic
  to the internet; the controller stays reachable.
- **Observe mode.** Only a controller silent for 10 min after a failed
  apply and its retry makes the agent hand the unit back and observe; the
  controller's next answer ends it.
- **Ethernet PHYs.** TP-Link's smartipd, which stays as the unit's DHCP
  client, powers an Ethernet port off when its DHCP check fails (a gateway
  outage). Once no `ethctl` runs, a port it powered down that still
  has no link 30 s later and that `ethctl` reports powered down is powered up again, at most once per port every 5 min.
- **Persistence.** The agent and its config live on flash in
  `/tp_data/udeco`, started from the unit's existing cron hook.

## Run the agent on TP-Link's firmware

This is the older way, kept for units that stay on TP-Link's firmware. You
need root SSH on each unit; how to get it is out of scope here. udeco
firmware ignores this deployment's boot hooks in `/data` and `/tp_data`, so
flashing it over an agent install is safe and keeps `/tp_data/udeco`.

1. **Configure.** `/tp_data/udeco/udeco-ap.json` on the unit, for example:

   ```json
   {
     "inform_url": "http://192.168.0.1:8080/inform",
     "console_ip": "192.168.0.1",
     "model": "UAL6",
     "sshd_port": 2222,
     "takeover": true,
     "apply": true,
     "egress": true
   }
   ```

   Unknown keys are an error, so a typo can't silently flip a safety switch.
   `model` is `UAL6` (U6-Lite, the default), `U6IW` (U6 In-Wall) or `U6MP`
   (U6-Mesh-Pro). The Network app draws an AP's ports only for the in-wall
   models, so set `U6IW` with `lan_port` (`eth0` or `eth1`, the jack the
   uplink is not in) to see the Deco's second port as front port 1, with
   its link, speed and wired clients; ports 2-4 show as absent and the
   uplink as the rear port 5. With `"ports_unlocked": [1]` and Enable Port
   VLAN on in the device's settings, the controller's port profile applies
   to it (native VLAN, tagged VLANs, disabled), each change reverted unless
   an inform reaches the controller within `ports_confirm_s`. The
   controller takes the model at adoption only: after changing it, Forget
   the AP and adopt it again.
   With `"takeover": false` the agent only reports to UniFi and changes
   nothing. With `"apply": false` it logs its plans without applying them.
   `log` is `syslog` (the default) or `stderr`. On udeco firmware it is
   always `syslog`: read it with `logread`.
   Optional keys, all off by default: `wpa3`, `min_rates`, `mdns_bridge`,
   `hotspot2`, `mgmt_sources`, `uplink_gateway_down`, `rx_desense` (keep
   TP-Link's glitch-based receiver desense, which a U6 Pro runs off),
   `driver_country` and `driver_country_bands`. `driver_country` runs the
   radios in another country's table than the site's, and
   `driver_country_bands` sets the country of one radio (`ng` for 2.4 GHz,
   `na` for 5 GHz) over it. With neither, a site in India runs IN/288
   (IN/0 has no 80 MHz), which has DFS but, on this board, no Wi-Fi 6
   rates and low power on 2.4 GHz and on 36-48. The tested units set
   `driver_country_bands` as in the Country row above; the tables, their
   measurements and the choice are in [dfs](docs/deco/features/dfs.md).
   On by default:
   `ft_sae` (with `wpa3`: 802.11r for WPA3 clients, see the FT-SAE row
   above),
   `uplink_ssid_down` (SSIDs down while the uplink has no carrier, as a U6;
   `false` keeps them up), `login_lock` (with takeover and apply: root
   logins closed while UniFi's Device SSH is off and the controller
   answers; `login_lock_failopen_s`, 600, opens them after that much
   silence), `controller_loss` (with takeover, Deco: the action after
   `controller_loss_s`, 900 s by default, of controller silence with the
   controller absent: `controller_loss_action`, `rescue` or `handback`),
   `sta_snoop` (connection-timing events),
   `assoc_garp` (gratuitous ARP for a client once authorized), and `twt`
   (802.11ax Target Wake Time on both radios, as a real U6 Pro runs it;
   `"twt": false` keeps TP-Link's off). The driver takes it only while the
   radio is down, so the agent sets it inside a radio restart it makes
   anyway (takeover at boot, a channel, country or SSID change) and never
   restarts a radio for TWT alone. A unit already running the agent picks
   it up at its next such restart; until then the log says
   `radio na: TWT enab 0, config wants 1: set at the next radio down/up`.
   Handing Wi-Fi back to TP-Link restores its TWT state.
   Updates: `update_channel` (`stable`, or `off`), `update_repo`,
   `update_check_s` and `update_flash` (`auto`, the default here: a signed
   agent from a newer release is staged next to the old one and swapped in
   by the launcher, which rolls back when the new one has no answer from
   the controller within 10 min or keeps crashing; `notify`; `off`).
   On the Garage (`platform` jio-mtk), `driver_dtim_bands` sets one radio's
   DTIM period over the controller's (`{"ng": 2}` there), and
   `downlink_watchdog` (default true) disconnects a 2.4 GHz station that
   stops answering the unit's ARP probes while dozing, so it re-associates.
   The watchdog has its own 5 s tick between informs. `inform_every_s`
   (5-60, off by default) informs at least that often, whatever longer
   interval the controller asks for (it paces unwatched devices at about
   30 s, so the dashboard's client activity moves in 30 s steps).

2. **Deploy.** From a machine with Go and SSH access to the unit:

   ```sh
   deploy/deco-ap.sh <unit-ip>               # the canary unit
   deploy/deco-ap.sh --force-host <unit-ip>  # any other unit
   ```

   The script builds the armv7 binary, checks the unit (read-only), installs
   the agent in `/tp_data/udeco` with an md5 check (the plain binary, or its
   gzip when the binary is large), writes the launcher `start.sh` and starts
   it. It prints a one-line rollback command at the end.
   `deploy/deco-ap.sh --help` lists every step, check and size. Do satellites
   first, then the master. While the login lock holds, :22 does not answer:
   turn on Device SSH in UniFi, wait about a minute, deploy, then turn it off
   again ([login-lock](docs/deco/features/login-lock.md)).

3. **Supervise.** One line in the unit's `/data/persist_shell.sh`, which
   cron runs every minute, runs the launcher. The file is yours: a line
   there that already runs the launcher, in any older form, is rewritten to
   the exact line (every other line kept byte for byte), and with none the
   deploy only prints the line to add; it ends in a marker the script finds
   it by at the next deploy. To have the script add it:

   ```sh
   deploy/deco-ap.sh --edit-persist <unit-ip>
   ```

4. **Adopt** the unit in UniFi. It appears as the configured `model`
   (U6-Lite when none is set).

The launcher `/tp_data/udeco/start.sh` is written by `deploy/deco-ap.sh` on
every deploy. It returns to its caller at once (it runs inside TP-Link's
boot), installs the reset wrapper, starts the rescue watchdog
`/tp_data/udeco/rescue.sh` and sends the agent's log to `/tmp/udeco-bin/agent.log` (RAM,
capped at 2 MB); `/tp_data/udeco/events.log` keeps the important events
across reboots.

**Undo:** `rm /tp_data/udeco/start.sh` and reboot. The unit comes back as stock
TP-Link. The files on the unit are listed in
[packaging/deco](packaging/deco/README.md).

To build without a unit (the deploy's own build, so the same binary):

```sh
deploy/deco-ap.sh --build-only   # writes dist/udeco-ap-linux-armv7
```

Run `go test ./... && go test -tags udecofw ./...` and `go vet` for both
before deploying a change.

**Prebuilt binaries.** GitHub Actions ([build.yml](.github/workflows/build.yml))
tests every push and builds one agent per device: `udeco-ap-deco-x20`
(`udeco-ap-linux-armv7`, with its gzip) and `udeco-ap-jio-jcow414`
(`udeco-ap-linux-mipsle`, with its gzip), each with `SHA256SUMS` and `MD5SUMS`.
Download them from the run's Artifacts, or, for a release, from the
GitHub release of its tag: there they are named
`udeco-ap-<device>-linux-<arch>`, with the release's notes from
[CHANGELOG.md](CHANGELOG.md). Each is built by its device's
`--build-only`, with the Go toolchain go.mod names, so its md5 matches what a
deploy of the same commit installs. The JioFiber's optional kernel
modules are built too (`tools/econet-kernel/build-modules.sh`, in Docker,
reproducible) and released as `mt7603roam-jio-jcow414.ko.gz` (the 2.4 GHz
driver), `udeco_rl-jio-jcow414.ko.gz` (speed limits) and
`udeco_txstat-jio-jcow414.ko.gz` (5 GHz TX retries).

## Second platform: JioFiber JCOW414

With `"platform": "jio-mtk"`, the agent runs a JioFiber JCOW414 (MediaTek
EN7528, MT7603 + MT7663) as a plain AP, adopted as a UAP-AC-Lite (`U7LT`).
It runs on the router's own firmware, deployed with `deploy/jio-ap.sh`; a
udeco firmware for it is only a design so far
([docs/jio/firmware-design.md](docs/jio/firmware-design.md)).

- **Verified:** adopt and provision; SSIDs per AP group with WPA2 and VLANs;
  radio channel, width and power; client list and stats. Jio's services are
  stopped, and telnet is kept.
- **Verified:** WPA3 and WPA2/WPA3 on both bands. 2.4 GHz needs the
  optional rebuilt MT7603 driver ([tools/mt7603](tools/mt7603/README.md):
  `mt7603roam-jio-jcow414.ko.gz` from a release, installed with
  `deploy/jio-ap.sh --driver`, in use from the next reboot); with Jio's
  driver 2.4 GHz stays WPA2 and the agent notes it.
- **Verified:** per-client TX retries on both bands: 2.4 GHz with the
  rebuilt `mt7603roam`, 5 GHz with the optional `udeco_txstat` module
  (`deploy/jio-ap.sh --txstat-module`, source
  [tools/udeco_txstat](tools/udeco_txstat/README.md)). Without them clients
  report none (UniFi shows no value, not 0 %).
- **Speed limits (`"rate_limits": true`, off by default; the module was
  proven on the unit on both bands, 512/768 kbit/s held at 502/698 and
  504/699, the agent-driven path through UniFi not yet run):** the kernel
  has no traffic control, so the agent loads its own optional module
  (`udeco_rl-jio-jcow414.ko.gz` from a release, installed with
  `deploy/jio-ap.sh --rate-limit-module`; source `tools/udeco_rl`) that
  polices each limited station on the bridge, both directions, and never
  cuts a client off. It keeps the limited stations out of Jio's hardware
  NAT. Off, the limits are noted as not applied.
- **Not on this platform:** TWT (no 802.11ax radio); intelligent DHCP;
  turning the BSS Load element off; 5 GHz minimum rates.
- **802.11r with the Decos (`"ft": true`, off by default; partial: on air
  since 2026-11-23, keys exchanged with the Decos on both bands, no client
  roam seen yet):** FT-PSK and FT-SAE in the Decos' mobility domains, the
  agent standing in for the missing IAPP daemon and moving the FT-SAE keys
  with the Decos' hostapd; 2.4 GHz needs the rebuilt `mt7603roam` module.
  For a 5 GHz FT-PSK roam from a Deco the agent pre-installs the keys, but
  only on WLANs that also have FT-SAE (the Decos announce no others). Band
  steering and the Roaming Assistant send 802.11v requests there too
  (5 GHz never with a disconnect timer). 802.11k answers stay the drivers'
  own ([garage-ft](docs/deco/features/garage-ft.md)). Off, a roam to or
  from the Garage is a full association. The key was `garage_ft` up to
  v0.3.0; that name is still read, with a line in the log asking for the
  rename.
- **U6 parity** ([docs/deco/features/garage-parity.md](docs/deco/features/garage-parity.md);
  none of it run on the unit yet except the login lock, the 802.11r key
  exchange and the TX retries):

  | Feature | What the Garage does | Config |
  |---|---|---|
  | Minimum RSSI | driver threshold per BSS, agent kick (status 16) | controller |
  | WPS | off on every BSS | always |
  | Group rekey, PMK cache | the WLAN's rekey per BSS; 90-day PMK cache on 5 GHz | controller |
  | 2.4 GHz auto channel | 1/6/11 only | always |
  | Band steering flag | off | always |
  | Multicast enhancement | per SSID on 5 GHz | controller |
  | Tx power | dB steps, live, reported in dBm with the mode | controller |
  | Beamforming, 20/40 coexistence | implicit BF off, coexistence off | always |
  | Uplink loss | SSIDs down except one management SSID; LED red fast blink (the firmware's "no WAN") | `uplink_loss` (on), `uplink_loss_ssid` |
  | Station events | leaves at once from driver events | always |
  | BSS slot pinning | each WLAN keeps its netdev and BSSID | `bss_pinning` (off) |
  | Guest WLANs | the Deco's fail-closed ebtables rules, portal | controller |
  | Proxy ARP | agent responder + ebtables drops on both radios (MT7663 driver flag `hs_flag=3` only with `proxy_arp_driver`) | controller, `proxy_arp` (on), `proxy_arp_driver` (off) |
  | DFS | 52-64, CAC, radar followed and reported | `dfs` (off) |
  | Station GARP | on association when the address is known | `assoc_garp` (on) |
  | Speed limits | per-station policer module on the bridge, hw NAT kept off the limited stations | controller, `rate_limits` (off) |
  | WPA2/WPA3-Enterprise, RadSec | 802.1X through Jio's rtdot1xd, started and supervised per radio (2.4 GHz with the rebuilt MT7603 module only); RadSec through the agent's proxy. MAC auth, Filter-Id, PPSK, Hotspot 2.0, RADIUS VLANs: not possible, such SSIDs stay off or are noted | controller, `enterprise` (on) |
  | mDNS bridge | the Deco's bridge over `bdg2` and the VLAN bridges | `mdns_bridge` (off) |
  | Connection events | the Deco's timing events from driver events and the taps (2.4 GHz: no association or handshake timing) | `sta_snoop` (on) |
  | Multicast inspect | as on the Deco | always |
  | BPDU filter | the Deco's ebtables BGA drops per BSS | controller |
  | IGMP/MLD snooping | on the agent's VLAN bridges | always |
  | SNMP | the Deco's agent; MediaTek netdevs as ieee80211 | controller |
  | Login lock | new telnet (:23) and SSH (:22) connections dropped while Device SSH is off and the controller answers; open after 10 min of silence | `login_lock` (on), `login_lock_failopen_s` |
  | 802.11r/k/v with the Decos | FT-PSK and FT-SAE in the Decos' mobility domains, PMK-R1s moved over hostapd's RRB (5 GHz: the MT7663's KDP; 2.4 GHz: the rebuilt `mt7603roam`), ([garage-ft](docs/deco/features/garage-ft.md)); keys exchanged with the Decos (verified 2026-11-23), no client roam seen yet; 802.11v requests for band steering and the Roaming Assistant; 802.11k answered by the drivers from their scan tables; no FT-1X or Hotspot 2.0 | controller, `ft` (off) |
  | U-APSD on 2.4 GHz | `mt7603roam` driver built and live-swapped on the unit; the agent does not write `APSDCapable` there yet | none yet |
  | Per-client TX retries | see above | always |

  Profile changes are batched into one restart per radio; live driver
  settings wait for a restart's settle time; the hand-back restores the
  vendor's values.
- **RF scans (`"site_survey": true`, off by default; needs `takeover`):**
  the controller's scan commands run on the unit, and it claims RF scan.
  A scan from UniFi runs the driver's site survey of both bands (`iwpriv
  <radio> set SiteSurvey=1`, the radio off its channel for a few seconds)
  and fills the neighbour list. The nightly quick scan and the Environment
  page's spectrum scan measure each channel of both bands, one channel at
  a time (200 ms each, one a second; the radio returns to its own channel
  after each visit and never restarts), then survey the neighbours:
  - 2.4 GHz (MT7603): channels 1-11 with `ApOffChanScan`, about 15 s for
    the band, rows at 20 and 40 MHz;
  - 5 GHz (MT7663): the channels the agent serves (36-48 and 149-165;
    52-64 too with `dfs`) with the driver's own off-channel request (OID
    0x955), each visit confirmed by the driver's result event; about 12 s,
    rows at 20, 40 and 80 MHz.

  The unit then reports a per-channel table (utilisation from the busy
  time, on its own channel less its own clients' estimated traffic;
  interference from the strongest neighbour on the channel), as a real AP
  does, so the Environment page shows both bands' charts; the last table
  is kept in `/flash2/udeco/state/` and comes back after a restart.
  Verified on the Garage 2026-11-25: both bands' tables reached the
  controller from a spectrum scan run by the agent. A quick scan reports
  itself running until it ends, as a real AP does. Scans run only on a
  command from UniFi, one at a time, never during a Wi-Fi apply, a radio
  restart or the 20 s after it, and never on a radio that is down; a band
  whose visits cannot be confirmed stops and keeps the previous table.
  Off, the neighbour list comes only from the driver's cached survey.

  The 2.4 GHz sweep confirms each visit from the driver's log lines: the
  start line and the "time_diff" end line, with their kernel times from
  `/dev/kmsg` (an end too soon after the start means another running scan
  took the visit over). The unit prints "time_diff" at its default debug
  level; with the rebuilt 2.4 GHz driver only `iwpriv ra0 set Debug=0`
  silences it (Jio's original driver: `Debug=1` too), and every 2.4 GHz
  sweep then stops. An ACS scan (400 ms a channel) can still take a visit
  over unseen. On 5 GHz the driver could get stuck dropping every
  off-channel request and site survey, because its FT key holder entries
  aged out while their clients were still connected; since v0.3.4 the
  agent keeps them from aging
  ([garage-ft](docs/deco/features/garage-ft.md#key-holder-entries-that-age-2026-11-25)).
  If it happens anyway, the band fails saying so, and the agent does not
  restart the radio itself, as that drops its clients. Not yet measured:
  how long clients stall during a 5 GHz survey.
- **LAN ports (`"model": "UHDIW"`):** the unit can instead report as a
  UAP-IW-HD: LAN ports 1-3, port 4 absent, the uplink as rear port 5. With
  Enable Port VLAN on, the controller's port VLANs apply to ports 2 and 3
  (port 1 only with `ports_unlocked`; the uplink never). Untested on the
  unit: tagged VLANs on ports 2-3. Give ports 2 and 3 explicit port
  profiles before turning Port VLAN on: the default "All" trunks every site
  network onto them.
- **Port monitor:** a port change that cuts the unit off from the
  controller undoes itself, since telnet over the LAN is the only way in.
  - *Confirm or revert:* every change to a port waits for an inform the
    controller answers that started after the change. That includes a move
    back to the plain LAN (a loop through a downstream switch can cut the
    unit off too) and a failed change whose rollback took the port off a
    VLAN. The change triggers an inform at once, and while it waits, failed
    informs are retried at least every 15 s. With none answered within
    `ports_confirm_s` (default 90 s, 60-900), the ports of that change go
    back to their previous settings, and the agent logs
    `EVENT: PORTS REVERTED (no inform reached the controller ...)`. A port
    that was in no bridge goes back on the plain LAN, never into no bridge
    again. The reverted setting is not applied again until the controller
    sends a different one for that port. A running Wi-Fi apply holds the
    bridges, so a revert can wait for it (at most one Wi-Fi apply).
  - *Controller loss:* when no inform is answered for `ports_loss_s`
    (default 300 s, 60-3600), every port the agent may change goes back on
    the plain LAN, and the agent logs
    `EVENT: PORTS REVERTED (controller unreachable ...)`. Port settings
    stay off until informs are answered again, then come back through the
    confirm window. A setting taken off this way twice in a row is not
    applied again until the controller sends a different one. Once informs
    have been answered for twice `ports_loss_s` after the controller came
    back, the count starts over, so two unrelated outages do not count.
  - *Startup:* no port setting is applied before the first answered inform.
  - A port that cannot be put back is retried every 5 s until it is on the
    LAN. Port 1 (when locked) and the uplink are never touched. Events also
    go to `events.log` next to the config. To re-apply a reverted setting,
    change the port's profile in UniFi (or restart the agent).
- **Changing the model** (U7LT to UHDIW or back) of an adopted unit needs a
  Forget and a new adoption: the controller keeps the model it adopted. The
  agent records that model in its state and, while the config differs,
  logs `MODEL NOT CHANGED IN UNIFI` and claims no port VLANs. Forget drops
  the AP's name, AP groups and radio settings, so note them first.
- **Gateway guard** (`deploy/jio-start.sh`): if the unit loses the gateway, it
  rolls back to the previous build after 180 s and reboots after 480 s. A new
  build is confirmed after 30 minutes healthy. A deploy that changes the
  config keeps the old one as `udeco-ap.json.prev` next to
  `udeco-ap.gz.prev`; the rollback restores both.

## Layout

| Path | What |
|---|---|
| `cmd/udeco-ap` | the agent: inform loop, adoption, config, actions; `*_udecofw.go` are the firmware build's (factory default, crash loop, DHCP, LED, updates) |
| `firmware/deco-x20` | the firmware image's inputs: the rootfs overlay, the strip list, the stock image's pin (`stock.lock`), the release public key and the owner's rescue keys (`rescue_authorized_keys.pub`) |
| `firmware/re200v5` | udeco for the TP-Link RE200 v5: one program without Linux, its recovery loader and their build ([README](firmware/re200v5/README.md)); not built by CI |
| `tools/deco-fw` | the Deco X20 firmware build (`build.sh`, `ci-build.sh`, `deco_fw_tool.py`), and `genkey.sh` (the release signing key) |
| `internal/fwbundle`, `cmd/udeco-fwsign` | the signed release bundle (firmware image or agent, manifest, ed25519 signature): its format and checks, and the tool that makes, signs and verifies it |
| `internal/fwupdate` | the updater: GitHub release checks, the signed download, the `bcm_flasher` install on udeco firmware, the stock agent swap, and the A/B writer (gated off) |
| `internal/discovery`, `internal/dhcpc` | udeco firmware: UniFi L2 discovery and br-lan's lease (`lease.json`), and the agent's own DHCP client |
| `internal/bcmwifi`, `internal/wl`, `internal/hapdmon` | Deco Wi-Fi: hostapd configs, `wl` driver control, hostapd's station events, shaping, guest rules |
| `internal/decosys` | TP-Link service control, fences, boot gate, the LED map |
| `internal/mtkwifi`, `internal/mtkft`, `internal/jiosys`, `internal/jioports` | the JioFiber platform: Wi-Fi, 802.11r/k/v, system, switch ports |
| `internal/inform`, `internal/informhttp`, `internal/device`, `internal/translate`, `internal/apstate`, `internal/models` | UniFi inform protocol, the controller's settings, the AP state report, the UniFi model catalogue |
| `internal/ftpeer`, `internal/pathmon`, `internal/lldp`, `internal/snmpagent`, `internal/mdnsbr`, `internal/hs20`, `internal/radsec`, `internal/stasnoop`, `internal/mcinspect` | fast-roaming key exchange, uplink monitor, LLDP, SNMP, mDNS bridge, Hotspot 2.0, RadSec, connection-timing taps, multicast inspect |
| `internal/rf`, `internal/unit` | facts every package shares, each written once: band names, channel and frequency arithmetic, bridge names, the agent's directories on a unit |
| `internal/atomicfile` | the one write-a-temporary-file-and-rename used for the state files |
| `internal/repotest` | test helpers that hold the shell scripts and the docs to the Go code |
| `cmd/udeco`, `internal/deco` | the older off-device daemon that shows Decos to UniFi over TP-Link's app protocol ([docs/deco/README.md](docs/deco/README.md)) |
| `deploy/` | `deco-ap.sh` (Deco deploy; it writes the unit's launcher), `rescue.sh` (the Deco's rescue watchdog, shipped by `deco-ap.sh` and built into the firmware), `jio-ap.sh` (JioFiber deploy), `jio-start.sh` (JioFiber supervisor with the gateway guard), `unraid.sh` (the off-device `udeco` on an Unraid host), `lib.sh` (what those scripts share), `udeco.example.json` (example config for `udeco`) |
| `.github/workflows/build.yml` | CI: tests of both builds, one agent build per device (a new device needs its deploy script and a matrix entry), the JCOW414 modules and the Deco X20 firmware bundle; a `v*` tag publishes a release |
| `CHANGELOG.md`, `.github/release-notes.sh` | release notes, one section per tag; the script prints a tag's section for its release |
| `packaging/deco` | what an install on a Deco consists of, and how firmware releases are set up |
| `tools/deco-rrbshim` | the `LD_PRELOAD` shim that lets the Deco's hostapd receive 802.11r key holder frames |
| `tools/mt7603`, `tools/udeco_rl`, `tools/udeco_txstat`, `tools/econet-kernel` | the Garage's optional kernel modules (GPL) and their reproducible build against the unit's 3.18.21 tree |
| `tools/wifi-inet-monitor` | per-client internet monitor that runs on the gateway |
| `docs/deco/` | [agent design](docs/deco/agent-design.md), [firmware design](docs/deco/firmware-design.md), [flashing](docs/deco/flashing.md), [device capabilities](docs/deco/device-capabilities.md), [interference audit](docs/deco/interference-audit.md), [feature notes](docs/deco/features/) |

## Legal

Not affiliated with, endorsed by or supported by Ubiquiti, TP-Link or Reliance
Jio. It relies on unofficial UniFi controller behaviour that Ubiquiti can
change in any update. No Ubiquiti software, firmware or code is included.
The udeco firmware image contains TP-Link's own kernel, drivers and most of
its root filesystem; flashing it voids TP-Link's support and is at your own
risk. UniFi and Ubiquiti are trademarks of Ubiquiti Inc.; Deco and TP-Link of
TP-Link; JioFiber of Reliance Jio. The names are used only to say what this
software works with.

## License

GPL-2.0-or-later; see [LICENSE](LICENSE). Third-party attributions are in
[NOTICE](NOTICE).

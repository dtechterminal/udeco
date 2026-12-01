# Persistent install on a Deco X20

`deploy/deco-ap.sh <unit-ip>` makes this install; `deploy/deco-ap.sh --help`
lists its steps, the checks it makes first and the sizes it goes by. This
directory holds no file of its own: the launcher is the `LAUNCH` template
in that script, the reset wrapper is `internal/decosys/reset.sh` and the
rescue watchdog is `deploy/rescue.sh`.

Files on each unit (`/tp_data` is flash):

- `/tp_data/udeco/udeco-ap` or `/tp_data/udeco/udeco-ap.gz`: the agent. A
  small enough binary ships as it is. A larger one ships as its `gzip -9`
  copy, to leave `/tp_data` room.
- `/tp_data/udeco/udeco-ap.md5`: the md5 of the agent's binary.
- `/tp_data/udeco/start.sh`: the launcher, written again by every deploy,
  for either form of the agent. It returns to whatever runs it at once:
  at boot that is TP-Link's firewall include, in the foreground of
  S45firewall, and a launcher that did not return would stop TP-Link's
  boot there (Ethernet PHYs left powered down, no `/tmp/done_boot`, a dead
  reset button). Its detached run installs the reset wrapper, starts the
  rescue watchdog, and does nothing more while an agent runs. Otherwise it
  removes a login lock left behind, unpacks a gzipped agent to RAM
  (`/tmp/udeco-bin`) unless the copy there has that md5, checks the md5,
  and starts the agent in the background with its log in
  `/tmp/udeco-bin/agent.log`.
- `/tp_data/udeco/reset.sh`: the reset button's wrapper; the launcher and
  the watchdog install it (`reset.sh install`) from boot on, agent or not.
- `/tp_data/udeco/rescue.sh`: the rescue watchdog (below).
- `/tp_data/udeco/rescue_authorized_keys`: the owner's SSH public keys for
  the rescue server, written only by `--rescue-keys FILE` (plain
  `ssh-ed25519`, `ecdsa-sha2-*` or `ssh-rsa` lines; an empty file is
  refused).
- `/tp_data/udeco/udeco-ap.json`: config (inform URL, model UAL6, takeover,
  apply, egress, wpa3, `driver_country`). The script writes one in observe
  mode when the unit has none and never changes one that is there.
- `/tp_data/udeco/session/`, `state/`: adoption state and last-good Wi-Fi
  config (written by the agent; secrets, 0600).

One line in `/data/persist_shell.sh` runs the launcher (cron, every minute,
and the firewall include at boot). The deploy rewrites every line there
that runs the launcher, in any older form (the foreground one too) or
twice, to that exact line, which ends in the marker it finds the line by;
every other line stays byte for byte, and the file is checked with `sh -n`
before it is renamed into place. With no such line it prints the line and
leaves the file alone; with `--edit-persist` it adds it. It does not start
the agent when the file does not end with exactly that one line.

## Rescue

`rescue.sh watch`, started by the launcher (one at a time, its pid in
`/tmp/udeco/rescue-watch.pid`), checks every 15 s and opens the rescue
while one of these holds:

- `/tmp/udeco/rescue-open` exists (`touch` it to ask, or press the reset
  button briefly; the rescue stays open until the file is removed, which a
  running agent does after 30 min);
- `"rescue_open": "always"` in the config;
- 300 s of uptime and no `/tmp/done_boot`: TP-Link's boot is stuck;
- 300 s of uptime and the agent's heartbeat `/tmp/udeco/hb` missing or
  180 s old: the agent is dead or hung;
- br-lan has had no routable IPv4 for 300 s (only 169.254.x.y, or only
  other hosts' addresses such as 192.168.0.1): DHCP is dead or gives
  nothing, and the unit is reachable only over link-local.

Open, once `/tmp/done_boot` exists or 600 s have passed (TP-Link's boot
is left alone before that, whatever the reason), it takes other hosts'
addresses off br-lan (TP-Link's default 192.168.0.1/22, the controller's,
console_ip's: the unit would answer ARP for the UCG) once it has another
(169.254.x.y/16 from the MAC added first when none), powers up the
Ethernet PHYs ethctl reports powered down, and tries DHCP every 5 min while
br-lan has only a 169.254 address. It removes a dead or silent agent's login lock,
accepts the rescue port (`rescue_port`, 2022 unless set) on br-lan (IPv6
from link-local addresses only), and, with no agent running, starts
`udeco-ap -rescue-sshd`, which takes the keys above and nothing else.
When the only reason is no routable IPv4 and an agent is running, it also
starts that server on tcp 2023 (the next port up when `rescue_port` or
`sshd_port` is 2023) beside the agent's own and accepts that port, so the
unit is reachable at `169.254.<MAC byte 5>.<MAC byte 6>` or its `fe80::`
address whatever the agent decides. With no reason left the rescue closes
and that server is drained, not killed: its listener closes at once, open
sessions go on until they end (at most 1 h; it is killed only if it still
runs 3660 s later), and its log moves to
`/tmp/udeco/rescue-sshd.drained.log`. Opening and closing are one line
each in `/tp_data/udeco/events.log`. The watchdog never hands the unit to
TP-Link; only a long hold of the reset button does.

After a reboot the unit is stock TP-Link until the agent's boot gate opens
(at least 120 s, TP-Link's boot finished), then UniFi takes over: about 3
minutes in all (UniFi Restart tested on all three units, 2026-11-19).

Undo: `rm /tp_data/udeco/start.sh` and reboot (stock TP-Link Wi-Fi). The
script also prints one rollback command, which drops the line from
`/data/persist_shell.sh` as well.

## Firmware releases

A `v*` tag publishes the udeco firmware next to the agent builds. The
firmware job in [build.yml](../../.github/workflows/build.yml) makes it:

- `udeco-fw-deco-x20-<tag>.bin`: the whole image, flashed through the
  Deco's recovery mode ([docs/deco/flashing.md](../../docs/deco/flashing.md));
- `udeco-ap-deco-x20-armv7.gz`: the agent for a unit that stays on stock
  firmware;
- for each of the two, a `.manifest.json` and its `.manifest.json.sig`,
  plus a `SHA256SUMS`.

The format is `internal/fwbundle`; `cmd/udeco-fwsign` makes, signs and
verifies it. A unit trusts a bundle only through the signature, made with
the release key, whose public half is
`firmware/deco-x20/release-signing.pub` in the build.

The stock TP-Link image is never in the repository. The job downloads
TP-Link's official zip at build time, pinned by its SHA-256 in
`firmware/deco-x20/stock.lock`. The repository variable `STOCK_FW_URL`
can point at a mirror; the pin still holds.

**Set up once.**

1. Make the release key:

   ```sh
   tools/deco-fw/genkey.sh   # seed to ~/.config/udeco/release-signing.key (0600)
   ```

   It writes the public key into `firmware/deco-x20/release-signing.pub`,
   which replaces the placeholder. Commit that file. While the placeholder
   is there, every build refuses every update. Keep the seed offline as
   well: whoever holds it can sign an update every unit accepts. A second
   run keeps an existing key unless given `--rotate`, because units only
   trust the key they were built with.
2. Store the seed as the Actions secret `UDECO_FW_SIGNING_KEY`:

   ```sh
   gh secret set UDECO_FW_SIGNING_KEY <~/.config/udeco/release-signing.key
   ```

   A tag fails without it, or when the committed public key does not match
   it. Only a tag is signed: a branch push, a manual run of any branch and
   a pull request build unsigned bundles, which no unit installs.
3. Commit the owner's SSH public keys to
   `firmware/deco-x20/rescue_authorized_keys.pub`, one per line. An image
   bound for a private firmware repository bakes them in as
   `/etc/udeco/rescue_authorized_keys`, the rescue SSH keys a factory reset
   cannot remove, and a tag fails while the file holds no key. An image
   bound for a public one (or any build that cannot read the repository's
   visibility, except a tag, which fails) carries no key at all: the
   owner's keys would let them into every unit flashed with it. Its users
   add theirs in `/tp_data/udeco/rescue_authorized_keys`
   ([docs/deco/flashing.md](../../docs/deco/flashing.md)).
4. Choose where the firmware goes. The variable `FIRMWARE_RELEASE_REPO`
   (`owner/name`) defaults to this repository. For another repository, set
   the secret `FIRMWARE_RELEASE_TOKEN` to a token that can write that
   repository's contents (a fine-grained token with Contents: read and
   write). The release there is created for the tag, on the repository's
   default branch, so the repository needs at least one commit.

   ```sh
   gh variable set FIRMWARE_RELEASE_REPO --body owner/udeco-firmware
   gh secret set FIRMWARE_RELEASE_TOKEN
   ```

**Redistribution.** The `.bin` holds TP-Link's proprietary kernel, bootfs
and most of the rootfs. The default target, this public repository,
publishes it to everyone, and so does the run's artifact for its 7 days.
Use a private repository for `FIRMWARE_RELEASE_REPO` unless you are sure
redistribution is allowed. Only the `udeco-fw-*` files go there: the
agent's `.gz`, its manifest and signature always stay in this
repository's release, so units on stock firmware keep updating from it. The GPL parts come with their own terms (the
stock zip's GPL License Terms). The agent's `.gz` is udeco's own code only.

The agent's own update check (`update_repo`) has no GitHub token setting,
so it can only read a public repository. With a private firmware
repository, download the `.bin` and flash it by hand through CFE.

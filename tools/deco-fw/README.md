# Deco X20 firmware build

This builds the udeco firmware image for the Deco X20 V2: TP-Link's stock
1.3.0 image with the rootfs stripped, the udeco agent baked in, and every
checksum CFE's recovery page checks fixed up. The design is
[docs/deco/firmware-design.md](../../docs/deco/firmware-design.md).

The stock image is TP-Link's proprietary code. It is never in this
repository: `firmware/deco-x20/stock.lock` pins it by SHA-256, and the
build fetches it from TP-Link's official download.

## Files

| File | What it is |
|---|---|
| `deco_fw_tool.py` | The image tool. Subcommands: `extract`, `build`, `fixcrc`, `verify`, `elfdeps` and `prune-links`. |
| `build.sh` | Builds one image from a stock zip or .bin and an agent binary. |
| `ci-build.sh` | The release pipeline's build: download, both agents, then `build.sh`. |
| `dev-version.sh` | The version of a build that is not a release tag (CI's, and `ci-build.sh`'s or `build.sh`'s without `--version`): above the last tag, below every release after it. It fails outside a git checkout. |
| `gen-rescue.sh` | Makes the image's `/usr/sbin/udeco-rescue` from `deploy/rescue.sh`. |
| `genkey.sh` | Makes the release signing key ([packaging/deco](../../packaging/deco/README.md#firmware-releases)). |
| `test_deco_fw_tool.py`, `test_overlay.py` | The tests. |
| `firmware/deco-x20/strip.txt` | What comes out of the stock rootfs, and the services that must stay. |
| `firmware/deco-x20/overlay/` | What goes in: the init scripts, the reset handler and `/etc/udeco`. |

## Build

You need Python 3.8 or later and squashfs-tools (`apt install
squashfs-tools`, or `brew install squashfs`). macOS also needs `hdiutil`:
the stock rootfs has `xt_DSCP.ko` and `xt_dscp.ko`, so `build.sh` works on
a case-sensitive disk image that it makes for the build.

```sh
# the agent, then the image
GOFLAGS=-tags=udecofw bash deploy/deco-ap.sh --build-only
bash tools/deco-fw/build.sh --rescue-keys ~/.ssh/id_ed25519.pub \
    stock.zip dist/udeco-ap-linux-armv7 out/udeco-fw-deco-x20-v1.2.3.bin

# or everything, as CI does (STOCK_FW is a local copy; unset, it downloads)
STOCK_FW=stock.zip bash tools/deco-fw/ci-build.sh out/
```

`build.sh` fails before it writes anything when any of these is wrong:

- the stock pin;
- the agent's architecture (it must be a 32-bit little-endian ARM ELF);
- a `strip.txt` entry the stock image doesn't have;
- a kept service that lost its start link;
- an rc.d link with no target;
- a TP-Link listener left in the tree;
- a shared library a remaining binary needs;
- `sh -n` on an overlay script;
- the image `verify`.

With the same agent and `SOURCE_DATE_EPOCH`, two builds give the same bytes.

`--dev` keeps TP-Link's dropbear, made key-only (`-s -g`), and tcpdump. A
dev image never has telnet, and it isn't for release.

## The image

- **Removed.** The gist's STRIP list (cloud, AV, smart home, parental,
  QoS, mesh tipc, WAN routing, web UI), their daemons and data, and the
  shared libraries that nothing left needs. Also removed: every TP-Link
  listener: `telnetd`, `tmpsvr` and its cron check, `tddp` (started by
  `tpmodules`), `uhttpd`, and in production `dropbear`. The KEEP and
  VERIFY services stay for phase 1. The stripped squashfs leaves about
  2.5 MB of the 175-LEB volume free with a 12 MB agent.
- **Added:**

  | Start | Script | What it does |
  |---|---|---|
  | S12 | `phy_restore` | Powers the PHYs up again after `phyLinkDown`, with phyLinkUp's own calls, in the background. phyLinkDown_again's S26 link is dropped. |
  | S13 | `udeco-rescue` | The boot watchdog, as its own procd instance. It starts before anything that could stall the boot. |
  | S24 | `udeco-defaults` | Sets AP mode, lan `proto none` (the agent's own DHCP client holds br-lan's lease; smartipd is stripped) and no 192.168.0.1, in `/etc/config` (RAM) only, before `network`. |
  | S90 | `udeco` | The agent, `/usr/sbin/udeco-ap`, under procd with `respawn 3600 5 0`. |
  | n/a | `/etc/rc.button/reset` | A hold of 5000 ms or more is a factory default: the adoption state goes, then TP-Link's `config_factory()` runs. A shorter press opens the rescue SSH for 30 min. |
  | n/a | `/etc/udeco/build` | The build's version, commit, stock hash and dev flag. |

  The build installs the rescue keys at `/etc/udeco/rescue_authorized_keys`.

## The UBI rootfs

The squashfs volume (`rootfs_squashfs`, vol 0) is a **static** UBI volume,
and the stock image maps all 175 of its LEBs. Linux UBI checks a static
volume on attach (`drivers/mtd/ubi/io.c` and `attach.c`):

- every VID header carries the same `used_ebs`;
- each LEB below the last holds a full `data_size`;
- the last LEB holds 1 to `usable` bytes;
- no LEB at or above `used_ebs` is mapped;
- `data_crc` covers `data_size` bytes.

`deco_fw_tool.py verify` checks all of these (its `check_ubi`), on every build.

The gist's first tool left `used_ebs` at 175 with `data_size` 0 past the
new end, which UBI refuses. Its later fix was right for this static
volume, but it took the volume type and the PEB order for granted.

`build --layout pad` is the default. It zero-pads the squashfs, because
squashfs reads only up to `bytes_used`, so every PEB keeps the shape
stock has.

`--layout unmap` maps only the LEBs in use. Each freed PEB keeps its EC
header and gets an all-0xFF VID page and data area, as UBI expects of a
free PEB. The stock image has no free PEB, so it is unproven whether
CFE's NAND write leaves an all-0xFF page programmable for UBI. Use it only
on a bench unit.

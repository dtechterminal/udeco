# udeco firmware: the JioFiber JCOW414 as a UniFi AP and a generic GPON router

Status: design only, 2026-11-30. Nothing here is built and nothing has run on a unit. No vendor image was downloaded or unpacked for it. The sources are this repository, the local OpenWrt port (`jcow-owrt`) and public documentation; section 17 lists them with the short names used in the citations. It follows the Deco X20 design (`docs/deco/firmware-design.md`) in structure and takes its invariants I1–I7.

Statements about the vendor image, the bootloader, the fibre side and the telephone port carry one of these marks:

| Mark | Meaning |
|---|---|
| **Verified** | Read in source code, or measured on a local file, for this design. |
| **Unit** | This repository records it as seen on the owner's unit. Not checked again here. |
| **Claim** | A community statement: a README, a commit message, a wiki, a forum post, a boot log someone published. Not checked. |
| **Inferred** | A deduction from the above. |

None of the marks means "tested on a bench unit for this design".

## 0. Goal and invariants

The JCOW414 is a GPON home gateway: EcoNet EN7528 (MIPS), 512 MiB RAM, 256 MiB SPI NAND, MT7603E (2.4 GHz) and MT7663 (5 GHz), four gigabit ports, one FXS phone jack, one GPON port and two USB ports (Claim: `OWC`). Today udeco runs on its stock firmware as a UniFi AP. It is started from a hook on `/flash2` and keeps the vendor's services down (`internal/jiosys/jiosys.go:3-13`, `:33-41`; `deploy/jio-start.sh:3-6`).

The firmware image replaces that deployment with one image that has two modes:

- **AP-only.** What runs today: a UniFi AP whose uplink is a LAN port. The fibre is unused.
- **Gateway.** A generic home router whose WAN is the GPON uplink or an Ethernet port, with the same UniFi AP for Wi-Fi and, as an option, the phone jack as a SIP adapter.

To the UniFi Network app the unit is a UniFi AP in both modes, across the Deco's lifecycle:

**factory default → pending adoption → adopting → provisioning → connected → (disconnected: keeps serving) → upgrading → forgotten / reset → pending adoption**

The gateway side is local. The controller never sees a gateway and never configures one (section 8).

Invariants. I1–I7 are the Deco's, reworded for this unit. J1–J7 are new. Each has an acceptance test in section 14.

| # | Invariant | Why |
|---|---|---|
| I1 | Nothing udeco adds to the boot path can block the vendor's init chain, leave the LAN bridge without its ports, or leave the LAN without an IPv4 address. | The Deco outage. Here the vendor's init also brings up the switch and the fibre. |
| I2 | The reset button works from the moment its handler can run, whatever state the boot or the agent is in. | As on the Deco. |
| I3 | Once adopted, the unit never stops serving its last-good Wi-Fi because the controller is silent. In gateway mode it never stops routing because the controller is silent or the agent is down. | A UniFi AP keeps serving. A router must outlive its management process. |
| I4 | The unit trusts a controller only by its authenticated replies, and only on the LAN side. Nothing on the WAN side can adopt it, answer its informs or reach the agent. | The Deco's rule, plus a WAN that faces the internet. |
| I5 | Break-glass access is the owner's SSH public key only, on the LAN only. The image has no telnet, no password login and no open shell. | Today's deployment is driven over telnet (`deploy/jio-ap.sh`). |
| I6 | Setting the boot flag back to the stock bank returns the unit to what it runs today. udeco keeps only inert data on the shared flash (`/flash2/udeco`), and the image never runs anything from there and never saves a change into the vendor's stored configuration. | The two banks share `/flash`, `/flash2`, the romfile and the factory area. |
| I7 | udeco writes only a udeco image signed with the udeco key, and only into the bank that is not running. Ubiquiti images are never flashed. | The controller will push Ubiquiti firmware for the model the unit reports. |
| J1 | udeco never writes the bank that holds stock firmware. The udeco image is always the other bank. | It is the only way back that needs no tools (section 4). |
| J2 | udeco never writes the bootloader, the romfile or the factory blocks of `reservearea`. Its only write outside its own bank and `/flash2/udeco` is the boot flag, made with the vendor's own tool. | They hold the MAC pool, the Wi-Fi calibration and the laser calibration. A unit that loses them is not recoverable. |
| J3 | The PON identity is the unit's own. udeco never generates, derives, clones, edits, logs or reports it. It is in no repository, image, bundle, log or inform. | The owner's rule. The identity is what the provider authorises on the line. |
| J4 | The unit transmits on the fibre only under the vendor PON driver's control. udeco never drives the laser or the PON PHY and never touches the optical calibration. | An ONU that transmits out of turn disturbs every subscriber behind the same splitter. |
| J5 | Line settings (WAN VLAN, protocol, PPPoE and SIP accounts) are ordinary settings the owner enters. Nothing provider-specific is built in, guessed, or read out of the vendor's provisioning. | The owner's scope correction: a generic router, not a copy of the provider's setup. |
| J6 | A new image never becomes the boot default before it has proved itself. On a trial boot the flag points back at the stock bank before anything else starts, and is set to the new image only after the health check. | No source documents a bootloader fallback for an image that boots and then fails (section 4). |
| J7 | The gateway side is configured locally only. No controller command changes the mode, the WAN, the LAN addressing, the firewall or the phone. | A mis-click or a compromised controller must not take the internet down. |

The first brief said that the fibre configuration and identity stay as the unit has them. The owner's correction makes the line settings owner-entered (J5). The identity half stands unchanged (J3).

## 1. Base choice

### 1.1 The three candidates

| | (a) Vendor firmware, stripped, udeco added | (b) OpenWrt | (c) Hybrid |
|---|---|---|---|
| Kernel | The vendor's 3.18.21 binary, unchanged (Claim: `LOG:35`). | 6.18 (Verified: `OW Makefile`). | See 1.2. |
| LAN and switch | Works today (Unit: `internal/jioports/layout.go:7-23`). | Works: four LAN ports, no WAN defined (Verified: `OW base-files/etc/board.d/02_network:13-15`). | |
| Wi-Fi | The vendor's `ra*`/`rai*` drivers, which `internal/mtkwifi` drives today. | mt76 (`kmod-mt7603`, `kmod-mt7615e`; Verified: `OW image/en7528.mk:40`) with hostapd. udeco has no backend for it on this unit: `internal/mtkwifi` would be rewritten, and the rebuilt MT7603 module and the speed-limit module with it. | |
| GPON | Works on stock. All of it is vendor binaries built for this kernel (section 5). | Not in the tree. The device tree has the `xpon-mac` and `xpon-phy` resets and nothing else (Verified: `OW dts/en7528.dtsi:259-297`). `PR24577` adds a driver and an OMCI daemon; it is open, it was not tested on a JCOW414, and reviewers say it cannot be merged as it is (section 5.3). | |
| Hardware NAT | The vendor's `hw_nat` module (Claim: `LOG:725`, `:2312`). | None in the tree; routing is software. Gigabit routing in software on this SoC is unlikely (Inferred). | |
| Phone port | Works on stock with the vendor's voice stack (section 7). | Nothing in the tree. An out-of-tree prototype exists and its Le9641 path is untested (section 7). | |
| Kernel patches | None, ever. The kernel is from 2015 and faces the WAN in gateway mode, as it does on stock. | Current. | |
| Licence of the image | Mostly vendor binaries. Not publishable (section 13). | Free software, apart from Wi-Fi firmware. | |
| Proven on this unit | AP-only: yes, as a deployment on stock. Gateway and phone: stock does both for the provider's own service. | LAN, Wi-Fi, USB on the local port (`jcow-owrt TESTING.md`). No fibre, no phone. | |

### 1.2 Hybrids

- **(c1) Vendor kernel, vendor PON bring-up, udeco's router on top.** Keep the vendor kernel, every vendor kernel module, and the few vendor processes that bring the PON link up. Remove the vendor's management and cloud software. Routing, NAT, firewall, DHCP and DNS are udeco's, with small standard daemons. This is (a) taken one step further.
- **(c2) Vendor kernel with OpenWrt's userspace** (netifd, firewall4, procd). Not viable. firewall4 needs nftables features that a 3.18 kernel lacks, so the only OpenWrt userspace that fits this kernel is the release that shipped 3.18 itself, long unmaintained. The vendor's closed processes also need the vendor's own C library and config service beside it. The gain over (c1) is nothing: udeco is one static Go binary (`deploy/jio-ap.sh:153`) and needs no distribution under it.
- **(c3) OpenWrt with the out-of-tree fibre and voice drivers** (`PR24577`, `VOIP`). This is (b) plus unmerged code. It is the long-term track (section 5.3), not a base to ship on now.

**Is "only the vendor kernel and PON modules, with a modern generic userspace" viable?** In part.

- **The kernel modules are not enough.** The link also needs an OMCI stack to answer the provider's OLT, and on the vendor side that is a closed userspace program (`omci`) with a manager (`ponmgr`) and a service host (`pon.svc`), all reading the vendor's config service (section 5). Without them the OLT provisions nothing and no traffic flows.
- **Above the PON link, the userspace can be udeco's.** How far that goes is the bench question of section 6.2: whether a WAN netdev can be created and used with the vendor's WAN service down.
- **"Modern" is bounded by 3.18.** iptables and ip6tables, not nftables. No in-kernel WireGuard. The kernel cannot be rebuilt: no source for this build is public, and every vendor module is tied to its ABI, including an altered `struct sk_buff` (Unit: `tools/econet-kernel/econet_skb.py`).

### 1.3 Recommendation

**(a) as the base, built so that it grows into (c1).**

- It is the only base on which the fibre and the phone port are known to work on this hardware today.
- It is what udeco already runs on: the Wi-Fi backend, the port model, the per-client limits and the rebuilt 2.4 GHz driver all carry over unchanged.
- It keeps stock one flag away: same kernel, same factory data, the other bank untouched.

What it costs: an old kernel on the WAN, closed code on the fibre path that nobody can fix, and an image that cannot be published.

Phases:

| Phase | Content | Needs |
|---|---|---|
| 0 | Desk work: unpack the pinned vendor image, read its init scripts, answer the desk questions in section 15. | A vendor image. No unit. |
| 1 | AP-only image: today's behaviour from the rootfs instead of `/flash2` and telnet. Installed by hand (section 10, phase A). | A bench unit. |
| 2 | Gateway mode on the vendor PON link (section 6). | A provisioned line. |
| 3 | Phone port (section 7). | A phone, a SIP account. |
| Track | OpenWrt. Switch when a PON driver is in OpenWrt's tree, its OMCI works with the owner's provider, hardware NAT exists, and the Le9641 voice path is validated. Until then, watch only. | |

## 2. Roles in the rootfs

Paths and hook points are proposals until phase 0 has read the vendor's init scripts.

| Piece | Path | Starts | Notes |
|---|---|---|---|
| Agent | `/usr/sbin/udeco-ap` (squashfs) | The boot guard, as a respawned child | The `jio-mtk` platform build (`GOARCH=mipsle GOMIPS=softfloat`, no cgo; `deploy/jio-ap.sh:153`). It is 13 MB unpacked and 4.3 MB gzipped today, so the strip must free room for it (section 3.4). |
| Boot guard | `/usr/sbin/udeco-boot` (shell, squashfs) | The vendor's init, in the background, as the first step after `/flash2` is mounted | Takes over `deploy/jio-start.sh`: starts and respawns the agent, and holds the trial and commit logic of section 4. It does not depend on the Go binary. |
| Service gate | `/etc/udeco/services.ap`, `/etc/udeco/services.gateway` | Read by the vendor's init through build-time edits | Which vendor services start in each mode (section 5.2). Today they are started and then killed (`internal/jiosys/jiosys.go:204-206`); the image does not start them. The agent's keep-down pass stays as a second line. |
| PON bring-up | The vendor's modules, `svchost` with `cfg.svc` and `pon.svc`, `omci`, `ponmgr` | Gateway mode only | Vendor binaries, byte for byte. |
| Router daemons | `dnsmasq`, `pppd`, a DHCP client, a DHCPv6-PD client, `iptables`/`ip6tables` | The boot guard, from config the agent wrote | Separate processes, so routing survives an agent crash (I3). The vendor image has `dnsmasq` and iptables (Unit: `internal/jiosys/jiosys.go:59`, `deploy/jio-start.sh:52`); the kernel has PPP (Claim: `LOG:230`). Which clients the image has is a phase 0 question. |
| Voice | The vendor's voice modules, `voip_loader`, its daemon, `voip.svc` | Only when the phone is enabled | Section 7. |
| Wi-Fi | The vendor's drivers and `rtdot1xd`, driven by the agent | The agent | Unchanged (`internal/mtkwifi`). |
| Optional modules | `/lib/udeco/` (squashfs) | The agent | The speed-limit module, which is udeco's own, and the rebuilt 2.4 GHz driver when the build is given it. Today both are loaded from `/flash2/udeco` (`internal/mtkwifi/ratelimit.go:60`, `deploy/jio-start.sh:197-201`); the image loads neither from there (I6). |
| Local settings | `/flash2/udeco/udeco-ap.json` | n/a | Mode, WAN, LAN and phone settings live here with the agent's config (`internal/unit/unit.go:21`, `:31`). |
| State | `/flash2/udeco/{session/,events.log,fw-trial,…}` | n/a | Inert data only (I6). The image never executes a file from `/flash2`. |
| Owner rescue keys | `/etc/udeco/rescue_authorized_keys` (squashfs) | n/a | As on the Deco: the floor a factory reset cannot remove. |
| Release key | Embedded in the agent from `firmware/jio-jcow414/release-signing.pub` | n/a | As `firmware/deco-x20/key.go`. |
| Installer | On the stock bank: the stock deployment's launcher and agent in `/flash2/udeco` | The vendor's `customInit` hook, on stock only | The only code that ever writes a bank (section 10). The image itself removes the `customInit` call from its init, so the stock deployment never starts inside the image. |

## 3. Image format and build

### 3.1 Flash map

| Partition | Offset | Size | Holds |
|---|---|---|---|
| `bootloader` | 0x0 | 0x40000 | TcBoot, and the MAC pool near its end |
| `romfile` | 0x40000 | 0x40000 | The vendor's stored configuration |
| `tclinux` | 0x80000 | 0x2800000 (40 MiB) | Bank A |
| `tclinux_slave` | 0x2880000 | 0x2800000 (40 MiB) | Bank B |
| `opt0`, `opt1` | 0x5080000 | 2 × 0x800000 | |
| `ubifs` | 0x6080000 | 0x1a00000 | `/flash` |
| `config` | 0x7a80000 | 0x200000 | |
| `ubifs2` | 0x7c80000 | 0x5a00000 | `/flash2` |
| (unnamed) | 0xd680000 | 0x740000 | Not in the vendor's table |
| `reservearea` | 0xddc0000 | 0x240000 | Factory data, Wi-Fi calibration, the boot flag |

Verified: `jcow-owrt openwrt/en7528-sercomm-jcow414.dts:342-423`, the same map as `OW dts/en7528_jiofiber.dtsi`. It agrees with the stock kernel's own table (Claim: `LOG:199`, `:209-227`); `/flash` and `/flash2` as UBI volumes are from the same log (`LOG:307-350`).

Both banks share everything outside themselves. That is why I6 and J2 exist.

The flash uses EcoNet's bad-block tables (Verified: `jcow-owrt openwrt/en7528-sercomm-jcow414.dts:334-335`). A writer that does not follow them can lose its data or have the bootloader overwrite it (Claim: `WIKI bootloader`). So udeco writes flash only through the vendor kernel's own MTD driver and tools, never at offsets it computed.

### 3.2 The TRX header

| Offset | Size | Field |
|---|---|---|
| 0x00 | 4 | Magic `HDR2` (little-endian boards) |
| 0x04 | 4 | Header length, 0x100 |
| 0x08 | 4 | Length of header plus content |
| 0x0c | 4 | Checksum of the content |
| 0x10 | 32 | Version string |
| 0x30 | 32 | Customer version string |
| 0x50 | 4 | Kernel length |
| 0x54 | 4 | Rootfs length |
| 0x58 | 4 | Romfile length |
| 0x5c | 32 | Model string |
| 0x7c | 4 | Address the bootloader decompresses the kernel to |
| 0x80 | 128 | Zero |

| Point | Mark | Source |
|---|---|---|
| The field order and sizes above. | Verified | `OW image/tclinux-trx.sh:165-213`, and both images in `jcow-owrt openwrt/Build/` parsed for this design. |
| The checksum is CRC-32/JAMCRC (CRC-32 without the final inversion) over the bytes after the header, up to the header's length field. | Verified | `OW image/tclinux-trx.sh:152-154`. Recomputed over 0x100–0x400000 of both local images: it equals the header field. |
| The kernel is LZMA and is decompressed to 0x80002000 on this board. | Verified for OpenWrt's image; Claim for stock | `OW image/Makefile:28-42`, `OW image/en7528.mk:37`; `LOG:14`, `:29`. |
| In OpenWrt's image the length and checksum cover a 4 MiB kernel block only, and a UBI image follows it. | Verified | The local images: length 0x400000, rootfs length 0, `UBI#` at 0x400000. |
| In the vendor's image the content is the LZMA kernel followed by a raw squashfs, with both lengths in the header. The vendor kernel splits the bank into `kernel` and `rootfs` at those lengths and mounts the squashfs read-only. | Inferred | `LOG:209-227`, `:299`: the split is not on erase-block boundaries, so it comes from the header. No vendor image was parsed. |
| Whether the public `.img` is a bare TRX or wrapped, and what the 256-byte `.sig` signs. | Unknown | The vendor's web upgrade wants both files (Claim: `GP Firmwares/README.md`, `jcow-owrt README.md:37-43`). |
| Whether the bootloader checks the checksum at every boot. | Unknown | No source read says so. |
| The squashfs compressor and block size of the vendor rootfs. | Unknown | Read from its superblock in phase 0. The stock kernel reports squashfs 4.0 (Claim: `LOG:171`). |

### 3.3 Unpack and repack

The image is rebuilt from the vendor's own bytes. The kernel is not touched.

1. **Fetch and pin.** Download the vendor image named in `firmware/jio-jcow414/stock.lock` and check its SHA-256 (section 13). Refuse anything else.
2. **Split.** Check the header against 3.2 and recompute the checksum; stop if they disagree. Cut the kernel and the squashfs at the header's lengths. Record the kernel's SHA-256 in the lock: every udeco image must carry exactly those kernel bytes.
3. **Unpack without root.** List the squashfs and keep each file's owner, mode, time and device numbers in a table (a mksquashfs pseudo-file definition). Extract the file contents as an ordinary user. Device nodes and owners come back from the table at repack, so no step runs as root.
4. **Strip and overlay.** Apply `firmware/jio-jcow414/strip.txt` (the format of `firmware/deco-x20/strip.txt`) and `firmware/jio-jcow414/overlay/`. Init scripts are changed by checked substitutions that fail the build when the expected line is missing, as `tools/deco-fw/gen-rescue.sh` does. A dependency check fails a strip that leaves a binary without a library it needs.
5. **Repack.** mksquashfs with the stock superblock's compressor, block size and flags, all times set from `SOURCE_DATE_EPOCH`, a sorted file list, and a squashfs-tools version pinned in the build container.
6. **Header.** Write a new header: same magic, same kernel length and decompress address, the new rootfs length, the new checksum. Version and model strings stay the vendor's unless phase 0 shows the vendor kernel or bootloader does not read them.
7. **Verify.** Parse the result with an independent reader: header, checksum, kernel hash, squashfs superblock equal to stock's except for sizes, and a full unsquashfs. Two builds with the same inputs must be byte-identical.

### 3.4 Size

A bank is 40 MiB. The stock R2.52.1 image fills 38.3 MiB of it (Claim: `LOG:212-214`), so about 1.7 MiB is free before the strip. The agent adds about 4 MiB compressed (4.3 MB as gzip today). The build fails when the image is larger than the bank, less a margin for bad blocks. A write from the bootloader is linear and runs into the next partition when the image is too long (Claim: `OW image/Makefile:61-72`).

### 3.5 Strip list (first cut)

Candidates, from the processes the agent keeps down today (`internal/jiosys/jiosys.go:38-41`) and the public boot log:

- **Provider management:** the TR-069 clients (`dimclient`, `smartcableONTApp` and its launcher), `ras`, `ont_dc`, `ont_stb_bind`.
- **Extras:** `dms`, `captivePortald`, `nscand`, `mesh.svc` and `easyMeshd`, `lighttpd` and the vendor web UI.
- **Access:** `telnetd` (I5).
- **Kept:** the kernel modules, `svchost` and its libraries, `cfg.svc`, the PON and voice processes, `dnsmasq`, iptables, `rtdot1xd`, the vendor's flash and boot-flag tools.

Two things can make the strip smaller than it looks. Removing a file frees nothing if another kept binary needs it. And part of the vendor userspace may not be in the squashfs at all: the agent finds tools under `/pfrm2.0` and `/userfs` (`cmd/udeco-ap/system.go:29-31`), and the owner's hook is at `/flash2/pfrm2.0/etc/customInit`. Which of those trees are in the image and which are on the shared `/flash2` is a phase 0 question, and it decides how much of the vendor userspace the image can pin at all.

## 4. Banks and safe boot

### 4.1 The boot flag

| Point | Mark | Source |
|---|---|---|
| One byte selects the bank: `reservearea` + 0x200000, flash offset 0x0DFC0000. ASCII `0` boots `tclinux`, `1` boots `tclinux_slave`. | Verified in source; not on a unit | `OW base-files/sbin/en75_chboot:167-175`, `OWC`. A second source reads the bootloader the same way and adds that 0x00 also selects `tclinux` (Claim: `PR24577`). Stock reads one byte at that offset (Claim: `LOG:581-583`) and the bootloader prints the flag (Claim: `LOG:28`). |
| Stock has a tool for it: `sys bootflag read` and `sys bootflag swap`. | Claim | `OWC`, `jcow-owrt README.md:115-119`. |
| Which bank stock runs from differs between units. | Claim | `OWC`. So the vendor's own upgrade writes the idle bank and swaps (Inferred). |
| OpenWrt writes the flag by erasing its whole 128 KiB block and writing it back. | Verified | `OW base-files/sbin/en75_chboot:17-22`. What else that block holds is unknown. |
| What the bootloader does with any other value, such as the 0xFF an interrupted write leaves. | Unknown | |
| The bootloader may read the kernel length, and the decompress address, from bank A's header while booting bank B. | Claim, generic to this bootloader family | `WIKI bootloader`, `OW image/tclinux-trx.sh:6-13`, `:206-208`. Not confirmed for this unit's build. The public stock log shows different kernel lengths in the two banks (Claim: `LOG:212`, `:217`). |
| OpenWrt must live in bank A. | Verified for OpenWrt | `OWC`. It does not follow for a vendor-kernel image: the vendor kernel maps `kernel`/`rootfs` and `kernel_slave`/`rootfs_slave` (Claim: `LOG:209-227`), so such an image should boot from either bank, as stock does (Inferred). |

### 4.2 What happens when a bank fails

| Failure | What is known |
|---|---|
| The bank fails its checksum. | One README says the bootloader then boots the other bank (Claim: `jcow-owrt README.md:142`). No other source says so: the bootloader page and the disassembly note in `PR24577` describe the flag and no fallback. **Treated as absent.** |
| The kernel starts but cannot mount the rootfs. | Nothing documented. A panic and a reboot into the same bank is the likely result (Inferred). |
| The image boots and its userspace is broken. | No boot counter and no fallback in any source read. The unit stays in that bank. |
| The kernel hangs. | The stock kernel loads a hardware watchdog (Claim: `LOG:169`, `:953`). Who feeds it, and whether it fires on a userspace hang, is unknown. |
| Recovery with tools. | Serial console at 115200 8N1; the bootloader can load an image to RAM over XMODEM, and on this board over TFTP, write flash and set the flag (Claim: `OWC`, `WIKI bootloader`). The bootloader asks for a login. `OWC` publishes one for the build it tested; another report could not get past the prompt on a newer unit (Claim: `ZKE uart/findings.md`). Not assured on any given unit, and not written here. |

So the bootloader gives no way back that this design can rely on. The way back is built into the image and the install procedure.

### 4.3 Rules

1. **Stock stays** in the bank it is in. The udeco image goes into the other one (J1).
2. **Same vendor release in both banks.** The udeco image is built from the release that sits in the stock bank, so both banks hold the same kernel bytes, kernel length and decompress address. That removes the kernel-length question whichever bank is which.
3. **Nothing is flipped before it is read back.** The installer reads the written bank back and compares its SHA-256 with the image before it touches the flag.
4. **Flag back first** (J6). The first thing a trial boot does, before any vendor service starts, is set the flag back to the stock bank. Any hang, crash or power cut from then on ends in stock at the next boot.
5. **Commit on health.** The flag is set to the udeco bank again only after the health check of 4.4. Until then the image is a guest.
6. **One writer.** The flag is written only with the vendor's `sys bootflag`, from the vendor kernel, and read back each time (J2).
7. **No reboot loops.** A committed image never reboots or rolls back because the WAN is down. A provider outage is not a broken image.

Rule 4 covers every failure after userspace starts. It does not cover an image whose kernel cannot mount its rootfs: that needs the serial console. Rules 2 and 3, the unchanged kernel and the checks of 3.3 are what keep that case from happening. It is the main residual risk (section 15).

### 4.4 Trial and commit

1. The installer (section 10) writes the image to the idle bank, reads it back, writes `fw-trial` with the version and state `installed`, swaps the flag, confirms it, and reboots.
2. **First boot.** The boot guard sees `installed`: it sets the state to `trial`, swaps the flag back to stock, confirms it, and lets the boot continue.
3. **Health.** All of these within the window (10 min; 20 min in gateway mode, for a slow PPPoE):
   - the LAN bridge is up with its ports and an IPv4 address;
   - the agent's heartbeat is fresh, and the rescue SSH can be opened;
   - adopted units: a reply under the device key (as on the Deco, `internal/fwupdate/ab.go`);
   - gateway mode: the PON link is in operation, the WAN has an address and a default route, and its next hop answers.
4. **Commit.** The boot guard swaps the flag to the udeco bank, confirms it, and sets the state to `committed`.
5. **No commit.** At the end of the window the boot guard records `failed` with the reason and reboots. The flag already points at stock. The version is never tried again without a new install.
6. **A boot of the image in state `trial`** means the flag did not stay at stock: it is treated as `failed` at once, the flag is set to stock and the unit reboots.
7. **If a flag swap cannot be confirmed** in step 2, the trial ends as `failed` without a reboot: the boot continues so that the LAN and the rescue SSH come up, nothing is committed, and the event says the flag still names this bank.

A trial costs three flag writes, and an update from a running image one more (section 10). Each is a block erase, so a power cut inside one leaves the byte erased; what the bootloader then does is the unknown of 4.1. If the bench shows that an erased flag boots bank A, stock belongs in bank A.

### 4.5 The way back, in order

1. Automatic: no commit, so the next boot is stock (4.4).
2. From the rescue SSH: `sys bootflag swap`, reboot.
3. Reset button held for 30 s: set the flag to stock and reboot, with no network at all (section 11; depends on owning the button handler).
4. Serial console: set the flag from the bootloader, or boot from RAM.

In gateway mode the stock bank must come back as a working gateway. The stock deployment's hook therefore reads the same mode setting and, in gateway mode, leaves the vendor's fibre and WAN services alone. Stock then behaves as the provider's router does.

## 5. The GPON layer

### 5.1 Layers

The vendor column is from one public stock boot log (Claim: `LOG:603-659`, `:2312`). `(P)` and `(O)` are the kernel's taint letters for that module in the log: `P` is a module that declares no GPL-compatible licence, `O` is one built outside the kernel tree. The open column is `PR24577`, which is not merged.

| Layer | Vendor firmware (kernel 3.18.21) | Open work (kernel 6.18) |
|---|---|---|
| Optics: the laser driver and receiver (EN7571) on I2C, with per-unit calibration from flash | `sif` (P), `phy` (O). The log shows the chip found and a calibration table read from flash. | The PHY part of `econet-xpon` |
| GPON MAC: ranging, activation, PLOAM, GEM ports, T-CONTs | `xpon` (O) | `econet-xpon` (`ponwan0`) |
| Mapping GEM ports to flows; VLAN operations; IGMP; MAC filter | `xponmap`, `gpon_flow`, `ponvlan`, `xpon_igmp`, `ponmacfilter` (O) | Inside `econet-xpon`, set through `/proc` |
| Frame engine, queues, switch | `fe_core`, `qdma_wan`, `qdma_lan`, `eth`, `eth_ephy`, `ifc` (P) | `kmod-econet-eth` with a PON patch |
| Acceleration and QoS | `hw_nat`, `swqos` (P) | None in the tree |
| WAN netdevs on the PON side | `multiwan`, `vlantag_ct`, `tcportbind` (O). The WAN appears as `nas0_0` (Claim: `LOG:835`). | `ponwan0` and ordinary VLAN devices |
| OMCI: the provider's management channel | A closed userspace program, `omci`, with `ponmgr` and the `pon.svc` service host (Unit: process names in `internal/jiosys/jiosys.go:38-41`; Claim: `LOG:356`, `:544-566`) | `econet-omcid` in userspace, or an in-kernel OMCI in a second tree |
| Configuration | `cfg.svc` and `tcapi` over the romfile (Claim: `LOG:384-388`), and the vendor's own layer above it | A UCI file |
| Router | `wan.svc`, `wan_related.svc`, `central_ctrl.svc`, `other.svc`, iptables, dnsmasq, pppd | netifd, firewall4, dnsmasq, odhcp6c |

Everything in the vendor column is a binary built for kernel 3.18.21 and this unit's `sk_buff` layout (Unit: `deploy/jio-ap.sh:142`, `tools/econet-kernel/econet_skb.py`). None of it loads on another kernel, and none of it has public source for this build. In an older public copy of the chip vendor's SDK, the scripts create PON WAN devices with a `smuxctl` tool on a base device named `pon` (Claim: `SDK apps/private/etc_script/wan_start.sh`). Whether this firmware has the same tool is a phase 0 question.

### 5.2 What the fibre needs

| Group | Processes | AP-only | Gateway |
|---|---|---|---|
| Config service | `svchost` with `cfg.svc` | Up | Up |
| PON link | The module chain of 5.1, `pon.svc`, `omci`, `ponmgr` | Not started | Up |
| Vendor WAN and router | `wan.svc`, `wan_related.svc`, `central_ctrl.svc`, `other.svc`, `qosMain`, `igmptable_sig` | Not started | Only what section 6.2 ends up needing |
| Voice | `voip.svc`, the voice modules and daemon | Only with the phone on | Only with the phone on |
| Provider management | `dimclient`, `smartcableONTApp`, `ras`, `ont_dc`, `ont_stb_bind` | Never | Never |
| Extras | `dms`, `captivePortald`, `nscand`, `mesh.svc`, `easyMeshd`, `lighttpd` | Never | Never |

The AP-only column is what runs today: with every process of the keep-down list stopped, the bridge, the address, Wi-Fi, dnsmasq and `tcapi` keep working (Unit: `internal/jiosys/jiosys.go:33-37`). The gateway column is inferred from names and from the boot log. It has not been tested, and no source read documents what `central_ctrl.svc`, `other.svc`, `ras`, `ont_dc` or `ont_stb_bind` do. A public guide says that turning TR-069 off stops the provider's landline, set-top box and app features (Claim: `GP Instructions/Disable-TR-069-JioFiber-ONT-Home-Gateway.md`); those are provider services, outside a generic router.

In AP-only mode the unit must stay dark on the fibre (J4). Whether the laser is off when the PON modules are loaded and their services are not started, or only when the modules are not loaded, is a bench question.

### 5.3 The open track

- `PR24577` (opened 2026-08-05, open) ports the vendor's PON driver to 6.18 and adds a userspace OMCI daemon. Its author reports a working line on a DASAN H660GM-A and a Nokia unit, with a JioFiber JCOW407 board file and no JCOW414 test (Claim).
- The code derives from a vendor SDK release, and its OMCI daemon models one OLT's baseline. A reviewer wrote that it cannot be merged for licensing reasons; another contributor posted a new PON subsystem for the upstream kernel and asked for the work to pause (Claim: `PR24577` comments of 2026-09-04 and 2026-10-08).
- Its config file has fields for the PON identity (Verified: the PR's `etc/config/econet-xpon`). Its init script loads the driver only when they are set, and says that a bare load presents a chip default which the OLT drops (Claim: the PR's init script). That meets J3 only if the values are the unit's own, read on the unit; how they get there is an owner decision, and nothing in this design does it.
- The optical calibration is per unit and stored raw in flash. A tester who wiped it reported no optical power afterwards (Claim: `PR24577` comments). That is the case J2 exists for.
- The public wiki of the EcoNet port lists xPON as not supported and VoIP as out of scope (Claim: `WIKI home`, `WIKI plan`).

## 6. Modes

The mode is one local setting, `mode`: `ap` or `gateway`. It is read at boot. Changing it is a reboot.

### 6.1 AP-only

Today's behaviour (README, "Second platform"): the LAN bridge with all four ports, an address from the LAN's DHCP server, the uplink on port 4 (`internal/jioports/layout.go:32-36`), Wi-Fi from the controller. The fibre services are not started. The phone can still be on (section 7).

### 6.2 Gateway

A generic router. All values below are entered by the owner (J5).

| Setting | Values |
|---|---|
| WAN source | `pon` (the fibre) or `eth` (LAN port 4 becomes the WAN port) |
| WAN services | A list. Each has a VLAN ID or untagged, a priority, and a role: `internet`, `voice`, or `bridge` (carried untouched to chosen LAN ports, for an IPTV box or a provider phone adapter) |
| IPv4 on a routed service | DHCP, static, or PPPoE (user name, password, MTU) |
| IPv6 | Off, DHCPv6 with prefix delegation, SLAAC, or static |
| LAN | Address and prefix, DHCP range and leases, DNS forwarders, the delegated IPv6 prefix |
| Firewall | Default: nothing inbound from the WAN but replies; forwarding LAN to WAN; NAT on IPv4. Port forwards as a list. |

**How the WAN attaches** is the open design point. There are two ways, and the bench decides.

- **G1: the vendor's WAN service does it.** udeco writes the owner's settings into the vendor's config service in RAM and lets `wan.svc` create the WAN devices, run DHCP or PPPoE and program NAT. This is the path the vendor's acceleration and VLAN handling were built for. It depends on config nodes that no source read documents, and on a vendor layer that may assume the provider's own setup.
- **G2: udeco does it** (the target, (c1) of section 1). Only the PON link is the vendor's. udeco creates the WAN device for each service, runs the DHCP, PPPoE and DHCPv6 clients, and writes the iptables rules, dnsmasq config and routes. It depends on being able to create a PON-side netdev without `wan.svc`, and on the fast path still working with rules the vendor did not write.

Either way:

- **The WAN on Ethernet** is `eth0.4` taken out of the LAN bridge, with a VLAN device per service (`internal/jioports/layout.go:9-16`).
- **A bridged service** joins its WAN device and the chosen LAN ports in a bridge of its own (`internal/unit` `VLANBridgePrefix`), with no address on the unit.
- **Routing never depends on the agent.** The agent writes config and asks the boot guard to restart a daemon. Kernel state and the daemons stay up when the agent is down (I3).
- **Vendor config is changed in RAM only** and re-applied at each boot, as the Deco image does with its UCI defaults. The agent never asks the config service to save (I6). The vendor's own processes do save at times (Claim: `LOG:842`), so the boot guard records a hash of the stored config and logs an event when it changes.
- **The uplink-loss hold is off.** In AP-only mode the SSIDs go down when the uplink is lost (`docs/deco/features/uplink-loss.md`). A gateway keeps its Wi-Fi and LAN up without a WAN, so the owner can still reach it.
- **The agent's guard changes.** The stock deployment's guard pings a fixed gateway and rolls back or reboots when it is silent (`deploy/jio-start.sh:79-194`). A gateway has no gateway to ping on the LAN; its health is section 4.4's, and WAN loss alone never reboots it (4.3, rule 7).

## 7. Telephone port (FXS)

### 7.1 Hardware and driver

| Point | Mark | Source |
|---|---|---|
| One FXS jack. | Claim | `OWC` |
| The SLIC is a Microsemi (Zarlink) Le9641, one line, on the ZSI bus. | Claim | The stock log: `LOG:2933-2958` ("MTK DSP support", a ZSI probe, "le9641", "slic num:1"). The same strings are in a public copy of the SDK's loader (`SDK apps/private/voip/eva/loader/loader.c`). |
| The voice path is the SoC's PCM engine, a software DSP in kernel modules, and a userspace voice daemon started after `voip_loader`. | Claim | `LOG:2933-2958`. Module names from the same SDK family: `pcm1`, `spi`, `slic3`, `fxs3`, `sys_mod`, built for 3.18.21 on EN7528 (`VOIP docs/10`), and `DSPCore`, `ovdsp`, `lec`, `acodec_x`, `foip`, `ortp`, `ksocket` on a related chip (`AW docs/VOICE.md`). Which of them this image has is a phase 0 question. |
| It is configured through the vendor's config service (`voip.svc`, `VoIPBasic_*` nodes). | Claim | `LOG:544-566`, `:2532` |
| The vendor's PCM module exports a GPON-link-status function and a free-run switch. | Claim | `VOIP docs/10`. So the voice clock may follow the fibre (Inferred). |

All of it is vendor binaries tied to 3.18.21.

### 7.2 Vendor stack or open stack

| Option | What it is | Realistic? |
|---|---|---|
| V1 | The vendor's whole voice stack, with udeco writing generic SIP settings into its config nodes. | Yes, on the recommended base. It is the stack that makes this jack work on stock. Its limits are unknown until tried: which settings exist, and whether its SIP client registers to an ordinary server. |
| V2 | An open SIP client (baresip, Asterisk) on top of the vendor's DSP and SLIC drivers. | No. The interface between those drivers and the vendor's daemon is private and undocumented. The only description is SDK source in public repositories that carry no licence, which a public GPL project cannot build on. |
| V3 | An open stack end to end: `VOIP` (`en75xx-pcm`, `en75xx-zsi`, `en75xx-slic-le9642`, a character device per line, an Asterisk channel driver, or baresip). | Not now. It targets current kernels, so it belongs to the OpenWrt track. Its README calls it a reverse-engineered prototype; the Le9641/Le9642 path and the Asterisk driver are both marked as needing bench validation, and the one validated EN7528 board uses a different SLIC. It detects DTMF in software. A tester reported destroying a board's 12 V rail while working on FXS (Claim: `PR24577` comment of 2026-08-28). GitHub shows no licence for the repository. |

**Decision: V1, off by default, in phase 3.**

### 7.3 Settings

All entered by the owner (J5). The account's password is stored in `/flash2/udeco` with owner-only permissions and appears in no log, bundle or inform.

| Group | Settings |
|---|---|
| Account | Registrar and port, outbound proxy, domain, user, authentication user, password, registration interval |
| Transport | UDP, TCP or TLS; local SIP port; RTP port range |
| Media | Codec order, DTMF mode (RFC 4733, SIP INFO, in-band), T.38 on or off |
| Network | Which WAN service carries it (gateway mode), DSCP for SIP and for RTP |
| Line | Country (tones, ring cadence, impedance), caller ID standard, digit map, hook-flash behaviour |

Which of these the vendor stack can express is a bench question. A provider's own landline service is a different matter: it is provisioned by the provider's management system and its credentials are not shown to the subscriber. This design neither extracts nor reproduces them. The jack works with any SIP account the owner holds.

### 7.4 Integration

- **Gateway mode.** SIP and RTP leave by the WAN service chosen for voice: the internet service, or a `voice` service on its own VLAN with its own address and a source-based route. Packets are marked and take the upstream priority queue. The firewall opens no SIP port from the WAN; replies and registered flows only.
- **AP-only mode.** The SIP client binds to the LAN address and reaches any provider or PBX through the LAN's router. NAT traversal is the client's (keep-alives, `rport`).
- **Reporting.** A UniFi AP has no phone, so nothing about the phone goes into an inform. The agent reports locally:
  - line and registration state (`registered`, `failed` with the SIP status, `off-hook`, `ringing`, `in call`) in the status it prints on the rescue SSH;
  - changes as events in `events.log` and in syslog, which already reaches the site's syslog server when the controller sets one.

## 8. UniFi mapping

- **Identity.** The unit stays the model it is adopted as today, U7LT or UHDIW (`cmd/udeco-ap/config.go:111-124`). Discovery, adoption, provisioning and the managed features are the agent's, unchanged. The firmware changes are the Deco's: no observe mode, no hand-back, sshd on 22, a real factory default (`docs/deco/firmware-design.md`, section 5).
- **What the controller manages.** Wi-Fi, and as UHDIW the LAN ports' VLANs. Nothing else.
- **What stays local** (J7). Mode, WAN, LAN addressing, DHCP and DNS, firewall, phone. No `system_cfg` key, command or upgrade changes them. A controller `setdefault` (Forget) resets the UniFi side only: session, Wi-Fi, controller pin. A full reset is the button (section 11).
- **Inform fields in gateway mode.** The agent sets `uplink`, `gateway_ip`, `gateway_mac`, `if_table` and `port_table` today (`cmd/udeco-ap/topology.go:470-493`, `internal/apstate/unifi.go:84-111`). In gateway mode the unit is its own gateway, and what the Network app does with that is unknown. **Hypothesis:** keep the wired-uplink shape the controller already accepts, report the unit's LAN address as the gateway, and add the WAN device as one more `if_table` row. To be checked against the Network app before it is built.
- **WAN health.** Four ways, none of which needs the controller to know about a gateway:
  - **Path monitoring.** The agent already probes the gateway and reports the inform's `pathmon` object when the controller turns it on (`cmd/udeco-ap/pathmon.go:5-10`). In gateway mode the probed gateway is the WAN's next hop, so the controller's loss and latency figures become the WAN's.
  - **Counters.** The WAN device's bytes, packets and errors as an `if_table` row and in SNMP.
  - **Events.** WAN up and down, the PON link state, PPPoE failures with their reason, in `events.log` and syslog.
  - **LED.** Red fast blink for a lost WAN (section 12).
- **Controller trust** (I4). The inform client, discovery and the adopt SSH bind to the LAN bridge only. The WAN firewall drops everything addressed to the unit except replies.
- **Controller loss** (I3). The unit keeps serving Wi-Fi and keeps routing, indefinitely. The stock deployment's refusal of the `controller_loss` keys on this platform stays (`cmd/udeco-ap/config.go:414-415`).

## 9. Boot order and supervision

Steps 3 to 6 are the vendor's own sequence as the public log shows it (Claim: `LOG`). The exact hook points are a phase 0 result.

1. The bootloader reads the flag, decompresses the bank's kernel and starts it.
2. The kernel mounts the bank's squashfs read-only.
3. The vendor's init mounts `/flash` and `/flash2`.
4. **Boot guard** (new), in the background: the trial step of 4.4, then the mode. It never blocks init (I1).
5. Vendor modules for the switch, Ethernet and Wi-Fi; `cfg.svc` loads the stored configuration into RAM.
6. By mode (5.2): in gateway mode the PON chain and services, then the WAN; with the phone on, the voice loader and daemon.
7. The image's own settings are applied to the RAM config. Nothing from `/flash2` is executed: the `customInit` call is not in the image.
8. The boot guard starts the router daemons from the last written config, then the agent, and respawns each. The agent waits for the vendor's services marker as it does today (`cmd/udeco-ap/boot.go:220-229`).
9. Health and commit (4.4).

Supervision:

- **Agent.** Respawned by the boot guard with the Deco's back-off (1, 2, 4 … 60 min), the last-good Wi-Fi left running, never an observe marker.
- **Router daemons.** Respawned on exit. A daemon that fails five times in ten minutes is an event and a red LED, not a reboot.
- **PON services.** If `omci` or `ponmgr` exits, the boot guard restarts the vendor's PON start step once. A second failure is an event; the unit stays up for the LAN.
- **Stalled boot.** If the vendor's services marker is missing after 600 s (`cmd/udeco-ap/boot.go:229`), the boot guard makes sure the LAN bridge has an address and opens the rescue SSH.
- **Kernel hang.** Left to the vendor's hardware watchdog, as today (`deploy/jio-start.sh:34`). Whether it covers a userspace hang is a bench question.

## 10. Firmware update

The UniFi `upgrade` command is handled as on the Deco (`docs/deco/firmware-design.md`, section 8): only a URL that names this device's udeco bundle is fetched, its manifest and ed25519 signature are verified against the embedded release key before the image is fetched, and Ubiquiti's image is never fetched at all. Today this platform has no updater (`cmd/udeco-ap/update.go:42`, `:167`).

The difference from the Deco is where the write happens. The running image's idle bank is the stock bank, which udeco never writes (J1). So an update goes through stock:

1. **Stage.** The running image verifies the bundle and stores it on `/flash2/udeco` with an `install-pending` record. The gate is the Deco's: adopted, a recent authenticated reply, no rescue session, enough space, the clock set. In gateway mode it also wants an idle hour the owner chose.
2. **Go to stock.** It sets the flag to the stock bank and reboots.
3. **Install.** On stock, the stock deployment's launcher finds `install-pending` and runs the agent's installer: it verifies the signature and hash again, checks the header and the kernel hash (3.3), writes the udeco bank with the vendor's own flash tool, reads it back, and starts the trial of 4.4. While it works, stock serves the network in the role the mode setting names.
4. **Trial and commit** as in 4.4. A failed trial ends in stock, with the old udeco image gone. The stock deployment then serves as it does today, and the owner installs a good image from there.

Phases, as on the Deco:

- **Phase A, until the bench has proved section 4.** No on-unit write by any udeco code. An install is done by hand from the stock bank's shell or from the serial console. The agent verifies bundles and reports `update <version> available`.
- **Phase B.** The sequence above, behind a constant like the Deco's `abSlotSwitchVerified` (`internal/fwupdate/ab.go:21-29`) and a `Slots` implementation for this flag (`internal/fwupdate/ab.go:58-75`).

Never: a write to the stock bank; a write to the running bank; a raw write to `reservearea`; the vendor's web upgrade with anything but the vendor's own signed files.

**A newer vendor release** as the base is a separate, manual step: stock is upgraded first by the vendor's own means, which overwrites the udeco bank, and a udeco image built from that release is installed afterwards.

## 11. Break-glass access (I5)

The Deco's rescue SSH carries over: key-only, the Go server, port 2022, IPv4 and IPv6 link-local, open only on its conditions (`docs/deco/firmware-design.md`, section 9).

Differences:

- **LAN only.** It listens on the LAN bridge. In gateway mode the WAN firewall never admits it.
- **Ways in.** The unit's LAN address (in gateway mode the unit is the DHCP server, so this needs nothing else), IPv6 link-local, its Wi-Fi.
- **Button** (GPIO 0; `jcow-owrt openwrt/en7528-sercomm-jcow414.dts:73`). Under 5 s: open the rescue for 30 min. 5 s or more: factory default of the UniFi side and the local settings. 30 s or more: set the flag to stock and reboot. Which vendor process reads the button today is a phase 0 question; I2 depends on the image owning it.
- **No telnet and no password.** The image has no `telnetd`. It does not change the vendor's password file and adds no account.
- **Serial console.** The bootloader's, as in 4.2. The image adds nothing to it.

## 12. LEDs

One RGB LED, set through the vendor's LED table (`internal/mtkwifi/led.go:14-40`).

| State | LED | Status |
|---|---|---|
| Booting | The vendor's own pattern | As stock |
| Trial boot, not yet committed | Green, fast blink | Proposed |
| Factory default, pending adoption | Blue, slow blink | Proposed |
| Adopted, connected | Green, steady | Unit (`led.go`) |
| Controller lost, serving last-good | Green, slow blink | Proposed |
| Locate | Blue, fast blink | Unit (`led.go`) |
| Uplink lost (AP-only) or WAN lost (gateway) | Red, fast blink: the vendor's own "no WAN" pattern | Unit for AP-only (`led.go`) |
| Rescue open | Red, slow blink | Proposed |

The controller's LED-off setting wins over all but locate, as today.

## 13. Build, release and licensing

**Inputs.** The repository is public and holds no vendor binary.

- `firmware/jio-jcow414/stock.lock`, in the format of `firmware/deco-x20/stock.lock`: `url`, `img_sha256`, `img_size`, `release`, plus `kernel_sha256`. Read as data, never sourced.
- The image is fetched at build time and checked against the pin. Vendor releases are served from the provider's own update host under a known URL pattern, and community mirrors exist (Claim: `GP Firmwares/README.md`). A `STOCK_FW_FILE` override takes a local file instead; the pin still holds.
- If the release in the owner's stock bank is not one that can be downloaded, the build input is a read-out of that bank from the owner's own unit. A bank holds the vendor image and no unit data, so its hash can be pinned; the file itself is never committed or uploaded.
- `firmware/jio-jcow414/strip.txt`, `overlay/`, `release-signing.pub`, `rescue_authorized_keys.pub`, as for the Deco.
- The builder is a new `jio-fw` directory beside `tools/deco-fw/` and after its pattern: a TRX and squashfs tool with tests against a synthetic image, a `build.sh` and a `ci-build.sh`.

**CI** (`.github/workflows/build.yml`). The `jio-jcow414` agent and kernel-module builds exist. A `firmware (jio-jcow414)` job is added beside the Deco's: fetch by the lock, build the agent with the `udecofw` tag, build the image twice and compare, run `udeco-fwsign manifest`, sign on a tag only. `internal/fwbundle` gets a device id and regions for this unit (`internal/fwbundle/fwbundle.go:56-62`, `:140`).

**What is published.**

- **Always:** the agent bundle for stock deployments, which holds no vendor code, and the image's manifest with its signature. The build is reproducible, so anyone with the pinned vendor image can rebuild the same bytes and check them against the signed manifest.
- **Never in this repository's releases:** the image. It is almost entirely the vendor's binaries: a kernel whose source for this build is not public, modules that declare no GPL-compatible licence, closed userspace, Wi-Fi and voice firmware.
- **By the owner's choice:** the image goes to the repository named by `FIRMWARE_RELEASE_REPO`, as the Deco pipeline allows, if that repository is private. A unit cannot poll a private repository, so those images are installed by hand.

**Licences.** udeco is GPL-2.0-or-later. The overlay and tools are udeco's. The optional rebuilt 2.4 GHz module keeps its own terms (`tools/mt7603/README.md`, "Licence"); whether an image bakes it in is the owner's choice at build time. Nothing from an SDK copy without a licence, and nothing from the PON or voice ports, is in the tree or the image. Asking the vendor for the source of the GPL parts of this firmware, the kernel first, is open to the owner and would settle several questions in section 15.

## 14. Acceptance tests (bench unit first)

None has been run. There is no bench unit yet. The gateway tests need a line the provider has enabled for the unit under test, and J3 rules out giving a bench unit the identity of the unit in service; so they run on the unit in service, in a chosen window, with stock in the other bank.

| Test | Pass when |
|---|---|
| Desk: build twice from the pinned image | Byte-identical. The independent reader accepts it; the kernel hash equals stock's. |
| Desk: a corrupted header, checksum or kernel | The installer refuses each. |
| Read the flag on stock, swap it, read it, swap it back | The values are those of 4.1, and stock boots from the bank the flag names. |
| Install by hand, first boot | The flag points at stock before any vendor service starts. Commit follows the health check. |
| Trial: agent replaced by `exit 1`; init script that sleeps 30 min; power pulled at ten random points | Every case ends in stock at the next boot, with no tools (J6). |
| Power pulled during a flag write, 20 times | The unit boots a bank every time. Record which. |
| Pull power 20× at random points on a committed image | It comes back each time with LAN, an address and an inform within 5 min (I1). |
| Flag back to stock after a week on the image | Stock runs as before; its stored configuration is unchanged byte for byte, or every change is the vendor's own (I6). |
| AP-only parity | Every feature the stock deployment has passes its existing check. |
| AP-only with the fibre plugged in | No light from the unit: the provider's side sees no ONU, or an optical meter reads none (J4). |
| Controller off for 24 h | Wi-Fi served throughout; in gateway mode routing too (I3). |
| Agent killed in gateway mode | No packet loss on a running transfer (I3). |
| Button: 1 s, 5 s, 30 s, mid-boot and running | Rescue only; factory default; stock at next boot (I2). |
| `netstat` on the LAN and a port scan from the WAN | LAN: udeco's sockets, DHCP, DNS. WAN: nothing (I4, I5). |
| UI upgrade to the Ubiquiti image; a bundle with a bad signature | Both refused, nothing fetched past the manifest (I7). |
| Gateway: fibre in, each protocol the owner's line uses | The link comes up, the WAN gets its address, IPv4 and IPv6 clients reach the internet. |
| Gateway: with the vendor WAN service down (G2) | The same. Throughput with and without the vendor's acceleration is recorded. |
| Gateway: fibre pulled for 1 h, then back | No reboot. LED red, events logged, service returns by itself (4.3, rule 7). |
| Gateway: a bridged service to a LAN port | The device on that port gets its service; nothing leaks into the LAN. |
| Phone: lift the handset | Dial tone within 1 s, with the country's tone. |
| Phone: outgoing call, each DTMF mode | Two-way audio, no echo; an IVR on the far side reads every digit. |
| Phone: incoming call | Rings with the right cadence with one and with three phones attached; caller ID shows on a display phone. |
| Phone: hang-up from each side, hook flash | The far side's hang-up is signalled; flash does what the setting says. |
| Phone: fax, G.711 and T.38 | A ten-page fax passes each way. |
| Phone: WAN reconnect, reboot | Registration returns without action; the phone does not ring at boot. |
| Phone in AP-only mode, no fibre | All of the above; audio is clean with no PON clock (7.1). |

## 15. Open questions and risks

Top risks first.

1. **An image that cannot mount its rootfs needs the serial console**, and the bootloader's login is not assured on a given unit (4.2, 4.3). Before any unit in service is flashed: prove console access and a RAM boot on the bench unit.
2. **No bootloader fallback is documented.** The one statement that there is one (4.2) is unchecked. The design assumes none.
3. **The flag's behaviour on this bootloader is read from source, not seen**: both values, an erased byte, the kernel-length claim (4.1).
4. **The fibre path is closed code on a 2015 kernel**, facing the internet in gateway mode. It cannot be patched. The image reduces what listens; it cannot fix the kernel.
5. **G2 may not be possible.** If a WAN device cannot be created without the vendor's WAN service, gateway mode is G1, with its undocumented config nodes.
6. **Shared configuration.** The image and stock use the same stored vendor config. The vendor's own processes save it (6.2). A change that leaks into it changes stock.
7. **Gateway mode can only be tested on the unit in service** (section 14).
8. **The image cannot be published** (section 13).

Desk questions (phase 0, a vendor image, no unit):

9. Is the public `.img` a bare TRX? What does `.sig` sign? Squashfs compressor, block size, and whether stock squashfs-tools reads and writes it.
10. Which of `/pfrm2.0` and `/userfs` are in the squashfs and which are on `/flash2` (3.5).
11. The vendor's init order, where `customInit` is called, and where each service of 5.2 is started.
12. Is there a `smuxctl`, a DHCPv6-PD client, a `pppd`? Which voice modules and which SIP client?
13. Which process reads the reset button, and can the image replace it?
14. Which vendor release is in the owner's stock bank, and can it be downloaded?

Bench questions (a second unit, no fibre):

15. Everything in 4.1 marked Claim or Unknown, and whether stock ever writes the idle bank by itself.
16. Does a vendor-kernel image boot from either bank?
17. What feeds the hardware watchdog?
18. Does the vendor's flash tool write and read back a whole bank correctly from a running system?
19. Is the laser off in AP-only mode (5.2)?
20. Which LED patterns are available besides the three seen (section 12).

Line questions (the unit in service):

21. The smallest set of vendor processes with which the link reaches operation and passes traffic (5.2).
22. G1 or G2 (6.2), and what happens to the vendor's acceleration under G2.
23. Does the vendor voice stack register to an ordinary SIP server, and which settings of 7.3 does it have?
24. Does the phone work without the fibre (7.1)?

Controller questions:

25. What the Network app shows for an AP that is its own gateway, and for an extra `if_table` row (section 8).
26. The upgrade prompt for a model that never takes Ubiquiti's image: the Deco's open question 3, unchanged.

Owner decisions:

27. Keep stock in the other bank for good (this design), or later allow two udeco images and give up the stock bank?
28. A local settings page on the LAN, or the config file and the rescue SSH only? This design assumes the file.
29. On the OpenWrt track, how the unit's own PON identity reaches the open driver (5.3).
30. Whether to ask the vendor for the GPL source (section 13).

## 16. Build status

Nothing in this document is built.

Exists today and is reused: the `jio-mtk` agent and its deployment on stock (`internal/jiosys`, `internal/mtkwifi`, `internal/jioports`, `deploy/jio-ap.sh`, `deploy/jio-start.sh`), the reproducible kernel-module build (`tools/econet-kernel/`), the signed bundle format, the updater's gate and trial logic, and the release pipeline (`internal/fwbundle`, `internal/fwupdate`, `cmd/udeco-fwsign`, `.github/workflows/build.yml`).

Not built: the image builder (`jio-fw`, section 13), the lock, strip list and overlay (`firmware/jio-jcow414/`), the boot guard, the firmware-mode agent for this platform, the installer and the `Slots` implementation, the router, the phone settings, the CI job.

## 17. Sources

Local:

- **This repository.** Paths as given, with line numbers at the working tree of 2026-11-30.
- **`jcow-owrt`.** The local OpenWrt port of this unit. Its README holds credentials; none is repeated here.

Public, read for this design in November 2026:

| Name | What | Where |
|---|---|---|
| `OW` | OpenWrt main, `target/linux/econet/`, at commit `c59fd6191a3edc6a79643bf8e18cc25370f41d4c` | https://github.com/openwrt/openwrt/tree/c59fd6191a3edc6a79643bf8e18cc25370f41d4c/target/linux/econet |
| `OWC` | The OpenWrt commit that added the JCOW414, and its message | https://github.com/openwrt/openwrt/commit/f9002452a65f39d16abb3fae9d9419b7a013e9b5 |
| `PR24577` | OpenWrt pull request "econet: add EN7528 GPON (xPON) ONT support", open, with its discussion | https://github.com/openwrt/openwrt/pull/24577 |
| `WIKI` | The EcoNet Linux wiki: `bootloader`, `home`, `plan` | https://econet-linux.pkt.wiki/en/bootloader , https://econet-linux.pkt.wiki/ , https://econet-linux.pkt.wiki/plan |
| `LOG` | A stock JCOW414 boot log (release R2.52.1), `uart/router_bootlog.txt`; line numbers are that file's | https://github.com/zke-7D6/jio-jcow414-research/blob/2cf902e8db0ca88cbcba863cc03621284d559ef5/uart/router_bootlog.txt |
| `ZKE` | The same repository's notes | https://github.com/zke-7D6/jio-jcow414-research/tree/2cf902e8db0ca88cbcba863cc03621284d559ef5 |
| `GP` | A community collection of vendor images and notes; only its file list and READMEs were read | https://github.com/gpsarathy/JioFiber-Home-Gateway/tree/a04f73ba211b6961db2d3161e0d10baf978e0922 |
| `VOIP` | An experimental open voice stack for these SoCs | https://github.com/Sirherobrine23/airoha_voip/tree/01cb43c19f3fd3b4b49d9e8fe03cb282b77eac15 |
| `AW` | Voice notes for a related chip | https://github.com/idiazraz/alphawrt-sk-g7220/blob/1889fa0a6af86b8e8070b5e420cd4b9e009214d1/docs/VOICE.md |
| `SDK` | A public copy of an older chip-vendor SDK tree, with no licence. Read for names only; nothing is taken from it. | https://github.com/HyGw/test |

Several of these pages print a login, a password or another unit's serial numbers. None is repeated in this document.

# udeco for the TP-Link RE200 v5

Release and how to install it: [re200v5-v0.1.1](https://github.com/dtechterminal/udeco/releases/tag/re200v5-v0.1.1). Its tags start with `re200v5-`; `v*` tags are the Deco's. The tests are not here yet.

One program without Linux (`os/`) and a recovery loader (`loader-recovery/`). GPL-2.0-or-later, see [LICENSE](../../LICENSE); files marked ISC: `licenses/ISC-mt76.txt`.
Not covered by the GPL: MediaTek's radio firmware, unmodified, in `os/radio/mt7628_e2.*` (`licenses/LICENCE.ralink-mt7628`) and `fw/` (`licenses/LICENCE.mediatek`). The page's font is under the SIL OFL (`os/font-OFL.txt`).

As an extender it joins the site's UniFi mesh when there is one, else an ordinary network (`os/wlan.c`, `rank`). On the mesh every client keeps its own address. On an ordinary network all of them share ours (`os/mat.c`), and the network above is told where each one is. The U6 Pro only offered its mesh after meshing was on for the site and the access point, and `vwire_enabled` on its radios.

Build, with OpenWrt 24.10.0's toolchain for ramips/mt76x8:

    export TOOLCHAIN=.../toolchain-mipsel_24kc_gcc-13.3.0_musl
    mkdir -p out && sh loader-recovery/build.sh          # out/loader.bin, the same as prebuilt/loader.bin
    PUBLIC=1 BUILD=v0.1.1 BENCH= sh os/build.sh          # out/udeco-os.bin = udeco-re200v5-update.bin, except for the SSH host key

`loader/` is a newer copy of the loader's hardware code, shared with `os/`. The SSH host key is made for each build (`out/ssh.key`); the server only takes a UniFi controller's adoption command. Without `PUBLIC=1` the program also takes updates signed with `out/update.key`: keep that build private.

Install file and way back need TP-Link's own firmware of 2021-04-08 for the RE200 v5 (sha256 ad1743f5001abf10047603d4a6389fced9c1b942e9de20f50981d19e84ea4282):

    python3 scripts/mkinstall.py prebuilt/loader.bin TPLINK.bin out          # out/1-tplink-plus-recovery.bin, out/back-to-tplink.bin
    python3 scripts/mkflash.py out/1-tplink-plus-recovery.bin out/udeco-os.bin out          # out/udeco-re200v5-factory.bin

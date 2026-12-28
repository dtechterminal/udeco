# TOOLCHAIN: folder of toolchain-mipsel_24kc_gcc-13.3.0_musl from OpenWrt 24.10.0 (ramips/mt76x8)
export S=$(cd "$(dirname "$0")/.." && pwd) PATH=${TOOLCHAIN:?set TOOLCHAIN}/bin:$PATH STAGING_DIR=${STAGING_DIR:-$TOOLCHAIN}

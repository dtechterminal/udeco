#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# ci-build.sh: the release pipeline's firmware build (.github/workflows/
# build.yml calls it; it runs the same on a laptop). From the repository
# root:
#
#   tools/deco-fw/ci-build.sh [--version vX.Y.Z] [--dev] [--no-stock-agent] [DIR]
#
#   1. the stock image: $STOCK_FW (a local stock.zip or .bin) when set, else
#      downloaded from stock.lock's url ($STOCK_FW_URL overrides it); its
#      SHA-256 must be stock.lock's either way (the repository is public:
#      the TP-Link image is never stored in it);
#   2. the agents: deploy/deco-ap.sh --build-only (the stock-deployment
#      agent, dist/udeco-ap-linux-armv7, unless --no-stock-agent), then the
#      firmware agent with build tag udecofw (deploy/lib.sh build_agent,
#      $GOFLAGS kept and -tags=$UDECO_FW_TAGS added, default udecofw) as
#      DIR/udeco-ap-fw-linux-armv7;
#   3. tools/deco-fw/build.sh, with --rescue-keys: $UDECO_RESCUE_KEYS when
#      set, else firmware/deco-x20/rescue_authorized_keys.pub (the owner's
#      committed public keys) when it holds a key line. With
#      UDECO_REQUIRE_RESCUE_KEYS=1 (the release pipeline sets it on a tag
#      bound for a private firmware repository) an image with no rescue key
#      fails the build: it would leave a unit no break-glass way in
#      (firmware-design.md section 2). With UDECO_NO_RESCUE_KEYS=1 (the
#      pipeline sets it when the firmware goes to a public repository) the
#      image carries no key at all, whatever the files hold: a public image
#      must not let its maintainer into every unit flashed with it. Its
#      owner adds their own in /tp_data/udeco/rescue_authorized_keys;
#   4. DIR (or --out DIR; default dist/firmware): udeco-fw-deco-x20-<version>.bin
#      (the one udeco-fw-*.bin there), its .sha256, the firmware agent and
#      SHA256SUMS.
#
# --version defaults to $UDECO_VERSION, else tools/deco-fw/dev-version.sh's
# (the last tag's dev version, as CI's for a build that is not a tag).
# SOURCE_DATE_EPOCH defaults to the commit's time (reproducible squashfs).
# Signing is the release job's (cmd/udeco-fwsign), not this script's.
set -euo pipefail

die() {
	echo "ci-build.sh: $*" >&2
	exit 1
}

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
LOCK=$REPO/firmware/deco-x20/stock.lock
RESCUE_KEYS=$REPO/firmware/deco-x20/rescue_authorized_keys.pub
DEVICE=deco-x20

version=${UDECO_VERSION:-} out=dist/firmware dev=() stock_agent=1
while [ $# -gt 0 ]; do
	case $1 in
	--version) version=${2:?--version V}; shift ;;
	--out) out=${2:?--out DIR}; shift ;;
	--dev) dev=(--dev) ;;
	--no-stock-agent) stock_agent=0 ;;
	-h | --help)
		awk 'NR >= 3 { if (!/^#/) exit; sub(/^# ?/, ""); print }' "$0"
		exit 0
		;;
	-*) die "unknown option $1" ;;
	*) out=$1 ;;
	esac
	shift
done
# DIR relative to where this was run from
case $out in /*) ;; *) [ "$out" = dist/firmware ] && out=$REPO/$out || out=$PWD/$out ;; esac
cd "$REPO"
[ -n "$version" ] || version=$(sh "$HERE/dev-version.sh") || die "no --version, and dev-version.sh made none"
case $version in *[!A-Za-z0-9._-]* | '') die "version $version: letters, digits and ._- only" ;; esac
commit=$(git rev-parse HEAD 2>/dev/null || echo unknown)
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
	SOURCE_DATE_EPOCH=$(git log -1 --format=%ct 2>/dev/null || true)
	[ -n "$SOURCE_DATE_EPOCH" ] && export SOURCE_DATE_EPOCH || unset SOURCE_DATE_EPOCH
fi

lock() { sed -n "s/^$1=//p" "$LOCK" | head -n 1; }
sha256() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

tmp=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/udeco-ci.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

# ------------------------------------------------------------ 1. stock
if [ -n "${STOCK_FW:-}" ]; then
	[ -r "$STOCK_FW" ] || die "STOCK_FW=$STOCK_FW: not readable"
	stock=$STOCK_FW
else
	url=${STOCK_FW_URL:-$(lock url)}
	[ -n "$url" ] || die "no stock image URL: stock.lock has no url and STOCK_FW_URL is not set (TP-Link's official download for $(lock bin_name))"
	case $url in https://*) ;; *) die "stock URL $url: https only" ;; esac
	stock=$tmp/stock.zip
	echo "[*] downloading the stock image: $url"
	curl -fsSL --retry 3 --retry-delay 5 --proto '=https' -o "$stock" "$url" || die "download failed: $url"
	got=$(sha256 "$stock")
	[ "$got" = "$(lock zip_sha256)" ] || [ "$got" = "$(lock bin_sha256)" ] ||
		die "the download's sha256 is $got: neither stock.lock's zip_sha256 nor its bin_sha256 (TP-Link changed the file? check it and update the pin)"
fi

# ------------------------------------------------------------ 2. agents
mkdir -p "$out"
rm -f "$out"/udeco-fw-*.bin "$out"/udeco-fw-*.bin.sha256 # one image per run
if [ "$stock_agent" = 1 ]; then
	echo "[*] the stock-deployment agent"
	bash deploy/deco-ap.sh --build-only
fi
fw_agent=$out/udeco-ap-fw-linux-armv7
echo "[*] the firmware agent (-tags=${UDECO_FW_TAGS:-udecofw})"
(
	# shellcheck source=deploy/lib.sh
	. deploy/lib.sh
	GOFLAGS="${GOFLAGS:+$GOFLAGS }-tags=${UDECO_FW_TAGS:-udecofw}" build_agent "$fw_agent" GOARCH=arm GOARM=7
)

# ------------------------------------------------------------ 3. image
img=$out/udeco-fw-$DEVICE-$version.bin
keys=()
# has_key FILE: FILE holds at least one public key line
has_key() { grep -Eq '^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa) ' "$1" 2>/dev/null; }
keys_file=${UDECO_RESCUE_KEYS:-}
if [ "${UDECO_NO_RESCUE_KEYS:-}" = 1 ]; then
	[ "${UDECO_REQUIRE_RESCUE_KEYS:-}" = 1 ] && die "UDECO_NO_RESCUE_KEYS=1 and UDECO_REQUIRE_RESCUE_KEYS=1: choose one"
	keys_file=
	echo "[*] no rescue keys (UDECO_NO_RESCUE_KEYS=1): the owner adds theirs in /tp_data/udeco/rescue_authorized_keys"
elif [ -n "$keys_file" ]; then
	[ -r "$keys_file" ] || die "UDECO_RESCUE_KEYS=$keys_file: not readable"
elif has_key "$RESCUE_KEYS"; then
	keys_file=$RESCUE_KEYS
fi
if [ -n "$keys_file" ] && has_key "$keys_file"; then
	keys=(--rescue-keys "$keys_file")
	echo "[*] rescue keys: $keys_file"
elif [ "${UDECO_REQUIRE_RESCUE_KEYS:-}" = 1 ]; then
	die "no rescue key: ${keys_file:-$RESCUE_KEYS} holds no public key line, and a release image without one leaves a unit no break-glass way in (add the owner's public keys to firmware/deco-x20/rescue_authorized_keys.pub)"
elif [ "${UDECO_NO_RESCUE_KEYS:-}" != 1 ]; then
	echo "[!] no rescue key (${keys_file:-$RESCUE_KEYS} holds none): the image's rescue SSH admits no one" >&2
fi
echo "[*] the image"
bash tools/deco-fw/build.sh ${dev[@]+"${dev[@]}"} ${keys[@]+"${keys[@]}"} --version "$version" --commit "$commit" \
	--work "$tmp/work" "$stock" "$fw_agent" "$img"

# ------------------------------------------------------------ 4. sums
(
	cd "$out"
	files=$(ls "$(basename "$img")" "$(basename "$fw_agent")")
	if command -v sha256sum >/dev/null 2>&1; then sha256sum $files; else shasum -a 256 $files; fi >SHA256SUMS
	cat SHA256SUMS
)
echo "[*] done: $img"

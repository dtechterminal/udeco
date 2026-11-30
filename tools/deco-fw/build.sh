#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# build.sh: the udeco firmware image for the Deco X20 V2 (docs/deco/
# firmware-design.md; the owner's firmware plan, gist udeco-firmware-plan.md).
#
#   tools/deco-fw/build.sh [options] <stock.zip|stock.bin> <udeco-ap> <out.bin>
#
# <stock.zip|stock.bin> is TP-Link's image named by firmware/deco-x20/stock.lock
# (its SHA-256 is checked: no other is accepted); <udeco-ap> the agent, a
# static linux/arm (ARMv7, 32-bit) ELF. It never touches a unit. Steps:
#   1. checks the stock pin and extracts its rootfs (deco_fw_tool.py
#      extract), on a case-sensitive work directory (the rootfs has
#      xt_DSCP.ko and xt_dscp.ko; on macOS a case-sensitive disk image is
#      attached under the work directory for the build);
#   2. applies firmware/deco-x20/strip.txt (the services, rc.d links and
#      files it lists; "prod" entries are kept by --dev), removes the
#      symlinks that left dangling, and checks its keep entries still start;
#   3. copies firmware/deco-x20/overlay/ over the rootfs and links the
#      overlay's init scripts into /etc/rc.d by their START (and STOP);
#      makes /usr/sbin/udeco-rescue from deploy/rescue.sh (gen-rescue.sh);
#      installs the agent as /usr/sbin/udeco-ap (0755) and the build info
#      as /etc/udeco/build;
#   4. checks the tree: every rc.d link resolves, no listener of TP-Link's
#      that the build removes is left (telnetd, tmpsvr, tddp, uhttpd and,
#      unless --dev, dropbear), every shared library a stock binary
#      resolved still resolves (deco_fw_tool.py elfdeps), every overlay
#      shell script passes sh -n;
#   5. builds the image (deco_fw_tool.py build: squashfs, UBI headers, WFI
#      CRC, TP-Link MD5), verifies it against stock (deco_fw_tool.py verify),
#      and writes <out.bin> and <out.bin>.sha256.
#
# Options:
#   --dev               keep TP-Link's dropbear, made key-only (-s -g; the
#                       rescue keys, if given, as its authorized_keys);
#                       never telnet. Not for release.
#   --rescue-keys FILE  the owner's SSH public keys, installed as
#                       /etc/udeco/rescue_authorized_keys (ssh-ed25519,
#                       ecdsa-sha2-* and ssh-rsa lines, no options, at
#                       least one); a factory reset cannot remove them
#   --config FILE       the agent's default config, /etc/udeco/udeco-ap.json
#                       (a JSON object; /tp_data/udeco/udeco-ap.json wins)
#   --version V         the version in /etc/udeco/build (default:
#                       dev-version.sh's, the last tag's dev version;
#                       unknown outside a git checkout)
#   --commit C          the commit in /etc/udeco/build (default: git rev-parse HEAD)
#   --layout pad|unmap  how the squashfs fills its UBI volume (deco_fw_tool.py;
#                       pad, the default, keeps every stock LEB mapped)
#   --work DIR          the work directory (default: a new one under
#                       $TMPDIR, removed at the end)
#   --keep-work         leave the work directory (the rootfs tree) for a look
#
# Requires python3, mksquashfs/unsquashfs (squashfs-tools; apt install
# squashfs-tools, brew install squashfs) and, on macOS, hdiutil.
set -euo pipefail

usage() {
	awk 'NR >= 3 { if (!/^#/) exit; sub(/^# ?/, ""); print }' "$0" >&2
	exit 2
}
die() {
	echo "build.sh: $*" >&2
	exit 1
}

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
FW=$REPO/firmware/deco-x20
LOCK=$FW/stock.lock
STRIP=$FW/strip.txt
OVERLAY=$FW/overlay
TOOL=$HERE/deco_fw_tool.py
GEN_RESCUE=$HERE/gen-rescue.sh
RESCUE_SRC=$REPO/deploy/rescue.sh

dev=0 keys= config= version= commit= layout=pad work= keep_work=0
args=()
while [ $# -gt 0 ]; do
	case $1 in
	--dev) dev=1 ;;
	--rescue-keys) keys=${2:?--rescue-keys FILE}; shift ;;
	--config) config=${2:?--config FILE}; shift ;;
	--version) version=${2:?--version V}; shift ;;
	--commit) commit=${2:?--commit C}; shift ;;
	--layout) layout=${2:?--layout pad|unmap}; shift ;;
	--work) work=${2:?--work DIR}; shift ;;
	--keep-work) keep_work=1 ;;
	-h | --help) usage ;;
	--*) die "unknown option $1" ;;
	*) args+=("$1") ;;
	esac
	shift
done
[ ${#args[@]} -eq 3 ] || usage
stock_in=${args[0]} agent=${args[1]} out=${args[2]}
case $layout in pad | unmap) ;; *) die "--layout $layout: want pad or unmap" ;; esac

for t in python3 mksquashfs unsquashfs; do
	command -v $t >/dev/null 2>&1 || die "$t not found (squashfs-tools: apt install squashfs-tools / brew install squashfs)"
done

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# lock KEY: a value of stock.lock (KEY=VALUE lines, read as data)
lock() {
	local v
	v=$(sed -n "s/^$1=//p" "$LOCK" | head -n 1)
	[ -n "$v" ] || die "$LOCK has no $1"
	printf '%s\n' "$v"
}

[ -r "$stock_in" ] || die "$stock_in: not readable"
[ -r "$agent" ] || die "$agent: not readable"
[ -d "$OVERLAY" ] && [ -r "$STRIP" ] && [ -r "$RESCUE_SRC" ] || die "missing $OVERLAY, $STRIP or $RESCUE_SRC"

# the agent: a 32-bit little-endian ARM ELF executable (e_machine 40)
python3 -I - "$agent" <<'EOF' || die "$agent: not a 32-bit little-endian ARM ELF executable"
import struct, sys
h = open(sys.argv[1], "rb").read(20)
ok = len(h) == 20 and h[:4] == b"\x7fELF" and h[4] == 1 and h[5] == 1 \
    and struct.unpack_from("<H", h, 16)[0] == 2 and struct.unpack_from("<H", h, 18)[0] == 40
sys.exit(0 if ok else 1)
EOF

if [ -n "$keys" ]; then
	[ -r "$keys" ] || die "--rescue-keys $keys: not readable"
	n=0
	while IFS= read -r l || [ -n "$l" ]; do
		case $l in
		'' | '#'*) continue ;;
		ssh-ed25519\ ?* | ecdsa-sha2-nistp256\ ?* | ecdsa-sha2-nistp384\ ?* | ecdsa-sha2-nistp521\ ?* | ssh-rsa\ ?*) n=$((n + 1)) ;;
		*) die "--rescue-keys $keys: not a plain public key line (no options allowed): ${l:0:40}" ;;
		esac
	done <"$keys"
	[ $n -gt 0 ] || die "--rescue-keys $keys: no key"
fi
if [ -n "$config" ]; then
	python3 -I -c 'import json,sys; o=json.load(open(sys.argv[1])); sys.exit(0 if isinstance(o, dict) else 1)' "$config" ||
		die "--config $config: not a JSON object"
fi

# ---------------------------------------------------------------- work
cleanup() {
	rc=$?
	if [ -n "${mnt:-}" ]; then
		hdiutil detach -quiet "$mnt" 2>/dev/null || hdiutil detach -force -quiet "$mnt" 2>/dev/null || true
	fi
	if [ "$keep_work" = 1 ]; then
		echo "build.sh: work directory kept: $work${mnt:+ (the disk image $work/cs.sparseimage holds the tree; attach it to look)}" >&2
	elif [ -n "${made_work:-}" ]; then
		rm -rf "$work"
	fi
	exit $rc
}
trap cleanup EXIT
if [ -z "$work" ]; then
	work=$(mktemp -d "${TMPDIR:-/tmp}/udeco-fw.XXXXXX")
	made_work=1
else
	mkdir -p "$work"
fi
work=$(cd "$work" && pwd)
tree=$work/tree
# what an earlier run left in --work DIR (a killed run's disk image, too)
[ "$(uname)" != Darwin ] || hdiutil detach -quiet "$tree" 2>/dev/null || true
rm -rf "$tree" "$work/cs.sparseimage" "$work/stock.bin" "$work/out.bin"
mkdir -p "$tree"
# case-sensitive?
touch "$tree/.case" && if [ -e "$tree/.CASE" ]; then
	[ "$(uname)" = Darwin ] || die "$work: case-insensitive file system; use --work on a case-sensitive one"
	rm -f "$tree/.case"
	rmdir "$tree"
	hdiutil create -quiet -size 600m -fs 'Case-sensitive APFS' -volname udeco-fw -type SPARSE "$work/cs.sparseimage" ||
		die "hdiutil could not create a case-sensitive disk image in $work"
	mkdir -p "$tree"
	hdiutil attach -quiet -nobrowse -mountpoint "$tree" "$work/cs.sparseimage" ||
		die "hdiutil could not attach $work/cs.sparseimage"
	mnt=$tree
fi
rm -f "$tree/.case"

# ------------------------------------------------------------ 1. stock
bin_name=$(lock bin_name)
bin_sha=$(lock bin_sha256)
zip_sha=$(lock zip_sha256)
stock=$work/stock.bin
case $(head -c 2 "$stock_in") in
PK)
	got=$(sha256 "$stock_in")
	[ "$got" = "$zip_sha" ] || die "$stock_in: sha256 $got, stock.lock pins zip_sha256 $zip_sha"
	python3 -I - "$stock_in" "$bin_name" "$stock" <<'EOF'
import shutil, sys, zipfile
z, name, out = sys.argv[1:4]
with zipfile.ZipFile(z) as f, f.open(name) as src, open(out, "wb") as dst:
    shutil.copyfileobj(src, dst)
EOF
	;;
*) cp "$stock_in" "$stock" ;;
esac
got=$(sha256 "$stock")
[ "$got" = "$bin_sha" ] || die "stock image sha256 $got, stock.lock pins bin_sha256 $bin_sha ($bin_name)"
echo "[*] stock: $bin_name ($got)"

echo "[*] extracting the stock rootfs"
python3 -I "$TOOL" extract "$stock" "$tree/stock" >/dev/null
stock_root=$tree/stock/rootfs
root=$tree/rootfs
cp -a "$stock_root" "$root"

# ------------------------------------------------------------ 2. strip
echo "[*] applying $(basename "$STRIP")"
keeps=
removed=0
# rclinks NAME: the rc.d links of service NAME
rclinks() { ls "$root/etc/rc.d" | grep -E "^[SK][0-9][0-9]$(printf '%s' "$1" | sed 's/[.[\*^$]/\\&/g')\$" || true; }
lineno=0
while IFS= read -r line || [ -n "$line" ]; do
	lineno=$((lineno + 1))
	line=${line%%#*}
	set -f
	set -- $line
	set +f
	[ $# -gt 0 ] || continue
	kind=$1 name=${2:-} flag=${3:-}
	where="$(basename "$STRIP"):$lineno"
	[ -n "$name" ] && [ $# -le 3 ] || die "$where: want <kind> <name> [prod]"
	case $flag in '' | prod) ;; *) die "$where: unknown flag $flag" ;; esac
	[ "$kind" != keep ] || [ -z "$flag" ] || die "$where: keep takes no flag"
	case $name in /* | *..* | *//*) die "$where: $name: want a path relative to /, without .." ;; esac
	if [ "$flag" = prod ] && [ "$dev" = 1 ]; then
		echo "  --dev keeps $kind $name"
		continue
	fi
	case $kind in
	service | link)
		links=$(rclinks "$name")
		if [ "$kind" = service ]; then
			[ -f "$stock_root/etc/init.d/$name" ] || die "$where: service $name: no /etc/init.d/$name in the stock image"
			rm -f "$root/etc/init.d/$name"
		else
			[ -n "$links" ] || die "$where: link $name: no rc.d link in the stock image"
		fi
		for l in $links; do rm -f "$root/etc/rc.d/$l"; done
		;;
	path)
		# a glob (lib/libfoo.so*) names every match; it must match
		hits=$(cd "$stock_root" && for m in $name; do [ -e "$m" ] || [ -L "$m" ] && echo "$m"; done)
		[ -n "$hits" ] || die "$where: path $name: not in the stock image"
		for m in $hits; do rm -rf "${root:?}/$m"; done
		;;
	keep) keeps="$keeps $name" ;;
	*) die "$where: unknown kind $kind" ;;
	esac
	[ "$kind" = keep ] || removed=$((removed + 1))
done <"$STRIP"
for k in $keeps; do
	[ -f "$root/etc/init.d/$k" ] && rclinks "$k" | grep -q '^S' || die "keep $k: the strip took its init script or S link out"
done
echo "  $removed entries applied; $(echo $keeps | wc -w | tr -d ' ') kept services checked"
python3 -I "$TOOL" prune-links "$stock_root" "$root" | tail -n 1

# ---------------------------------------------------------- 3. overlay
echo "[*] overlay, agent and build info"
cp -R "$OVERLAY/." "$root/"
for f in "$OVERLAY"/etc/init.d/*; do
	n=$(basename "$f")
	chmod 755 "$root/etc/init.d/$n"
	s=$(sed -n 's/^START=\([0-9][0-9]\)$/\1/p' "$f")
	k=$(sed -n 's/^STOP=\([0-9][0-9]\)$/\1/p' "$f")
	[ -n "$s" ] || die "$f: no START=NN"
	for l in $(rclinks "$n"); do rm -f "$root/etc/rc.d/$l"; done
	ln -s "../init.d/$n" "$root/etc/rc.d/S$s$n"
	[ -z "$k" ] || ln -s "../init.d/$n" "$root/etc/rc.d/K$k$n"
done
chmod 755 "$root/etc/rc.button/reset"
sh "$GEN_RESCUE" "$RESCUE_SRC" "$root/usr/sbin/udeco-rescue"
cp "$agent" "$root/usr/sbin/udeco-ap"
chmod 755 "$root/usr/sbin/udeco-ap"
if [ -n "$keys" ]; then
	grep -E '^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa) ' "$keys" >"$root/etc/udeco/rescue_authorized_keys"
fi
chmod 644 "$root/etc/udeco/rescue_authorized_keys"
if [ -n "$config" ]; then
	cp "$config" "$root/etc/udeco/udeco-ap.json"
	chmod 644 "$root/etc/udeco/udeco-ap.json"
fi
if [ "$dev" = 1 ]; then
	# TP-Link's dropbear, key-only whatever its uci says: -s (no password
	# logins), -g (no root password login)
	python3 -I - "$root/etc/init.d/dropbear" <<'EOF' || die "--dev: could not make dropbear key-only"
import sys
p = sys.argv[1]
s = open(p).read()
old = '[ "${PasswordAuth}" -eq 0 ] && procd_append_param command -s'
if s.count(old) != 1:
    sys.exit(f"{p}: {old!r} occurs {s.count(old)} times, want 1")
s = s.replace(old, "procd_append_param command -s -g # udeco --dev: key-only")
open(p, "w").write(s)
EOF
	if [ -n "$keys" ]; then
		mkdir -p "$root/etc/dropbear"
		cp "$root/etc/udeco/rescue_authorized_keys" "$root/etc/dropbear/authorized_keys"
		chmod 600 "$root/etc/dropbear/authorized_keys"
	fi
fi
# unknown (outside a git checkout): the updater takes no update to it
[ -n "$version" ] || version=$(cd "$REPO" && sh "$HERE/dev-version.sh") || version=unknown
[ -n "$commit" ] || commit=$(git -C "$REPO" rev-parse HEAD 2>/dev/null || echo unknown)
case "$version$commit" in *[!A-Za-z0-9._+-]*) die "--version/--commit: letters, digits and ._+- only" ;; esac
{
	echo "version=$version"
	echo "commit=$commit"
	echo "device=deco-x20"
	echo "stock=$bin_sha"
	[ "$dev" = 1 ] && echo "dev=1" || echo "dev=0"
} >"$root/etc/udeco/build"
chmod 644 "$root/etc/udeco/build"

# ------------------------------------------------------------ 4. checks
echo "[*] checking the tree"
for l in "$root"/etc/rc.d/*; do
	t=$(readlink "$l") || die "/etc/rc.d/$(basename "$l"): not a link"
	[ -f "$root/etc/rc.d/$t" ] || die "/etc/rc.d/$(basename "$l") -> $t: missing"
done
gone="usr/sbin/telnetd usr/bin/tmpsvr usr/sbin/tmpsvr_check usr/bin/tddp usr/sbin/uhttpd etc/init.d/telnet etc/init.d/tmpsvr etc/init.d/uhttpd"
[ "$dev" = 1 ] || gone="$gone usr/sbin/dropbear etc/init.d/dropbear"
for p in $gone; do
	[ ! -e "$root/$p" ] && [ ! -L "$root/$p" ] || die "/$p is still in the image"
done
if ls "$root/etc/rc.d" | grep -Eq '^S[0-9][0-9](telnet|tmpsvr|uhttpd|tpmodules)$'; then
	die "a TP-Link listener still has an rc.d start link"
fi
for f in "$root"/etc/init.d/udeco "$root"/etc/init.d/udeco-rescue "$root"/etc/init.d/udeco-defaults \
	"$root"/etc/init.d/phy_restore "$root"/etc/rc.button/reset "$root"/usr/sbin/udeco-rescue; do
	sh -n "$f" || die "$f: sh -n fails"
done
python3 -I "$TOOL" elfdeps "$stock_root" "$root"

# ------------------------------------------------------------ 5. image
echo "[*] building the image"
python3 -I "$TOOL" build --layout "$layout" "$stock" "$root" "$work/out.bin"
python3 -I "$TOOL" verify "$stock" "$work/out.bin"
mkdir -p "$(dirname "$out")"
mv -f "$work/out.bin" "$out"
sum=$(sha256 "$out")
echo "$sum  $(basename "$out")" >"$out.sha256"
kind=production
[ "$dev" = 0 ] || kind="DEVELOPMENT (dropbear key-only)"
echo "[*] $out: $(wc -c <"$out" | tr -d ' ') bytes, sha256 $sum, version $version, $kind build"

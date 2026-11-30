#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
#
# genkey.sh [--rotate] [SEEDFILE]: makes the udeco release signing key
# (ed25519) with cmd/udeco-fwsign. The seed goes to SEEDFILE (default
# ~/.config/udeco/release-signing.key), created with mode 0600 and never
# overwritten; the public key replaces firmware/deco-x20/release-signing.pub,
# the key every udeco build trusts for updates.
#
# A real key already in release-signing.pub is kept unless --rotate is
# given: units in the field trust only the key they were built with, so a
# new key strands them until they are flashed again by hand.
#
# Then set the seed as the repository's Actions secret UDECO_FW_SIGNING_KEY
# (the command is printed at the end) and commit release-signing.pub.
set -eu
rotate=
if [ "${1:-}" = --rotate ]; then
	rotate=1
	shift
fi
case "${1:-}" in
-h | --help)
	sed -n '4,15p' "$0" | sed 's/^# \{0,1\}//'
	exit 0
	;;
-*)
	echo "genkey.sh: unknown option $1" >&2
	exit 2
	;;
esac
seed=${1:-${XDG_CONFIG_HOME:-$HOME/.config}/udeco/release-signing.key}
cd "$(dirname "$0")/../.."
pub=firmware/deco-x20/release-signing.pub

if [ -e "$seed" ]; then
	echo "genkey.sh: $seed exists; it is never overwritten" >&2
	exit 1
fi
if [ -s "$pub" ] && ! grep -q PLACEHOLDER "$pub" && [ -z "$rotate" ]; then
	echo "genkey.sh: $pub already holds a release key; pass --rotate to replace it (units built with the old key will refuse updates signed with the new one)" >&2
	exit 1
fi
mkdir -p "$(dirname "$seed")"
chmod 700 "$(dirname "$seed")" 2>/dev/null || true
go run ./cmd/udeco-fwsign genkey -o "$seed" -pub "$pub"
cat <<EOM

Next:
  gh secret set UDECO_FW_SIGNING_KEY <"$seed"
  git add $pub && git commit -m 'firmware: release signing key'
Keep $seed offline as well: whoever holds it can sign updates every udeco unit accepts.
EOM

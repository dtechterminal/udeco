#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
#
# dev-version.sh [N]: the version of a firmware build that is not a
# release tag, from the last tag vX.Y.Z[-pre] reachable from HEAD. N is
# the build's number: the workflow run's in CI (.github/workflows/build.yml,
# job firmware), else the commits since that tag (ci-build.sh and build.sh
# without --version). It sorts above the tag and below every release after
# it (internal/fwbundle Compare, the order the units' updater goes by), so
# a unit on a dev image is never offered an older release, and never takes
# itself for newer than the next one:
#   after v0.3.9-rc.3: v0.3.9-rc.3.dev.N (below v0.3.9-rc.4, which git
#     describe's v0.3.9-rc.3-2-g<hash> is not: "3-2-g<hash>" is no number
#     and ranks above "4");
#   after v0.3.9: v0.3.10-0.dev.N (below v0.3.10-rc.1 and v0.4.0, which
#     v0.3.9-2-g<hash> is not: it sorts below v0.3.9 itself);
#   with no tag yet, as after v0.0.0: v0.0.1-0.dev.N, above udeco-fwsign's
#     v0.0.0 min_from_version floor.
# TestCIDevVersionOrder (cmd/udeco-ap) holds this.
set -eu
t=$(git describe --tags --abbrev=0 --match 'v[0-9]*' 2>/dev/null) || t=
n=${1:-}
if [ -z "$n" ]; then
	n=$(git rev-list --count ${t:+"$t"..}HEAD 2>/dev/null) || n=0
fi
case $n in '' | *[!0-9]* | 0?*)
	echo "dev-version.sh: build number $n: a decimal number with no leading zero" >&2
	exit 1
	;;
esac
[ -n "$t" ] || t=v0.0.0
case $t in
*-*) echo "$t.dev.$n" ;;
*) echo "${t%.*}.$((${t##*.} + 1))-0.dev.$n" ;;
esac

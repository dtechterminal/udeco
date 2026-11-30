#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
#
# gen-rescue.sh <deploy/rescue.sh> <out>: the firmware's boot watchdog,
# /usr/sbin/udeco-rescue, made from the stock-deployment one (one source,
# no fork; docs/deco/firmware-design.md section 2). Each change below is a
# substitution that must match exactly as often as said, or this fails:
# a rescue.sh that moved on gets looked at, never half-adapted.
#
#   - the agent is /usr/sbin/udeco-ap (R=/usr/sbin), never a binary in
#     /tp_data (I6: nothing runs from there; a unit flashed from a
#     stock-deployment one may still have /tp_data/udeco/udeco-ap);
#   - the reset handler is the image's /etc/rc.button/reset: the
#     watchdog does not run an /tp_data/udeco/reset.sh "install", which
#     would put the stock-deployment wrapper (remove udeco, then TP-Link's
#     reset) in its place;
#   - the script's own path is /usr/sbin/udeco-rescue (the watch loop's
#     "still installed" test, udhcpc's -s script, the lock owner's name).
set -eu
src=${1:?usage: gen-rescue.sh <deploy/rescue.sh> <out>}
out=${2:?usage: gen-rescue.sh <deploy/rescue.sh> <out>}
SELF=/usr/sbin/udeco-rescue

python3 -I - "$src" "$out.tmp" "$SELF" <<'EOF'
import sys
src, out, self_path = sys.argv[1:4]
s = open(src).read()

def sub(old, new, want):
    global s
    n = s.count(old)
    if n != want:
        sys.exit(f"gen-rescue: {old!r} occurs {n} times in {src}, want {want}")
    s = s.replace(old, new)

sub("R=${UDECO_R:-/tmp/udeco-bin} # the launcher's: the unpacked agent",
    "R=${UDECO_R:-/usr/sbin} # udeco firmware: the agent is in the squashfs", 1)
sub("for b in $R/udeco-ap $D/udeco-ap; do", "for b in $R/udeco-ap; do", 1)
sub("[ -f $D/reset.sh ] && sh $D/reset.sh install </dev/null >/dev/null 2>&1 9>&-",
    ": # udeco firmware: the reset handler is the image's /etc/rc.button/reset", 1)
sub("case $(cmdline $p) in '' | *rescue.sh*) exit 0 ;; esac",
    "case $(cmdline $p) in '' | *udeco-rescue*) exit 0 ;; esac", 1)
n = s.count("$D/rescue.sh")
if n < 3:
    sys.exit(f"gen-rescue: $D/rescue.sh occurs {n} times in {src}, want 3 or more")
s = s.replace("$D/rescue.sh", self_path)
code = "\n".join(l for l in s.split("\n") if not l.lstrip().startswith("#"))
for bad in ("/tmp/udeco-bin", "$D/udeco-ap ", "$D/reset.sh", "rescue.sh"):
    if bad in code:
        sys.exit(f"gen-rescue: {bad!r} is still in the code")
lines = s.split("\n")
if not lines[0].startswith("#!") or "SPDX-License-Identifier" not in lines[1]:
    sys.exit(f"gen-rescue: {src} does not start with #! and SPDX lines")
lines.insert(2, "#\n# udeco firmware: made from deploy/rescue.sh by tools/deco-fw/gen-rescue.sh.")
open(out, "w").write("\n".join(lines))
EOF
sh -n "$out.tmp"
chmod 755 "$out.tmp"
mv -f "$out.tmp" "$out"

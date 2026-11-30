#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Build the on-device agent cmd/udeco-ap and install it on ONE rooted Deco
# X20 (docs/deco/agent-design.md §3.5, interference-audit R27-R29). Run from
# any machine with Go and root SSH access to the unit:
#
#   deploy/deco-ap.sh [options] <unit-ip>
#   deploy/deco-ap.sh --build-only
#
# What it does, in order:
#   1. builds dist/udeco-ap-linux-armv7 (linux/arm GOARM=7, CGO off: static;
#      -trimpath -s -w: stripped). Above 6 MiB it also makes a gzip -9 copy
#      and ships that instead: the launcher unpacks it to /tmp/udeco-bin
#      (ramfs) at every start, which costs that much RAM but keeps /tp_data
#      (ubifs, ~11 MB free) roomy. At or below 6 MiB the plain binary ships;
#   2. preflight, read-only (R28). It refuses unless:
#        - the unit is armv7 with /tp_data and /data/persist_shell.sh;
#        - /etc/crontabs/root has a line running /data/persist_shell.sh;
#        - persist_shell.sh re-adds that cron line, and its guard string
#          occurs in the line it adds (a guard that never matches appends a
#          line every minute, audit B2);
#        - uci has the firewall include for /data/persist_shell.sh (the boot
#          hook, audit B1);
#        - /tp_data keeps at least 1 MiB free after the install;
#      and it warns when --udeco-config lists the unit's MAC (the off-device
#      udeco would model the same unit, audit B12);
#   3. if the agent changed: removes the launcher and the old agent (so
#      nothing can restart the old one), stops a running agent with SIGTERM
#      (the agent leaves Wi-Fi as it is on SIGTERM) and waits for it to exit
#      (not for the rescue watchdog's udeco-ap -rescue-sshd: left running),
#      uploads the new one, verifies its md5 on the unit, renames it into
#      place; then ships, each md5-checked, the reset wrapper
#      (internal/decosys/reset.sh) and the rescue watchdog (deploy/rescue.sh)
#      to /tp_data/udeco/reset.sh and rescue.sh, the --rescue-keys file if
#      given, and writes the launcher /tp_data/udeco/start.sh. The launcher
#      returns to its caller at once, however it is run (persist_shell.sh
#      runs it in the foreground of TP-Link's boot); detached, it installs
#      the reset wrapper, starts the rescue watchdog and, unless one runs,
#      the agent, after removing the agent's login lock, UDECO-LOCK;
#   4. writes /tp_data/udeco/udeco-ap.json in OBSERVE mode (takeover, apply
#      and egress all false) if there is none; an existing config is never
#      changed, but for --controller-mac, which adds controller_mac to a
#      config that has none;
#   5. supervision: /data/persist_shell.sh (cron runs that file every
#      minute and the firewall include at boot) needs one supervise line.
#      Every line there that runs the launcher (marked or not, in the
#      foreground or not, twice) is rewritten to exactly that one line;
#      with no such line the script prints it, and writes it only with
#      --edit-persist. Every other line is checked to be byte for byte the
#      same, the new file with sh -n, and it is renamed into place. When
#      the file does not end with exactly the one line, the agent is not
#      started and the script fails;
#   6. runs the launcher (unless --no-start), shows the agent's first log
#      lines, the R29 checklist and the one rollback command.
#
# Options:
#   --force-host        allow a unit other than 192.168.0.205 (the only
#                       rooted unit the design allows live tests on, §4)
#   --inform-url URL    inform_url for a NEW config (default
#                       http://192.168.0.1:8080/inform; the host must be an
#                       IPv4 address)
#   --console-ip IP     console_ip for a NEW config (default 192.168.0.1)
#   --controller-mac M  the controller's MAC on the LAN (the UCG's, as
#                       `ip neigh` on a unit shows it for 192.168.0.1):
#                       written as controller_mac into a config that has
#                       none, so the agent pins the controller before its
#                       first reply (cmd/udeco-ap ctlid.go)
#   --udeco-config FILE a copy of the off-device udeco.json, to check that it
#                       does not model this unit too (warning only)
#   --edit-persist      add the supervise line to /data/persist_shell.sh
#                       when it has none, instead of only printing it
#   --rescue-keys FILE  the owner's SSH public keys for the rescue server,
#                       shipped as /tp_data/udeco/rescue_authorized_keys:
#                       only ssh-ed25519, ecdsa-sha2-* and ssh-rsa lines
#                       (no options), at least one
#   --preflight         build and run the read-only preflight, then stop
#   --no-start          install only: do not stop, restart or start the agent
#   --build-only        build dist/udeco-ap-linux-armv7 and stop (no device)
#   --preflight-file F  (tests) judge a saved preflight answer F; no build,
#                       no device
#
# Environment: DECO_KEY (default ~/.ssh/deco_x20).
#
# Login lock: while the controller is healthy and its Device SSH
# Authentication is off, the running agent drops new connections to :22
# (docs/deco/features/login-lock.md). A refused or silent :22 prints how to
# open it (Device SSH on in UniFi, wait ~1 min, retry; off again after).
#
# Safety: nothing here touches TP-Link's software, Wi-Fi, nvram, port 22's
# dropbear or the telnet line; a reboot still restores stock TP-Link (the
# agent's own changes are volatile). The rollback command it prints deletes
# the supervise line, stops the agent and reboots.
set -euo pipefail

# is_ipv4, md5_local, size_local, kb_local, build_agent, header_text,
# SITE_GATEWAY and WAIT_EXIT, shared with deploy/jio-ap.sh (read here,
# before the cd below: $0 may be a relative path)
. "$(dirname "$0")/lib.sh"

ALLOWED_HOST=192.168.0.205
KEY=${DECO_KEY:-$HOME/.ssh/deco_x20}
DIR=/tp_data/udeco
BIN=$DIR/udeco-ap
GZ=$DIR/udeco-ap.gz
SUM=$DIR/udeco-ap.md5
START=$DIR/start.sh
RESET=$DIR/reset.sh   # the reset wrapper, from internal/decosys/reset.sh
RESCUE=$DIR/rescue.sh # the rescue watchdog, from deploy/rescue.sh
KEYS=$DIR/rescue_authorized_keys
RUN=/tmp/udeco # the agent's run directory: the rescue watchdog's pid
RAMDIR=/tmp/udeco-bin
CFG=$DIR/udeco-ap.json
TAG=udeco-ap # the agent's syslog tag (decosys.SyslogTag): the launcher logs under it too
PERSIST=/data/persist_shell.sh
CRONTAB=/etc/crontabs/root
MARK='# udeco-ap supervise (deploy/deco-ap.sh)'
LINE="[ -f $START ] && sh $START </dev/null >/dev/null 2>&1 & $MARK"
OUT=dist/udeco-ap-linux-armv7
RESET_SRC=internal/decosys/reset.sh # (from the repository root)
RESCUE_SRC=deploy/rescue.sh
GZ_ABOVE=$((6 << 20)) # ship gzip only when the stripped binary is larger
MIN_FREE_KB=1024      # /tp_data free after the install (R28)

force_host=0 no_start=0 build_only=0 edit_persist=0 preflight_only=0
inform_url=http://$SITE_GATEWAY:8080/inform
console_ip=$SITE_GATEWAY
udeco_config= preflight_file= rescue_keys= controller_mac=
ip=

usage() { header_text "$0" >&2; exit 2; }
die() { echo "deco-ap: $*" >&2; exit 1; }

# login_lock_hint SSH_STDERR: a refused or silent :22 is what the agent's
# login lock looks like from here (docs/deco/features/login-lock.md); this
# script never changes the controller's setting itself.
login_lock_hint() {
	case $1 in
	*"Connection refused"* | *"timed out"*)
		echo "deco-ap: login lock: turn on Device SSH in UniFi (Settings > System > Advanced > Device SSH Authentication), wait ~1 min, retry" >&2
		;;
	esac
}

# is_port ":N" or "": no port, or one from 1 to 65535.
is_port() {
	local p=${1#:}
	[ -z "$p" ] || ((10#$p >= 1 && 10#$p <= 65535))
}

# is_agent_ipv4: an IPv4 address the agent takes in its inform URL (Go
# reads it): is_ipv4, with no octet written with a leading zero.
is_agent_ipv4() {
	is_ipv4 "$1" && [[ ! $1 =~ (^|\.)0[0-9] ]]
}

while [ $# -gt 0 ]; do
	case $1 in
	--force-host) force_host=1 ;;
	--no-start) no_start=1 ;;
	--build-only) build_only=1 ;;
	--edit-persist) edit_persist=1 ;;
	--preflight) preflight_only=1 ;;
	--inform-url) [ $# -ge 2 ] || usage; inform_url=$2; shift ;;
	--console-ip) [ $# -ge 2 ] || usage; console_ip=$2; shift ;;
	--udeco-config) [ $# -ge 2 ] || usage; udeco_config=$2; shift ;;
	--preflight-file) [ $# -ge 2 ] || usage; preflight_file=$2; shift ;;
	--rescue-keys) [ $# -ge 2 ] || usage; rescue_keys=$2; shift ;;
	--controller-mac) [ $# -ge 2 ] || usage; controller_mac=$2; shift ;;
	-h | --help) usage ;;
	-*) echo "deco-ap: unknown option $1" >&2; usage ;;
	*) [ -z "$ip" ] || usage; ip=$1 ;;
	esac
	shift
done

# The values below end up in remote shell commands and in the agent's JSON
# config: accept only strict forms. The agent checks the URL again when it
# starts (device.CheckInformURL) and exits on one it refuses, so nothing
# may pass here that fails there: cmd/udeco-ap TestDeployInformURL runs
# both over one list of URLs. (is_port comes first: is_ipv4 has a match of
# its own, which replaces BASH_REMATCH.)
[[ $inform_url =~ ^http://([0-9.]+)(:[0-9]{1,5})?/inform$ ]] && is_port "${BASH_REMATCH[2]:-}" && is_agent_ipv4 "${BASH_REMATCH[1]}" ||
	die "--inform-url $inform_url: want http://<IPv4>[:port]/inform (the agent blocks DNS outside the LAN)"
is_ipv4 "$console_ip" || die "--console-ip $console_ip: want an IPv4 address"
[ -z "$udeco_config" ] || [ -r "$udeco_config" ] || die "--udeco-config $udeco_config: not readable"
# controller_mac as the agent takes it (cmd/udeco-ap pinnableMAC): six
# hex pairs, unicast, not all zeros, not TP-Link's CFE recovery MAC
controller_mac=$(printf '%s' "$controller_mac" | tr 'A-F' 'a-f')
if [ -n "$controller_mac" ]; then
	[[ $controller_mac =~ ^[0-9a-f]{2}(:[0-9a-f]{2}){5}$ ]] && ((16#${controller_mac:0:2} % 2 == 0)) &&
		[ "$controller_mac" != 00:00:00:00:00:00 ] && [ "$controller_mac" != 02:66:77:55:55:10 ] ||
		die "--controller-mac $controller_mac: want a unicast MAC aa:bb:cc:dd:ee:ff, not 02:66:77:55:55:10 (TP-Link's CFE recovery)"
fi

# check_keys FILE: the rescue server's keys are the owner's public keys and
# nothing else: every line that is not blank or a comment is one plain
# key (no options such as command= or from=), of a type the server takes,
# and there is at least one (an empty file would lock the owner out). It
# prints the key lines, which are what the unit gets.
check_keys() {
	local l n=0
	[ -r "$1" ] || die "--rescue-keys $1: not readable"
	while IFS= read -r l || [ -n "$l" ]; do
		l=${l%$'\r'}
		[[ $l =~ ^[[:space:]]*(#|$) ]] && continue
		[[ $l =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-[a-z0-9]+)\ [A-Za-z0-9+/]+={0,2}(\ [^[:cntrl:]]*)?$ ]] ||
			die "--rescue-keys $1: not an ssh-ed25519, ecdsa-sha2-* or ssh-rsa public key line: ${l:0:40}"
		n=$((n + 1))
		printf '%s\n' "$l"
	done <"$1"
	[ "$n" -gt 0 ] || die "--rescue-keys $1: no key in it"
}
keys_text=
[ -z "$rescue_keys" ] || keys_text=$(check_keys "$rescue_keys") || exit 1

# --- preflight verdict (local, from the unit's read-only answer) -------------
#
# The unit answers one "KEY value" line per fact (preflight_script below);
# judge_preflight checks R28 on it. It sets the globals below and prints one
# line per problem; it returns 1 when the deploy must stop.
pf_arch= pf_avail=0 pf_running=0 pf_mac= pf_old_kb=0 pf_old_md5=- pf_old_form=none
pf_supervise=() pf_exit=0

# guard_of / added_of: the quoted string a persist_shell.sh line greps the
# crontab for, and the quoted line it appends to it ("" when none).
guard_of() {
	local re="grep[[:space:]]+(-[a-zA-Z]+[[:space:]]+)*['\"]([^'\"]+)['\"][[:space:]]+[^|&;]*$CRONTAB"
	[[ $1 =~ $re ]] && printf '%s' "${BASH_REMATCH[2]}"
	return 0
}
added_of() {
	local re="echo[[:space:]]+['\"]([^'\"]+)['\"][[:space:]]*>>[[:space:]]*$CRONTAB"
	[[ $1 =~ $re ]] && printf '%s' "${BASH_REMATCH[1]}"
	return 0
}

judge_preflight() { # $1: the unit's answer; $2: new artifact size (kB)
	local new_kb=$2 bad=0 key val g a
	local tpdata=0 persist=0 cron=0 include=0 guards=() added=()
	while IFS= read -r l; do
		key=${l%% *}
		val=${l#* }
		[ "$val" != "$l" ] || val=
		case $key in
		ARCH) pf_arch=$val ;;
		TPDATA) tpdata=$val ;;
		PERSIST) persist=$val ;;
		AVAIL) pf_avail=$val ;;
		RUNNING) pf_running=$val ;;
		MAC) pf_mac=$(printf '%s' "$val" | tr 'A-F' 'a-f') ;;
		OLD) read -r pf_old_form pf_old_md5 pf_old_kb <<<"$val" ;;
		SUPERVISE) pf_supervise+=("$val") ;;
		EXIT) pf_exit=$val ;;
		CRON) case $val in \#*) ;; *"$PERSIST"*) cron=1 ;; esac ;;
		INCLUDE) [ "$val" != "$PERSIST" ] || include=1 ;;
		GUARD)
			g=$(guard_of "$val")
			a=$(added_of "$val")
			[ -z "$g" ] || guards+=("$g")
			[ -z "$a" ] || added+=("$a")
			;;
		esac
	done <<<"$1"
	case $pf_arch in
	armv7*) ;;
	*) echo "  REFUSED: the unit is '${pf_arch:-unknown}', not armv7: wrong unit?"; return 1 ;;
	esac
	[ "$tpdata" = 1 ] || { echo "  REFUSED: no /tp_data mount: not a Deco X20?"; return 1; }
	[ "$persist" = 1 ] || { echo "  REFUSED: no $PERSIST: the root setup's persistence hook is missing; not creating one"; return 1; }
	if [ "$cron" != 1 ]; then
		echo "  REFUSED: $CRONTAB has no line running $PERSIST: nothing would restart a crashed agent (audit B3)"
		bad=1
	fi
	if [ ${#added[@]} -eq 0 ]; then
		echo "  REFUSED: $PERSIST does not re-add its cron line to $CRONTAB: after a reboot nothing supervises the agent"
		bad=1
	elif [ ${#guards[@]} -eq 0 ]; then
		echo "  REFUSED: $PERSIST appends to $CRONTAB without a grep guard: one more line every run (audit B2)"
		bad=1
	else
		for g in "${guards[@]}"; do
			for a in "${added[@]}"; do
				case $a in
				*"$g"*) ;;
				*)
					echo "  REFUSED: $PERSIST guards with grep '$g' but appends '$a', which does not contain it:"
					echo "           every run adds another cron line (audit B2). Change the guard to grep '${PERSIST%.sh}'"
					echo "           yourself; this script does not edit that logic"
					bad=1
					;;
				esac
			done
		done
	fi
	if [ "$include" != 1 ]; then
		echo "  REFUSED: uci has no firewall include for $PERSIST: nothing starts the agent at boot (audit B1, B4)"
		bad=1
	fi
	local free_after=$((pf_avail + pf_old_kb - new_kb))
	if [ "$free_after" -lt "$MIN_FREE_KB" ]; then
		echo "  REFUSED: /tp_data would keep $free_after kB free (has $pf_avail kB, old agent $pf_old_kb kB, new $new_kb kB); need $MIN_FREE_KB kB"
		bad=1
	fi
	if [ -n "$udeco_config" ]; then
		if [ -z "$pf_mac" ]; then
			echo "  WARNING: could not read the unit's MAC; $udeco_config not checked"
		elif tr 'A-F' 'a-f' <"$udeco_config" | grep -qF "$pf_mac"; then
			echo "  WARNING: $udeco_config lists $pf_mac: the off-device udeco models this unit too. Remove the unit"
			echo "           there (and its controller record) before the agent adopts it, or the controller sees one MAC twice"
		fi
	else
		echo "  note: no --udeco-config given: not checked whether the off-device udeco also models ${pf_mac:-this unit}"
	fi
	return $bad
}

# The read-only probe the unit runs (busybox sh). It prints only facts the
# verdict needs: never the persist file itself, just its crontab lines.
preflight_script() {
	cat <<EOF
echo "ARCH \$(uname -m)"
grep -q ' /tp_data ' /proc/mounts && echo "TPDATA 1" || echo "TPDATA 0"
[ -f $PERSIST ] && echo "PERSIST 1" || echo "PERSIST 0"
grep -F '$PERSIST' $CRONTAB 2>/dev/null | sed 's/^/CRON /'
[ -f $PERSIST ] && grep -F '$CRONTAB' $PERSIST | sed 's/^/GUARD /'
[ -f $PERSIST ] && grep -F -e '$START' -e '$MARK' $PERSIST | sed 's/^/SUPERVISE /'
[ -f $PERSIST ] && grep -cE '^exit([[:space:];]|\$)' $PERSIST | sed 's/^/EXIT /'
uci -q show firewall | sed -n "s/^firewall\\.[^.]*\\.path='\\(.*\\)'\\$/INCLUDE \\1/p"
echo "AVAIL \$(df -k /tp_data | tail -n 1 | awk '{print \$(NF-2)}')"
echo "MAC \$(cat /sys/class/net/br-lan/address 2>/dev/null)"
pidof udeco-ap >/dev/null 2>&1 && echo "RUNNING 1" || echo "RUNNING 0"
kb() { echo \$(( (\$(wc -c <"\$1") + 1023) / 1024 )); }
old=0
for f in $BIN $GZ $START $SUM; do [ -f \$f ] && old=\$((old + \$(kb \$f))); done
if [ -f $GZ ]; then echo "OLD gz \$(md5sum $GZ | cut -d' ' -f1) \$old"
elif [ -f $BIN ]; then echo "OLD bin \$(md5sum $BIN | cut -d' ' -f1) \$old"
else echo "OLD none - \$old"; fi
EOF
}

checklist() {
	cat <<EOF

Your part (audit R29; this script does none of it):
  - keep persist_shell.sh's cron guard grepping '${PERSIST%.sh}' (it must match the line it adds);
  - optionally test dropbear by its listener (netstat -ltn | grep -q ':22 ') instead of pgrep -f /data/dropbear;
  - turn off Auto Update in the Deco app, and make no Deco-app changes (no 'Remove Deco') while a unit is taken over;
  - reserve the Decos' IPs on the UCG;
  - migrate satellites first, then the master soon after;
  - optionally run /data/dropbear with -s (key-only);
  - TP-Link's lan address 192.168.0.1/22 is the UCG's: change it in the app before takeover if it lets you (R31).
EOF
}

if [ -n "$preflight_file" ]; then
	[ -r "$preflight_file" ] || die "--preflight-file $preflight_file: not readable"
	if judge_preflight "$(cat "$preflight_file")" "${PREFLIGHT_NEW_KB:-3100}"; then
		echo "preflight OK"
		exit 0
	fi
	exit 1
fi

cd "$(dirname "$0")/.."

build() {
	echo "building $OUT (linux/arm GOARM=7, static, stripped)"
	mkdir -p dist
	build_agent "$OUT" GOARCH=arm GOARM=7
	size=$(size_local "$OUT")
	bin_md5=$(md5_local "$OUT")
	echo "  $size bytes, md5 $bin_md5"
	rm -f "$OUT.gz"
	if [ "$size" -gt "$GZ_ABOVE" ]; then
		gzip -9 -n -c "$OUT" >"$OUT.gz"
		form=gz art=$OUT.gz
		echo "  over $GZ_ABOVE bytes: shipping $OUT.gz ($(size_local "$OUT.gz") bytes), unpacked to $RAMDIR at start"
	else
		form=bin art=$OUT
		echo "  shipping the plain binary"
	fi
	art_md5=$(md5_local "$art")
	art_kb=$(kb_local "$art")
}

if [ "$build_only" = 1 ]; then
	[ -z "$ip" ] || die "--build-only takes no unit address"
	build
	exit 0
fi

[ -n "$ip" ] || usage
is_ipv4 "$ip" || die "$ip: want the unit's IPv4 address"
for f in "$RESET_SRC" "$RESCUE_SRC"; do
	[ -r "$f" ] || die "$f: missing; it is shipped to the unit"
	sh -n "$f" || die "$f: sh -n fails"
done
if [ "$ip" != "$ALLOWED_HOST" ] && [ "$force_host" != 1 ]; then
	die "refusing $ip: only $ALLOWED_HOST is cleared for the agent (agent-design.md §4); pass --force-host to override"
fi
[ -r "$KEY" ] || die "ssh key $KEY not readable (set DECO_KEY)"

HOST=root@$ip
SSH=(ssh -i "$KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15)
# remote runs a busybox sh script (given on stdin) on the unit
remote() { "${SSH[@]}" "$HOST" 'sh -s'; }

build

# --- 2. preflight (read-only) ------------------------------------------------
echo "checking $HOST (read-only)"
pf_err=$(mktemp)
if ! pre=$(preflight_script | remote 2>"$pf_err"); then
	cat "$pf_err" >&2
	login_lock_hint "$(cat "$pf_err")"
	rm -f "$pf_err"
	die "preflight: ssh to $HOST failed"
fi
cat "$pf_err" >&2
rm -f "$pf_err"
new_kb=$((art_kb + 4 + $(kb_local "$RESET_SRC") + $(kb_local "$RESCUE_SRC"))) # + launcher, md5 file, helpers
if ! judge_preflight "$pre" "$new_kb"; then
	checklist
	die "preflight failed: nothing was changed on $ip"
fi
echo "  $pf_arch, /tp_data $pf_avail kB free, agent running: $pf_running, installed: $pf_old_form $pf_old_md5, MAC $pf_mac"
if [ "$preflight_only" = 1 ]; then
	echo "preflight OK (--preflight: nothing changed)"
	checklist
	exit 0
fi

# --- 3. agent -----------------------------------------------------------------
if [ "$pf_old_form" = "$form" ] && [ "$pf_old_md5" = "$art_md5" ]; then
	echo "agent unchanged on the unit"
else
	if [ "$pf_running" = 1 ] && [ "$no_start" = 1 ]; then
		die "an agent is running and --no-start was given: the new agent only fits once it has stopped"
	fi
	echo "replacing the agent ($pf_old_form $pf_old_md5 -> $form $art_md5)"
	# remove the launcher and the old agent first, so the supervise line
	# cannot start the old one while we wait; SIGTERM: the agent finishes
	# the job it is in and leaves Wi-Fi as it is. Never SIGKILL: that could
	# cut an apply in half. Only the agents: the rescue watchdog's
	# udeco-ap -rescue-sshd is left to the watchdog, which drains it when the
	# rescue closes. It may carry this very deploy, and SIGTERM keeps it
	# running while a session is open (cmd/udeco-ap drainRescueSSHD), so
	# waiting for it would time out with the launcher and the agent gone.
	remote <<STOPAGENT
set -e
mkdir -p $DIR
chmod 700 $DIR
rm -f $START $BIN $BIN.new $GZ $GZ.new $SUM
# and any self-update in flight (the launcher's files): this deploy is the agent now
rm -f $SUM.new $GZ.prev $SUM.prev $DIR/update-ready $DIR/update-trial $DIR/update-trial.starts $DIR/update-failed
rm -rf $RAMDIR
agents() {
	for p in \$(pidof udeco-ap); do
		case \$(tr '\\0' ' ' <\${UDECO_PROC:-/proc}/\$p/cmdline 2>/dev/null) in
		*-rescue-sshd*) ;;
		*) echo \$p ;;
		esac
	done
}
a=\$(agents)
if [ -n "\$a" ]; then
	kill -TERM \$a 2>/dev/null || true
	i=0
	while [ -n "\$(agents)" ]; do
		i=\$((i + 1))
		[ \$i -le $WAIT_EXIT ] || { echo "deco-ap: the agent did not exit within $WAIT_EXIT s; not killing it" >&2; exit 1; }
		sleep 1
	done
fi
STOPAGENT
	dst=$BIN
	[ "$form" = bin ] || dst=$GZ
	echo "  uploading $art_kb kB to $dst"
	"${SSH[@]}" "$HOST" "cat > $dst.new" <"$art"
	got=$(remote <<EOF
md5sum $dst.new | cut -d' ' -f1
EOF
)
	if [ "$got" != "$art_md5" ]; then
		remote <<EOF || true
rm -f $dst.new
EOF
		die "md5 mismatch on the unit (got $got, want $art_md5); removed the upload, NO agent is installed now"
	fi
	remote <<EOF
set -e
chmod 755 $dst.new
mv $dst.new $dst
EOF
	echo "  md5 verified on the unit, installed $dst"
fi

# ship SRC DST MODE: the local file SRC as DST on the unit, unless it is
# there already (same md5): uploaded beside it, its md5 checked, renamed
# into place. It sets shipped=1 when it wrote DST.
ship() {
	local src=$1 dst=$2 mode=$3 sum got
	sum=$(md5_local "$src")
	shipped=0
	got=$(remote <<EOF
md5sum $dst 2>/dev/null | cut -d' ' -f1
EOF
)
	if [ "$got" = "$sum" ]; then
		echo "  $dst unchanged"
		return 0
	fi
	"${SSH[@]}" "$HOST" "cat > $dst.new" <"$src"
	got=$(remote <<EOF
chmod $mode $dst.new
if [ "\$(md5sum $dst.new | cut -d' ' -f1)" != $sum ]; then rm -f $dst.new; echo bad; exit 0; fi
mv $dst.new $dst && sync && echo ok
EOF
)
	[ "$got" = ok ] || die "$dst: md5 mismatch on the unit; removed the upload"
	echo "  $dst written"
	shipped=1
}

# The reset wrapper and the rescue watchdog, which the launcher runs on
# every run, and the owner's rescue keys (--rescue-keys only; a file there
# is otherwise left as it is). A changed watchdog replaces the running
# one: the old one is stopped here and the launcher starts the new one.
echo "helpers in $DIR"
ship "$RESET_SRC" "$RESET" 755
ship "$RESCUE_SRC" "$RESCUE" 755 # udhcpc runs it too
if [ "$shipped" = 1 ]; then
	remote <<EOF
p=\$(cat $RUN/rescue-watch.pid 2>/dev/null)
[ -n "\$p" ] && case \$(tr '\\0' ' ' </proc/\$p/cmdline 2>/dev/null) in *rescue.sh\ watch*) kill \$p ;; esac
true
EOF
fi
if [ -n "$rescue_keys" ]; then
	keys_tmp=$(mktemp)
	printf '%s\n' "$keys_text" >"$keys_tmp"
	ship "$keys_tmp" "$KEYS" 600
	rm -f "$keys_tmp"
fi

# The launcher and the md5 it checks, rewritten on every deploy (an install
# from before the launcher has neither): persist_shell.sh's supervise line
# runs it every minute and at boot; it returns at once, and its run exits
# at once while an agent runs.
remote <<EOF
set -e
echo $bin_md5 >$SUM
cat >$START.tmp <<'LAUNCH'
#!/bin/sh
# udeco-ap launcher, written by deploy/deco-ap.sh. It never holds up its
# caller: persist_shell.sh runs it at boot from TP-Link's firewall include,
# in the foreground of S45firewall, and procd runs the boot scripts one at
# a time with no time limit, so a launcher that did not return would stop
# TP-Link's boot there (no S84 wanDetection: the Ethernet PHYs stay powered
# down; no /tmp/done_boot: TP-Link's reset button does nothing). Run any
# other way than "start.sh run", it starts its run detached and returns.
[ "\$1" = run ] || { ( sh $START run </dev/null >/dev/null 2>&1 & ); exit 0; }
# the run: the reset wrapper (a factory reset only after a long hold; it
# needs no agent and no done_boot) and the rescue watchdog (one at a time),
# then the agent unless it runs. A gzip-shipped agent is unpacked to ramfs
# ($RAMDIR) and checked against the md5 of the binary that was deployed
# before it is started.
[ -f $RESET ] && sh $RESET install </dev/null >/dev/null 2>&1
[ -f $RESCUE ] && ( sh $RESCUE watch </dev/null >/dev/null 2>&1 & )
# The agent's self-update (cmd/udeco-ap update_stock.go, internal/fwupdate
# agent.go): the agent stages $GZ.new and $SUM.new, writes
# $DIR/update-ready last and exits. With no agent running they are
# swapped in here: the running agent kept as $GZ.prev (a plain $BIN stays
# where it is: the gzip goes first) and $SUM.prev, then $DIR/update-trial
# says what to roll back to. Every step checks what is done already, so a
# power cut anywhere resumes at the next run. The new agent removes
# update-trial at its first reply under the device key; until then it is
# rolled back to the previous agent when 10 min of this boot have passed
# since this launcher first saw the trial ($RAMDIR/trial-since, on
# /proc/uptime), or when a 4th start is due (a crash loop, reboots:
# $DIR/update-trial.starts). The version rolled back goes to
# $DIR/update-failed, which the agent never takes again.
agents() {
	for p in \$(pidof udeco-ap); do
		case \$(tr '\\0' ' ' </proc/\$p/cmdline 2>/dev/null) in
		*-rescue-sshd*) ;;
		*) echo \$p ;;
		esac
	done
}
num() { case \$1 in '' | *[!0-9]*) echo \$2 ;; *) echo \$1 ;; esac; }
U=\$(num "\$(cut -d. -f1 \${UDECO_UPTIME:-/proc/uptime} 2>/dev/null)" 0)
rollback() {
	logger -t $TAG "launcher: the update trial of \$(sed -n 's/^version //p' $DIR/update-trial 2>/dev/null) failed (\$1): back to the previous agent" 2>/dev/null
	for p in \$(agents); do kill \$p 2>/dev/null; done
	i=0
	while [ -n "\$(agents)" ] && [ \$i -lt 15 ]; do sleep 1; i=\$((i + 1)); done
	for p in \$(agents); do kill -9 \$p 2>/dev/null; done
	sed -n 's/^version //p' $DIR/update-trial >$DIR/update-failed 2>/dev/null
	if grep -qx 'prev gz' $DIR/update-trial 2>/dev/null && [ -f $GZ.prev ]; then
		mv $GZ.prev $GZ
	elif ! grep -qx 'prev gz' $DIR/update-trial 2>/dev/null; then
		rm -f $GZ
	fi
	[ -f $SUM.prev ] && mv $SUM.prev $SUM
	rm -f $RAMDIR/udeco-ap $RAMDIR/trial-since $DIR/update-trial.starts
	rm -f $DIR/update-trial
}
if [ -f $DIR/update-ready ] && [ -z "\$(agents)" ]; then
	if [ ! -f $DIR/update-trial ]; then
		want=\$(cat $SUM.new 2>/dev/null)
		if [ ! -f $GZ.new ] || [ -z "\$want" ] || [ "\$(gunzip -c $GZ.new 2>/dev/null | md5sum | cut -d' ' -f1)" != "\$want" ]; then
			logger -t $TAG "launcher: the staged update does not unpack to its md5; dropped" 2>/dev/null
			rm -f $GZ.new $SUM.new $DIR/update-ready
		else
			prev=bin
			[ -f $GZ ] && prev=gz
			rm -f $GZ.prev $SUM.prev
			{ echo "version \$(sed -n 's/^version //p' $DIR/update-ready)"; echo "prev \$prev"; } >$DIR/update-trial.tmp
			echo 0 >$DIR/update-trial.starts
			mv $DIR/update-trial.tmp $DIR/update-trial
		fi
	fi
	if [ -f $DIR/update-trial ]; then
		if [ -f $GZ.new ]; then
			grep -qx 'prev gz' $DIR/update-trial && [ -f $GZ ] && [ ! -f $GZ.prev ] && mv $GZ $GZ.prev
			[ -f $SUM ] && [ ! -f $SUM.prev ] && mv $SUM $SUM.prev
			[ -f $SUM.new ] && mv $SUM.new $SUM
			mv $GZ.new $GZ
		fi
		rm -f $DIR/update-ready $RAMDIR/trial-since
		sync
		logger -t $TAG "launcher: \$(sed -n 's/^version //p' $DIR/update-trial) swapped in, on trial" 2>/dev/null
	fi
fi
if [ -f $DIR/update-trial ] && [ ! -f $DIR/update-ready ]; then
	mkdir -p $RAMDIR && chmod 700 $RAMDIR
	[ -f $RAMDIR/trial-since ] || echo \$U >$RAMDIR/trial-since
	since=\$(num "\$(cat $RAMDIR/trial-since 2>/dev/null)" \$U)
	if [ \$((U - since)) -ge 600 ]; then
		rollback "no reply under the device key within 10 min"
	elif [ -z "\$(agents)" ]; then
		n=\$((\$(num "\$(cat $DIR/update-trial.starts 2>/dev/null)" 0) + 1))
		if [ \$n -gt 3 ]; then
			rollback "\$((n - 1)) starts without a reply under the device key"
		else
			echo \$n >$DIR/update-trial.starts
		fi
	fi
fi
# an agent runs (the watchdog's udeco-ap -rescue-sshd is not one): done
for p in \$(pidof udeco-ap); do
	case \$(tr '\\0' ' ' </proc/\$p/cmdline 2>/dev/null) in
	*-rescue-sshd*) ;;
	*) exit 0 ;;
	esac
done
# no login lock outlives an agent that died without its SIGTERM path
# (docs/deco/features/login-lock.md): removed first, before anything that
# can end this run without a start, errors ignored (no lock, no iptables)
for T in iptables ip6tables; do
	for i in 1 2 3; do \$T -w -D INPUT -j UDECO-LOCK 2>/dev/null || break; done
	\$T -w -F UDECO-LOCK 2>/dev/null
	\$T -w -X UDECO-LOCK 2>/dev/null
done
B=$BIN
if [ -f $GZ ]; then
	B=$RAMDIR/udeco-ap
	want=\$(cat $SUM 2>/dev/null)
	[ -n "\$want" ] || exit 1
	if [ "\$(md5sum \$B 2>/dev/null | cut -d' ' -f1)" != "\$want" ]; then
		mkdir -p $RAMDIR && chmod 700 $RAMDIR || exit 1
		T=\$B.\$\$
		if ! gunzip -c $GZ >\$T || [ "\$(md5sum \$T | cut -d' ' -f1)" != "\$want" ]; then
			rm -f \$T
			logger -t $TAG "launcher: $GZ does not unpack to the deployed agent; not starting" 2>/dev/null
			exit 1
		fi
		chmod 755 \$T && mv \$T \$B
	fi
fi
[ -x \$B ] || exit 0
# the agent's log lives in RAM next to it, kept under 2 MB (the agent
# appends, so truncating is safe); the agent runs in the background, so
# this run ends at once, and agent.pid is the agent's own pid
mkdir -p $RAMDIR && chmod 700 $RAMDIR || exit 1
L=$RAMDIR/agent.log
if [ -f \$L ] && [ \$(wc -c <\$L) -gt 2097152 ]; then
	tail -c 262144 \$L >\$L.1; : >\$L
fi
logger -t $TAG "starting udeco-ap" 2>/dev/null
\$B -config $CFG </dev/null >>\$L 2>&1 &
echo \$! >$RAMDIR/agent.pid
LAUNCH
chmod 755 $START.tmp
mv $START.tmp $START
echo "launcher $START in place ($form agent)"
EOF

# --- 4. default config (observe mode), only if absent ------------------------
remote <<EOF
set -e
if [ -f $CFG ]; then
	echo "keeping the existing $CFG:"
	grep -E '"(takeover|apply|egress|inform_url|console_ip)"' $CFG | sed 's/^/  /' || true
	exit 0
fi
umask 077
cat >$CFG.tmp <<'JSON'
{
  "inform_url": "$inform_url",
  "console_ip": "$console_ip",
  "model": "UAL6",
  "sshd_port": 2222,
  "takeover": false,
  "apply": false,
  "egress": false,
  "log": "syslog"
}
JSON
mv $CFG.tmp $CFG
echo "wrote $CFG (observe mode: takeover, apply and egress false)"
EOF

# --controller-mac: controller_mac goes into a config that has none, as
# the first key after the opening brace (the config this script writes
# opens with "{" on a line of its own; any other shape is left alone)
if [ -n "$controller_mac" ]; then
	remote <<EOF
set -e
if grep -q '"controller_mac"' $CFG; then
	echo "keeping the controller_mac in $CFG:"
	grep '"controller_mac"' $CFG | sed 's/^/  /'
elif [ "\$(head -n 1 $CFG)" != "{" ]; then
	echo "$CFG does not open with a line '{': add \"controller_mac\": \"$controller_mac\" by hand"
else
	umask 077
	{ echo "{"; echo '  "controller_mac": "$controller_mac",'; tail -n +2 $CFG; } >$CFG.tmp
	mv $CFG.tmp $CFG
	echo "controller_mac $controller_mac added to $CFG (read at the agent's next start)"
fi
EOF
fi

# --- 5. supervise line in /data/persist_shell.sh -----------------------------
#
# persist_edit is the busybox sh program that puts the supervise line in
# the persist file, judged on the unit by the file itself (the preflight's
# SUPERVISE lines are only shown). A line of the file is the launcher's
# when it is not a comment and names $START or carries $MARK: each one
# (an older form, the foreground "[ -f ... ] && sh ..." that stopped
# TP-Link's boot at S45, a duplicate) goes, and $LINE takes the place of
# the first, or of the first top-level "exit" above it. With none, ADD=1
# (--edit-persist) puts $LINE before the first top-level "exit", or at the
# end; ADD=0 changes nothing and prints NOLINE. A launcher line of another
# shape (more than a guard, sh, the launcher, redirections and "&") is
# left alone and fails the edit: it may do something else too. Every other
# line must come out byte for byte the same, the new file must pass sh -n,
# and it is renamed into place; after that the file must have exactly one
# launcher line, $LINE, or the edit fails. UDECO_PERSIST (tests) names
# another file.
persist_edit() {
	cat <<PERSISTEDIT
P=\${UDECO_PERSIST:-$PERSIST}
T=\$P.udeco-tmp
START='$START'
MARK='$MARK'
LINE='$LINE'
[ -f "\$P" ] || { echo "deco-ap: no \$P" >&2; exit 1; }
awk -v start="\$START" -v mark="\$MARK" -v line="\$LINE" -v add="\$ADD" '
function ours(l, s) {
	s = l
	sub(/^[ \t]+/, "", s)
	if (substr(s, 1, 1) == "#") return 0
	return index(l, start) > 0 || index(l, mark) > 0
}
function known(l, s, i, o) {
	o = ""
	while ((i = index(l, start)) > 0) {
		o = o substr(l, 1, i - 1) "@S@"
		l = substr(l, i + length(start))
	}
	s = o l
	sub(/^[ \t]+/, "", s)
	sub(/[ \t]*#.*\$/, "", s)
	return s ~ re
}
BEGIN {
	g = "(\\\\[[ \t]+-[efx][ \t]+@S@[ \t]+\\\\]|test[ \t]+-[efx][ \t]+@S@)[ \t]*&&[ \t]*"
	r = "[ \t]+[0-9]*(<|>>|>)[ \t]*(&[0-9]+|[^ \t&;|<>]+)"
	re = "^(" g ")?((/bin/)?sh[ \t]+)?@S@(" r ")*[ \t]*&?\$"
}
{ l[NR] = \$0 }
ours(\$0) { o[NR] = 1; n++; if (!known(\$0)) bad = 1 }
END {
	if (bad) exit 3
	if (!n && !add) exit 4
	for (i = 1; i <= NR; i++) {
		if (!done && (o[i] || l[i] ~ /^exit([ \t;]|\$)/)) { print line; done = 1 }
		if (!o[i]) print l[i]
	}
	if (!done) print line
}
' "\$P" >"\$T"
rc=\$?
case \$rc in
0) ;;
3)
	rm -f "\$T"
	echo "deco-ap: \$P runs \$START in a line of its own shape; left alone. Make it exactly:" >&2
	echo "\$LINE" >&2
	exit 1
	;;
4) rm -f "\$T"; echo NOLINE; exit 0 ;;
*) rm -f "\$T"; echo "deco-ap: awk failed on \$P (\$rc)" >&2; exit 1 ;;
esac
# ours: the launcher lines of a file
ours() { grep -vE '^[[:space:]]*#' "\$1" | grep -F -e "\$START" -e "\$MARK"; }
if cmp -s "\$P" "\$T"; then
	rm -f "\$T"
	echo "supervise line already in \$P"
else
	# every other line unchanged, in order: dropbear/telnet byte for byte,
	# nothing else lost or added; comments that name the launcher too
	if [ "\$(grep -E 'dropbear|telnet' "\$P" | grep -vF -e "\$START" -e "\$MARK")" != "\$(grep -E 'dropbear|telnet' "\$T" | grep -vF -e "\$START" -e "\$MARK")" ] ||
		[ "\$(grep -vF -e "\$START" -e "\$MARK" "\$P")" != "\$(grep -vF -e "\$START" -e "\$MARK" "\$T")" ] ||
		[ "\$(grep -E '^[[:space:]]*#' "\$P" | grep -F -e "\$START" -e "\$MARK")" != "\$(grep -E '^[[:space:]]*#' "\$T" | grep -F -e "\$START" -e "\$MARK")" ] ||
		[ "\$(ours "\$T")" != "\$LINE" ]; then
		rm -f "\$T"
		echo "deco-ap: editing \$P would change other lines; left it alone" >&2
		exit 1
	fi
	if ! sh -n "\$T"; then
		rm -f "\$T"
		echo "deco-ap: \$P would not parse (sh -n); left it alone" >&2
		exit 1
	fi
	had=\$((\$(ours "\$P" | wc -l)))
	mode=\$(stat -c %a "\$P" 2>/dev/null || echo 755)
	chmod "\$mode" "\$T"
	mv "\$T" "\$P" && sync
	if [ "\$had" -gt 0 ]; then
		echo "supervise line written to \$P (it replaces \$had launcher line(s))"
	else
		echo "supervise line written to \$P (--edit-persist)"
	fi
fi
if [ "\$(ours "\$P")" != "\$LINE" ] || [ "\$(grep -cxF "\$LINE" "\$P")" != 1 ]; then
	echo "deco-ap: \$P does not have exactly one supervise line now:" >&2
	ours "\$P" >&2
	exit 1
fi
PERSISTEDIT
}

supervised=0 persist_ok=1
for l in "${pf_supervise[@]}"; do
	[ "$l" = "$LINE" ] && [ ${#pf_supervise[@]} = 1 ] && continue
	echo "  $PERSIST: $l"
done
if ! res=$({ echo "ADD=$edit_persist"; persist_edit; } | remote); then
	persist_ok=0
elif [ "$res" = NOLINE ]; then
	echo
	echo "SUPERVISION NEEDS YOUR APPROVAL. $PERSIST is yours and has no line running the launcher."
	if [ "$pf_exit" != 0 ]; then
		echo "Add this one line before its first top-level 'exit':"
	else
		echo "Add this one line at its end:"
	fi
	echo
	echo "$LINE"
	echo
	echo "or re-run with --edit-persist to have this script make exactly that change."
	echo "Until then nothing restarts the agent after a crash or a reboot."
else
	echo "$res"
	supervised=1
fi

# --- 6. start ----------------------------------------------------------------
# the rollback deletes the supervise line by its marker ($MARK, as the
# preflight finds it): here as a sed /pattern/, so without the "# " and
# with each "/" escaped
mark_re=${MARK#\# }
mark_re=${mark_re//\//\\/}
rollback="ssh -i $KEY root@$ip \"sed -i '/$mark_re/d' $PERSIST; rm -f $START; kill \\\$(pidof udeco-ap) 2>/dev/null; reboot\""
if [ "$persist_ok" != 1 ]; then
	echo "deco-ap: $PERSIST does not have exactly the one supervise line; NOT starting the agent" >&2
elif [ "$no_start" = 1 ]; then
	if [ "$supervised" = 1 ]; then
		echo "not starting (--no-start); the supervise line starts it within a minute"
	else
		echo "not starting (--no-start)"
	fi
else
	# the launcher every time: an agent that runs stays, and the run puts
	# the reset wrapper and the rescue watchdog in place either way
	remote <<EOF
running=\$(pidof udeco-ap)
sh $START </dev/null >/dev/null 2>&1
sleep 3
if [ -n "\$running" ]; then
	echo "agent already running (pid \$running)"
elif pidof udeco-ap >/dev/null 2>&1; then
	echo "agent running (pid \$(pidof udeco-ap))"
else
	echo "deco-ap: the agent is not running; its log:" >&2
fi
logread 2>/dev/null | grep '$TAG' | tail -n 15
EOF
fi
checklist
echo
echo "Rollback (one command: drops the supervise line and the launcher, stops the agent, reboots to stock TP-Link):"
echo "  $rollback"
[ "$persist_ok" = 1 ] || die "the supervise line in $PERSIST needs your hand (above); the agent was not started"

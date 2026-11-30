#!/bin/sh
# udeco-ap reset wrapper (internal/decosys/reset.sh)
#
# The one source of the Deco's reset-button handler: decosys go:embeds it
# (button.go: phase 1 and every Enforce put it in place), and
# deploy/deco-ap.sh ships it as /tp_data/udeco/reset.sh, which the launcher
# runs as "reset.sh install" at every boot, before the agent starts.
#
# procd's hotplug.json runs /etc/rc.button/reset for every button event,
# with ACTION (pressed, released), BUTTON and SEEN (milliseconds since the
# button's previous event) in the environment. TP-Link's script
# factory-resets on ACTION=pressed, and only once /tmp/done_boot exists: a
# boot that stalls before S99 leaves the button dead. This one decides on
# its own, from /proc/uptime (or SEEN) alone: never from /tmp/done_boot,
# the agent or anything under /tp_data.
#
#   held RESET_HOLD_MS (5 s) or more: udeco goes, all of it (the agent, its
#     watchdog and rescue sshd killed, its firewall chains and permanent
#     neighbours removed, its lines out of the persist file and the
#     crontab, /tp_data/udeco and its RAM directories deleted), then
#     TP-Link's script is put back and run with ACTION=pressed (its factory
#     reset), /tmp/done_boot made for it if the boot had not finished; a
#     unit that has not rebooted GRACE s after that script returns is
#     rebooted.
#   a shorter press (RESET_MIN_MS or more): the rescue request flag
#     /tmp/udeco/rescue-open (the break-glass SSH), nothing else.
#
# "reset.sh install" puts this script in place as /etc/rc.button/reset,
# saving the current script as /tmp/udeco/reset.tplink first unless it is
# a udeco wrapper already. Idempotent; needs no agent and no done_boot.
#
# /etc and /tmp are RAM: a reboot brings TP-Link's script back until the
# next install.

TAG=udeco-ap
MARKER='udeco-ap reset wrapper'
RESET_HOLD_MS=5000
RESET_MIN_MS=50
# test seams (internal/decosys/button_test.go); unset on a unit
R=${UDECO_RESET_ROOT:-}
GRACE=${UDECO_RESET_GRACE:-20}
FG=${UDECO_RESET_FG:-}

HANDLER=$R/etc/rc.button/reset
BACKUP=$R/tmp/udeco/reset.tplink
PRESS=$R/tmp/udeco-btn
RESCUE=$R/tmp/udeco/rescue-open
PERSIST=$R/data/persist_shell.sh
CRONTAB=$R/etc/crontabs/root
DIR=$R/tp_data/udeco
DONE_BOOT=$R/tmp/done_boot

log() { logger -t "$TAG" "reset button: $*" 2>/dev/null; }

# uptime_cs prints the uptime in centiseconds (/proc/uptime has two
# decimals).
uptime_cs() {
	[ -r "$R/proc/uptime" ] || return 1
	read -r up _ <"$R/proc/uptime" || return 1
	s=${up%%.*}
	f=${up#*.}00
	f=${f%"${f#??}"}
	case "$s$f" in '' | *[!0-9]*) return 1 ;; esac
	echo $((s * 100 + 1$f - 100))
}

# decimal strips the leading zeros of a number ($(( )) reads 010 as 8);
# fails on anything but digits.
decimal() {
	case "$1" in '' | *[!0-9]*) return 1 ;; esac
	n=${1#"${1%%[!0]*}"}
	echo "${n:-0}"
}

# hold_ms prints how long the button was held: from the uptime recorded at
# ACTION=pressed, else the kernel's SEEN (ms).
hold_ms() {
	if [ -f "$PRESS" ]; then
		t0=
		read -r t0 <"$PRESS"
		rm -f "$PRESS"
		if t0=$(decimal "$t0") && t1=$(uptime_cs) && [ "$t1" -ge "$t0" ]; then
			echo $(((t1 - t0) * 10))
			return 0
		fi
	fi
	decimal "${SEEN:-}"
}

# bounded runs a command with its output in a file, killed after s
# seconds (busybox has no timeout).
bounded() {
	s=$1 o=$2
	shift 2
	"$@" </dev/null >"$o" 2>/dev/null &
	p=$!
	(
		sleep "$s"
		kill -9 "$p" 2>/dev/null
	) </dev/null >/dev/null 2>&1 &
	w=$!
	wait "$p"
	rc=$?
	kill -9 "$w" 2>/dev/null
	wait "$w" 2>/dev/null
	return $rc
}

# stock_from copies a saved TP-Link script to $work: one that is there, not
# empty and not a udeco wrapper.
stock_from() {
	[ -s "$1" ] && ! grep -qF "$MARKER" "$1" && cp "$1" "$work" 2>/dev/null
}

# save_stock puts a copy of TP-Link's script at $work, out of every
# directory the removal deletes: the copy install saved, an older agent's
# (/etc/udeco), an overlay's /rom, or the squashfs under the ramfs /etc
# (a bind mount of /, which leaves /etc's ramfs out).
save_stock() {
	for f in "$BACKUP" "$R/etc/udeco/reset.tplink" "$R/rom/etc/rc.button/reset"; do
		stock_from "$f" && return 0
	done
	[ -z "$R" ] || return 1
	v=/tmp/tplink-rootview.$$
	mkdir -p "$v" || return 1
	ok=1
	if mount -o bind / "$v" 2>/dev/null; then
		stock_from "$v/etc/rc.button/reset" && ok=0
		umount "$v" 2>/dev/null
	fi
	rmdir "$v" 2>/dev/null
	return $ok
}

# udeco_pids prints the PIDs of udeco's processes: the agent (and its
# rescue sshd), anything run from /tp_data/udeco (the launcher, the
# rescue.sh watchdog) or /tmp/udeco-bin; with "sup", only the supervisors
# that would start the agent again. Never this script's own processes:
# not $$, not the removal's own subshell ($me, nuke: a backgrounded
# removal outlives the handler that was $$, and run as
# /tp_data/udeco/reset.sh its cmdline is one of udeco's), and none with
# their cmdline (its command substitutions).
udeco_pids() {
	self=$(tr '\000' ' ' 2>/dev/null </proc/${me:-$$}/cmdline)
	for d in "$R"/proc/[0-9]*; do
		p=${d##*/}
		[ "$p" != "$$" ] && [ "$p" != "${me:-}" ] || continue
		c=$(tr '\000' ' ' 2>/dev/null <"$d/cmdline") || continue
		[ -n "$c" ] && [ "$c" != "$self" ] || continue
		a0=${c%% *}
		if [ "$1" = sup ]; then
			case "$c" in */tp_data/udeco/rescue.sh* | */tp_data/udeco/start.sh*) echo "$p" ;; esac
			continue
		fi
		case "${a0##*/} $c" in
		"udeco-ap "* | *-rescue-sshd* | */tp_data/udeco/* | */tmp/udeco-bin/*) echo "$p" ;;
		esac
	done
}

# running: process $1 is there and not a zombie (one its parent has not
# reaped yet is gone for this purpose).
running() {
	kill -0 "$1" 2>/dev/null || return 1
	st=$(cat "/proc/$1/stat" 2>/dev/null) || return 0
	st=${st##*) }
	[ "${st%% *}" != Z ]
}

# stop_udeco kills the supervisors at once, then SIGTERMs the rest and
# SIGKILLs what still runs 5 s later.
stop_udeco() {
	for p in $(udeco_pids sup); do
		kill -9 "$p" 2>/dev/null && log "killed udeco's supervisor $p"
	done
	pids=$(udeco_pids)
	[ -n "$pids" ] || return 0
	log "stopping udeco's processes:" $pids
	kill $pids 2>/dev/null
	i=0
	while :; do
		alive=
		for p in $pids; do
			running "$p" && alive="$alive $p"
		done
		[ -n "$alive" ] || return 0
		[ $i -lt 5 ] || break
		sleep 1
		i=$((i + 1))
	done
	log "killing what did not stop:$alive"
	kill -9 $alive 2>/dev/null
}

# drop_lines deletes the lines of file $1 that have the text $2 ($3: the
# same as a sed regex), every other line byte for byte as it was: through a
# copy beside it (same mode) and a rename.
drop_lines() {
	[ -f "$1" ] && grep -qF "$2" "$1" || return 0
	t=$1.udeco-tmp
	if cp -p "$1" "$t" && sed "/$3/d" "$1" >"$t" && mv -f "$t" "$1"; then
		log "removed udeco's lines from ${1#"$R"}"
	else
		rm -f "$t"
		log "could not remove udeco's lines from ${1#"$R"}"
	fi
}

# unhook takes udeco out of what starts it: the persist file the firewall
# include sources at boot (and cron every minute), and the crontab.
unhook() {
	drop_lines "$PERSIST" /tp_data/udeco '\/tp_data\/udeco'
	if [ -f "$CRONTAB" ] && grep -qF udeco "$CRONTAB"; then
		drop_lines "$CRONTAB" udeco udeco
		echo root >>"${CRONTAB%/*}/cron.update" 2>/dev/null
	fi
}

# fw_table removes udeco's chains (UDECO-*: UDECO-IN, -OUT and -LOCK of
# decosys, the Wi-Fi packages' UDECO-G*, -BGA, -RRB, -PARP, -MDNS) from one
# iptables/ip6tables table: the jumps into them by rule number (the last
# first, so the numbers before stay valid), then the chains.
fw_table() {
	b=$1 t=$2 f=$work.fw
	bounded 5 "$f" "$b" -w -t "$t" -S || {
		rm -f "$f"
		return 0
	}
	awk '$1 == "-A" {
		n[$2]++
		if ($2 !~ /^UDECO-/) for (i = 3; i < NF; i++) if (($i == "-j" || $i == "-g") && $(i + 1) ~ /^UDECO-/) { r[++k] = $2 " " n[$2]; break }
	}
	END { for (i = k; i > 0; i--) print r[i] }' "$f" >"$f.jumps"
	while read -r c n; do
		bounded 5 /dev/null "$b" -w -t "$t" -D "$c" "$n"
	done <"$f.jumps"
	chains=$(awk '$1 == "-N" && $2 ~ /^UDECO-/ { print $2 }' "$f")
	for c in $chains; do bounded 5 /dev/null "$b" -w -t "$t" -F "$c"; done
	for c in $chains; do bounded 5 /dev/null "$b" -w -t "$t" -X "$c"; done
	[ -z "$chains" ] || log "removed $b -t $t chains" $chains
	rm -f "$f" "$f.jumps"
}

# eb_table is fw_table for an ebtables table (ebtables -L: a "Bridge
# chain: NAME, ..." line, then its rules).
eb_table() {
	t=$1 f=$work.eb
	bounded 5 "$f" ebtables -t "$t" -L || {
		rm -f "$f"
		return 0
	}
	awk '/^Bridge table:/ { next }
	/^Bridge chain:/ { c = $3; sub(/,$/, "", c); n = 0; next }
	c != "" && NF {
		n++
		if (c !~ /^UDECO-/) for (i = 1; i < NF; i++) if ($i == "-j" && $(i + 1) ~ /^UDECO-/) { r[++k] = c " " n; break }
	}
	END { for (i = k; i > 0; i--) print r[i] }' "$f" >"$f.jumps"
	while read -r c n; do
		bounded 5 /dev/null ebtables -t "$t" -D "$c" "$n"
	done <"$f.jumps"
	chains=$(awk '/^Bridge chain: UDECO-/ { c = $3; sub(/,$/, "", c); print c }' "$f")
	for c in $chains; do bounded 5 /dev/null ebtables -t "$t" -F "$c"; done
	for c in $chains; do bounded 5 /dev/null ebtables -t "$t" -X "$c"; done
	[ -z "$chains" ] || log "removed ebtables -t $t chains" $chains
	rm -f "$f" "$f.jumps"
}

# unneigh deletes the permanent neighbour entries (udeco pins the
# controller's MAC with one; TP-Link's software adds none).
unneigh() {
	f=$work.neigh
	bounded 5 "$f" ip neigh show nud permanent || {
		rm -f "$f"
		return 0
	}
	awk '$2 == "dev" { print $1, $3 }' "$f" >"$f.del"
	while read -r a d; do
		bounded 5 /dev/null ip neigh del "$a" dev "$d" && log "removed the permanent neighbour $a on $d"
	done <"$f.del"
	rm -f "$f" "$f.del"
}

# nuke removes udeco from the unit and hands it to TP-Link's script.
# Order: out of the persist file and the crontab first (cron's run of the
# persist file every minute can start nothing after that), then the
# processes, /tp_data/udeco (again after the second stop: an agent that
# was still running may have written there), each flash change synced at
# once (a power cycle during the firewall cleanup must not bring udeco
# back).
nuke() {
	# this subshell's own pid (/proc/self is the shell that opens the
	# redirection); $$ is the handler's, which a background run outlives
	me=
	read -r me _ 2>/dev/null </proc/self/stat
	case "$me" in *[!0-9]*) me= ;; esac
	work=$R/tmp/tplink-reset.$$
	if save_stock; then
		log "TP-Link's reset script saved as ${work#"$R"}"
	else
		rm -f "$work"
		log "TP-Link's reset script not found: removing udeco, then a reboot (which brings it back)"
	fi
	unhook
	sync
	stop_udeco
	rm -rf "$DIR" && log "removed ${DIR#"$R"}"
	sync
	stop_udeco # anything a supervisor started meanwhile
	rm -rf "$DIR"
	sync
	for b in iptables ip6tables; do
		for t in filter nat mangle raw; do fw_table "$b" "$t"; done
	done
	for t in filter nat broute; do eb_table "$t"; done
	unneigh
	rm -rf "$R"/tmp/udeco* "$R"/etc/udeco "$R"/var/run/udeco*
	log "removed udeco's RAM directories"
	if [ ! -s "$work" ]; then
		log "rebooting (press the button again for TP-Link's factory reset)"
		reboot
		return
	fi
	t=$R/etc/rc.button/.reset.udeco-tmp
	if cp "$work" "$t" && chmod 755 "$t" && mv -f "$t" "$HANDLER"; then
		log "TP-Link's reset script is back in ${HANDLER#"$R"}"
	else
		rm -f "$t"
		log "could not put TP-Link's reset script back; running it from ${work#"$R"}"
	fi
	if [ ! -e "$DONE_BOOT" ]; then
		: >"$DONE_BOOT"
		log "the boot had not finished: made ${DONE_BOOT#"$R"} for TP-Link's script"
	fi
	log "running TP-Link's reset script with ACTION=pressed (its factory reset)"
	ACTION=pressed BUTTON=reset sh "$work" </dev/null >/dev/null 2>&1
	rc=$?
	if [ "$rc" -eq 0 ]; then
		log "TP-Link's reset script returned 0; rebooting unless the unit does within ${GRACE}s"
	else
		log "TP-Link's reset script FAILED ($rc): its factory reset may not have run; udeco is gone, so after the reboot hold the button again for TP-Link's own reset (rebooting unless the unit does within ${GRACE}s)"
	fi
	sleep "$GRACE"
	log "no reboot after TP-Link's reset script: rebooting"
	reboot
}

# install_wrapper puts this script in place (see the top).
install_wrapper() {
	src=$0
	d=${HANDLER%/*}
	[ -d "$d" ] && [ -s "$src" ] || return 1
	if [ -f "$HANDLER" ] && cmp -s "$src" "$HANDLER"; then
		return 0
	fi
	if [ -f "$HANDLER" ] && ! grep -qF "$MARKER" "$HANDLER"; then
		mkdir -p "${BACKUP%/*}" &&
			cp "$HANDLER" "$BACKUP.tmp" && chmod 755 "$BACKUP.tmp" && mv -f "$BACKUP.tmp" "$BACKUP" || {
			rm -f "$BACKUP.tmp"
			log "could not save TP-Link's script; wrapper not installed"
			return 1
		}
	fi
	t=$d/.reset.udeco-tmp
	if cp "$src" "$t" && chmod 755 "$t" && mv -f "$t" "$HANDLER"; then
		log "wrapper installed (hold ${RESET_HOLD_MS} ms: udeco removed, then TP-Link's factory reset)"
		return 0
	fi
	rm -f "$t"
	log "could not install the wrapper"
	return 1
}

case "${1:-}" in
install)
	install_wrapper
	exit $?
	;;
esac

[ "${BUTTON:-reset}" = reset ] || exit 0
case "${ACTION:-}" in
pressed)
	t=$(uptime_cs) && echo "$t" >"$PRESS"
	log "pressed (a hold of ${RESET_HOLD_MS} ms removes udeco, then TP-Link's factory reset; a shorter press opens the rescue SSH)"
	;;
released)
	if ! ms=$(hold_ms); then
		log "released, hold time unknown (no press seen, no SEEN): ignored"
	elif [ "$ms" -ge "$RESET_HOLD_MS" ]; then
		log "held ${ms} ms: removing udeco, then TP-Link's factory reset"
		if [ -n "$FG" ]; then
			nuke
		else
			nuke </dev/null >/dev/null 2>&1 &
		fi
	elif [ "$ms" -ge "$RESET_MIN_MS" ]; then
		if mkdir -p "${RESCUE%/*}" && : >"$RESCUE"; then
			log "held ${ms} ms: rescue SSH requested (${RESCUE#"$R"})"
		else
			log "held ${ms} ms: could not request the rescue SSH"
		fi
	else
		log "held ${ms} ms: ignored (a bounce)"
	fi
	;;
esac
exit 0

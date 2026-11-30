#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
#
# The rescue watchdog of a Deco X20 (busybox ash, stock firmware 1.3.0).
# deploy/deco-ap.sh ships it as /tp_data/udeco/rescue.sh and the launcher
# (start.sh) starts "rescue.sh watch" detached on every run; one watch runs
# at a time (flock on $A/rescue-watch, a lock directory without flock). It
# needs nothing of the agent: it is the way back in when the agent, or
# TP-Link's own boot, is stuck, and the unit is remote.
#
# Every EVERY s (15) the watch installs the reset wrapper again ($D/reset.sh
# install: a factory reset only after a long hold, from boot on, agent or
# not), then opens the rescue while one of these holds:
#   - $A/rescue-open exists (touch it to ask for the rescue);
#   - "rescue_open": "always" in the agent's config (conf: $D/udeco-ap.json,
#     else udeco firmware's image config, as the agent itself picks it);
#   - STALL s (300) of uptime and no /tmp/done_boot: TP-Link's boot is
#     stuck before S84 wanDetection, the one boot script that powers the
#     Ethernet PHYs up;
#   - STALL s of uptime and the agent's heartbeat $A/hb (its uptime at its
#     last tick) missing or SILENT s (180) old: the agent is dead or hung;
#   - br-lan without a routable IPv4 (none but 169.254, none but other
#     hosts') for NOADDR s (300), counted from the first pass that saw
#     none ($A/noaddr): DHCP is dead or gives nothing, and the unit is only
#     reachable over link-local (169.254.<MAC byte 5>.<MAC byte 6>, fe80::).
# Opening does, on every pass while it holds (each step does nothing when
# its work is done):
#   - once TP-Link's boot is done (/tmp/done_boot) or HOLD s (600, decosys
#     BootHoldMax: the agent's own PHY repair waits as long) have passed,
#     whatever the reason (an early "always" or a request at S45 leaves
#     TP-Link's boot alone):
#     - takes the addresses of other hosts off br-lan: TP-Link's lan
#       default 192.168.0.1 (netifd's 192.168.0.1/22 until S47 smartipd
#       replaces it, audit B5), the inform host and console_ip, the default
#       gateway. Holding one, the unit answers ARP for the UCG's address.
#       Only once another address is there (169.254.<MAC byte 5>.<MAC byte
#       6>/16 added first when none is), as the agent's decosys
#       addrReplaceStep does;
#     - powers up each Ethernet PHY that ethctl reports powered down, the
#       ports TP-Link's phyLinkUp powers up (`ethctl <port> phy-power up`,
#       the eth ports of /etc/profile.d's interfaces; else
#       /sys/class/net's), unless br-lan still holds such an address;
#     - with no address on br-lan but a 169.254 one: one DHCP try every
#       DHCP_EVERY s (300; udhcpc with this script, which sets the address
#       and nothing else, and an empty PATH, so TP-Link's udhcpc cannot run
#       its `ubus send smartip`), then 169.254.<MAC byte 5>.<MAC byte 6>/16;
#       a lease from that try takes the 169.254 address off again. The
#       try is one-shot (nothing renews it): with no lease file of the
#       agent's ($A/lease.json) the address goes in $A/lease.json.held,
#       so the agent's DHCP client (udeco firmware) takes it over and its
#       first bind removes it when the new lease is another address;
#   - with the agent dead or silent: removes its login lock (UDECO-LOCK);
#   - accepts tcp rescue_port (default 2022, from the agent's config) on
#     br-lan: a rule inserted at INPUT 1 when missing, IPv4 from anywhere
#     on the LAN, IPv6 from fe80::/10 only;
#   - with no agent running: starts `udeco-ap -rescue-sshd -config <the
#     agent's config>`, the agent's own key-only rescue server
#     ($D/rescue_authorized_keys);
#   - with an agent running and no routable IPv4 (the last reason): starts
#     the same server on LLPORT (2023; the next port up that is neither
#     rescue_port nor sshd_port) beside the agent's, and accepts that
#     port: a way in over link-local that does not hang on the agent's own
#     rescue opening;
#   - a server it started on the port it wants that has ended since is one
#     line in $D/events.log with its log's tail ($A/rescue-sshd.log), then
#     started again quietly on every pass until one has run KEPT s (3600):
#     a server that keeps dying, however long each one lives, is at most a
#     line an hour on flash. The server writes its listener's state to the
#     event log only when it differs from the one an earlier server on that
#     port noted ($A/rescue-sshd.noted.<port>; a close forgets them).
# Stopping a rescue server (the port it wants changed: the agent stopped or
# started; or the rescue closed) drains it: SIGTERM closes its listener at
# once, the watch forgets it ($A/rescue-sshd.draining), its log moves to
# $A/rescue-sshd.drained.log, and it ends by itself once its open sessions
# did (an idle one after 30 min, at most 1 h: cmd/udeco-ap
# drainRescueSSHD), so the owner's session survives; it is killed only when
# it still runs DRAIN s (3660) later. A server that a SIGTERM from
# elsewhere stopped (the owner's kill) takes itself out of the pid file
# the same way, so the watch starts a new one on the next pass. The agent
# deploy (deploy/deco-ap.sh) never stops it.
# Once no reason holds, the rescue closes: the rescue server the watch
# started is drained. The rule, the PHYs and the address stay. Opening,
# closing and a change of reason are one line each in $D/events.log. Its
# writers (this watch, the agent, a rescue server) append one line each
# and take turns on $A/events.lock (flock, where busybox has it) for the
# rare trim to its newest half.
#
# It never hands the unit back to TP-Link and never reboots it.
# Stop: rm $D/rescue.sh (the watch ends at its next pass).
#
#   rescue.sh watch    the loop (the launcher starts it)
#   rescue.sh tick     one pass, by hand
umask 077
D=${UDECO_D:-/tp_data/udeco}
IMAGE_CONF=${UDECO_IMAGE_CONF:-/etc/udeco/udeco-ap.json} # udeco firmware's image config (/etc/init.d/udeco IMAGE_CONF); stock has none
A=${UDECO_A:-/tmp/udeco}     # the agent's run directory
R=${UDECO_R:-/tmp/udeco-bin} # the launcher's: the unpacked agent
UP=${UDECO_UPTIME:-/proc/uptime}
PROC=${UDECO_PROC:-/proc}
NET=${UDECO_NET:-/sys/class/net}
DONE=${UDECO_DONE:-/tmp/done_boot}
EVERY=${UDECO_EVERY:-15}
TAG=udeco-ap # the agent's syslog tag (decosys.SyslogTag)
BR=br-lan
PORT=2022 # rescue_port's default (cmd/udeco-ap config.go)
LLPORT=2023 # the link-local rescue beside a running agent (the next port up when rescue_port or sshd_port is 2023)
DRAIN=3660  # a stopped rescue server still running this long is killed (cmd/udeco-ap rescueSSHDDrainMax and a minute)
KEPT=3600   # a rescue server running this long has kept running: its next end is an event again
STALL=300
SILENT=180
NOADDR=300 # br-lan without a routable IPv4 this long (cmd/udeco-ap rescueNoAddr)
HOLD=600       # decosys.BootHoldMax
DHCP_EVERY=300 # a DHCP try at most this often
GATEWAY=192.168.0.1 # TP-Link's lan default (netifd before smartipd, audit B5)
PATH=$PATH:/usr/sbin:/usr/bin:/sbin:/bin

upt() { cut -d. -f1 $UP 2>/dev/null; }
log() { logger -t $TAG "rescue: $*" 2>/dev/null; }

# event: one line in the agent's event ring, as the agent writes it
# ("<UTC time or unsynced> up=<s> <what>"), kept under its 64 KiB. The
# agent and a rescue server write it too (cmd/udeco-ap eventLog): each
# appends its line (O_APPEND: no line of another's is lost), and the trim
# runs under the flock on $A/events.lock they take; a busybox without
# flock trims through a temporary file of its own ($$), never another's.
event() {
	log "$*"
	ts=unsynced
	[ "$(date -u +%Y 2>/dev/null)" -ge 2026 ] 2>/dev/null && ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
	mkdir -p $D $A
	l="$ts up=$(upt) rescue: $*"
	if command -v flock >/dev/null 2>&1; then
		{
			flock 8
			event_add "$l" $D/events.log.tmp
		} 8>>$A/events.lock
	else
		event_add "$l" $D/events.log.$$.tmp
	fi
}

# event_add LINE TMP: LINE appended to the ring, cut to its newest half
# (through TMP) past 64 KiB
event_add() {
	echo "$1" >>$D/events.log
	if [ "$(wc -c <$D/events.log)" -gt 65536 ]; then
		tail -c 32768 $D/events.log | sed 1d >$2 && mv $2 $D/events.log
	fi
}

cmdline() { tr '\0' ' ' <$PROC/$1/cmdline 2>/dev/null; }

# agent: the agent's pids (a udeco-ap -rescue-sshd is not the agent)
agent() {
	for p in $(pidof udeco-ap 2>/dev/null); do
		case $(cmdline $p) in *-rescue-sshd*) ;; *) echo $p ;; esac
	done
}

# sshd: the pid of the rescue server this watch started, if it runs
sshd() {
	p=$(cat $A/rescue-sshd.pid 2>/dev/null)
	[ -n "$p" ] && kill -0 "$p" 2>/dev/null || return 1
	case $(cmdline $p) in *-rescue-sshd*) echo $p ;; *) return 1 ;; esac
}

# conf: sets C to the agent's config, the file the agent reads: $D's,
# else the image's when it has one (udeco firmware: /etc/init.d/udeco
# passes it with -config then; tools/deco-fw/build.sh --config). Worked
# out at every use: a config put in $D later wins at once.
conf() {
	C=$D/udeco-ap.json
	[ -f $C ] || [ ! -f $IMAGE_CONF ] || C=$IMAGE_CONF
}

# cfg KEY: the value of a word-like key of the agent's config, quoted or
# not, by sed alone (no JSON parser on the unit)
cfg() {
	conf
	sed -n "s/.*\"$1\"[[:space:]]*:[[:space:]]*\"\{0,1\}\([A-Za-z0-9_]*\).*/\1/p" $C 2>/dev/null | head -n 1
}

# cfgnum KEY: the value of a number key, empty unless it is a bare whole
# number (a quoted one, 2023.0 or 2e3 the agent refuses, and the rescue
# server takes as absent: cmd/udeco-ap rescueSSHDConfig). The key's last
# value wins, as in the server's JSON decoding.
cfgnum() {
	conf
	sed -n "s/.*\"$1\"[[:space:]]*:[[:space:]]*//p" $C 2>/dev/null | tail -n 1 |
		sed -n 's/^\(-\{0,1\}[0-9][0-9]*\)\([^0-9.eE].*\)\{0,1\}$/\1/p'
}

# cfgstr KEY: the value of a string key of the agent's config, as it is
cfgstr() {
	conf
	sed -n "s/.*\"$1\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" $C 2>/dev/null | head -n 1
}

# ipv4 S: S when it is a dotted IPv4 address
ipv4() {
	case $1 in
	*[!0-9.]* | *..* | .* | *. | *.*.*.*.*) return 1 ;;
	*.*.*.*) echo "$1" ;;
	*) return 1 ;;
	esac
}

# others: the IPv4 addresses of other hosts that br-lan must not hold
others() {
	u=$(cfgstr inform_url)
	u=${u#*://}
	u=${u%%/*}
	echo $GATEWAY $(ipv4 "${u%%:*}") $(ipv4 "$(cfgstr console_ip)") \
		$(ip -4 route show default 2>/dev/null | sed -n 's/.* via \([0-9.]*\).*/\1/p' | head -n 1)
}

# port: rescue_port as the rescue server takes it (cmd/udeco-ap
# rescueSSHDConfig): 1-65535, never 22 nor an explicit sshd_port (the
# agent refuses that config, the server serves PORT); else PORT
port() {
	p=$(cfgnum rescue_port)
	case $p in '' | 0* | *[!0-9]*) p=$PORT ;; esac
	[ ${#p} -le 5 ] && [ "$p" -le 65535 ] || p=$PORT
	[ "$p" != 22 ] && [ "$p" != "$(cfgnum sshd_port)" ] || p=$PORT
	echo $p
}

# llport: the link-local rescue's port, LLPORT or the next one up that is
# neither 22, nor the agent's rescue_port, nor an explicit sshd_port (the
# server refuses those, cmd/udeco-ap rescueSSHD; an absent sshd_port's
# defaults, 22 and 2222, never meet it)
llport() {
	r=$(port) s=$(cfgnum sshd_port) p=$LLPORT
	while [ $p = 22 ] || [ $p = "$r" ] || [ $p = "$s" ]; do p=$((p + 1)); done
	echo $p
}

# routable: br-lan holds an address of its own beyond link-local
routable() { [ -n "$(own_addrs | grep -v '^169\.254\.')" ]; }

# noaddr UPTIME: how long br-lan has had no routable IPv4 (empty: it has
# one), counted from the first pass that saw none ($A/noaddr)
noaddr() {
	if routable; then
		rm -f $A/noaddr
		return 0
	fi
	s=$(cat $A/noaddr 2>/dev/null)
	case $s in '' | *[!0-9]*) s= ;; esac
	if [ -z "$s" ] || [ "$1" -lt "$s" ]; then
		mkdir -p $A
		echo $1 >$A/noaddr
		s=$1
	fi
	echo $(($1 - s))
}

# eth: the Ethernet ports, as TP-Link's get_all_eth_names lists them
eth() {
	i=0 l=
	while [ $i -lt 8 ]; do
		t=$(uci -c /etc/profile.d get interfaces.@interface[$i].type 2>/dev/null)
		[ -n "$t" ] || break
		[ "$t" = eth ] && l="$l $(uci -c /etc/profile.d get interfaces.@interface[$i].name 2>/dev/null)"
		i=$((i + 1))
	done
	[ -n "$(echo $l)" ] || l=$(ls $NET 2>/dev/null | grep -x 'eth[0-9]*')
	echo $l
}

# phy_up: TP-Link's phyLinkUp for each port reported powered down (one
# that reads "up" is left alone: a missing carrier there is the cable)
phy_up() {
	command -v ethctl >/dev/null 2>&1 || return 0
	for e in $(eth); do
		case $(ethctl $e phy-power 2>&1) in
		*"status is up"*) ;;
		*) ethctl $e phy-power up >/dev/null 2>&1 && did="$did, $e powered up" ;;
		esac
	done
}

# addrs: br-lan's IPv4 addresses, a.b.c.d/n each
addrs() { ip -4 addr show dev $BR 2>/dev/null | sed -n 's/^[[:space:]]*inet \([0-9.]*\/[0-9]*\).*/\1/p'; }

# own_addrs: br-lan's addresses that are not other hosts' (others);
# bad_addrs: the ones that are
own_addrs() {
	o=" $(others) "
	for a in $(addrs); do
		case $o in *" ${a%/*} "*) ;; *) echo $a ;; esac
	done
}
bad_addrs() {
	o=" $(others) "
	for a in $(addrs); do
		case $o in *" ${a%/*} "*) echo $a ;; esac
	done
}

masklen() {
	n=0
	for o in $(echo "$1" | tr . ' '); do
		case $o in
		255) n=$((n + 8)) ;; 254) n=$((n + 7)) ;; 252) n=$((n + 6)) ;;
		248) n=$((n + 5)) ;; 240) n=$((n + 4)) ;; 224) n=$((n + 3)) ;;
		192) n=$((n + 2)) ;; 128) n=$((n + 1)) ;;
		esac
	done
	[ $n -gt 0 ] || n=24
	echo $n
}

# llcidr: br-lan's link-local address, 169.254.<MAC byte 5>.<MAC byte
# 6>/16 (nothing without a MAC)
llcidr() {
	m=$(cat $NET/$BR/address 2>/dev/null)
	x=$(echo "$m" | cut -d: -f5) y=$(echo "$m" | cut -d: -f6)
	case $x$y in '' | *[!0-9a-fA-F]*) return 0 ;; esac
	x=$((0x$x)) y=$((0x$y))
	# 169.254.0.0/24 and 169.254.255.0/24 are reserved (RFC 3927)
	[ $x -ge 1 ] || x=1
	[ $x -le 254 ] || x=254
	echo 169.254.$x.$y/16
}

# linklocal: the link-local address on br-lan
linklocal() {
	ll=$(llcidr)
	[ -n "$ll" ] || return 0
	ip addr add $ll dev $BR 2>/dev/null && did="$did, $BR $ll"
}

# lan_clean: the other hosts' addresses off br-lan, once it has one of its
# own (a 169.254 one added for that when it has none); fails while one is
# left
lan_clean() {
	bad=$(bad_addrs)
	[ -n "$bad" ] || return 0
	[ -n "$(own_addrs)" ] || linklocal
	if [ -z "$(own_addrs)" ]; then
		did="$did, $BR keeps $(echo $bad) (no other address: Ethernet left powered down)"
		return 1
	fi
	for a in $bad; do
		ip addr del $a dev $BR 2>/dev/null && did="$did, $BR $a removed (another host's address)"
	done
	[ -z "$(bad_addrs)" ]
}

# lan_ipv4: an address to reach the unit at: DHCP once every DHCP_EVERY s
# while br-lan has no address but a 169.254 one, else 169.254 (linklocal);
# a lease takes the link-local address off again (the agent's link-local
# guard does the same: an address left ahead of the lease would be
# reported as the unit's)
lan_ipv4() {
	[ -z "$(own_addrs | grep -v '^169\.254\.')" ] || return 0
	now=$1 last=$(cat $A/rescue-dhcp 2>/dev/null)
	case $last in '' | *[!0-9]*) last= ;; esac
	if [ -z "$last" ] || [ $((now - last)) -ge $DHCP_EVERY ] || [ "$now" -lt "$last" ]; then
		mkdir -p $A
		echo $now >$A/rescue-dhcp
		# an empty PATH for udhcpc: TP-Link's patched one runs `ubus send
		# smartip` (and routes) through system(); its script gets PATH back
		u=$(command -v udhcpc) &&
			env PATH=/dev/null UDECO_PATH="$PATH" "$u" -i $BR -n -q -t 3 -T 3 -p $A/udhcpc-rescue.pid -s $D/rescue.sh </dev/null >/dev/null 2>&1 9>&-
		if [ -n "$(own_addrs | grep -v '^169\.254\.')" ]; then
			did="$did, $BR address by DHCP"
			ll=$(llcidr)
			if [ -n "$ll" ] && addrs | grep -qxF "$ll"; then
				ip addr del $ll dev $BR 2>/dev/null && did="$did, $ll off"
			fi
			return 0
		fi
	fi
	[ -n "$(own_addrs)" ] || linklocal
}

# unlock: the launcher's removal of the login lock
unlock() {
	for T in iptables ip6tables; do
		for i in 1 2 3; do $T -w -D INPUT -j UDECO-LOCK 2>/dev/null || break; done
		$T -w -F UDECO-LOCK 2>/dev/null
		$T -w -X UDECO-LOCK 2>/dev/null
	done
	return 0
}

locked() { iptables -w -S UDECO-LOCK >/dev/null 2>&1 || ip6tables -w -S UDECO-LOCK >/dev/null 2>&1; }

# accept PORT: the rescue port open on br-lan
accept() {
	iptables -w -C INPUT -i $BR -p tcp --dport $1 -j ACCEPT 2>/dev/null ||
		{ iptables -w -I INPUT 1 -i $BR -p tcp --dport $1 -j ACCEPT 2>/dev/null && did="$did, tcp $1 accepted"; }
	ip6tables -w -C INPUT -i $BR -s fe80::/10 -p tcp --dport $1 -j ACCEPT 2>/dev/null ||
		{ ip6tables -w -I INPUT 1 -i $BR -s fe80::/10 -p tcp --dport $1 -j ACCEPT 2>/dev/null && did="$did, tcp $1 accepted (IPv6 link-local)"; }
}

# agent_bin: the agent's binary (the launcher's unpacked copy is checked
# against the deployed md5 before it is put there)
agent_bin() {
	for b in $R/udeco-ap $D/udeco-ap; do
		[ -x $b ] && echo $b && return 0
	done
	return 1
}

# drain PID: the rescue server PID (sshd) stopped and no longer the
# watch's: SIGTERM closes its listener at once (the port is free for the
# next server) and it ends by itself once its open sessions did
# (cmd/udeco-ap drainRescueSSHD). It is never adopted or signalled again,
# only killed when it still runs DRAIN s later (drained). Its log moves
# aside first ($A/rescue-sshd.drained.log, the last drained server's; it
# writes on there): the next server's log starts empty, and an end of that
# one is told with its own tail. A server stopped by a SIGTERM from
# elsewhere does the same itself (cmd/udeco-ap rescueSSHDUntrack), while
# the pid file still names it.
drain() {
	mkdir -p $A
	echo "$1 ${now:-0}" >>$A/rescue-sshd.draining
	mv -f $A/rescue-sshd.log $A/rescue-sshd.drained.log 2>/dev/null
	rm -f $A/rescue-sshd.pid $A/rescue-sshd.port
	kill $1 2>/dev/null
}

# drained: forgets the draining servers that ended, kills one still
# running DRAIN s after its stop
drained() {
	[ -s $A/rescue-sshd.draining ] || return 0
	: >$A/rescue-sshd.draining.n
	while read -r p s; do
		case $p in '' | *[!0-9]*) continue ;; esac
		case $s in '' | *[!0-9]*) s=0 ;; esac
		kill -0 $p 2>/dev/null || continue
		case $(cmdline $p) in *-rescue-sshd*) ;; *) continue ;; esac
		if [ -n "$now" ] && [ $((now - s)) -ge $DRAIN ]; then
			kill -9 $p 2>/dev/null && event "rescue server (pid $p) killed: its sessions still open ${DRAIN}s after its stop"
			continue
		fi
		echo "$p $s" >>$A/rescue-sshd.draining.n
	done <$A/rescue-sshd.draining
	mv $A/rescue-sshd.draining.n $A/rescue-sshd.draining
}

# kept: the end of a server that ended since an event told of one is told
# again ($A/rescue-sshd.failed goes) only once a server has run KEPT s
# ($A/rescue-sshd.since: its start's uptime; one an older watch started
# counts from now). A pass that finds it alive is not enough: one that
# ends 15-30 s after its start would be a line every other pass.
kept() {
	[ -e $A/rescue-sshd.failed ] && [ -n "$now" ] || return 0
	k=$(cat $A/rescue-sshd.since 2>/dev/null)
	case $k in '' | *[!0-9]*) k= ;; esac
	if [ -z "$k" ] || [ "$now" -lt "$k" ]; then
		echo $now >$A/rescue-sshd.since
	elif [ $((now - k)) -ge $KEPT ]; then
		rm -f $A/rescue-sshd.failed
	fi
}

# rescue_sshd: the agent's rescue server (udeco-ap -rescue-sshd): on the
# rescue port when no agent runs; with an agent running and br-lan without
# a routable IPv4 (noaddr), on llport beside the agent's own, a way in over
# link-local that nothing of the agent's state decides. A port change
# drains the old server (its sessions stay). A server started on this
# port that ended since is one event, with its log's tail, then started
# again quietly on every pass until one has run KEPT s (kept,
# $A/rescue-sshd.failed).
rescue_sshd() {
	want=$(port) arg=
	if [ -n "$(agent)" ]; then
		[ "$kind" = noaddr ] || return 0
		want=$(llport) arg="-rescue-port $want"
	fi
	if p=$(sshd); then
		old=$(cat $A/rescue-sshd.port 2>/dev/null || port)
		if [ "$old" = "$want" ]; then
			kept
			return 0
		fi
		drain $p && did="$did, rescue server (pid $p) on tcp $old stopped (open sessions stay)"
	fi
	b=$(agent_bin) || return 0
	again=
	if [ -s $A/rescue-sshd.pid ] && [ "$(cat $A/rescue-sshd.port 2>/dev/null || port)" = "$want" ]; then
		again=1
		if [ "$(cat $A/rescue-sshd.failed 2>/dev/null)" != "$want" ]; then
			echo $want >$A/rescue-sshd.failed
			event "rescue server (pid $(cat $A/rescue-sshd.pid)) on tcp $want ended: $(tail -n 2 $A/rescue-sshd.log 2>/dev/null | tr '\n' ' ' | cut -c 1-300)(started again on every pass, logged no more until one runs ${KEPT}s)"
		fi
	fi
	mkdir -p $A
	conf
	$b -rescue-sshd $arg -config $C </dev/null >$A/rescue-sshd.log 2>&1 9>&- &
	echo $! >$A/rescue-sshd.pid
	echo $want >$A/rescue-sshd.port
	echo "$now" >$A/rescue-sshd.since
	if [ -n "$again" ]; then
		did="$did, $b -rescue-sshd started again (pid $!)"
		return 0
	fi
	started="$b -rescue-sshd started (pid $!)"
	[ -z "$arg" ] || started="$started on tcp $want (link-local, beside the agent)"
}

# reason UPTIME: why the rescue is open, as kind (requested, always, boot,
# silent) and why; both empty when it is not. silent: why the agent counts
# as silent, whatever the kind.
reason() {
	kind= why= silent=
	if [ -n "$1" ] && [ "$1" -ge $STALL ]; then
		h=$(cat $A/hb 2>/dev/null)
		case $h in
		'' | *[!0-9]*) silent="no agent heartbeat" ;;
		*) [ $(($1 - h)) -lt $SILENT ] || silent="agent heartbeat $(($1 - h))s old" ;;
		esac
	fi
	if [ -e $A/rescue-open ]; then
		kind=requested why="$A/rescue-open"
	elif [ "$(cfg rescue_open)" = always ]; then
		kind=always why="rescue_open always"
	elif [ -n "$1" ] && [ "$1" -ge $STALL ] && [ ! -e $DONE ]; then
		kind=boot why="boot stalled: no $DONE at ${1}s of uptime"
	elif [ -n "$silent" ]; then
		kind=silent why=$silent
	fi
	if [ -z "$kind" ] && [ -n "$1" ]; then
		n=$(noaddr "$1")
		if [ -n "$n" ] && [ "$n" -ge $NOADDR ]; then
			kind=noaddr why="$BR has had no routable IPv4 for ${n}s"
		fi
	fi
}

tick() {
	[ -f $D/reset.sh ] && sh $D/reset.sh install </dev/null >/dev/null 2>&1 9>&-
	did= started=
	now=$(upt)
	drained
	reason "$now"
	was=$(cat $A/rescue.state 2>/dev/null)
	if [ -z "$kind" ]; then
		[ -n "$was" ] || return 0
		p=$(sshd) && drain $p && did=", rescue server (pid $p) stopped (open sessions stay)"
		rm -f $A/rescue-sshd.pid $A/rescue-sshd.port $A/rescue-sshd.failed $A/rescue-sshd.since $A/rescue-sshd.noted.* $A/rescue.state
		event "closed (was: $was)$did"
		return 0
	fi
	if [ -e $DONE ] || { [ -n "$now" ] && [ "$now" -ge $HOLD ]; }; then
		lan_clean && phy_up
		lan_ipv4 "${now:-0}"
	fi
	if [ -n "$silent" ] || [ -z "$(agent)" ]; then
		locked && unlock && did="$did, login lock removed"
	fi
	accept "$(port)"
	[ "$kind" != noaddr ] || [ -z "$(agent)" ] || accept "$(llport)"
	rescue_sshd
	mkdir -p $A
	if [ "$was" != "$kind" ]; then
		echo $kind >$A/rescue.state
		event "open: $why$did${started:+, $started}"
	elif [ -n "$started" ]; then
		event "$started ($why)$did"
	elif [ -n "$did" ]; then
		log "open: $why$did"
	fi
}

# watch: one at a time; a second one ends at once
watch() {
	mkdir -p $A || exit 1
	if command -v flock >/dev/null 2>&1; then
		exec 9>>$A/rescue-watch
		flock -n 9 || exit 0
	elif ! mkdir $A/rescue-watch.d 2>/dev/null; then
		# held, unless its watch is gone (a pid that is not written yet
		# counts as held)
		p=$(cat $A/rescue-watch.pid 2>/dev/null)
		[ -n "$p" ] || exit 0
		if kill -0 "$p" 2>/dev/null; then
			case $(cmdline $p) in '' | *rescue.sh*) exit 0 ;; esac
		fi
		rm -rf $A/rescue-watch.d
		mkdir $A/rescue-watch.d 2>/dev/null || exit 0
	fi
	echo $$ >$A/rescue-watch.pid
	trap '' HUP
	log "watch start (pid $$)"
	while [ -f $D/rescue.sh ]; do
		tick
		sleep $EVERY 9>&- # the lock is the watch's alone: a killed watch frees it
	done
	log "watch stop: $D/rescue.sh removed"
	rm -rf $A/rescue-watch.d
}

case $1 in
watch) watch ;;
tick) tick ;;
bound | renew)
	# udhcpc -s (lan_ipv4): the address alone, no route, no DNS. Nothing
	# renews it: unless the agent holds a lease ($A/lease.json), its DHCP
	# client (udeco firmware, internal/dhcpc) finds it in the held file and
	# takes it over: its first bind removes it when the new lease is
	# another address (inert on stock: no such client)
	[ -n "${UDECO_PATH:-}" ] && PATH=$UDECO_PATH
	[ -n "$ip" ] && [ -n "$interface" ] || exit 0
	c=$ip/${mask:-$(masklen "$subnet")}
	if ip addr add $c broadcast + dev $interface 2>/dev/null && [ ! -e $A/lease.json ]; then
		mkdir -p $A && echo $c >$A/lease.json.held.$$ && mv -f $A/lease.json.held.$$ $A/lease.json.held
	fi
	exit 0
	;;
deconfig | leasefail | nak) exit 0 ;;
*)
	echo "usage: $0 watch|tick" >&2
	exit 2
	;;
esac

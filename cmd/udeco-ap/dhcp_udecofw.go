// SPDX-License-Identifier: GPL-2.0-or-later

//go:build udecofw

package main

// br-lan's address on udeco firmware (R20, firmware-design.md §3.1): the
// agent's own DHCP client (internal/dhcpc) holds br-lan's lease. The image
// carries no smartipd (tools/deco-fw strip.txt: TP-Link's event-driven
// lease keeper starts udhcpc only on its daemons' events, and falls back
// to a DHCP server of its own on 192.168.0.1) and udeco-defaults sets
// network.lan.proto=none, so netifd runs no udhcpc either. The lease goes
// to the run directory's lease.json, which the inform URL resolution
// reads (ctlfind.go, internal/discovery); the gateway's and the
// controller's addresses, and TP-Link's 192.168.0.1 default, are never
// taken (decosys.ForbiddenUnitAddr).
//
// Two loops keep br-lan reachable, each on its own (I1):
//   - dhcpSupervise runs the client and starts it again dhcpRetry after it
//     ends for any reason but the agent's stop: no br-lan yet, a socket
//     that will not open, an error from the client (sends or receives that
//     keep failing), br-lan gone or made anew under the socket (netifd
//     rebuilding it: a new ifindex), a panic in it. A udhcpc that already
//     holds br-lan (an image or config that still runs one) is waited out;
//   - lanFallback, whoever runs DHCP and whatever state it is in: once
//     br-lan has had no address of its own but link-local (lanRoutable)
//     for dhcpc.DefaultFallbackAfter, the MAC's link-local 169.254.x.y/16
//     (the boot watchdog's and decosys's same address) goes on; it comes
//     off once a routable address is back, whoever put it on. It is that
//     address's one owner: the DHCP client is given none. Since when
//     br-lan has had none is a.lanNoRoutable, which opens the rescue SSH
//     (rescue.go) so the unit can be reached over link-local.

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/dtechterminal/udeco/internal/decosys"
	"github.com/dtechterminal/udeco/internal/dhcpc"
	"github.com/dtechterminal/udeco/internal/discovery"
)

// tplinkDefaultIP is TP-Link's lan default and the CFE's recovery address
// (ctlid.go cfeRecoveryMAC answers ARP for it): never the unit's. decosys
// deletes it from br-lan by the same constant.
const tplinkDefaultIP = decosys.TPLinkDefaultIP

// The DHCP client's edges (tests replace them).
var (
	dhcpIface = net.InterfaceByName
	dhcpOpen  = dhcpc.Open
	// dhcpRetry: how long dhcpSupervise (and the guard, for br-lan to
	// appear) waits before it tries again
	dhcpRetry = 10 * time.Second
	// dhcpIfaceEvery: how often a run checks that br-lan is still the
	// interface its socket was opened on
	dhcpIfaceEvery = 5 * time.Second
)

// startDHCP starts br-lan's address keeping (firmwareStart): the
// link-local guard and the supervised DHCP client, each in its own
// goroutine.
func (a *agent) startDHCP(ctx context.Context) {
	a.bg.Add(2)
	go func() {
		defer a.bg.Done()
		a.lanGuard(ctx)
	}()
	go func() {
		defer a.bg.Done()
		a.dhcpSupervise(ctx)
	}()
}

// How dhcpSupervise records the ends of the client's runs in events.log
// (flash): a fault that keeps ending runs (br-lan administratively down
// fails every send: one end every ~70 s) must not rewrite the ring all
// day and push the rest of its history out.
const (
	// dhcpEndEvents: at most this many end events per dhcpEndWindow
	dhcpEndEvents = 3
	dhcpEndWindow = time.Hour
	// dhcpEndSteady: a run that lasted this long made progress (a
	// discover cycle is about a minute): its end is news again
	dhcpEndSteady = 10 * time.Minute
)

// dhcpEnds decides which ends of the client's runs are events: the first
// of a streak, a change of reason, and while the same reason repeats, one
// line per dhcpEndWindow that counts the ends logged only; no more than
// dhcpEndEvents per dhcpEndWindow, except that a class of reason
// (dhcpEndClass) not yet written in the window is written once anyway:
// three ends of br-lan made anew must not keep the panic that follows
// off flash. The rest go to the log.
type dhcpEnds struct {
	last   string    // the class of the last end written ("": none, or news again)
	at     time.Time // when it was written
	window time.Time // the start of the current dhcpEndWindow
	n      int       // ends written in it
	seen   []string  // the classes written in it
	quiet  int       // ends logged only since the last one written
}

// dhcpEndNumber: the parts of a reason that differ from one end of the
// same kind to the next (ifindexes, counts, addresses in a panic).
var dhcpEndNumber = regexp.MustCompile(`0x[0-9a-fA-F]+|[0-9]+`)

// dhcpEndClass is why's class: why with its numbers taken out, so that
// netifd making br-lan anew again and again (a new ifindex each time) is
// one reason, not a new one per end.
func dhcpEndClass(why string) string {
	return dhcpEndNumber.ReplaceAllLiteralString(why, "#")
}

// note takes the end of a run (why, after lasted, at now) and returns
// the event to write ("" none).
func (d *dhcpEnds) note(why string, now time.Time, lasted time.Duration) string {
	class := dhcpEndClass(why)
	if lasted >= dhcpEndSteady {
		d.last = ""
	}
	if now.Sub(d.window) >= dhcpEndWindow || now.Before(d.window) {
		d.window, d.n, d.seen = now, 0, nil
	}
	seen := slices.Contains(d.seen, class)
	if seen && d.n >= dhcpEndEvents || class == d.last && now.Sub(d.at) < dhcpEndWindow {
		d.quiet++
		return ""
	}
	msg := fmt.Sprintf("dhcp: the DHCP client on %s ended: %s (started again in %s; the link-local guard keeps an address on %s)", ctlDev, why, dhcpRetry, ctlDev)
	if d.quiet > 0 {
		msg += fmt.Sprintf("; %d ends since the last such event were logged only", d.quiet)
	}
	if !seen {
		d.seen = append(d.seen, class)
	}
	d.last, d.at, d.quiet = class, now, 0
	d.n++
	return msg
}

// dhcpSupervise runs the DHCP client until ctx ends, starting it again
// dhcpRetry after each end. A reason it did not start that repeats is
// logged once; the ends of runs are events as dhcpEnds allows (events.log
// is on flash), else log lines.
func (a *agent) dhcpSupervise(ctx context.Context) {
	noted := ""
	var ends dhcpEnds
	for ctx.Err() == nil {
		start := time.Now()
		why, ran := a.dhcpRun(ctx)
		if ctx.Err() != nil {
			return
		}
		switch {
		case ran:
			if ev := ends.note(why, time.Now(), time.Since(start)); ev != "" {
				a.event(ev)
			} else {
				a.logf("dhcp: the DHCP client on %s ended: %s (started again in %s)", ctlDev, why, dhcpRetry)
			}
			noted = ""
		case why != noted:
			a.logf("dhcp: %s (tried again every %s)", why, dhcpRetry)
			noted = why
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(dhcpRetry):
		}
	}
}

// promoteSecondaries sets promote_secondaries on all, default (a br-lan
// netifd makes anew) and dev. The Deco's kernel has 0: deleting an
// address takes every later one in its network with its mask (its
// secondaries), so the client's bind, which adds the new lease before it
// deletes the old, would lose a new lease in the old one's subnet until
// the next renew. With 1 the kernel promotes it instead. dhcpc puts it
// back after the delete as well (delKeeping), for a dev this has not
// reached yet. It runs at each run's start, as a br-lan made anew ends
// the run. Failures are logged; a missing tree (no /proc here) is not.
func promoteSecondaries(conf, dev string, logf func(string, ...any)) {
	for _, d := range []string{"all", "default", dev} {
		p := filepath.Join(conf, d, "promote_secondaries")
		if b, err := os.ReadFile(p); err == nil && strings.TrimSpace(string(b)) == "1" {
			continue
		} else if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err := os.WriteFile(p, []byte("1\n"), 0o644); err != nil {
			logf("dhcp: %s=1: %v (a new lease in the old one's subnet relies on dhcpc putting it back)", p, err)
		}
	}
}

// dhcpRun is one run of the DHCP client: why it did not start or why it
// ended, and whether it ran. A panic in the client ends this run, not the
// agent.
func (a *agent) dhcpRun(ctx context.Context) (why string, ran bool) {
	defer func() {
		if r := recover(); r != nil {
			why, ran = fmt.Sprintf("panic: %v", r), true
		}
	}()
	if pid := lanUDHCPC(a.dev("/proc")); pid != "" {
		return fmt.Sprintf("udhcpc (pid %s) holds %s's lease: the agent's own client waits", pid, ctlDev), false
	}
	ifi, err := dhcpIface(ctlDev)
	if err != nil {
		return fmt.Sprintf("%s: %v (no DHCP client yet)", ctlDev, err), false
	}
	promoteSecondaries(a.dev("/proc/sys/net/ipv4/conf"), ctlDev, a.logf)
	conn, err := dhcpOpen(ctlDev, ifi.HardwareAddr)
	if err != nil {
		return fmt.Sprintf("%v (no DHCP client yet)", err), false
	}
	defer conn.Close()
	host, _ := os.Hostname()
	ctl := a.cfg.controllerIP()
	// no LinkLocal: the link-local address has one owner, lanFallback,
	// which adds it and takes it off whoever put it there. A lost lease's
	// address stays until a new lease replaces it (dhcpc unbind, I1),
	// in a later run too: dhcpc records it next to the lease file.
	c := dhcpc.New(dhcpc.Options{Dev: ctlDev, MAC: ifi.HardwareAddr, Hostname: host,
		VendorClass: dhcpc.VendorClassUniFi, Conn: conn, Link: dhcpc.IPLink{Run: a.o.run, Dev: ctlDev},
		LeaseFile: a.dev(filepath.Join(a.o.runDir, discovery.LeaseFile)),
		// the updater's downloads need a way out; nothing else is set
		DefaultRoute: true,
		Forbidden: func(ip net.IP) bool {
			return decosys.ForbiddenUnitAddr(ip.String(), tplinkDefaultIP, ctl)
		},
		Logf: a.logf})
	a.dhcp.Store(c)
	a.logf("dhcp: the agent's DHCP client runs on %s (ifindex %d, lease in %s; the link-local guard keeps the fallback)", ctlDev,
		ifi.Index, filepath.Join(a.o.runDir, discovery.LeaseFile))
	// The socket is bound to br-lan's ifindex. netifd deleting and making
	// br-lan again leaves it on the old one, where a packet socket fails
	// one receive and then only times out (the client's send count ends
	// that, but not while it sleeps to T1): every dhcpIfaceEvery the index
	// is read again, and a br-lan gone or made anew ends the run, so that
	// dhcpSupervise opens a socket on the new one.
	rctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go func() {
		t := time.NewTicker(dhcpIfaceEvery)
		defer t.Stop()
		for {
			select {
			case <-rctx.Done():
				return
			case <-t.C:
			}
			now, err := dhcpIface(ctlDev)
			switch {
			case err != nil:
				cancel(fmt.Errorf("%s is gone (%v)", ctlDev, err))
				return
			case now.Index != ifi.Index:
				cancel(fmt.Errorf("%s was made anew (ifindex %d, now %d)", ctlDev, ifi.Index, now.Index))
				return
			}
		}
	}()
	err = c.Run(rctx) // the address and the lease file stay when it ends
	if ctx.Err() == nil {
		if cause := context.Cause(rctx); cause != nil && rctx.Err() != nil {
			err = cause
		}
	}
	if err == nil {
		err = errors.New("returned")
	}
	return err.Error(), true
}

// lanUDHCPC is the PID of a udhcpc running on br-lan ("" none): netifd
// starts one for proto dhcp, and two clients on one interface would fight.
func lanUDHCPC(proc string) string {
	ents, _ := os.ReadDir(proc)
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(proc, e.Name(), "cmdline"))
		if err != nil || len(b) == 0 {
			continue
		}
		argv := strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
		if filepath.Base(argv[0]) != "udhcpc" && !(len(argv) > 1 && filepath.Base(argv[0]) == "busybox" && argv[1] == "udhcpc") {
			continue
		}
		if i := slices.Index(argv, "-i"); i >= 0 && i+1 < len(argv) && argv[i+1] == ctlDev || slices.Contains(argv, "--interface="+ctlDev) {
			return e.Name()
		}
	}
	return ""
}

// lanFallbackEvery: how often lanFallback reads br-lan's addresses.
var lanFallbackEvery = 15 * time.Second

// lanGuard waits for br-lan (it may not be there yet when the agent
// starts), then runs lanFallback until ctx ends.
func (a *agent) lanGuard(ctx context.Context) {
	noted := ""
	for {
		ifi, err := dhcpIface(ctlDev)
		if err == nil {
			ll, ok := decosys.LinkLocalCIDR(ifi.HardwareAddr.String())
			if !ok {
				a.logf("dhcp: %s has no MAC address (no link-local guard; the boot watchdog keeps an address on it)", ctlDev)
				return
			}
			a.logf("dhcp: %s gets %s should it hold no routable IPv4 for %s", ctlDev, ll, dhcpc.DefaultFallbackAfter)
			a.lanFallback(ctx, ll)
			return
		}
		if s := err.Error(); s != noted {
			a.logf("dhcp: %s: %v (the link-local guard waits for it)", ctlDev, err)
			noted = s
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(dhcpRetry):
		}
	}
}

// lanRoutable is the addresses of addrs (CIDR) the unit can be reached at
// beyond the link: none link-local, none another host's (TP-Link's
// 192.168.0.1 default, the controller's: routableIPv4, agent.go).
func (a *agent) lanRoutable(addrs []string) []string {
	ctl := ""
	if a.cfg != nil {
		ctl = a.cfg.controllerIP()
	}
	return routableIPv4(addrs, tplinkDefaultIP, ctl)
}

// lanFallbackOff: readings in a row with a routable IPv4 before ll comes
// off (one reading may catch a lease the kernel is just replacing).
const lanFallbackOff = 2

// lanFallback keeps br-lan reachable whoever runs DHCP: ll goes on once
// br-lan has had no routable IPv4 (lanRoutable) for
// dhcpc.DefaultFallbackAfter, and off once one has been there for
// lanFallbackOff readings, whoever put it on (this loop, an earlier agent,
// the boot watchdog, decosys's replacement step: ll is the MAC's own and
// only udeco puts it there). It is the one owner of ll on udeco firmware:
// the DHCP client gets none (dhcpRun). It keeps a.lanNoRoutable. It ends
// with ctx; the address stays.
func (a *agent) lanFallback(ctx context.Context, ll string) {
	link := dhcpc.IPLink{Run: a.o.run, Dev: ctlDev}
	var none time.Time // since when br-lan has had no routable IPv4 (zero: it has one)
	routable := 0      // readings in a row with a routable IPv4
	t := time.NewTicker(lanFallbackEvery)
	defer t.Stop()
	for {
		addrs, err := a.lanIPv4(ctx)
		now := a.o.now()
		hasLL := slices.Contains(addrs, ll)
		switch {
		case err != nil:
			a.logf("dhcp: reading %s's addresses: %v", ctlDev, err)
		case len(a.lanRoutable(addrs)) == 0:
			routable = 0
			if none.IsZero() {
				none = now
				since := now
				a.lanNoRoutable.Store(&since)
			}
			if !hasLL && now.Sub(none) >= dhcpc.DefaultFallbackAfter {
				if err := link.AddAddr(ctx, ll); err != nil {
					a.logf("dhcp: %s has had no routable IPv4 for %s; adding %s: %v (retried)", ctlDev, now.Sub(none).Round(time.Second), ll, err)
				} else {
					a.event("dhcp: " + ctlDev + " had no routable IPv4 for " + now.Sub(none).Round(time.Second).String() + ": " + ll + " on (the DHCP client keeps asking for a lease)")
				}
			}
		default:
			routable++
			if !none.IsZero() {
				none = time.Time{}
				a.lanNoRoutable.Store(nil)
			}
			if hasLL && routable >= lanFallbackOff {
				if err := link.DelAddr(ctx, ll); err != nil {
					a.logf("dhcp: removing the fallback %s: %v", ll, err)
				} else {
					a.logf("dhcp: %s has a routable address again: %s off", ctlDev, ll)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// lanIPv4 is br-lan's IPv4 addresses (CIDR), from `ip -o -4 addr show`.
func (a *agent) lanIPv4(ctx context.Context) ([]string, error) {
	out, err := a.o.run.Run(ctx, "ip", "-o", "-4", "addr", "show", "dev", ctlDev)
	if err != nil {
		return nil, err
	}
	var addrs []string
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		for i := 0; i+1 < len(f); i++ {
			if f[i] == "inet" {
				if _, _, err := net.ParseCIDR(f[i+1]); err == nil {
					addrs = append(addrs, f[i+1])
				}
				break
			}
		}
	}
	return addrs, nil
}

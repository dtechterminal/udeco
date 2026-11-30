// SPDX-License-Identifier: GPL-2.0-or-later

package main

// Controller identity (Deco). While a Deco sits in CFE recovery, its
// bootloader answers ARP for 192.168.0.1 with cfeRecoveryMAC: the other
// units' kernels then send their informs to it ("connection refused"), and
// on inform silence alone the agent would have taken the controller for
// gone while the UCG was up. So the agent knows the controller by its MAC:
//
//   - the pin: after an inform reply that decodes with the device key (a
//     secret one: not the factory key, which anyone can use), the inform
//     host's br-lan neighbour entry is the controller's {IP, MAC}, kept in
//     /tp_data/udeco/controller.json (controllerFile). controller_mac
//     seeds it before the first such reply. Only such a reply re-pins, and
//     only when it came via another MAC (or host);
//   - every takeover tick re-asserts it as a permanent neighbour (`ip neigh
//     replace <IP> lladdr <MAC> dev br-lan nud permanent`), so an impostor
//     answering ARP for the address never gets the informs; so does every
//     inform in a forced observe (takeover configured, the marker in
//     place: pinObserve), so the inform that ends it (releaseObserve)
//     reaches the controller through an impostor too. An observe-mode
//     config (takeover false) changes nothing. The pinned MAC
//     is the gateway's MAC topology uses (guest policy, uplink) when the
//     controller is the gateway, and the source MAC the inbound fence wants
//     for sshd_port when it is console_ip too (decosys ingress.go);
//   - the probe: `arping -c 2 -w 3 -I br-lan <IP>` lists who answers ARP
//     for the address, and br-lan's FDB says whether the pinned MAC was
//     seen lately. Any responder other than the pin is an impostor (an
//     event, at most once per MAC every impostorEvery);
//   - reach (controllerReach): answering (an inform answered within
//     controllerWindow), present (the pinned MAC in the FDB or among the
//     responders; with no pin, anything answering for the address),
//     impostor (only other MACs answer), absent (arping ran, nothing
//     answered, the pinned MAC not in the FDB), unknown (the probe could
//     not run: never taken for absent). Only absent allows a hand-back, a
//     drop to observe or the crash-loop's force-observe marker (HARD rule:
//     never while the controller can be reached);
//   - a pin that may be stale (the controller silent for controllerWindow,
//     the pinned MAC neither in the FDB nor answering) is suspended: the
//     permanent entry goes, so a controller with a new MAC (a replaced UCG)
//     can be reached and re-pinned by its first reply that decodes with the
//     device key. An impostor cannot produce one. The check (ctlStale) runs
//     whatever controller_loss says, in takeover and in a forced observe.
//     Only the pinned MAC seen again ends the suspension: answering the
//     probe or in the FDB, or an answered inform that went via it (the
//     host's neighbour entry the pin before and after: pinConfirm), or a
//     re-pin. An answered inform alone does not: a wrong pin (a mistyped
//     controller_mac, an old UCG's MAC while the unit informs under the
//     factory key) would be put back and break the informs again. While
//     suspended the pin is no gateway MAC for topology and no console MAC
//     for the fence.
//
// The rescue (deploy/rescue.sh, contract C2): the agent writes its
// heartbeat, /tmp/udeco/hb (the uptime in whole seconds), at every worker
// job and tick, and every hbEvery while no worker runs (the boot gate,
// observe mode). With the controller silent for rescue_after_s (silentFor)
// it asks for the rescue SSH (/tmp/udeco/rescue-open) and takes back its
// own request once the controller answers again (a request someone else
// made since, the reset button's, stays).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dtechterminal/udeco/internal/apstate"
	"github.com/dtechterminal/udeco/internal/atomicfile"
	"github.com/dtechterminal/udeco/internal/inform"
)

const (
	// controllerFile, next to the config (flash): the pin.
	controllerFile = "controller.json"
	// cfeRecoveryMAC is what TP-Link's CFE recovery bootloader answers
	// ARP for 192.168.0.1 with (verified on the units): never pinned.
	cfeRecoveryMAC = "02:66:77:55:55:10"
	// ctlDev is the bridge the controller is reached on.
	ctlDev = "br-lan"
	// heartbeatFile and rescueOpenFile, in the run directory (contract C2,
	// deploy/rescue.sh $A/hb and $A/rescue-open).
	heartbeatFile  = "hb"
	rescueOpenFile = "rescue-open"
)

var (
	// impostorEvery: an impostor's event at most this often per MAC.
	impostorEvery = time.Hour
	// ctlProbeEvery: the probe while the controller answers (the impostor
	// watch; a silent controller is probed at every loss check).
	ctlProbeEvery = 10 * time.Minute
	// hbEvery: the heartbeat while no worker runs.
	hbEvery = 30 * time.Second
	// arpingTimeout bounds one probe (arping -w 3, plus margin).
	arpingTimeout = 10 * time.Second
	// ctlStaleEvery: the stale-pin probe of a silent controller at most
	// this often (ctlStale).
	ctlStaleEvery = 2 * time.Minute
)

// ctlState is the controller's reach (controllerReach).
type ctlState string

const (
	ctlAnswering ctlState = "answering"
	ctlPresent   ctlState = "present"
	ctlImpostor  ctlState = "impostor"
	ctlAbsent    ctlState = "absent"
	ctlUnknown   ctlState = "unknown"
)

// ctlPin is the controller's identity on br-lan (controllerFile).
type ctlPin struct {
	IP  string `json:"ip"`
	MAC string `json:"mac"`
	// From: "reply" (a reply that decoded with the device key) or
	// "config" (controller_mac); At: when it was pinned (unix s, replies)
	From string `json:"from"`
	At   int64  `json:"at,omitempty"`
}

// ctlWorker is the controller state of the goroutine that probes and
// pins: the worker's (agent.worker.ctl), or the loop goroutine's in a
// forced observe (agent.observeCtl). The suspension is the agent's
// (agent.pinSuspended), shared.
type ctlWorker struct {
	probed     time.Time            // the last probe (o.now)
	impostors  map[string]time.Time // impostor MAC -> its last event
	neighErr   string               // the last `ip neigh` error logged
	consoleMAC string               // what decosys was last told (SetConsoleMAC)
	lossNoted  string               // the controller-loss state last put in the event log
	rescueMod  time.Time            // rescue-open's mtime as the agent wrote it (zero: no request of the agent's)
}

// consoleMACSetter is decosys's console_ip --mac-source (ingress.go).
type consoleMACSetter interface {
	SetConsoleMAC(mac string) bool
}

// pinnableMAC is s as a pin takes it (lower case), or why not: a unicast
// MAC, not all zeros, not cfeRecoveryMAC.
func pinnableMAC(s string) (string, error) {
	m, err := net.ParseMAC(strings.TrimSpace(s))
	if err != nil || len(m) != 6 {
		return "", errors.New("want a MAC aa:bb:cc:dd:ee:ff")
	}
	if m[0]&1 != 0 || slices.Equal(m, make(net.HardwareAddr, 6)) {
		return "", errors.New("not a unicast MAC")
	}
	if m.String() == cfeRecoveryMAC {
		return "", errors.New("TP-Link's CFE recovery MAC, never the controller's")
	}
	return m.String(), nil
}

// looseMAC reads a MAC as tools print it, zero padded or not
// ("2:66:77:55:55:10", "02:66:77:55:55:10", "02:66:77:55:55:10" in upper
// case); "" when it is none.
func looseMAC(s string) string {
	f := strings.Split(strings.TrimSpace(s), ":")
	if len(f) != 6 {
		return ""
	}
	m := make(net.HardwareAddr, 6)
	for i, x := range f {
		v, err := strconv.ParseUint(x, 16, 8)
		if err != nil || x == "" || len(x) > 2 {
			return ""
		}
		m[i] = byte(v)
	}
	return m.String()
}

// neighbourMAC is ip's complete entry on dev in /proc/net/arp text ("":
// none). The collectors' ARP readers (wl parseARP) map MAC to IP for the
// whole table and drop the device column, which this needs.
func neighbourMAC(text, ip, dev string) string {
	for i, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if i == 0 || len(f) < 6 || f[0] != ip || f[5] != dev || f[2] == "0x0" {
			continue
		}
		if m := looseMAC(f[3]); m != "" && m != "00:00:00:00:00:00" {
			return m
		}
	}
	return ""
}

// arpingArgs is the probe's command line after "arping".
func arpingArgs(ip string) []string {
	return []string{"-c", "2", "-w", "3", "-I", ctlDev, ip}
}

// parseARPing reads busybox arping's output: the MACs that answered for
// ip ("Unicast reply from 192.168.0.1 [02:66:77:55:55:10] 0.512ms"), in
// order, each once; ran: arping sent its probes ("Sent N probe(s)"), so no
// reply means nothing answered.
func parseARPing(out, ip string) (macs []string, ran bool) {
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "Sent ") {
			ran = true
			continue
		}
		f := strings.Fields(l)
		if len(f) < 4 || !strings.HasSuffix(f[0], "cast") || f[1] != "reply" || f[2] != "from" || f[3] != ip {
			continue
		}
		if len(f) < 5 {
			continue
		}
		m := looseMAC(strings.Trim(f[4], "[]"))
		if m != "" && !slices.Contains(macs, m) {
			macs = append(macs, m)
		}
	}
	return macs, ran
}

// brAddrs lists br-lan's addresses (tests replace it).
var brAddrs = func() ([]net.Addr, error) {
	i, err := net.InterfaceByName(ctlDev)
	if err != nil {
		return nil, err
	}
	return i.Addrs()
}

// sourceOnLink reports whether busybox arping has a source for ip: an IPv4
// address of br-lan's own in ip's subnet that is not ip itself (not a
// 169.254 one). known false: br-lan's addresses could not be read.
func sourceOnLink(ip net.IP) (on, known bool) {
	addrs, err := brAddrs()
	if err != nil {
		return false, false
	}
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || n.IP.To4() == nil || n.IP.IsLinkLocalUnicast() || n.IP.Equal(ip) {
			continue
		}
		if n.Contains(ip) {
			return true, true
		}
	}
	return false, true
}

// probeResult is one probe of the controller's address.
type probeResult struct {
	state      ctlState
	responders []string // the MACs that answered ARP for the address
	inFDB      bool     // the pinned MAC is in br-lan's FDB
	// offLink: arping had no source in the address's subnet
	// (sourceOnLink), so a host that is up may not have answered it
	offLink bool
}

// probeController probes ip (pin: the pinned MAC, "" none) with arping
// and br-lan's FDB under root. No reply is absent only when arping sent
// from an address of br-lan's in ip's subnet: from a 169.254 one (the
// fallback when no lease came), or with br-lan holding ip itself, a host
// that is up need not answer (its reverse-path filter), so that is
// unknown (and, like an impostor's lone reply then, suspends no pin).
func probeController(ctx context.Context, run runner, root, ip, pin string) probeResult {
	var r probeResult
	if net.ParseIP(ip).To4() == nil {
		r.state = ctlUnknown
		return r
	}
	if pin != "" {
		if b, err := os.ReadFile(filepath.Join(root, "sys/class/net", ctlDev, "brforward")); err == nil {
			for _, e := range apstate.ParseBrforward(b) {
				if !e.Local && strings.EqualFold(e.MAC, pin) {
					r.inFDB = true
				}
			}
		}
	}
	pctx, cancel := context.WithTimeout(ctx, arpingTimeout)
	defer cancel()
	out, _ := run.Run(pctx, "arping", arpingArgs(ip)...) // no reply is exit status 1
	var ran bool
	r.responders, ran = parseARPing(string(out), ip)
	if on, known := sourceOnLink(net.ParseIP(ip)); known && !on {
		r.offLink = true
	}
	switch {
	case pin != "" && (r.inFDB || slices.Contains(r.responders, pin)):
		r.state = ctlPresent
	case len(r.responders) > 0 && pin == "":
		r.state = ctlPresent // no pin: whoever answers may be the controller
	case len(r.responders) > 0:
		r.state = ctlImpostor
	case ran && !r.offLink:
		r.state = ctlAbsent
	default:
		r.state = ctlUnknown
	}
	return r
}

// impostors are the responders other than the pin.
func (r probeResult) impostors(pin string) []string {
	if pin == "" {
		return nil
	}
	var out []string
	for _, m := range r.responders {
		if m != pin {
			out = append(out, m)
		}
	}
	return out
}

// readPin reads a pin file ("": none or not a valid pin).
func readPin(path string) *ctlPin {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var p ctlPin
	if json.Unmarshal(b, &p) != nil || net.ParseIP(p.IP).To4() == nil {
		return nil
	}
	mac, err := pinnableMAC(p.MAC)
	if err != nil {
		return nil
	}
	p.MAC = mac
	return &p
}

// startPin is the pin a start begins with: controllerFile, else
// controller_mac for the config's inform host; nil: none (Deco only).
func startPin(cfg *Config, root, base string) *ctlPin {
	if cfg.jio() {
		return nil
	}
	if p := readPin(filepath.Join(root, base, controllerFile)); p != nil {
		return p
	}
	if cfg.ControllerMAC != "" && net.ParseIP(cfg.controllerIP()).To4() != nil {
		return &ctlPin{IP: cfg.controllerIP(), MAC: cfg.ControllerMAC, From: "config"}
	}
	return nil
}

func (a *agent) pinPath() string { return a.dev(filepath.Join(a.o.base, controllerFile)) }

// loadPin takes the pin a start begins with (newAgent).
func (a *agent) loadPin() {
	a.ctlHost.Store(a.cfg.controllerIP())
	p := startPin(a.cfg, a.o.root, a.o.base)
	if p == nil {
		return
	}
	a.pin.Store(p)
	a.logf("controller pin: %s at %s (from %s)", p.IP, p.MAC, map[string]string{"reply": filepath.Join(a.o.base, controllerFile), "config": "controller_mac"}[p.From])
}

// ctlTarget is the address the controller is probed at and its pinned MAC
// ("" none): the pin's, else the inform host's.
func (a *agent) ctlTarget() (ip, mac string) {
	if p := a.pin.Load(); p != nil {
		return p.IP, p.MAC
	}
	h, _ := a.ctlHost.Load().(string)
	return h, ""
}

// hostNeighbour is host's br-lan neighbour entry now ("" none; loop
// goroutine, Deco).
func (a *agent) hostNeighbour(host string) string {
	if a.cfg.jio() {
		return ""
	}
	b, err := os.ReadFile(a.dev("/proc/net/arp"))
	if err != nil {
		return ""
	}
	return neighbourMAC(string(b), host, ctlDev)
}

// controllerAuthenticated pins the controller after a reply that decoded
// with key from host (loop goroutine): only a device key the controller
// gave (not the factory key), only the host's br-lan neighbour entry, the
// same before the inform (before: "" when there was none) and after the
// reply (an entry that moved meanwhile proves nothing), and only when it
// differs from the pin.
func (a *agent) controllerAuthenticated(host, key, before string) {
	if a.cfg.jio() || key == "" || strings.EqualFold(key, inform.DefaultKeyHex) || net.ParseIP(host).To4() == nil {
		return
	}
	mac := a.hostNeighbour(host)
	if before != "" && mac != before {
		a.logf("controller pin: %s's neighbour entry moved from %s to %s during the inform: not pinned from it", host, before, mac)
		return
	}
	if mac == "" {
		if !a.pinNoted {
			a.logf("controller pin: no %s neighbour entry for %s (a routed controller is not pinned)", ctlDev, host)
			a.pinNoted = true
		}
		return
	}
	if _, err := pinnableMAC(mac); err != nil {
		a.event(fmt.Sprintf("controller pin: a reply that decoded with the device key came from %s via %s (%v): not pinned", host, mac, err))
		return
	}
	cur := a.pin.Load()
	if cur != nil && cur.IP == host && cur.MAC == mac {
		return
	}
	p := &ctlPin{IP: host, MAC: mac, From: "reply", At: a.o.now().Unix()}
	was := "none"
	if cur != nil {
		was = cur.IP + " at " + cur.MAC
	}
	a.pin.Store(p)
	a.pinSuspended.Store(false) // a new pin is not the stale one
	if err := writePin(a.pinPath(), p); err != nil {
		a.logf("controller pin: writing %s: %v (kept for this run)", filepath.Join(a.o.base, controllerFile), err)
	}
	a.event(fmt.Sprintf("controller pinned: %s at %s (a reply that decoded with the device key; was %s)", host, mac, was))
}

// writePin writes the pin file (atomicfile: flash, 0600).
func writePin(path string, p *ctlPin) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return atomicfile.Write(path, path+".tmp", append(b, '\n'), 0o600)
}

// ctlPinTick re-asserts the pin (worker, every tick, takeover on the
// Deco): the permanent neighbour entry, unless suspended, and the console
// MAC for the inbound fence.
func (a *agent) ctlPinTick(ctx context.Context) {
	if a.cfg.jio() {
		return
	}
	c := &a.worker.ctl
	console := ""
	if p := a.assertPin(ctx, c); p != nil && p.IP == a.cfg.ConsoleIP {
		console = p.MAC
	}
	if console != c.consoleMAC {
		if s, ok := a.sys.(consoleMACSetter); ok {
			s.SetConsoleMAC(console)
		}
		c.consoleMAC = console
	}
}

// assertPin makes the pin a permanent neighbour (c: the calling
// goroutine's state): the pin, nil when there is none or it is suspended.
func (a *agent) assertPin(ctx context.Context, c *ctlWorker) *ctlPin {
	p := a.pin.Load()
	if p == nil || a.pinSuspended.Load() {
		return nil
	}
	_, err := a.o.run.Run(ctx, "ip", "neigh", "replace", p.IP, "lladdr", p.MAC, "dev", ctlDev, "nud", "permanent")
	e := ""
	if err != nil {
		e = err.Error()
	}
	if e != c.neighErr {
		if e != "" {
			a.logf("controller pin: ip neigh replace %s lladdr %s: %v", p.IP, p.MAC, err)
		} else {
			a.logf("controller pin: %s at %s is a permanent neighbour on %s", p.IP, p.MAC, ctlDev)
		}
		c.neighErr = e
	}
	return p
}

// pinObserve keeps the pin in a forced observe (loop goroutine, before
// each inform): takeover configured, observe mode, so no worker ticks. The
// stale-pin check, then the permanent neighbour entry: an impostor
// answering ARP for the controller's address (a Deco in CFE recovery)
// would otherwise get the informs, and releaseObserve, which needs one
// answered, would never end the observe while the UCG is up. An
// observe-mode config (takeover false) changes nothing.
func (a *agent) pinObserve(ctx context.Context) {
	if a.cfg.jio() || !a.cfg.Takeover || a.takeover.Load() || a.pin.Load() == nil {
		return
	}
	a.ctlStale(ctx, &a.observeCtl)
	a.assertPin(ctx, &a.observeCtl)
}

// pinConfirm ends a suspension once an inform was answered via the pinned
// MAC (loop goroutine, after an answered inform): the host's neighbour
// entry was the pin before the inform (informNeigh) and still is. An
// answer via another MAC leaves it suspended (a re-pin needs a reply that
// decodes with the device key: controllerAuthenticated).
func (a *agent) pinConfirm() {
	p := a.pin.Load()
	if p == nil || !a.pinSuspended.Load() || a.informHost != p.IP || a.informNeigh != p.MAC || a.hostNeighbour(p.IP) != p.MAC {
		return
	}
	a.pinSuspended.Store(false)
	a.event(fmt.Sprintf("controller pin: an inform answered via %s at %s: the pin is back", p.MAC, p.IP))
}

// ctlStale probes a pinned controller that has been silent for
// reachWindow, at most every ctlStaleEvery (c: the calling goroutine's
// state), whatever controller_loss says: the probe suspends a pin whose
// MAC is not seen (probeWith). Without it, with controller_loss false or
// in a forced observe, a stale pin would be asserted for good.
func (a *agent) ctlStale(ctx context.Context, c *ctlWorker) {
	if a.cfg.jio() || a.pin.Load() == nil || a.pinSuspended.Load() || a.controllerAnswered() {
		return
	}
	if s, ok := a.silentFor(); !ok || s < a.reachWindow() {
		return
	}
	if !c.probed.IsZero() && a.o.now().Sub(c.probed) < ctlStaleEvery {
		return
	}
	a.probeWith(ctx, c)
}

// controllerReach is the controller's reach now (worker): answering
// without a probe; otherwise the probe's state. Platform jio-mtk has no
// probe: the inform evidence alone (absent when not answering), as before.
func (a *agent) controllerReach(ctx context.Context) (ctlState, probeResult) {
	if a.controllerAnswered() {
		return ctlAnswering, probeResult{state: ctlAnswering}
	}
	if a.cfg.jio() {
		return ctlAbsent, probeResult{state: ctlAbsent}
	}
	r := a.probe(ctx)
	return r.state, r
}

// probe runs one probe (worker): probeWith with the worker's state.
func (a *agent) probe(ctx context.Context) probeResult { return a.probeWith(ctx, &a.worker.ctl) }

// probeWith runs one probe (c: the calling goroutine's state): impostor
// events, and the pin's suspension (a silent controller whose pinned MAC
// is not seen) or its end (the pinned MAC seen again).
func (a *agent) probeWith(ctx context.Context, c *ctlWorker) probeResult {
	ip, pin := a.ctlTarget()
	r := probeController(ctx, a.o.run, a.o.root, ip, pin)
	now := a.o.now()
	c.probed = now
	for _, m := range r.impostors(pin) {
		if t, ok := c.impostors[m]; ok && now.Sub(t) < impostorEvery {
			continue
		}
		if c.impostors == nil {
			c.impostors = map[string]time.Time{}
		}
		c.impostors[m] = now
		what := ""
		if m == cfeRecoveryMAC {
			what = ", TP-Link's CFE recovery bootloader: a Deco is in recovery"
		}
		a.event(fmt.Sprintf("impostor at controller IP %s: %s answers ARP for it%s; the pinned controller is %s (state %s)", ip, m, what, pin, r.state))
	}
	suspended := a.pinSuspended.Load()
	switch {
	case pin == "":
	case suspended && r.state == ctlPresent:
		a.pinSuspended.Store(false)
		a.event(fmt.Sprintf("controller pin: %s seen again at %s: the pin is back", pin, ip))
	case !suspended && !r.offLink && (r.state == ctlAbsent || r.state == ctlImpostor):
		if s, ok := a.silentFor(); !ok || s < a.reachWindow() || a.controllerAnswered() {
			break
		}
		a.pinSuspended.Store(true)
		if _, err := a.o.run.Run(ctx, "ip", "neigh", "del", ip, "dev", ctlDev); err != nil {
			a.logf("controller pin: ip neigh del %s: %v", ip, err)
		}
		c.neighErr = ""
		a.event(fmt.Sprintf("controller pin suspended: %s not seen at %s and no inform answered for %s (state %s): the neighbour entry is left to ARP until a reply decodes with the device key or %s is seen again (ARP, the FDB, or an inform answered via it)",
			pin, ip, a.reachWindow(), r.state, pin))
	}
	return r
}

// ctlWatch probes a pinned controller every ctlProbeEvery while it
// answers (worker, tick): the impostor watch.
func (a *agent) ctlWatch(ctx context.Context) {
	if a.cfg.jio() || a.pin.Load() == nil || !a.controllerAnswered() {
		return
	}
	if p := a.worker.ctl.probed; !p.IsZero() && a.o.now().Sub(p) < ctlProbeEvery {
		return
	}
	a.probe(ctx)
}

func (a *agent) rescuePath() string { return a.dev(filepath.Join(a.o.runDir, rescueOpenFile)) }

// rescueTick asks for the rescue SSH after rescue_after_s of controller
// silence and takes the agent's own request back once it answers (worker,
// tick, takeover on the Deco).
func (a *agent) rescueTick() {
	if a.cfg.jio() {
		return
	}
	s, ok := a.silentFor()
	if ok && s >= a.cfg.rescueAfter() && !a.controllerAnswered() {
		a.requestRescue(fmt.Sprintf("no inform answered for %s (rescue_after_s %d)", s.Round(time.Second), int(a.cfg.rescueAfter().Seconds())))
		return
	}
	c := &a.worker.ctl
	if c.rescueMod.IsZero() || !a.controllerAnswered() {
		return
	}
	p := a.rescuePath()
	if fi, err := os.Stat(p); err == nil && fi.ModTime().Equal(c.rescueMod) {
		if err := os.Remove(p); err == nil {
			a.event("the controller answers: the agent's rescue SSH request " + filepath.Join(a.o.runDir, rescueOpenFile) + " withdrawn")
		}
	}
	c.rescueMod = time.Time{}
}

// requestRescue creates rescue-open once (worker).
func (a *agent) requestRescue(why string) {
	c := &a.worker.ctl
	if !c.rescueMod.IsZero() {
		return
	}
	p := a.rescuePath()
	if _, err := os.Stat(p); err == nil {
		return // someone asked already (the reset button): theirs to keep
	}
	os.MkdirAll(filepath.Dir(p), 0o700)
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		a.logf("rescue: %s: %v", p, err)
		return
	}
	fi, err := os.Stat(p)
	if err != nil {
		return
	}
	c.rescueMod = fi.ModTime()
	a.event(fmt.Sprintf("rescue SSH requested (%s): %s", filepath.Join(a.o.runDir, rescueOpenFile), why))
}

// heartbeat writes the agent's heartbeat (contract C2): the uptime in
// whole seconds.
func (a *agent) heartbeat() {
	if a.cfg.jio() {
		return
	}
	up, err := readUptime(a.o.root)
	if err != nil {
		return
	}
	p := a.dev(filepath.Join(a.o.runDir, heartbeatFile))
	os.MkdirAll(filepath.Dir(p), 0o700)
	// whole or not at all: deploy/rescue.sh reads it with cat
	atomicfile.Write(p, p+".tmp", []byte(strconv.FormatInt(int64(up), 10)+"\n"), 0o600)
}

// hbLoop writes the heartbeat every hbEvery while no worker runs (the
// worker writes it at each job: runJob).
func (a *agent) hbLoop(ctx context.Context) {
	t := time.NewTicker(hbEvery)
	defer t.Stop()
	for {
		if !a.workerOn.Load() {
			a.heartbeat()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// crashRun runs the crash-loop guard's probe (tests replace it).
var crashRun runner = execRunner{timeout: arpingTimeout}

// crashProbe is the crash-loop guard's reach probe (startGuard): the
// probe with the start's pin.
func crashProbe(cfg *Config, root, base string, logf func(string, ...any)) ctlState {
	if cfg.jio() {
		return ctlAbsent // the Garage: inform evidence alone (its own gateway guard)
	}
	ip, pin := cfg.controllerIP(), ""
	if p := startPin(cfg, root, base); p != nil {
		ip, pin = p.IP, p.MAC
	}
	r := probeController(context.Background(), crashRun, root, ip, pin)
	for _, m := range r.impostors(pin) {
		logf("udeco-ap: impostor at controller IP %s: %s answers ARP for it; the pinned controller is %s", ip, m, pin)
	}
	return r.state
}

// SPDX-License-Identifier: GPL-2.0-or-later

package main

// The agent: one UniFi AP (a U6-Lite) per Deco unit, running on the unit.
// The inform loop is cmd/udeco/runner.go without the mesh gate: it reads
// the unit with internal/wl, informs through internal/device, and hands
// anything that changes the unit to the Wi-Fi worker (wifi.go), so an apply
// never delays an inform.

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dtechterminal/udeco/internal/apstate"
	"github.com/dtechterminal/udeco/internal/bcmwifi"
	"github.com/dtechterminal/udeco/internal/decosys"
	"github.com/dtechterminal/udeco/internal/device"
	"github.com/dtechterminal/udeco/internal/dhcpc"
	"github.com/dtechterminal/udeco/internal/ftpeer"
	"github.com/dtechterminal/udeco/internal/inform"
	"github.com/dtechterminal/udeco/internal/jioports"
	"github.com/dtechterminal/udeco/internal/jiosys"
	"github.com/dtechterminal/udeco/internal/lldp"
	"github.com/dtechterminal/udeco/internal/models"
	"github.com/dtechterminal/udeco/internal/mtkwifi"
	"github.com/dtechterminal/udeco/internal/pathmon"
	"github.com/dtechterminal/udeco/internal/rf"
	"github.com/dtechterminal/udeco/internal/stasnoop"
	"github.com/dtechterminal/udeco/internal/translate"
	"github.com/dtechterminal/udeco/internal/unit"
	"github.com/dtechterminal/udeco/internal/wl"
)

// collector is what the agent uses of *wl.Collector.
type collector interface {
	Collect(ctx context.Context) (*apstate.Snapshot, error)
	Caps(ctx context.Context) (wl.Caps, error)
	// Scan is the neighbour scan (`cmd scan`, scan_table only).
	Scan(ctx context.Context, band string) (*apstate.ScanResult, error)
	// HomeScan listens on the radio's own channel only (homeListen).
	HomeScan(ctx context.Context, band string) (*apstate.ScanResult, error)
	// Spectrum is the band's spectrum runner (quick-scan, spectrum-scan).
	Spectrum(ctx context.Context, band string) (*wl.SpectrumRunner, error)
	// WithoutScan runs fn while no scan runs (the health check reads `wl`
	// state a scan aliases, spectrum-design §8.7); it waits for a running
	// scan or for ctx.
	WithoutScan(ctx context.Context, fn func(context.Context) error) error
	Invalidate()
}

// sysManager is what the agent uses of *decosys.Manager.
type sysManager interface {
	Enforce(ctx context.Context) (decosys.Report, error)
	Egress(ctx context.Context, on bool) error
	// Ingress is the inbound fence UDECO-IN (R5): installed in R1 phase 1,
	// before the unit is read, and re-asserted every gate check and tick.
	Ingress(ctx context.Context, on bool) error
	Restore(ctx context.Context) error
	// RestoreLoopGuard puts back the Ethernet ports an earlier takeover
	// run's loop guard took out of br-lan (Options.LoopGuardFile), and
	// nothing else (observe-mode start).
	RestoreLoopGuard(ctx context.Context) error
	// SetLAN hands over what the readings tell (gateway, subnet, lease):
	// unknown in phase 1, and the lease may change.
	SetLAN(l decosys.LAN) bool
	// Counts is the self-check's foreign-state tally (R10).
	Counts() map[string]int
	// FlushFlows is R21 for the agent's own datapath changes (loop guard).
	FlushFlows(ctx context.Context, s decosys.FlowScope) error
}

// wifiApplier is what the agent uses of *bcmwifi.Applier.
type wifiApplier interface {
	Plan(ctx context.Context, d bcmwifi.Desired) (bcmwifi.Plan, error)
	Apply(ctx context.Context, p bcmwifi.Plan) error
	Verify(ctx context.Context, d bcmwifi.Desired) error
	Rollback(ctx context.Context) error
	Kick(ctx context.Context, mac string) error
	SetBlocked(ctx context.Context, macs []string) error
	LED(ctx context.Context, mode string) error
	ForgetFailed()
	// Tick repairs drift that needs no hostapd restart (driver MAC
	// filters, WDS peers, bridge membership, guest chains, rate limits).
	Tick(ctx context.Context) (bcmwifi.TickReport, error)
	// AuthorizeGuest / UnauthorizeGuest: the controller's authorize-guest
	// and unauthorize-guest (and the agent's expiry of them).
	AuthorizeGuest(ctx context.Context, mac string) error
	UnauthorizeGuest(ctx context.Context, mac string) error
	// SetUplink: the wired port VLAN devices hang off moved (R9).
	SetUplink(port string)
}

// steerer is bcmwifi's 802.11v BSS transition request (hostapd_cli
// bss_tm_req) to the station mac associated on vif, naming targetBSSID (one
// of the agent's own BSSes) as the only candidate. Optional: the BANDSTEER
// capability bit is claimed only when the Wi-Fi backend has it.
type steerer interface {
	SteerToBand(ctx context.Context, vif, mac, targetBSSID string) error
}

// The real packages satisfy what the agent uses of them.
var (
	_ sysManager  = (*decosys.Manager)(nil)
	_ wifiApplier = (*bcmwifi.Applier)(nil)
	_ steerer     = (*bcmwifi.Applier)(nil)
	_ collector   = (*wl.Collector)(nil)
	_ sysManager  = (*jiosys.Manager)(nil)
	_ wifiApplier = (*mtkwifi.Applier)(nil)
	_ collector   = (*mtkwifi.Collector)(nil)
)

type runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// Locations (device paths; Root is prepended). The run directory (ramfs:
// lock, PID file, start log, the Wi-Fi backend's run files) is unit.RunDir.
const (
	sessionSub   = "session"     // under the config's directory: state.json, system_cfg, keys (0700)
	wifiStateSub = unit.StateSub // under the config's directory: bcmwifi last-good
	eventsFile   = "events.log"  // under the config's directory: rare-event ring (R13)
)

// defaultJobTimeout bounds one Wi-Fi job, an apply with its rollback
// included. The deploy scripts wait this long, and a margin, for a stopping
// agent to finish the job it is in (WAIT_EXIT in deploy/lib.sh, held to
// this by TestDeployWaitsForAJob).
const defaultJobTimeout = 5 * time.Minute

// timing holds the agent's waits; zero values take the defaults.
type timing struct {
	interval      time.Duration // inform interval until the controller sets one (device.DefaultInformInterval)
	minWait       time.Duration // floor of the inform interval (device.MinInformWait)
	immediateWait time.Duration // after an "inform now" reply (device.ImmediateInformWait)
	retryWait     time.Duration // no reading of the unit yet (5 s)
	enforceEvery  time.Duration // decosys.Enforce, egress, Wi-Fi health (60 s)
	jobTimeout    time.Duration // one Wi-Fi job, an apply with its rollback included (defaultJobTimeout)
	collectTO     time.Duration // one collection (20 s)
	scanTO        time.Duration // one band of a neighbour scan (60 s)
	spectrumTO    time.Duration // one spectrum band: airtime gate (60 s) + Budget (45 s) + margin (2 min)
	healthWait    time.Duration // the health check's wait for a running scan (150 s)
	gateEvery     time.Duration // boot gate re-check (5 s)
	fastEnforce   time.Duration // Enforce interval right after the gate opened (5 s)
	fastMin       time.Duration // fast Enforce lasts at least this long (3 min)
	resourceEvery time.Duration // R4 check (60 s)
	watchdogEvery time.Duration // the Garage downlink watchdog's own tick (5 s; garage.go)
	scheduleEvery time.Duration // WLAN schedule evaluation (60 s)
	lldpEvery     time.Duration // LLDP transmit interval (30 s)
	selfCheck     time.Duration // R10 self-check summary (5 min)
	informTO      time.Duration // one inform POST, connect to last byte (10 s)
	portsWatch    time.Duration // the LAN port monitor's pass (5 s; ports.go)
	clockFirst    time.Duration // first clock check after the start (30 s; clock.go)
	clockEvery    time.Duration // clock re-check (1 h)
	clockRetry    time.Duration // clock re-check after no time source answered (1 min)
	logPoll       time.Duration // remote syslog on jio-mtk: log file poll (1 s; logfollow.go)
	portsRetry    time.Duration // the longest inform wait while a port change waits for confirmation (15 s)
	roamSustain   time.Duration // a client below the Roaming Assistant threshold this long, at least (roaming.go)
	uplinkPoll    time.Duration // the uplink carrier check (1 s; uplink.go)
	gwProbe       time.Duration // the uplink-loss gateway probe (5 s; uplink.go)
}

func (t *timing) fill() {
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&t.interval, device.DefaultInformInterval)
	def(&t.uplinkPoll, time.Second)
	def(&t.gwProbe, gwProbeEvery)
	def(&t.minWait, device.MinInformWait)
	def(&t.immediateWait, device.ImmediateInformWait)
	def(&t.retryWait, 5*time.Second)
	def(&t.enforceEvery, 60*time.Second)
	def(&t.jobTimeout, defaultJobTimeout)
	def(&t.collectTO, 20*time.Second)
	def(&t.scanTO, 60*time.Second)
	def(&t.spectrumTO, 2*time.Minute)
	def(&t.healthWait, 150*time.Second)
	def(&t.gateEvery, 5*time.Second)
	def(&t.fastEnforce, 5*time.Second)
	def(&t.fastMin, 3*time.Minute)
	def(&t.resourceEvery, 60*time.Second)
	def(&t.watchdogEvery, 5*time.Second)
	def(&t.scheduleEvery, 60*time.Second)
	def(&t.lldpEvery, 30*time.Second)
	def(&t.selfCheck, 5*time.Minute)
	def(&t.informTO, 10*time.Second)
	def(&t.portsWatch, 5*time.Second)
	def(&t.clockFirst, clockFirst)
	def(&t.clockEvery, clockEvery)
	def(&t.clockRetry, clockRetry)
	def(&t.logPoll, logPoll)
	def(&t.portsRetry, 15*time.Second)
	def(&t.roamSustain, roamSustain)
}

// options are the agent's environment; tests replace the edges.
type options struct {
	root         string // filesystem root, "/" on the device
	base         string // device dir of the config (/tp_data/udeco)
	runDir       string // device run dir (/tmp/udeco)
	forceObserve string // non-empty: start in observe mode whatever the config says (why)
	// reachWindow replaces controllerWindow (tests; < 0: the controller
	// never counts as reachable, reach.go)
	reachWindow time.Duration
	// holdObserve: a forced observe outlasts answered informs (tests of
	// the observe state after a drop; reach.go releaseObserve)
	holdObserve  bool
	run          runner
	col          collector
	newSys       func(decosys.Options) sysManager
	newWifi      func(bcmwifi.Options) wifiApplier
	post         postFunc // the inform POST; nil = the minimal HTTP/1.1 client (post.go)
	sshListen    string   // SSH-adopt bind host; "" = 0.0.0.0
	siteShell    string   // site SSH users' shell; "" = /bin/ash (sitessh.go)
	logf         func(string, ...any)
	t            timing
	now          func() time.Time                        // wall clock (WLAN schedules, events); nil = time.Now
	lldpOpen     lldp.Opener                             // LLDP sockets; nil = AF_PACKET (Linux)
	noLLDP       bool                                    // run no LLDP agent at all
	spectrumPlan *wl.ScanPlan                            // spectrum runner plan; nil = wl.DefaultScanPlan (tests shorten it)
	pmProber     pathmon.Prober                          // path monitoring probes; nil = ICMP echo (pathmon.go)
	carrier      func(dev string) (up, ok bool)          // an Ethernet port's carrier; nil = sysfs (uplink.go)
	snoopOpen    stasnoop.Opener                         // the connection-event taps; nil = AF_PACKET (staconn.go)
	garpSend     func(ifname string, frame []byte) error // nil = AF_PACKET (garp.go)
	// logFollow streams the unit's log for remote syslog; nil = logread -f (syslogfwd.go)
	logFollow func(context.Context) (io.ReadCloser, error)
	// snmpListen opens the SNMP agent's socket; nil = UDP snmpagent.DefaultAddr (snmp.go)
	snmpListen func(context.Context) (net.PacketConn, error)
	// ftOpen opens the FT-SAE peer announcement sockets; nil = AF_PACKET (ftsae.go)
	ftOpen ftpeer.Opener
	// sntp asks an NTP server for the clock offset; nil = sntpOffset (clock.go)
	sntp func(ctx context.Context, server string, now func() time.Time) (time.Duration, error)
	// setClock steps the system clock; nil = settimeofday (clock.go)
	setClock func(time.Time) error
	// staMon follows hostapd's station events; nil = hapdmon on
	// bcmwifi.CtrlDir (staevents.go)
	staMon staSource
	// drvEv stands in for the Garage's driver leave events (tests)
	drvEv leaveSource
	// find: the inform URL resolution's and L2 discovery's edges (ctlfind.go)
	find findOptions
	// update: the self-update's edges (update.go)
	update updateOptions
}

type agent struct {
	cfg *Config
	o   options
	t   timing

	profile   inform.Profile
	radioCaps map[string]apstate.RadioCaps

	x                              *device.Session
	sessDir, statePath, sysCfgPath string
	reach                          reachState // the last answered inform (reach.go)
	// lanNoRoutable: since when br-lan has had no routable IPv4 (nil: it
	// has one, or nothing watches it). udeco firmware's link-local guard
	// keeps it (dhcp_udecofw.go); the rescue reads it (rescue.go).
	lanNoRoutable atomic.Pointer[time.Time]
	// dhcp: udeco firmware's DHCP client of the latest run (nil: none
	// yet; dhcp_udecofw.go), for decosys's DHCPAddr (dhcpAddr)
	dhcp atomic.Pointer[dhcpc.Client]
	// pin: the controller's {IP, MAC} (ctlid.go; loop goroutine writes,
	// worker and topology read); ctlHost: the inform host of the last
	// inform (loop goroutine -> worker); pinNoted: "no neighbour entry"
	// logged (loop goroutine)
	pin      atomic.Pointer[ctlPin]
	ctlHost  atomic.Value
	pinNoted bool
	// pinSuspended: the pin is lifted as maybe stale (ctlid.go; the worker
	// or, in a forced observe, the loop goroutine writes it; topology
	// reads it); observeCtl: the loop goroutine's probe state in a forced
	// observe (pinObserve); informHost, informNeigh: the last inform's host
	// and its neighbour entry before it (loop goroutine, pinConfirm)
	pinSuspended            atomic.Bool
	observeCtl              ctlWorker
	informHost, informNeigh string
	// workerOn: the Wi-Fi worker runs and writes the heartbeat (ctlid.go)
	workerOn      atomic.Bool
	rescue        rescueState // the rescue SSH (rescue.go): rescueStart, then its goroutine
	releaseFailed bool        // releaseObserve could not move the marker (logged once)
	sa            *device.SSHAdopt
	adopt         chan device.AdoptRequest

	takeover atomic.Bool // current mode: false = observe
	ctlShown atomic.Bool // the LED shows the controller unreachable (worker; ctlloss.go)
	shed     atomic.Bool // R4: memory is short, no scans and no steering
	events   *eventLog
	alive    aliveState                 // the alive record on flash (alive.go)
	acks     chan string                // cfgversions whose configuration is live (any goroutine -> loop)
	creds    atomic.Pointer[sshCreds]   // what ssh-adopt checks once adopted
	site     siteSSH                    // site SSH logins on sshd_port (sitessh.go)
	login    loginLockState             // the login lock (loginlock.go)
	policy   atomic.Pointer[wifiPolicy] // the live Wi-Fi's steering settings (worker -> loop)
	cfgs     cfgTrack
	topo     *topology
	steer    steerState   // loop goroutine only
	roam     roamState    // loop goroutine only (roaming.go)
	minr     minRSSIState // loop goroutine only (minrssi.go)
	upl      uplinkGuard  // the uplink watcher's (uplink.go)
	conn     *connState   // connection-timing events (staconn.go); loop goroutine; nil = off
	garp     garpState    // gratuitous ARP on association (garp.go); its goroutine
	garpOnce sync.Once
	garpARP  atomic.Pointer[map[string]string] // the last reading's ARP table (garp.go)
	no2      no2ghzState                       // loop goroutine only (no2ghz.go)
	lldp     *lldp.Service
	res      atomic.Pointer[resources] // the last R4 reading (self-check)
	pm       *pathmonState             // path monitoring (pathmon.go)
	sl       *syslogState              // remote syslog (syslogfwd.go)
	snmp     *snmpState                // SNMP agent (snmp.go)
	ftp      *ftPeerState              // FT-SAE peer discovery (ftsae.go)
	ports    portState                 // LAN ports (ports.go)
	find     ctlFind                   // the inform URL and L2 discovery (ctlfind.go)
	upd      updateState               // the self-update and the upgrade command (update.go)

	// loop goroutine only
	prev       *apstate.Snapshot
	ctr        *apstate.Counters // monotonic inform counters (counters.go)
	ctrSaved   time.Time
	ctrErr     string
	collectErr string
	// modelHeld: the model the controller holds for this unit when it is
	// not the config's (set at setup; adoptmodel.go)
	modelHeld  string
	infoKey    string
	info       apstate.CfgInfo
	infoPortal bool              // the saved system_cfg turns the guest portal on (redirector)
	cfgHash    [sha256.Size]byte // system_cfg last handed to provisioning
	rebootReq  bool

	// takeover only: sys from the start (the phase-1 fence), wifi from the
	// first reading
	sys    sysManager
	wifi   wifiApplier
	uplink string
	lan    decosys.LAN // loop goroutine: what sys was last told
	// lanRefused: loop goroutine: the gateway's/controller's address last
	// seen as br-lan's first address (not handed to sys; logged once)
	lanRefused string
	// loopReload: dropToObserve's Restore (worker) put the loop guard's
	// ports back; the loop goroutine reloads topo.removed from the record
	loopReload atomic.Bool
	// scanHold (worker -> scans): the TP-Link upgrade or Wi-Fi rebuild in
	// flight at the last tick ("" none); wifiBusy: an apply or rollback
	// runs. Either one stops the spectrum and neighbour scans (scanBlock).
	scanHold atomic.Value
	wifiBusy atomic.Bool

	scans *scanner
	offs  *offScan  // the background neighbour scan (offscan.go)
	sta   staEvents // station events for the controller (staevents.go); loop goroutine
	// radarQ: radar moves from the Wi-Fi worker for the controller
	// (dfs.go)
	// autoPick: band -> the auto channel picked this run (autochan.go,
	// worker goroutine)
	autoPick map[string]int
	radarMu  sync.Mutex
	radarQ   []bcmwifi.RadarEvent
	// hapd follows the hostapd control sockets' station events (nil: not
	// running; staevents.go); readAt: when the reading in use started
	hapd staSource
	// drv: the Garage's driver leave events (mtkwifi.Events; garage.go)
	drv leaveSource
	// drvSteps: the Garage's driver join steps for the connection-timing
	// events (staconn_jio.go; nil: sta_snoop off or not the Garage)
	drvSteps *anchorRing
	gnet     garageNetState // garage.go: stations seen, addresses, GARPs
	readAt   time.Time
	// stale: the reading in use is the last one again (it failed): no new
	// look at the clients (station events, Roaming Assistant)
	stale  bool
	mcast  *mcastInspect // multicast inspection (mcinspect.go); loop goroutine only
	mdns   *mdnsState    // mDNS service bridge (mdnsbr.go); loop goroutine only
	wake   chan struct{}
	jobs   chan job
	bg     sync.WaitGroup
	worker workerState // Wi-Fi worker goroutine only
	rs     radsecState // RadSec proxy (radsec.go); Wi-Fi worker goroutine only

	// rateSeen: the limited clients (State.ClientRates) associated at the
	// last reading (ratelimit.go); loop goroutine
	rateSeen map[string]bool
	// rateNoted: the not-supported note for rate-update was logged
	rateNoted bool
	// selfLog hands the agent's own log lines to remote syslog (platform
	// jio-mtk, logfollow.go)
	selfLog logTap
	// ctlClock is the clock offset the last inform reply showed (clock.go)
	ctlClock atomic.Pointer[clockSample]
	// specNoted: per band, the last restore hold or error logged
	// (specsave.go); loop goroutine
	specNoted map[string]string
}

func newAgent(cfg *Config, o options) (*agent, error) {
	if o.root == "" {
		o.root = "/"
	}
	if o.runDir == "" {
		o.runDir = unit.RunDir
	}
	if o.logf == nil {
		o.logf = func(string, ...any) {}
	}
	if o.run == nil {
		o.run = execRunner{timeout: 30 * time.Second}
	}
	if cfg.jio() {
		// JioFiber JCOW414: MediaTek driver, Jio services kept down, no
		// firewall of the agent's own
		if o.col == nil {
			o.col = mtkwifi.NewCollector(mtkwifi.CollectorOptions{Root: o.root, Run: o.run, Model: "JCOW414",
				FreshScan: cfg.SiteSurvey, RunDir: o.runDir, DFS: cfg.DFS})
		}
		if cfg.SiteSurvey {
			o.logf("site_survey: on: the controller's scan, spectrum-scan and quick-scan commands run a driver site survey (the radio leaves its channel for a few seconds); never periodic")
		}
		if o.newSys == nil {
			o.newSys = func(so decosys.Options) sysManager {
				return jiosys.New(jiosys.Options{Root: so.Root, Run: so.Run, Logf: so.Logf, KeepOnly: jiosys.DefaultKeepOnly})
			}
		}
		if o.newWifi == nil {
			o.newWifi = func(bo bcmwifi.Options) wifiApplier {
				return mtkwifi.New(mtkwifi.Options{Root: bo.Root, Run: bo.Run, StateDir: bo.StateDir, RunDir: bo.RunDir,
					Uplink: bo.Uplink, DryRun: bo.DryRun, WPA3: bo.WPA3, Logf: bo.Logf, KeepSSID: cfg.UplinkLossSSID,
					PinSlots: cfg.BSSPinning, ProxyARP: cfg.proxyARP(), ProxyARPDriver: cfg.ProxyARPDriver, DFS: cfg.DFS,
					RateLimits: cfg.RateLimits, NoDot1X: !cfg.enterprise(), FT: cfg.FT, FTSAE: bo.FTSAE})
			}
		}
	}
	if cfg.SiteSurvey && !cfg.jio() {
		o.logf("site_survey: ignored: it is for platform %s (the Deco scans with wl)", PlatformJio)
	}
	if o.col == nil {
		o.col = wl.New(wl.Options{Root: o.root, Run: o.run})
	}
	if o.newSys == nil {
		o.newSys = func(so decosys.Options) sysManager { return decosys.New(so) }
	}
	if o.newWifi == nil {
		o.newWifi = func(bo bcmwifi.Options) wifiApplier { return bcmwifi.New(bo) }
	}
	o.t.fill()
	if o.post == nil {
		o.post = httpPoster(o.t.informTO)
	}
	if o.now == nil {
		o.now = time.Now
	}
	a := &agent{cfg: cfg, o: o, t: o.t, scans: newScanner(), offs: newOffScan(), wake: make(chan struct{}, 1),
		jobs: make(chan job, 32), adopt: make(chan device.AdoptRequest, 4), acks: make(chan string, 8)}
	a.events = &eventLog{path: a.dev(filepath.Join(o.base, eventsFile)), lock: a.dev(filepath.Join(o.runDir, eventsLockFile)),
		root: o.root, clock: o.now, logf: a.logf}
	if a.o.carrier == nil {
		a.o.carrier = a.readCarrier // uplink.go
	}
	a.topo = newTopology()
	// ports an earlier run took out of br-lan (loop guard; ramfs record)
	a.topo.removed = loadLoopGuard(a.loopFilePath())
	for p, why := range a.topo.removed {
		o.logf("loop guard: %s is out of br-lan since an earlier run (%s evidence)", p, why)
	}
	a.takeover.Store(cfg.Takeover && o.forceObserve == "")
	a.loadCounters()
	a.loadReach() // an earlier run's last answered inform (reach.go)
	a.loadPin()   // the controller's identity (ctlid.go)

	a.sessDir = a.dev(filepath.Join(o.base, sessionSub))
	if err := os.MkdirAll(a.sessDir, 0o700); err != nil {
		return nil, err
	}
	os.Chmod(a.sessDir, 0o700)
	a.statePath = filepath.Join(a.sessDir, device.StateFile)
	a.sysCfgPath = filepath.Join(a.sessDir, device.SystemCfgFile)
	// the session directory is on flash (ubifs, mounted sync): keep few
	// system_cfg versions
	device.HistoryKeep = 5
	return a, nil
}

// dev maps a device path onto the filesystem root.
func (a *agent) dev(p string) string { return filepath.Join(a.o.root, p) }

func (a *agent) logf(f string, args ...any) {
	a.o.logf(f, args...)
	a.selfLog.send(time.Now(), f, args...) // remote syslog on platform jio-mtk (logfollow.go)
}

func (a *agent) mode() string {
	if a.takeover.Load() {
		return "takeover"
	}
	return "observe"
}

// run is the agent until ctx ends (SIGTERM): informs stop, the Wi-Fi
// worker finishes the job it is in, and the unit's Wi-Fi is left as it is
// (tc limits and the flow cache state included: flowcache.go); only the
// uplink-loss LED blink goes (uplink.go).
//
// Order: phase 1 (takeover only: the inbound fence, nothing else), the
// boot gate (R1/R2: no inform, no Enforce, no apply until TP-Link's boot
// has finished; the fence is re-asserted meanwhile), the first reading,
// then informing and the worker (decosys.Enforce first, then bcmwifi).
func (a *agent) run(parent context.Context) error {
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	a.checkReboot()
	a.markAlive("running", false, "")
	aliveDone, hbDone := make(chan struct{}), make(chan struct{})
	go func() { defer close(aliveDone); a.aliveLoop(ctx) }()
	go func() { defer close(hbDone); a.hbLoop(ctx) }() // the rescue's heartbeat (ctlid.go)
	defer func() { cancel(nil); <-aliveDone; <-hbDone; a.markAlive("stopped", false, "") }()
	if a.o.forceObserve != "" && a.cfg.Takeover {
		msg := fmt.Sprintf("OBSERVE MODE FORCED (%s): takeover is configured but nothing on the unit changes until %s is removed",
			a.o.forceObserve, filepath.Join(a.o.base, observeMarker))
		// a crash loop restarts the agent every few seconds: the event
		// ring on flash gets it once a boot, the log at every start
		if a.firstThisBoot(observeLoggedFile) {
			a.event(msg)
		} else {
			a.logf("%s (in the event log already this boot)", msg)
		}
	}
	// the rescue SSH before anything that can stall (rescue.go): its
	// listener and open state first, its goroutine once phase 1 built sys
	a.rescueStart()
	if a.takeover.Load() {
		a.phase1(ctx)
	}
	a.firmwareStart(ctx) // udeco firmware: DHCP client, LED (fwmode_udecofw.go); stock: nothing
	rescueDone := make(chan struct{})
	go func() { defer close(rescueDone); a.rescueLoop(ctx) }()
	defer func() { cancel(nil); <-rescueDone }()
	if err := a.waitGate(ctx); err != nil {
		return err
	}
	a.markReachStart() // the controller's silence counts from here at the earliest (reach.go)
	if !a.takeover.Load() {
		a.observeLoopGuardRestore(ctx)
		a.observeFlowCacheRestore(ctx)
	}
	s, err := a.firstReading(ctx)
	if err != nil {
		return err
	}
	if err := a.setup(ctx, s); err != nil {
		return err
	}
	a.firmwareSession() // udeco firmware: setdefault resets the unit (fwmode_udecofw.go)
	defer a.x.Unhandled.Flush()
	a.startUpdates(ctx, cancel) // GitHub release checks, the upgrade command (update.go)
	if err := a.startSSH(); err != nil {
		return err
	}
	defer a.sa.Close()
	a.bg.Add(1)
	go func() { defer a.bg.Done(); a.resourceLoop(ctx, cancel) }()
	a.startLLDP(ctx, s)
	a.startDiscovery(ctx) // UniFi L2 discovery, firmware builds (ctlfind.go)
	a.startPathmon(ctx)
	a.startFTPeers(ctx)
	a.startClock(ctx)
	if a.takeover.Load() {
		a.bg.Add(1)
		go func() { defer a.bg.Done(); a.workerLoop(ctx) }()
		if a.ports.mgr != nil {
			a.bg.Add(1)
			go func() { defer a.bg.Done(); a.portsWatchLoop(ctx) }() // ports.go
		}
		a.startHomeListen(ctx)
		a.startOffScan(ctx)     // offscan.go
		a.startStaMonitor(ctx)  // staevents.go
		a.startUplinkWatch(ctx) // uplink.go
		a.startConnEvents(ctx)  // staconn.go
		a.startUplinkLoss(ctx)  // garage.go
		a.startupJobs()
	} else if a.x.S.Adopted {
		a.provisionIfNew("startup")
	}
	a.loop(ctx)
	// the loop also ends on its own (releaseObserve, reach.go): the other
	// goroutines stop with ctx
	cancel(nil)
	// no login lock left behind (loginlock.go): released at once, not
	// after the wait below, which a hung job can make endless
	a.lockStop()
	a.mdnsShutdown() // the vifs get their native mDNS back (mdnsbr.go)
	a.bg.Wait()
	a.releaseLED() // no uplink-loss blink left behind (uplink.go)
	a.logf("udeco-ap: stopped (Wi-Fi left as it is)")
	if c := context.Cause(ctx); errors.Is(c, errResources) {
		return c
	} else if errors.Is(c, errUpdateRestart) { // update.go: the launcher starts the staged agent
		a.logf("udeco-ap: %v", c)
		return nil
	}
	return parent.Err()
}

// dhcpAddr is decosys's DHCPAddr: the address udeco firmware's DHCP
// client keeps on br-lan. ok is false while no client has run (always on
// stock firmware), and while the latest run's client has not yet read
// what the one before left (dhcpc Client.Addr): decosys then goes by
// UnitIP. A run that ended leaves its address, so its client's last one
// counts until the next run's client takes over.
func (a *agent) dhcpAddr() (string, bool) {
	c := a.dhcp.Load()
	if c == nil {
		return "", false
	}
	return c.Addr()
}

// phase1 builds decosys and installs the inbound fence (R5) before the
// gate opens; nothing else changes in phase 1. The unit has not been read
// yet, so decosys knows no LAN: the fence drops TP-Link's management ports
// and fences sshd_port to console_ip, but adds no :22 rule (SSH :22 stays
// as TP-Link has it) until setup hands over the LAN (decosys.SetLAN).
func (a *agent) phase1(ctx context.Context) {
	a.sys = a.o.newSys(decosys.Options{Root: a.o.root, Run: a.o.run, ControllerIP: a.cfg.controllerIP(),
		ConsoleIP: a.cfg.ConsoleIP, SSHDPort: a.cfg.SSHDPort, MgmtSources: a.cfg.MgmtSources, Logf: a.logf,
		LoopGuardFile: a.loopGuardDevPath(), DHCPAddr: a.dhcpAddr})
	// the reset-button wrapper before anything that can stall (decosys
	// button.go; the launcher installs the same one at boot)
	if !a.cfg.jio() {
		if ok, err := decosys.InstallResetButton(a.o.root); err != nil {
			a.logf("phase 1: reset-button wrapper: %v (re-tried at every Enforce)", err)
		} else if ok {
			a.logf("phase 1: reset-button wrapper installed (a 5 s hold removes udeco, then TP-Link's factory reset)")
		}
	}
	a.rescueFence(ctx, false) // the rescue port's rules go in with the fence (rescue.go)
	if err := a.sys.Ingress(ctx, true); err != nil {
		a.logf("phase 1: inbound fence: %v (re-tried at every gate check and tick)", err)
		return
	}
	if a.cfg.jio() {
		a.logf("phase 1: no inbound fence on platform %s (telnet and the web UI stay as they are)", a.cfg.Platform)
		return
	}
	a.logf("phase 1: inbound fence %s installed (TP-Link's :20001-20003/:80/:443 dropped, :%d only from %s)",
		decosys.IngressChain, a.cfg.SSHDPort, a.cfg.ConsoleIP)
}

// event logs a rare event and keeps it in the event ring on flash (R13).
func (a *agent) event(msg string) { a.events.add(msg) }

// firstReading collects until the unit can be read: nothing is informed
// before (a guessed radio set would stick in the controller for good).
func (a *agent) firstReading(ctx context.Context) (*apstate.Snapshot, error) {
	for {
		s, err := a.collect(ctx)
		if err == nil && s.MAC != "" {
			return s, nil
		}
		if err == nil {
			err = errors.New("no br-lan MAC")
		}
		if err.Error() != a.collectErr {
			a.logf("reading the unit: %v (retrying every %s; not informing yet)", err, a.t.retryWait)
			a.collectErr = err.Error()
		}
		t := time.NewTimer(a.t.retryWait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
}

func (a *agent) collect(ctx context.Context) (*apstate.Snapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, a.t.collectTO)
	defer cancel()
	s, err := a.o.col.Collect(ctx)
	if s != nil {
		a.unitAddr(s)
	}
	return s, err
}

// unitAddr makes a reading's IP and netmask, which the inform reports and
// setLAN hands to decosys, br-lan's first routable IPv4 (routableIPv4):
// never the link-local fallback, the gateway's or the controller's own
// address while br-lan has another. With none routable, the collector's
// pick stays (setLAN takes none of it).
func (a *agent) unitAddr(s *apstate.Snapshot) {
	ctl := ""
	if a.cfg != nil {
		ctl = a.cfg.controllerIP()
	}
	r := routableIPv4(s.IPv4s, s.Gateway, ctl)
	if len(r) == 0 {
		return
	}
	ip, n, err := net.ParseCIDR(r[0])
	if err != nil {
		return
	}
	s.IP, s.Netmask = ip.String(), net.IP(n.Mask).String()
}

// routableIPv4 is the addresses of addrs (CIDR) the unit can be reached at
// beyond the link: IPv4, none link-local (the 169.254.x.y/16 fallback),
// none another host's (decosys.ForbiddenUnitAddr: gateway, controller).
// Both builds' rule: the inform's address and setLAN here, udeco
// firmware's link-local guard (lanRoutable).
func routableIPv4(addrs []string, gateway, controller string) []string {
	var out []string
	for _, c := range addrs {
		ip, _, err := net.ParseCIDR(c)
		if err != nil || ip.To4() == nil || ip.IsLinkLocalUnicast() || decosys.ForbiddenUnitAddr(ip.String(), gateway, controller) {
			continue
		}
		out = append(out, c)
	}
	return out
}

// setup builds the session (identity from the first reading) and, in
// takeover mode, the decosys and bcmwifi handles.
func (a *agent) setup(ctx context.Context, s *apstate.Snapshot) error {
	m, ok := models.Lookup(a.cfg.Model)
	if !ok {
		return fmt.Errorf("model %s not in the catalogue", a.cfg.Model)
	}
	var heAX map[string]bool
	if c, err := a.o.col.Caps(ctx); err == nil {
		heAX = map[string]bool{}
		for band, b := range c.Bands {
			heAX[band] = b.HE
		}
	} else {
		a.logf("hardware caps: %v (assuming 802.11ax on both radios)", err)
	}
	// the Wi-Fi handles first: whether bcmwifi can steer decides a
	// capability bit
	a.uplink = detectUplink(s)
	if a.cfg.jio() {
		a.uplink = jioports.Untagged(jioports.UplinkPhys) // wired WAN socket (topology.go)
	}
	a.topo.uplink = a.uplink
	a.topo.uplinkName.Store(a.uplink)
	if a.takeover.Load() {
		a.setLAN(s)
		// Caps: bcmwifi.Plan checks each channel and width against the
		// driver's own list (wl chanspecs) and clamps what it does not
		// allow, so no apply is made only to be rolled back. The collector
		// caches the caps; Invalidate after every Apply/Rollback re-reads
		// them (the country may have changed).
		a.wifi = a.o.newWifi(bcmwifi.Options{Root: a.o.root, Run: a.o.run,
			StateDir: filepath.Join(a.o.base, wifiStateSub), RunDir: a.o.runDir,
			Uplink: a.uplink, DryRun: !a.cfg.Apply, NoHandBack: firmwareBuild, Logf: a.logf, Caps: a.o.col.Caps,
			MinRates: a.cfg.MinRates, WPA3: a.cfg.WPA3, FTSAE: a.cfg.ftSAE(), NoTWT: !a.cfg.twt(),
			KeepDesense: a.cfg.RxDesense})
		if a.uplink == "" {
			a.logf("uplink port: not found from the gateway's FDB entry (bcmwifi picks the only br-lan port with carrier)")
		}
		a.followRestarts()
		a.watchChanges() // routine ticks' changes in the alive record (alive.go)
	}
	// an empty or cut-short state file (a power cut while it was written)
	// is recovered or set aside, never fatal: an exit here is a crash loop
	// that informs nothing
	st, found, note, err := device.LoadRecover(a.statePath, time.Now())
	if err != nil {
		return fmt.Errorf("state %s: %w", a.statePath, err)
	}
	if note != "" {
		a.event(note)
	}
	if note := device.RepairSystemCfg(a.sessDir, st); note != "" {
		a.event(note)
	}
	stChanged := a.checkAdoptedModel(&st) // the model UniFi holds (adoptmodel.go)
	portVLAN := a.portsSetup()            // LAN ports (jio-mtk as UHDIW: ports.go)
	_, canSteer := a.wifi.(steerer)
	_, canRoam := a.wifi.(roamer)
	// the Garage's 802.11v requests only with its roaming runtime
	// (ft; mtkwifi roam.go)
	if rs, ok := a.wifi.(interface{ ServesRoaming() bool }); ok && !rs.ServesRoaming() {
		canSteer, canRoam = false, false
	}
	ft, canFTSAE := a.wifi.(ftSAEServer)
	canFTSAE = canFTSAE && ft.ServesFTSAE()
	// the Garage's 2.4 GHz SAE: only with the rebuilt MT7603 module
	// (mtkwifi.WithDriverSAE)
	sb, saeNG := a.wifi.(interface{ ServesSAE(band string) bool })
	saeNG = saeNG && sb.ServesSAE("ng")
	// RadSec on the Garage: rtdot1xd reaches the agent's proxy as
	// hostapd does on the Deco, so it is claimed when some radio serves
	// WPA2/WPA3-Enterprise (mtkwifi dot1x.go)
	ds, dot1x := a.wifi.(interface{ ServesDot1X() bool })
	dot1x = dot1x && ds.ServesDot1X()
	// The takeover features (RF_SCAN, minimum rates, PPSK, Lock to AP,
	// Roaming Assistant, RADIUS filter, multicast inspect, RadSec, mDNS
	// bridge, Hotspot 2.0) need the agent to own Wi-Fi: observe mode
	// claims none of them, and a drop to observe clears them (fields).
	own := a.takeover.Load()
	// hostapd/wl features (PPSK, RADIUS filter) exist on the Deco only;
	// RadSec also on the Garage with rtdot1xd (above). Multicast inspection is passive AF_PACKET taps on the BSS
	// netdevs (internal/mcinspect), served on both platforms.
	deco := own && !a.cfg.jio()
	// RF_SCAN: wl scans on the Deco; a collector that says whether it can
	// scan (jio-mtk: only with fresh site surveys enabled) decides itself
	rfScan := deco
	if sc, ok := a.o.col.(interface{ ScanSupported() bool }); ok {
		rfScan = own && sc.ScanSupported()
	}
	p, ok := models.DecoAgentProfileWith(m, heAX, models.DecoAgentFeatures{BandSteer: canSteer, RFScan: rfScan,
		MinRate: own && a.cfg.MinRates, PPSK: deco, LockAP: own, RoamAssist: own && canRoam,
		RadiusFilter: deco, MulticastInspect: own, WPA3: own && a.cfg.WPA3, WPA3FT: own && a.cfg.WPA3 && canFTSAE,
		WPA3NG: own && a.cfg.WPA3 && saeNG,
		RadSec: deco || own && a.cfg.jio() && dot1x, MdnsBridge: own && a.cfg.Apply && a.cfg.MdnsBridge, Hotspot2: own && a.cfg.Hotspot2,
		PortVLAN: own && portVLAN, DFS: deco})
	if !ok {
		return fmt.Errorf("model %s has no agent capability words", a.cfg.Model)
	}
	if rfScan {
		// the last good spectrum tables from before the restart, restored
		// by the next informs (specsave.go; jio-mtk: with site_survey)
		a.loadSpectrum()
	}
	a.profile = p
	a.radioCaps = map[string]apstate.RadioCaps{}
	var radios []inform.Radio
	for i, band := range rf.Bands() {
		rp, ok := p.Radios[band]
		if !ok {
			continue
		}
		rc := apstate.RadioCaps{IEEEModes: rp.IEEEModes, RadioCaps: rp.RadioCaps,
			RadioCaps2: rp.RadioCaps2, HasDFS: rp.HasDFS, HasFCCDFS: rp.HasFCCDFS}
		if band == "na" && a.cfg.jio() && a.cfg.DFS {
			rc.HasDFS = true // 52-64 (mtkwifi dfs.go); has_fccdfs is the US rules', not IN's
		}
		a.radioCaps[band] = rc
		radios = append(radios, inform.Radio{Name: translate.PositionalRadioName(i), Radio: band, Channel: "auto",
			MinTxpower: rp.MinTx, MaxTxpower: rp.MaxTx, NSS: rp.NSS, BuiltinAnt: true})
	}

	mac, err := net.ParseMAC(s.MAC)
	if err != nil || len(mac) != 6 {
		return fmt.Errorf("br-lan MAC %q: %v", s.MAC, err)
	}
	if !found {
		st = device.NewState(a.cfg.InformURL)
		st.Version = p.Version
	}
	a.x = &device.Session{
		S: st, Boot: time.Now().Add(-time.Duration(s.Uptime) * time.Second), StateDir: a.sessDir,
		SSHPort: a.cfg.SSHDPort, WifiCaps: int(p.WifiCaps), WifiCaps2: int(p.WifiCaps2),
		FWCaps: int(p.FWCaps), FW2Caps: int(p.FW2Caps), FW3Caps: int(p.FW3Caps),
		Dev: inform.Device{MAC: mac, IP: s.IP, Netmask: s.Netmask, Gateway: s.Gateway, Hostname: s.Hostname,
			Model: p.Model, ModelDisplay: p.Display, Radios: radios},
	}
	a.x.Unhandled, a.x.KnownSection = device.OpenLedger(filepath.Join(a.sessDir, device.UnhandledFile)), translate.Handled
	// radio names: ra0/rai0, or wifi0/wifi1 kept for an earlier adoption
	// (radionames.go)
	if chooseRadioNames(&a.x.S, found) {
		if err := a.x.S.Save(a.statePath); err != nil {
			return err
		}
	}
	a.renameRadios()
	a.logRadioNames()
	if stChanged {
		if err := a.x.S.Save(a.statePath); err != nil {
			return err
		}
	}
	a.logModelHeld()
	if a.x.S.HashID == "" {
		if a.x.S.HashID, err = device.NewHashID(); err != nil {
			return err
		}
		if err := a.x.S.Save(a.statePath); err != nil {
			return err
		}
	}
	a.x.RestoreFromMgmtCfg()
	// cfgversion is acknowledged only once its configuration is live
	// (cfgack.go), so a failed apply makes the controller provision again
	a.x.DeferCfgAck = true
	a.refreshCreds()
	a.logf("udeco-ap: %s mode, model %s %s, mac %s ip %s, uplink %q, apply=%v egress=%v, adopted=%v cfgversion=%s pending=%q (state %s), wifi_caps=%d fw_caps=%d wifi_caps2=%d fw3_caps=%d",
		a.mode(), p.Model, p.Version, s.MAC, s.IP, a.uplink, a.cfg.Apply, a.cfg.Egress, a.x.S.Adopted, a.x.S.CfgVersion,
		a.x.S.PendingCfgVersion, map[bool]string{true: "loaded", false: "new"}[found], p.WifiCaps, p.FWCaps, p.WifiCaps2, p.FW3Caps)
	if a.takeover.Load() && !a.cfg.Apply {
		a.logf("udeco-ap: apply=false: TP-Link services are stopped but Wi-Fi changes are only planned and logged")
	}
	a.prev = s
	return nil
}

// setLAN tells decosys the gateway, subnet and lease of a reading when they
// changed (loop goroutine, and setup before the loop starts). A reading
// without an address changes nothing: an empty lease would only narrow the
// address watch, and an empty subnet would drop the fence's :22 rule.
//
// Nor does a reading whose first br-lan address is the gateway's or the
// controller's own: that is TP-Link's lan default 192.168.0.1/22 coming
// back ahead of the lease (audit B5), never the unit's lease. Handed over as
// UnitIP, decosys's address watch (R8a) would keep that alias and delete
// the real lease. decosys keeps what it was told before, so the watch still
// removes the alias.
//
// Nor is the link-local fallback (169.254.x.y/16) ever the unit's lease:
// as UnitIP and LANCIDR it would make the watch delete the real lease,
// which lies outside 169.254.0.0/16. The reading's IP is br-lan's first
// routable address already (unitAddr); this is the check for a br-lan that
// has nothing else.
func (a *agent) setLAN(s *apstate.Snapshot) {
	l := decosys.LAN{GatewayIP: s.Gateway, LANCIDR: lanCIDR(s.IP, s.Netmask), UnitIP: s.IP}
	if a.sys == nil || l.LANCIDR == "" || l.GatewayIP == "" || l == a.lan {
		return
	}
	if ip := net.ParseIP(l.UnitIP); ip != nil && ip.IsLinkLocalUnicast() {
		if a.lanRefused != l.UnitIP {
			a.event(fmt.Sprintf("br-lan has only the link-local fallback %s: not taken as the unit's lease", l.UnitIP))
			a.lanRefused = l.UnitIP
		}
		return
	}
	if l.UnitIP == l.GatewayIP || l.UnitIP == a.cfg.controllerIP() {
		if a.lanRefused != l.UnitIP {
			a.event(fmt.Sprintf("br-lan's first address %s is the gateway's or the controller's own (TP-Link's lan default, audit B5): not taken as the unit's lease", l.UnitIP))
			a.lanRefused = l.UnitIP
		}
		return
	}
	a.lanRefused = ""
	if a.lan.UnitIP != "" && a.lan.UnitIP != l.UnitIP {
		a.event(fmt.Sprintf("the unit's address changed from %s to %s (gateway %s)", a.lan.UnitIP, l.UnitIP, l.GatewayIP))
	}
	a.lan = l
	a.sys.SetLAN(l)
	a.siteLAN(l.LANCIDR)
}

// detectUplink is the wired port the gateway is behind (its br-lan FDB
// entry), the way apstate.Snapshot finds the uplink; "" when unknown.
func detectUplink(s *apstate.Snapshot) string {
	if s.UplinkName != "" {
		return s.UplinkName
	}
	if s.Gateway == "" {
		return ""
	}
	for mac, ip := range s.ARP {
		if ip != s.Gateway {
			continue
		}
		for _, e := range s.FDB {
			if !strings.EqualFold(e.MAC, mac) || e.Local {
				continue
			}
			for _, p := range s.Ports {
				if p.BridgePort == e.Port && p.BridgePort != 0 {
					return p.Name
				}
			}
		}
	}
	return ""
}

// lanCIDR is ip/netmask as a network, "" if either is missing.
func lanCIDR(ip, mask string) string {
	i, m := net.ParseIP(ip).To4(), net.ParseIP(mask).To4()
	if i == nil || m == nil {
		return ""
	}
	n := net.IPNet{IP: i.Mask(net.IPMask(m)), Mask: net.IPMask(m)}
	return n.String()
}

// startSSH opens the adoption responder: only console_ip may connect; the
// unit's own dropbear on port 22 is never touched.
func (a *agent) startSSH() error {
	host := a.o.sshListen
	if host == "" {
		host = "0.0.0.0"
	}
	a.sa = &device.SSHAdopt{
		Listen:    net.JoinHostPort(host, strconv.Itoa(a.cfg.SSHDPort)),
		AllowFrom: []string{a.cfg.ConsoleIP},
		HostKey:   filepath.Join(a.sessDir, device.SSHHostKeyFile),
		Requests:  a.adopt,
		Auth:      a.sshAuth,
		Site:      a.siteSSHOptions(),
	}
	from := a.cfg.ConsoleIP
	if firmwareBuild {
		a.sa.AllowFn = a.adoptFrom
		from = "console_ip " + from + "; while unadopted, the host the unit informs"
		if a.cfg.ConsoleIP == "" {
			from = "the host the unit informs, while unadopted"
		}
	}
	if err := a.sa.Start(); err != nil {
		return fmt.Errorf("ssh-adopt on %s: %w", a.sa.Listen, err)
	}
	a.siteApply() // site users' logins as the saved system_cfg has them (sitessh.go)
	a.logf("ssh-adopt listening on %s (only from %s; once adopted only with the site's device credential)", a.sa.Listen, from)
	return nil
}

// adoptFrom admits the controller's adopt SSH on udeco firmware, where a
// freshly flashed unit has no console_ip: while the unit is unadopted
// (on the factory key), the host its informs go to may log in as the
// console, with any password, and run set-adopt or set-inform only (a
// UniFi AP in factory default takes the default login from anywhere on
// the LAN; this admits only the host it informs). Adopted, nobody new: the
// site's device users come in through the site shell (sitessh.go).
func (a *agent) adoptFrom(host string) bool {
	if c := a.creds.Load(); c != nil && c.adopted {
		return false
	}
	h, _ := a.ctlHost.Load().(string)
	return h != "" && net.ParseIP(h) != nil && host == h
}

// loop informs until ctx ends.
func (a *agent) loop(ctx context.Context) {
	defer func() { a.saveCounters(time.Now(), true) }()
	interval := a.t.interval
	errs := 0
	for {
		next, good := a.informOnce(ctx)
		a.findDone(good) // an unanswered source gives way (ctlfind.go)
		// a band's EVT_AP_QuickScanEvent follows the inform that carried
		// its table at once (scan.go)
		evDue, evSent := a.scans.informed(good)
		for _, s := range evSent {
			a.logf("spectrum: EVT_AP_QuickScanEvent sent (%s)", s)
		}
		staSent, staMore := a.sta.informed(good)
		if staSent != nil {
			a.logf("client event: %v %v on %v", staSent["event_type"], staSent["mac"], staSent["vap"])
		}
		if a.sta.dropped > 0 {
			a.logf("client events: %d dropped (more than %d waiting)", a.sta.dropped, staQueueMax)
			a.sta.dropped = 0
		}
		for _, act := range next.Actions {
			a.action(ctx, act)
		}
		if next.Reset {
			a.afterSetDefault() // fwmode_stock.go, fwmode_udecofw.go
		}
		// adoption state changed (a reply adopted or reset the unit): the
		// SSH credential check follows it (R12)
		if c := a.creds.Load(); next.Reset || c == nil || c.adopted != a.x.S.Adopted {
			a.refreshCreds()
		}
		a.onReply(next)
		a.retryFailedCfg()     // a failed system_cfg, after its backoff (cfgack.go)
		a.lockEval(ctx, false) // the login lock follows the decision (loginlock.go)
		a.expireGuests(time.Now())
		if a.rebootReq {
			a.reboot(ctx)
		}
		if good {
			errs = 0
			a.informAnswered()
			a.pinConfirm()     // an answer via the pinned MAC ends its suspension (ctlid.go)
			a.controllerBack() // the controller-loss LED goes (ctlloss.go)
			// a forced observe lasts until the controller answers (reach.go)
			if a.releaseObserve() {
				return
			}
		} else {
			errs++
		}
		if next.Interval > 0 {
			interval = max(next.Interval, a.t.minWait)
		}
		wait := interval
		if next.Immediate {
			wait = a.t.immediateWait
		}
		if good && (evDue || staMore && a.x.S.Adopted) {
			wait = min(wait, a.t.immediateWait)
		}
		if errs > 0 {
			// like a real AP: keep informing, further and further apart
			wait = device.InformBackoff(interval, errs)
		}
		// a port change waits for an answered inform (ports.go): no
		// backing off past portsRetry until it has one
		if d := a.portsRetry(); d > 0 {
			wait = min(wait, d)
		}
		// the agent's own minimum rate (inform_every_s), only while the
		// controller answers: a failing controller keeps the backoff
		if d := a.cfg.informEvery(); d > 0 && errs == 0 {
			wait = min(wait, d)
		}
		if errs > 0 && (errs == 1 || errs%10 == 0) {
			a.logf("%d bad answer(s) in a row: next inform in %s", errs, wait)
		}
		if !a.waitInform(ctx, wait) {
			return
		}
	}
}

// waitInform waits wait for the next inform (loop goroutine): an adoption
// request or a wake ends the wait early, and the Garage's downlink
// watchdog runs on its own tick meanwhile (garage.go). false: ctx ended.
func (a *agent) waitInform(ctx context.Context, wait time.Duration) bool {
	t := time.NewTimer(wait)
	defer t.Stop()
	var tick <-chan time.Time
	if a.garageWatchdogOn() {
		wd := time.NewTicker(a.t.watchdogEvery)
		defer wd.Stop()
		tick = wd.C
	}
	for {
		select {
		case <-ctx.Done():
			return false
		case <-tick:
			a.garageWatchdogTick(ctx)
			continue
		case req := <-a.adopt:
			t.Stop()
			o := a.x.ApplyAdopt(req)
			for _, e := range o.Events {
				a.logf("%s", e)
			}
			if err := a.x.S.Save(a.statePath); err != nil {
				a.logf("saving state: %v", err)
			}
			a.refreshCreds()
			select { // let the console finish its SSH job first
			case <-ctx.Done():
				return false
			case <-time.After(time.Second):
			}
		case <-a.wake:
		case <-t.C:
		}
		return true
	}
}

// fields reads the unit and returns the inform fields (the last reading
// when this one fails).
func (a *agent) fields(ctx context.Context) map[string]any {
	readAt := time.Now()
	s, err := a.collect(ctx)
	if a.stale = err != nil; !a.stale {
		a.readAt = readAt
		a.offs.noteTraffic(s) // offscan.go: a band moving data waits
	}
	if err != nil {
		if err.Error() != a.collectErr {
			a.logf("reading the unit: %v (reporting the last reading)", err)
			a.collectErr = err.Error()
		}
		s = a.prev
	} else if a.collectErr != "" {
		a.logf("reading the unit works again")
		a.collectErr = ""
	}
	c := *s
	if c.IP != "" {
		a.x.Dev.IP, a.x.Dev.Netmask = c.IP, c.Netmask
	}
	if c.Gateway != "" {
		a.x.Dev.Gateway = c.Gateway
	}
	info := a.cfgInfo()
	if len(info.GuestVAP) > 0 {
		info.Authorized = a.guestAuthorized(&c, time.Now()) // a copy: a.info stays as read
	}
	a.ctr.Begin(c.Uptime)
	a.txPowerFields(&c)
	f := c.FieldsWith(a.prev, info, a.radioCaps, a.ctr)
	// Uptime runs from the session's boot time, which is the unit's boot
	// until the controller's upgrade or (observe-mode) restart is faked.
	if up := int64(time.Since(a.x.Boot).Seconds()); up >= 0 && up < c.Uptime {
		f["uptime"] = up
		if ss, ok := f["system-stats"].(map[string]any); ok {
			ss["uptime"] = strconv.FormatInt(up, 10)
		}
	}
	if c.Hostname != "" {
		f["hostname"] = c.Hostname
	}
	if a.takeover.Load() && err == nil {
		a.setLAN(&c)
	}
	if a.loopReload.Swap(false) {
		// what Restore could not put back stays in the record
		a.topo.removed = loadLoopGuard(a.loopFilePath())
	}
	a.observeReading(&c, f)
	a.monoIfTable(f) // after topology's if_table (counters.go)
	a.saveCounters(time.Now(), false)
	a.pathmonFields(f, &c)
	a.syslogFollow(ctx)
	if !a.takeover.Load() {
		// dropped to observe mode: TP-Link's hostapd serves Wi-Fi again and
		// the agent runs no scans, so nothing that needs Wi-Fi ownership
		// is claimed from the next inform on (RF_SCAN, minimum rates,
		// PPSK, Lock to AP, Roaming Assistant, RADIUS filter, multicast
		// inspect, Hotspot 2.0, RadSec, mDNS bridge)
		a.x.WifiCaps &^= models.DecoAgentTakeoverWifiCaps
		a.x.WifiCaps2 &^= models.DecoAgentTakeoverWifiCaps2
		a.x.FWCaps &^= models.DecoAgentTakeoverFWCaps
		a.x.FW2Caps &^= models.DecoAgentTakeoverFW2Caps
		a.x.FW3Caps &^= models.DecoAgentTakeoverFW3Caps
		for b, rc := range a.radioCaps { // SAE (wpa3) and DFS are served by bcmwifi only
			rc.RadioCaps2 &^= models.RadioCap2WPA3 | models.RadioCap2WPA3FT
			rc.HasDFS, rc.HasFCCDFS = false, false
			a.radioCaps[b] = rc
		}
	}
	if a.takeover.Load() {
		// saved tables, once plausible (specsave.go; nothing is loaded
		// without RF_SCAN: jio-mtk without site_survey)
		a.restoreSpectrum(ctx, a.o.now())
	}
	a.scans.merge(f, &c, info, time.Now())
	// a queued station event rides this inform; the changes this reading
	// shows are queued for the next ones (staevents.go)
	if a.x.S.Adopted {
		a.radarEvents() // radar moves ride the station-event queue (dfs.go)
		a.sta.attach(f)
	}
	if !a.stale {
		// the socket events wait in the monitor for a real reading
		feed := a.staFeed(&c, f)
		a.sta.observe(f, feed)
		a.connReading(ctx, &c, f, feed) // connection timings, GARP (staconn.go, garp.go)
		a.garageReading(ctx, &c)        // garage.go
	}
	a.rateJoins(f)
	a.mcastMerge(ctx, f, &c, info, time.Now())
	a.mdnsReconcile(ctx, &c, info)
	a.snmpFollow(ctx, f, &c)
	a.prev = &c
	return f
}

// cfgInfo is the saved system_cfg's VAP names and WLAN ids, re-read when
// the controller sent a new one.
func (a *agent) cfgInfo() apstate.CfgInfo {
	key := a.x.WantedCfgVersion() + "/" + strconv.Itoa(a.x.S.SystemCfgN)
	if key != a.infoKey {
		b, _ := os.ReadFile(a.sysCfgPath)
		a.info, a.infoKey = apstate.InfoFromCfg(string(b)), key
		a.infoPortal = translate.GuestPolicy(translate.ParseCfg(string(b))).Portal
	}
	info := a.info
	info.RadioNames = radioNameMap(a.x.S.RadioNames) // radionames.go
	return info
}

// guestAuthorized is CfgInfo.Authorized for a reading: the portal state of
// the guests (sta_table authorized, docs/internals.md). With the portal on,
// the guests the controller authorised (authorize-guest) and whose time has
// not run out; with no portal, every station (nothing holds a guest back).
func (a *agent) guestAuthorized(s *apstate.Snapshot, now time.Time) map[string]bool {
	m := map[string]bool{}
	if !a.infoPortal {
		for _, r := range s.Radios {
			for _, v := range r.VAPs {
				for _, st := range v.Stations {
					m[strings.ToLower(st.MAC)] = true
				}
			}
		}
		return m
	}
	for _, mac := range a.authorizedGuests(now) {
		m[strings.ToLower(mac)] = true
	}
	return m
}

// informOnce sends one inform and handles the answer. ok=false counts as
// a bad answer.
//
// It follows device.InformOnce (the inform of cmd/udeco and upstream's uow) step
// by step, with the same log lines, and is kept apart from it because the
// agent runs on the unit itself and is stricter: a reply must decode with
// the key the inform was sealed with (no second try with the factory
// key), an unencrypted reply is refused, the POST is the agent's own
// client under ctx (post.go), and the reply feeds the agent's hooks (the
// controller's clock, the login lock, the port monitor). A change of the
// status or reply handling there is one to make here too.
func (a *agent) informOnce(ctx context.Context) (device.Outcome, bool) {
	x := a.x
	start := a.o.now() // a port change finished before this is confirmed by its reply (ports.go)
	a.drainAcks()
	f := a.fields(ctx)
	// where this inform goes (ctlfind.go): the session's URL, or one the
	// resolution found; the payload's inform_url is that URL
	c, wasAdopted, before := a.informTarget(ctx), x.S.Adopted, x.S.InformURL
	x.Extra = func() map[string]any { return f }
	x.S.InformURL = c.url
	js, err := x.Payload(time.Now())
	x.S.InformURL = before
	if err != nil {
		a.logf("payload: %v", err)
		return device.Outcome{}, false
	}
	// the key and host this inform goes with: a reply that decodes with
	// a device key the controller gave pins the host's MAC (ctlid.go)
	key, url := x.S.Key, c.url
	if x.S.Adopted {
		a.ctlHost.Store(inform.URLHost(before)) // an alternative tried is no controller yet (ctlfind.go)
	} else {
		a.ctlHost.Store(inform.URLHost(url))
	}
	a.pinObserve(ctx) // a forced observe keeps the pin too (ctlid.go)
	neigh := a.hostNeighbour(inform.URLHost(url))
	a.informHost, a.informNeigh = inform.URLHost(url), neigh
	pkt, err := inform.Encode(x.Dev.MAC, x.S.Key, x.Cipher(), js, nil)
	if err != nil {
		a.logf("encode: %v", err)
		return device.Outcome{}, false
	}
	sent := time.Now()
	status, body, err := a.o.post(ctx, url, pkt)
	answered := time.Now()
	if err != nil {
		if ctx.Err() == nil {
			a.logf("POST: %v", err)
		}
		return device.Outcome{}, false
	}
	switch status {
	case 200:
	case 404:
		if !x.S.Adopted {
			return device.Outcome{}, true // pending: normal
		}
		a.logf("HTTP 404 while adopted (forgotten?)")
		return device.Outcome{}, false
	default:
		a.logf("HTTP %d (%d bytes)", status, len(body))
		return device.Outcome{}, false
	}
	if len(body) == 0 {
		if wasAdopted && c.url != before {
			// an alternative tried while the controller is lost
			// (ctlfind.go): a reply that carries nothing under the device
			// key is no controller answering, or any LAN host serving an
			// empty 200 would reset the reach state every loss decision
			// reads
			a.logf("inform to %s (%s): an empty reply, nothing under the device key: not the controller", c.url, c.src)
			return device.Outcome{}, false
		}
		return device.Outcome{}, true
	}
	// Only the key this inform was encrypted with: the controller answers
	// with it. No fallback to the public factory key once adopted, or
	// anyone who can answer the plain-HTTP inform could send a set-adopt,
	// system_cfg or setdefault the unit would obey. inform.Decode also
	// takes an unencrypted frame (no key needed at all): refuse that too.
	hdr, plain, err := inform.Decode(body, x.S.Key)
	if err == nil && hdr.Flags&(inform.FlagEncrypted|inform.FlagGCM) == 0 {
		err = errors.New("unencrypted reply refused")
	}
	if err != nil {
		a.logf("reply did not decode: %v", err)
		return device.Outcome{}, false
	}
	a.noteControllerTime(plain, sent, answered) // clock.go
	o, err := x.Handle(plain, time.Now())
	if err != nil {
		a.logf("%v", err)
		return o, false
	}
	// the controller answers, if the reply is a new one (loginlock.go):
	// only now, as a random CBC frame can decode but never be handled
	a.lockReply(plain, a.o.now())
	a.controllerAuthenticated(inform.URLHost(url), key, neigh) // the controller pin (ctlid.go)
	a.informCommit(c, key, wasAdopted, before)                 // the URL that answered (ctlfind.go)
	a.updateInformed(key)                                      // the update's health window, a trial's commit (update.go)
	a.portsInformed(start)
	for _, e := range o.Events {
		if !strings.HasPrefix(e, "noop ") || o.Immediate {
			a.logf("%s", e)
		}
	}
	if o.Changed {
		if err := x.S.Save(a.statePath); err != nil {
			a.logf("saving state: %v", err)
		}
	}
	return o, true
}

// provisionIfNew hands the saved system_cfg to provisioning when it differs
// from the one handed last: in takeover mode to the Wi-Fi worker, in
// observe mode only to the log.
func (a *agent) provisionIfNew(why string) {
	b, err := os.ReadFile(a.sysCfgPath)
	if err != nil || len(b) == 0 {
		return
	}
	h := sha256.Sum256(b)
	if h == a.cfgHash {
		return
	}
	a.cfgHash = h
	a.refreshCreds()
	pv := a.newProvision(why, b, h)
	if !a.takeover.Load() {
		a.logIntent(pv)
		a.logf("observe mode: the controller's Wi-Fi plan above is logged only")
		a.cfgDone(pv, true)
		return
	}
	a.cfgs.set(h, cfgPending)
	a.submit("provision "+pv.hash, func(ctx context.Context) { a.provision(ctx, pv) })
}

// reboot restarts the unit (takeover mode only; the controller's restart).
// A reboot always returns the unit to stock TP-Link until the agent takes
// over again.
func (a *agent) reboot(ctx context.Context) {
	a.rebootReq = false
	if err := a.x.S.Save(a.statePath); err != nil {
		a.logf("saving state: %v", err)
	}
	a.x.Unhandled.Flush()
	a.event("RESTART requested by the controller: rebooting the unit")
	if _, err := a.o.run.Run(ctx, "reboot"); err != nil {
		a.logf("reboot: %v", err)
	}
}

// wakeLoop asks the loop to inform now.
func (a *agent) wakeLoop() {
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

// txPowerer is a Wi-Fi backend that knows the tx power it set: the
// controller's preset and the resulting dBm (bcmwifi txpower.go).
type txPowerer interface {
	TxPower(band string) (mode string, dbm int, ok bool)
}

// txPowerFields reports each radio's tx power as the backend set it,
// instead of the reading's target maximum and "custom". s is the inform's
// copy: its radios are copied before they change.
func (a *agent) txPowerFields(s *apstate.Snapshot) {
	tp, ok := a.wifi.(txPowerer)
	if !ok || !a.takeover.Load() {
		return
	}
	s.Radios = append([]apstate.Radio(nil), s.Radios...)
	for i := range s.Radios {
		r := &s.Radios[i]
		if m, dbm, ok := tp.TxPower(r.Band); ok {
			r.TxPowerMode, r.TxPower = m, dbm
		}
	}
}

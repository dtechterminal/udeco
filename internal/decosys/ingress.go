package decosys

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
)

// IngressChain is the inbound filter chain (R5). It is the first rule of
// INPUT, ahead of TP-Link's zone_lan, for IPv4 and IPv6.
const IngressChain = "UDECO-IN"

// DefaultSSHDPort is the agent's SSH-adopt port when Options.SSHDPort is 0.
const DefaultSSHDPort = 2222

// TP-Link's management listeners, dropped from every source (loopback
// excepted): TMP over SSH (dropbear :20001, the master's root path, B9),
// TDP (tmpsvr udp/tcp :20002, D9), uhttpd-fw (:20003) and the web UI with
// its Lua handlers (:80, :443). Their replies to the unit's own outbound
// connections never match: those land on ephemeral ports (32768-61000).
var (
	ingressTCP = []string{"20001", "20002", "20003", "80", "443"}
	ingressUDP = []string{"20002"}
)

// Ingress installs (on=true) or removes the inbound fence. It is idempotent
// like Egress, and it may run before the takeover: the agent installs it
// first thing at start (R1 phase 1), then re-asserts it every tick.
// Re-inserts are counted under "ingress" (Counts).
//
// Rules, in order (fall through to TP-Link's INPUT for the rest):
//  1. ACCEPT loopback;
//  2. DROP TP-Link's management ports, established sessions included (the
//     sessions the master or another TMP client already holds are cut);
//  3. ACCEPT ESTABLISHED,RELATED;
//  4. ACCEPT tcp/22 from MgmtSources, or from LANCIDR when MgmtSources is empty;
//  5. DROP tcp/22 from everyone else, only when MgmtSources is set;
//  6. ACCEPT tcp/SSHDPort from ConsoleIP (and, while SetSiteSSH(true),
//     from the IPv4 :22 sources), DROP it from everyone else (only when
//     ConsoleIP is set). With a console MAC (SetConsoleMAC: the agent's
//     controller pin, when the controller is console_ip) the console's
//     accept also wants that source MAC (-m mac --mac-source), but only
//     when iptables has the mac match (`iptables -m mac -h`, asked once).
//
// With a rescue port (SetRescue: the agent's key-only break-glass SSH,
// cmd/udeco-ap rescue.go) two more rules:
//   - open: ACCEPT tcp/port from LANDev (IPv6: from fe80::/10 only), the
//     first rule of the chain, ahead of every drop. The login lock, which
//     leads INPUT, drops only the root login ports (LockRules: 22, never a
//     rescue port) and RETURNs the rest, so nothing udeco installs drops
//     it first;
//   - open or closed: DROP tcp/port, right behind ESTABLISHED (closing
//     refuses new connections and leaves an open session alone; open, it
//     drops what the accept does not take: another interface, a global
//     IPv6 source).
//
// It fails open: nothing is changed when the configuration does not parse,
// accepts are added before the drops they guard (a failed append leaves
// fewer drops, never a drop without its accept), and a missing iptables
// changes nothing. While a firmware upgrade is in flight the fence is left
// as it is (Guard.Upgrade).
func (m *Manager) Ingress(ctx context.Context, on bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ingress(ctx, on)
}

// ingress implements Ingress; callers hold m.mu.
func (m *Manager) ingress(ctx context.Context, on bool) error {
	v4 := m.bin("iptables")
	if !strings.HasPrefix(v4, "/") {
		return errors.New("ingress: iptables not found")
	}
	fams := []struct {
		bin string
		v6  bool
	}{{v4, false}}
	if v6 := m.bin("ip6tables"); strings.HasPrefix(v6, "/") {
		fams = append(fams, struct {
			bin string
			v6  bool
		}{v6, true})
	}
	if !on {
		var errs []error
		for _, f := range fams {
			errs = append(errs, m.chainOff(ctx, f.bin, "INPUT", IngressChain))
		}
		return errors.Join(errs...)
	}

	// the mac match, asked once and only for a console MAC
	if m.consoleMAC != "" && m.macMatch == 0 {
		m.macMatch = -1
		if out, err := m.o.Run.Run(ctx, v4, "-m", "mac", "-h"); err == nil && strings.Contains(string(out), "--mac-source") {
			m.macMatch = 1
		} else {
			m.o.Logf("decosys: ingress: iptables has no mac match: the console's :%d accept stays by address alone", m.o.SSHDPort)
		}
	}

	// All rules are built before anything changes.
	rules := make([][][]string, len(fams))
	for i, f := range fams {
		r, err := m.ingressRules(f.v6)
		if err != nil {
			return fmt.Errorf("ingress: %w", err)
		}
		rules[i] = r
	}
	procs, err := m.readProcs()
	if err != nil {
		return fmt.Errorf("ingress: read /proc: %w", err)
	}
	if g := m.guard(procs); len(g.Upgrade) > 0 {
		m.o.Logf("decosys: ingress: %s (%s): left unchanged", WarnUpgrade, strings.Join(g.Upgrade, "; "))
		return nil
	}
	var errs []error
	for i, f := range fams {
		repaired, err := m.syncChain(ctx, f.bin, IngressChain, rules[i])
		if err != nil {
			errs = append(errs, err)
			continue
		}
		moved, err := m.jumpFirst(ctx, f.bin, "INPUT", IngressChain, LockChain) // the login lock may lead
		if err != nil {
			errs = append(errs, err)
			continue
		}
		m.markInstalled("ingress", f.bin, IngressChain, rules[i], repaired || moved)
	}
	return errors.Join(errs...)
}

// ingressRules returns the rule specs for one family, in 'iptables -S' form.
func (m *Manager) ingressRules(v6 bool) ([][]string, error) {
	var rules [][]string
	if m.rescuePort > 0 && m.rescueOpen {
		rules = append(rules, RescueAccept(v6, m.o.LANDev, m.rescuePort))
	}
	rules = append(rules, []string{"-i", "lo", "-j", "ACCEPT"})
	for _, p := range ingressTCP {
		rules = append(rules, []string{"-p", "tcp", "-m", "tcp", "--dport", p, "-j", "DROP"})
	}
	for _, p := range ingressUDP {
		rules = append(rules, []string{"-p", "udp", "-m", "udp", "--dport", p, "-j", "DROP"})
	}
	rules = append(rules, []string{"-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"})
	if m.rescuePort > 0 {
		rules = append(rules, []string{"-p", "tcp", "-m", "tcp", "--dport", strconv.Itoa(m.rescuePort), "-j", "DROP"})
	}

	// SSH :22.
	srcs, err := mgmtSources(m.o.MgmtSources, v6)
	if err != nil {
		return nil, err
	}
	explicit := len(m.o.MgmtSources) > 0
	if !explicit && !v6 && m.o.LANCIDR != "" {
		_, lan, err := net.ParseCIDR(m.o.LANCIDR)
		if err != nil || lan.IP.To4() == nil {
			return nil, fmt.Errorf("bad LANCIDR %q", m.o.LANCIDR)
		}
		srcs = []string{lan.String()}
	}
	for _, s := range srcs {
		rules = append(rules, []string{"-s", s, "-p", "tcp", "-m", "tcp", "--dport", "22", "-j", "ACCEPT"})
	}
	if explicit {
		rules = append(rules, []string{"-p", "tcp", "-m", "tcp", "--dport", "22", "-j", "DROP"})
	}

	// The agent's SSH-adopt listener: the console only (IPv4).
	if m.o.ConsoleIP != "" {
		ip := net.ParseIP(m.o.ConsoleIP).To4()
		if ip == nil {
			return nil, fmt.Errorf("bad ConsoleIP %q", m.o.ConsoleIP)
		}
		port := strconv.Itoa(m.o.SSHDPort)
		if !v6 {
			accept := []string{"-s", ip.String() + "/32", "-p", "tcp", "-m", "tcp", "--dport", port}
			if m.consoleMAC != "" && m.macMatch > 0 {
				// as iptables -S prints it (libxt_mac: upper case)
				accept = append(accept, "-m", "mac", "--mac-source", strings.ToUpper(m.consoleMAC))
			}
			rules = append(rules, append(accept, "-j", "ACCEPT"))
			rules = append(rules, m.siteSSHRules(srcs, ip.String()+"/32", port)...)
		}
		rules = append(rules, []string{"-p", "tcp", "-m", "tcp", "--dport", port, "-j", "DROP"})
	}
	return rules, nil
}

// SetConsoleMAC sets the source MAC the console's sshd_port accept wants
// ("" none: by address alone), from the next Ingress on. It reports
// whether it changed. A MAC that does not parse is taken as none.
func (m *Manager) SetConsoleMAC(mac string) bool {
	if hw, err := net.ParseMAC(mac); err == nil && len(hw) == 6 {
		mac = hw.String()
	} else {
		mac = ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.consoleMAC == mac {
		return false
	}
	m.consoleMAC = mac
	return true
}

// RescueAccept is the rescue port's accept in 'iptables -S' form after
// "-A <chain>": tcp/port in on dev, from fe80::/10 only for IPv6 (the
// owner's way in when br-lan has no IPv4). deploy/rescue.sh inserts the
// same rule into INPUT.
func RescueAccept(v6 bool, dev string, port int) []string {
	r := []string{"-i", dev, "-p", "tcp", "-m", "tcp", "--dport", strconv.Itoa(port), "-j", "ACCEPT"}
	if v6 {
		r = append([]string{"-s", "fe80::/10"}, r...)
	}
	return r
}

// SetRescue sets the rescue port (0: no rescue rules) and whether it is
// open, from the next Ingress on. It reports whether it changed. It never
// restores anything: the fence stays, only the port's rules follow.
func (m *Manager) SetRescue(port int, open bool) bool {
	if port < 0 || port > 65535 {
		port = 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rescuePort == port && m.rescueOpen == open {
		return false
	}
	m.rescuePort, m.rescueOpen = port, open
	return true
}

// RescueFirst makes the rescue accept (RescueAccept on LANDev) the first
// rule of INPUT in each family, exactly once, ahead of the login lock and
// UDECO-IN (`udeco-ap -rescue-sshd`: the agent is dead, and its fence may
// still drop the port). onlyMissing leaves a rule that is there anywhere
// in place (the later passes: a restarted agent puts its own jumps first
// again, and this must not fight it). Copies elsewhere are deleted after
// the insert, bottom up. It reports whether anything changed.
func (m *Manager) RescueFirst(ctx context.Context, port int, onlyMissing bool) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if port < 1 || port > 65535 {
		return false, fmt.Errorf("rescue: bad port %d", port)
	}
	changed := false
	var errs []error
	for _, f := range []struct {
		name string
		v6   bool
	}{{"iptables", false}, {"ip6tables", true}} {
		bin := m.bin(f.name)
		if !strings.HasPrefix(bin, "/") {
			if !f.v6 {
				errs = append(errs, errors.New("rescue: iptables not found"))
			}
			continue
		}
		c, err := m.ruleFirst(ctx, bin, "INPUT", RescueAccept(f.v6, m.o.LANDev, port), onlyMissing)
		changed = changed || c
		if err != nil {
			errs = append(errs, err)
		}
	}
	return changed, errors.Join(errs...)
}

// ruleFirst makes rule the first rule of parent, exactly once (see
// RescueFirst); callers hold m.mu.
func (m *Manager) ruleFirst(ctx context.Context, bin, parent string, rule []string, onlyMissing bool) (bool, error) {
	out, err := m.o.Run.Run(ctx, bin, "-w", "-S", parent)
	if err != nil {
		return false, fmt.Errorf("%s -S %s: %w", bin, parent, err)
	}
	want := canonRule(rule)
	var pos []int
	n := 0
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || f[0] != "-A" || f[1] != parent {
			continue
		}
		n++
		if canonRule(f[2:]) == want {
			pos = append(pos, n)
		}
	}
	if slices.Equal(pos, []int{1}) || (onlyMissing && len(pos) > 0) {
		return false, nil
	}
	if len(pos) > 0 && pos[0] == 1 {
		pos = pos[1:]
	} else {
		if err := m.mutate(ctx, bin, append([]string{"-w", "-I", parent, "1"}, rule...)...); err != nil {
			return false, err
		}
		for i := range pos {
			pos[i]++
		}
	}
	for i := len(pos) - 1; i >= 0; i-- {
		if err := m.mutate(ctx, bin, "-w", "-D", parent, strconv.Itoa(pos[i])); err != nil {
			return true, err
		}
	}
	return true, nil
}

// mgmtSources parses MgmtSources and returns the CIDRs of one family, in the
// form iptables prints (a host gets /32 or /128). Any entry that does not
// parse is an error, so a typo never installs the :22 drop.
func mgmtSources(hosts []string, v6 bool) ([]string, error) {
	var out []string
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		var n *net.IPNet
		if strings.Contains(h, "/") {
			_, c, err := net.ParseCIDR(h)
			if err != nil {
				return nil, fmt.Errorf("bad management host %q", h)
			}
			n = c
		} else if ip := net.ParseIP(h); ip != nil {
			bits := 128
			if ip.To4() != nil {
				ip, bits = ip.To4(), 32
			}
			n = &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
		} else {
			return nil, fmt.Errorf("bad management host %q", h)
		}
		if (n.IP.To4() == nil) == v6 && !slices.Contains(out, n.String()) {
			out = append(out, n.String())
		}
	}
	return out, nil
}

// jumpFirst makes '-j chain' the first rule of parent, exactly once,
// behind only the jumps to the ahead chains that lead parent (UDECO-IN
// leaves the login lock ahead of it). A missing or misplaced jump is
// inserted before any stale copy is deleted (by number, bottom up), so the
// chain is never unhooked. It reports whether anything changed.
func (m *Manager) jumpFirst(ctx context.Context, bin, parent, chain string, ahead ...string) (bool, error) {
	return jumpFirst(ctx, m.o.Run, func(ctx context.Context, name string, args ...string) error {
		return m.mutate(ctx, name, args...)
	}, bin, []string{"-w"}, parent, chain, ahead...)
}

// jumpFirst is Manager.jumpFirst for any runner: pre goes before every
// command's arguments (-w or nothing), mutate runs the changes.
func jumpFirst(ctx context.Context, run Runner, mutate func(ctx context.Context, name string, args ...string) error,
	bin string, pre []string, parent, chain string, ahead ...string) (bool, error) {
	cmd := func(a ...string) []string { return append(slices.Clone(pre), a...) }
	out, err := run.Run(ctx, bin, cmd("-S", parent)...)
	if err != nil {
		return false, fmt.Errorf("%s -S %s: %w", bin, parent, err)
	}
	var pos []int
	n, lead := 0, 0
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || f[0] != "-A" || f[1] != parent {
			continue
		}
		n++
		r := canonRule(f[2:])
		if r == "-j "+chain {
			pos = append(pos, n)
		} else if n == lead+1 && slices.ContainsFunc(ahead, func(c string) bool { return r == "-j "+c }) {
			lead++
		}
	}
	want := lead + 1
	if slices.Equal(pos, []int{want}) {
		return false, nil
	}
	if len(pos) > 0 && pos[0] == want {
		pos = pos[1:]
	} else {
		if err := mutate(ctx, bin, cmd("-I", parent, strconv.Itoa(want), "-j", chain)...); err != nil {
			return true, err
		}
		for i := range pos {
			pos[i]++
		}
	}
	for i := len(pos) - 1; i >= 0; i-- {
		if err := mutate(ctx, bin, cmd("-D", parent, strconv.Itoa(pos[i]))...); err != nil {
			return true, err
		}
	}
	return true, nil
}

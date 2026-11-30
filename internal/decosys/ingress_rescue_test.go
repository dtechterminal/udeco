package decosys

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// The rescue port's rules, both families. Closed: a DROP right behind
// ESTABLISHED (an open session stays), nothing accepts it. Open: the
// accept from br-lan (IPv6: fe80::/10 only) is the chain's first rule,
// ahead of every drop, and the DROP stays for what it does not take.
func TestIngressRescue(t *testing.T) {
	tail4 := []string{
		"-A UDECO-IN -p tcp -m tcp --dport 2022 -j DROP",
		"-A UDECO-IN -s 192.168.0.0/24 -p tcp -m tcp --dport 22 -j ACCEPT",
		"-A UDECO-IN -s 192.168.0.1/32 -p tcp -m tcp --dport 2222 -j ACCEPT",
		"-A UDECO-IN -p tcp -m tcp --dport 2222 -j DROP"}
	tail6 := []string{
		"-A UDECO-IN -p tcp -m tcp --dport 2022 -j DROP",
		"-A UDECO-IN -p tcp -m tcp --dport 2222 -j DROP"}
	closed4 := append(slices.Clone(ingressHead), tail4...)
	closed6 := append(slices.Clone(ingressHead), tail6...)
	open4 := append(append([]string{"-A UDECO-IN -i br-lan -p tcp -m tcp --dport 2022 -j ACCEPT"}, ingressHead...), tail4...)
	open6 := append(append([]string{"-A UDECO-IN -s fe80::/10 -i br-lan -p tcp -m tcp --dport 2022 -j ACCEPT"}, ingressHead...), tail6...)

	for _, c := range []struct {
		name   string
		open   bool
		v4, v6 []string
	}{{"closed", false, closed4, closed6}, {"open", true, open4, open6}} {
		t.Run(c.name, func(t *testing.T) {
			u := newUnit(t, "205")
			r := newFakeRun()
			freshIngress(r)
			m := ingressManager(u, r)
			if !m.SetRescue(2022, c.open) {
				t.Fatal("SetRescue reported no change")
			}
			if err := m.Ingress(context.Background(), true); err != nil {
				t.Fatal(err)
			}
			diff(t, r.take(), append(installCmds(ipt, c.v4), installCmds(ip6t, c.v6)...))
			// the accept, when there, comes before every DROP
			for _, rules := range [][]string{c.v4, c.v6} {
				acc := slices.IndexFunc(rules, func(s string) bool { return strings.Contains(s, "--dport 2022 -j ACCEPT") })
				drop := slices.IndexFunc(rules, func(s string) bool { return strings.HasSuffix(s, "-j DROP") })
				if c.open && (acc != 0 || drop < acc) {
					t.Errorf("open: accept at %d, first drop at %d", acc, drop)
				}
				if !c.open && acc >= 0 {
					t.Errorf("closed: accepts the port: %s", rules[acc])
				}
				est := slices.Index(rules, "-A UDECO-IN -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT")
				if rd := slices.Index(rules, "-A UDECO-IN -p tcp -m tcp --dport 2022 -j DROP"); rd != est+1 {
					t.Errorf("the port's DROP at %d, ESTABLISHED at %d", rd, est)
				}
			}
		})
	}
	// opening and closing rewrite the chain; no change, no rewrite
	u := newUnit(t, "205")
	r := newFakeRun()
	m := ingressManager(u, r)
	m.SetRescue(2022, false)
	input := strings.Replace(tplinkInput, "-P INPUT DROP\n", "-P INPUT DROP\n-A INPUT -j UDECO-IN\n", 1)
	for _, b := range []string{ipt, ip6t} {
		r.on(b+" -w -S INPUT", input, nil)
	}
	r.on(ipt+" -w -S UDECO-IN", "-N UDECO-IN\n"+strings.Join(closed4, "\n")+"\n", nil)
	r.on(ip6t+" -w -S UDECO-IN", "-N UDECO-IN\n"+strings.Join(closed6, "\n")+"\n", nil)
	if err := m.Ingress(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	diff(t, r.take(), []string{ipt + " -w -S UDECO-IN", ipt + " -w -S INPUT", ip6t + " -w -S UDECO-IN", ip6t + " -w -S INPUT"})
	if m.SetRescue(2022, false) || !m.SetRescue(2022, true) || !m.SetRescue(0, true) {
		t.Error("SetRescue does not report its changes")
	}
	// no rescue port: no rescue rule at all
	r.on(ipt+" -w -S UDECO-IN", "-N UDECO-IN\n", nil)
	r.on(ip6t+" -w -S UDECO-IN", "-N UDECO-IN\n", nil)
	if err := m.Ingress(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	for _, l := range r.take() {
		if strings.Contains(l, "2022") {
			t.Errorf("port 0 still has a rescue rule: %s", l)
		}
	}
}

// The login lock, which leads INPUT ahead of UDECO-IN, never drops a
// rescue port: only the root login ports, and RETURN for the rest. So
// the open accept is ahead of every drop of udeco's.
func TestLoginLockLeavesRescuePort(t *testing.T) {
	for _, r := range LockRules([]int{22}) {
		if slices.Contains(r, "DROP") && !slices.Contains(r, "22") {
			t.Errorf("the lock drops more than :22: %v", r)
		}
	}
}

// RescueFirst (udeco-ap -rescue-sshd): the accept becomes INPUT's first
// rule in both families, ahead of a dead agent's lock and fence, copies
// elsewhere go (bottom up, after the insert); a rule at 1 changes nothing;
// onlyMissing leaves one that is anywhere.
func TestRescueFirst(t *testing.T) {
	agentInput := "-P INPUT DROP\n-A INPUT -j UDECO-LOCK\n-A INPUT -j UDECO-IN\n" +
		"-A INPUT -i br-lan -p tcp -m tcp --dport 2022 -j ACCEPT\n" + strings.TrimPrefix(tplinkInput, "-P INPUT DROP\n")
	u := newUnit(t, "205")
	r := newFakeRun()
	r.on(ipt+" -w -S INPUT", agentInput, nil)
	r.on(ip6t+" -w -S INPUT", tplinkInput, nil)
	m := ingressManager(u, r)
	changed, err := m.RescueFirst(context.Background(), 2022, false)
	if err != nil || !changed {
		t.Fatalf("changed %v, %v", changed, err)
	}
	diff(t, r.take(), []string{
		ipt + " -w -S INPUT",
		ipt + " -w -I INPUT 1 -i br-lan -p tcp -m tcp --dport 2022 -j ACCEPT",
		ipt + " -w -D INPUT 4",
		ip6t + " -w -S INPUT",
		ip6t + " -w -I INPUT 1 -s fe80::/10 -i br-lan -p tcp -m tcp --dport 2022 -j ACCEPT",
	})
	// in place (as deploy/rescue.sh writes it: no -m tcp), nothing to do
	r.set(ipt+" -w -S INPUT", "-P INPUT DROP\n-A INPUT -i br-lan -p tcp -m tcp --dport 2022 -j ACCEPT\n-A INPUT -j UDECO-IN\n", nil)
	r.set(ip6t+" -w -S INPUT", "-P INPUT DROP\n-A INPUT -s fe80::/10 -i br-lan -p tcp -m tcp --dport 2022 -j ACCEPT\n", nil)
	if changed, err := m.RescueFirst(context.Background(), 2022, false); err != nil || changed {
		t.Errorf("in place: changed %v, %v", changed, err)
	}
	r.take()
	// onlyMissing: a rule behind a restarted agent's jumps stays there
	r.set(ipt+" -w -S INPUT", agentInput, nil)
	r.set(ip6t+" -w -S INPUT", tplinkInput, nil)
	if _, err := m.RescueFirst(context.Background(), 2022, true); err != nil {
		t.Fatal(err)
	}
	diff(t, r.take(), []string{
		ipt + " -w -S INPUT",
		ip6t + " -w -S INPUT",
		ip6t + " -w -I INPUT 1 -s fe80::/10 -i br-lan -p tcp -m tcp --dport 2022 -j ACCEPT",
	})
	if _, err := m.RescueFirst(context.Background(), 0, false); err == nil {
		t.Error("port 0 accepted")
	}
}

package decosys

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// xtMacHelp is the start of `iptables -m mac -h` on the X20 (libxt_mac).
const xtMacHelp = "mac match options:\n[!] --mac-source XX:XX:XX:XX:XX:XX\n\t\t\t\tMatch source MAC address\n"

// With a console MAC (the agent's controller pin) the console's sshd_port
// accept also wants that source MAC, in the form iptables -S prints it,
// once iptables is seen to have the mac match (asked once); without the
// match, or with no MAC, the accept is by address alone, as before.
func TestIngressConsoleMAC(t *testing.T) {
	consoleV4 := func(accept string) []string {
		return append(slices.Clone(ingressHead),
			"-A UDECO-IN -s 192.168.0.0/24 -p tcp -m tcp --dport 22 -j ACCEPT",
			accept,
			"-A UDECO-IN -p tcp -m tcp --dport 2222 -j DROP")
	}
	v6 := append(slices.Clone(ingressHead), "-A UDECO-IN -p tcp -m tcp --dport 2222 -j DROP")
	byAddr := "-A UDECO-IN -s 192.168.0.1/32 -p tcp -m tcp --dport 2222 -j ACCEPT"
	byMAC := "-A UDECO-IN -s 192.168.0.1/32 -p tcp -m tcp --dport 2222 -m mac --mac-source 70:A7:41:00:00:01 -j ACCEPT"
	for _, c := range []struct {
		name   string
		mac    string
		help   string // `iptables -m mac -h`; "" fails
		accept string
		asked  bool
	}{
		{"no MAC", "", xtMacHelp, byAddr, false},
		{"MAC and mac match", "70:a7:41:00:00:01", xtMacHelp, byMAC, true},
		{"MAC in upper case", "70:A7:41:00:00:01", xtMacHelp, byMAC, true},
		{"no mac match", "70:a7:41:00:00:01", "", byAddr, true},
		{"not a MAC", "x", xtMacHelp, byAddr, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			u := newUnit(t, "205")
			r := newFakeRun()
			freshIngress(r)
			if c.help != "" {
				r.on(ipt+" -m mac -h", c.help, nil)
			} else {
				r.on(ipt+" -m mac -h", "iptables v1.4.21: Couldn't load match `mac'", errExit1)
			}
			m := ingressManager(u, r)
			m.SetConsoleMAC(c.mac)
			if err := m.Ingress(context.Background(), true); err != nil {
				t.Fatal(err)
			}
			calls := r.take()
			want := installCmds(ipt, consoleV4(c.accept))
			if c.asked {
				want = append([]string{ipt + " -m mac -h"}, want...)
			}
			diff(t, calls, append(want, installCmds(ip6t, v6)...))
			// asked once: the next pass does not ask again
			freshIngress(r)
			if err := m.Ingress(context.Background(), true); err != nil {
				t.Fatal(err)
			}
			for _, l := range r.take() {
				if strings.Contains(l, "-m mac -h") {
					t.Errorf("asked again: %s", l)
				}
			}
		})
	}
	m := ingressManager(newUnit(t, "205"), newFakeRun())
	if !m.SetConsoleMAC("70:a7:41:00:00:01") || m.SetConsoleMAC("70:A7:41:00:00:01") || !m.SetConsoleMAC("") {
		t.Error("SetConsoleMAC does not report its changes")
	}
}

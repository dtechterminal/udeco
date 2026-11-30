// SPDX-License-Identifier: GPL-2.0-or-later

package decosys

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The update check's holes: one tcp/443 rule per address outside the LAN,
// before the DROP, beside the RadSec holes; nil takes them away again and
// the chain is LAN-only as before.
func TestEgressAllowUpdate(t *testing.T) {
	u := newUnit(t, "205")
	os.Remove(filepath.Join(u.root, "usr/sbin/ip6tables"))
	r := newFakeRun()
	r.on(ipt+" -w -S UDECO-OUT", "-N UDECO-OUT\n"+strings.Join(wantRules4, "\n")+"\n", nil)
	m := New(Options{Root: u.root, Run: r, GatewayIP: "192.168.0.1", LANCIDR: "192.168.0.205/24"})
	m.SetEgressAllowTCP([]string{"203.0.113.7:2083"})
	if !m.SetEgressAllowUpdate([]string{"140.82.112.6", "185.199.108.133", "140.82.112.6", "192.168.0.9", "2606:50c0::1", "x", "0.0.0.0", "127.0.0.1"}) {
		t.Fatal("first list: no change reported")
	}
	if m.SetEgressAllowUpdate([]string{"185.199.108.133", "140.82.112.6", "192.168.0.9"}) {
		t.Fatal("the same list reported as a change")
	}
	if err := m.Egress(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	rules := append(append([]string{}, wantRules4[:len(wantRules4)-1]...),
		"-A UDECO-OUT -d 203.0.113.7/32 -p tcp --dport 2083 -j RETURN",
		"-A UDECO-OUT -d 140.82.112.6/32 -p tcp --dport 443 -j RETURN",
		"-A UDECO-OUT -d 185.199.108.133/32 -p tcp --dport 443 -j RETURN",
		"-A UDECO-OUT -j DROP")
	want := append([]string{ipt + " -w -S UDECO-OUT", ipt + " -w -F UDECO-OUT"}, prefixed(ipt, rules)...)
	want = append(want, ipt+" -w -C OUTPUT -j UDECO-OUT")
	diff(t, r.take(), want)

	// the check ended: the holes go, RadSec's stay
	r.set(ipt+" -w -S UDECO-OUT", "-N UDECO-OUT\n"+strings.Join(rules, "\n")+"\n", nil)
	if !m.SetEgressAllowUpdate(nil) {
		t.Fatal("clear: no change reported")
	}
	if err := m.Egress(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	after := append(append([]string{}, wantRules4[:len(wantRules4)-1]...), "-A UDECO-OUT -d 203.0.113.7/32 -p tcp --dport 2083 -j RETURN", "-A UDECO-OUT -j DROP")
	want = append([]string{ipt + " -w -S UDECO-OUT", ipt + " -w -F UDECO-OUT"}, prefixed(ipt, after)...)
	diff(t, r.take(), append(want, ipt+" -w -C OUTPUT -j UDECO-OUT"))
}

// SPDX-License-Identifier: GPL-2.0-or-later

package discovery

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func ips(l []net.IP) string { return fmt.Sprint(l) }

func TestOpt43Controllers(t *testing.T) {
	for _, c := range []struct {
		name string
		b    []byte
		want string
	}{
		{"none", nil, "[]"},
		{"sub-option 1", []byte{0x01, 0x04, 192, 168, 0, 1}, "[192.168.0.1]"},
		{"two in one", []byte{0x01, 0x08, 10, 0, 0, 5, 10, 0, 0, 6}, "[10.0.0.5 10.0.0.6]"},
		{"other sub-options, pad, end", []byte{0x00, 0x02, 0x01, 0xaa, 0x01, 0x04, 10, 1, 1, 1, 0xff, 0x01, 0x04, 9, 9, 9, 9}, "[10.1.1.1]"},
		{"bare address", []byte{10, 2, 0, 1}, "[10.2.0.1]"},
		{"bare address that looks like a sub-option", []byte{1, 2, 3, 4}, "[1.2.3.4]"},
		{"cut short", []byte{0x01, 0x04, 192, 168, 0}, "[]"},
		{"cut short after a good one", []byte{0x01, 0x04, 10, 0, 0, 1, 0x01, 0x04, 10}, "[10.0.0.1]"},
		{"wrong length", []byte{0x01, 0x03, 10, 0, 0}, "[]"},
		{"not unicast", []byte{0x01, 0x10, 0, 0, 0, 0, 127, 0, 0, 1, 224, 0, 0, 1, 255, 255, 255, 255}, "[]"},
		{"link-local", []byte{0x01, 0x04, 169, 254, 1, 1}, "[169.254.1.1]"},
	} {
		if got := ips(Opt43Controllers(c.b)); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

func FuzzOpt43(f *testing.F) {
	f.Add([]byte{0x01, 0x04, 192, 168, 0, 1})
	f.Add([]byte{0x01, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, ip := range Opt43Controllers(b) {
			if ip.To4() == nil || !(ip.IsGlobalUnicast() || ip.IsLinkLocalUnicast()) {
				t.Fatalf("% x: %v", b, ip)
			}
		}
	})
}

func TestLeaseRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), LeaseFile)
	if _, err := ReadLease(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
	l := &LeaseInfo{IP: []string{"192.168.0.23/24"}, Router: []string{"192.168.0.1"}, DNS: []string{"192.168.0.1", "bogus", "0.0.0.0", "1.1.1.1"},
		Opt43: []byte{0x01, 0x04, 192, 168, 0, 2}}
	if err := WriteLease(p, l); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if !strings.Contains(string(b), `"opt43":"AQTAqAAC"`) {
		t.Fatalf("%s", b)
	}
	got, err := ReadLease(p)
	if err != nil {
		t.Fatal(err)
	}
	if ips(got.Addresses()) != "[192.168.0.23]" || ips(got.Resolvers()) != "[192.168.0.1 1.1.1.1]" || ips(got.Controllers()) != "[192.168.0.2]" {
		t.Fatalf("%v %v %v", got.Addresses(), got.Resolvers(), got.Controllers())
	}
	if err := WriteLease(p, nil); err == nil {
		t.Fatal("nil lease")
	}
	// the documented example
	os.WriteFile(p, []byte(`{"ip":["192.168.0.23/24"],"router":["192.168.0.1"],"dns":["192.168.0.1"],"opt43":"AQTAqAAB"}`), 0o644)
	if got, err := ReadLease(p); err != nil || ips(got.Controllers()) != "[192.168.0.1]" {
		t.Fatalf("%v %v", got, err)
	}
	os.WriteFile(p, []byte(`{"ip":`), 0o644)
	if _, err := ReadLease(p); err == nil {
		t.Fatal("bad JSON")
	}
	os.WriteFile(p, []byte(`{"dns":["`+strings.Repeat("1", maxLease)+`"]}`), 0o644)
	if _, err := ReadLease(p); err == nil || !strings.Contains(err.Error(), "over") {
		t.Fatalf("huge: %v", err)
	}
}

// The image's udhcpc hook (firmware/deco-x20/overlay/etc/udhcpc.user, run
// by netifd's dhcp.script while udhcpc holds br-lan's lease) writes what
// ReadLease reads: the address with its prefix, router, DNS and option 43
// as opt43_hex; a value that is not an address is dropped, another
// interface's lease is ignored, and the file goes with the lease.
func TestUDHCPCHookLease(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	hook, _ := filepath.Abs("../../firmware/deco-x20/overlay/etc/udhcpc.user")
	d := t.TempDir()
	run := func(event string, env ...string) {
		t.Helper()
		c := exec.Command(sh, "-c", `. "$0" "$1"`, hook, event)
		c.Env = append([]string{"PATH=/usr/bin:/bin", "UDECO_LEASE_DIR=" + d}, env...)
		if out, err := c.CombinedOutput(); err != nil || len(out) != 0 {
			t.Fatalf("%s: %v %q", event, err, out)
		}
	}
	p := filepath.Join(d, LeaseFile)
	run("bound", "INTERFACE=lan", "ip=192.168.0.23", "mask=24", "router=192.168.0.1", `dns=192.168.0.1 10.0.0.53 "evil`, "opt43=0104c0a8000a")
	l, err := ReadLease(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%v %v %v %v %v", l.IP, ips(l.Addresses()), ips(l.Resolvers()), ips(l.Controllers()), l.Router); got != "[192.168.0.23/24] [192.168.0.23] [192.168.0.1 10.0.0.53] [192.168.0.10] [192.168.0.1]" {
		t.Errorf("lease = %s", got)
	}
	run("renew", "INTERFACE=lan", "ip=192.168.0.24", "mask=24", "opt43=zz")
	if l, err = ReadLease(p); err != nil || ips(l.Addresses()) != "[192.168.0.24]" || l.Opt43 != nil || len(l.DNS) != 0 {
		t.Errorf("renew: %+v %v", l, err)
	}
	run("deconfig", "INTERFACE=wan")
	if _, err := os.Stat(p); err != nil {
		t.Errorf("another interface's event removed the lease: %v", err)
	}
	run("deconfig", "INTERFACE=lan")
	if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("lease kept after deconfig: %v", err)
	}
}

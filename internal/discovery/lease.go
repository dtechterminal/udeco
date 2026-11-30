// SPDX-License-Identifier: GPL-2.0-or-later

package discovery

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"github.com/dtechterminal/udeco/internal/atomicfile"
)

// LeaseFile is the lease the firmware's DHCP client hands to the agent,
// in the agent's run directory (/tmp/udeco, ramfs). The contract: whoever
// holds br-lan's lease writes it whole at every bind and renew, and
// removes it when the lease is gone: the firmware-mode agent's own DHCP
// client (internal/dhcpc, WriteLease), or, while netifd's udhcpc holds
// the lease, the image's /etc/udhcpc.user hook (firmware/deco-x20/overlay,
// opt43 as opt43_hex). The inform URL resolution only reads it.
const LeaseFile = "lease.json"

// maxLease bounds what ReadLease reads.
const maxLease = 64 << 10

// LeaseInfo is the DHCP lease on br-lan, as JSON:
//
//	{"ip":["192.168.0.23/24"],"router":["192.168.0.1"],"dns":["192.168.0.1"],"opt43":"AQTAqAAB"}
//
// IP: the leased address(es), each an IPv4 address with or without a
// /prefix; Router and DNS: option 3 and option 6, IPv4 addresses; Opt43:
// option 43's raw value (base64 in the JSON, encoding/json's []byte), nil
// when the server sent none. A writer without base64 (the udhcpc hook,
// busybox sh) gives it as opt43_hex instead; ReadLease takes that when
// opt43 is absent.
type LeaseInfo struct {
	IP     []string `json:"ip"`
	Router []string `json:"router"`
	DNS    []string `json:"dns"`
	Opt43  []byte   `json:"opt43,omitempty"`
}

// leaseJSON is what ReadLease accepts: LeaseInfo plus opt43_hex.
type leaseJSON struct {
	LeaseInfo
	Opt43Hex string `json:"opt43_hex,omitempty"`
}

// ReadLease reads a lease file. A missing file is os.ErrNotExist.
func ReadLease(path string) (*LeaseInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxLease+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxLease {
		return nil, fmt.Errorf("%s: over %d bytes", path, maxLease)
	}
	var l leaseJSON
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(l.Opt43) == 0 && l.Opt43Hex != "" {
		o, err := hex.DecodeString(l.Opt43Hex)
		if err != nil {
			return nil, fmt.Errorf("%s: opt43_hex: %w", path, err)
		}
		l.Opt43 = o
	}
	return &l.LeaseInfo, nil
}

// WriteLease writes a lease file whole (the DHCP client's side).
func WriteLease(path string, l *LeaseInfo) error {
	if l == nil {
		return errors.New("discovery: no lease")
	}
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	return atomicfile.Write(path, path+".tmp", append(b, '\n'), 0o644)
}

// v4s is the IPv4 addresses in list (each "a.b.c.d" or "a.b.c.d/n"),
// invalid entries skipped.
func v4s(list []string) []net.IP {
	var out []net.IP
	for _, s := range list {
		s = strings.TrimSpace(s)
		if i := strings.IndexByte(s, '/'); i >= 0 {
			s = s[:i]
		}
		if ip := net.ParseIP(s).To4(); ip != nil && !ip.IsUnspecified() {
			out = append(out, ip)
		}
	}
	return out
}

// Resolvers is the lease's DNS servers that can be asked (IPv4 unicast).
func (l *LeaseInfo) Resolvers() []net.IP {
	var out []net.IP
	for _, ip := range v4s(l.DNS) {
		if ip.IsGlobalUnicast() || ip.IsLinkLocalUnicast() || ip.IsLoopback() {
			out = append(out, ip)
		}
	}
	return out
}

// Addresses is the lease's own address(es).
func (l *LeaseInfo) Addresses() []net.IP { return v4s(l.IP) }

// Controllers is option 43's controller addresses (Opt43Controllers).
func (l *LeaseInfo) Controllers() []net.IP { return Opt43Controllers(l.Opt43) }

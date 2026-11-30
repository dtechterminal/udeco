// SPDX-License-Identifier: GPL-2.0-or-later

package decosys

import (
	"net"
	"slices"
)

// UpdatePort is the one port the update holes open: HTTPS.
const UpdatePort = "443"

// SetEgressAllowUpdate sets the IPv4 addresses the agent's update check
// may reach on tcp/443 (cmd/udeco-ap update.go, internal/fwupdate: the
// addresses GitHub's API and release hosts resolved to for this one
// check). Each address outside the LAN gets one rule before the final
// DROP; nil takes them all away again, which the check does as soon as it
// ends. Invalid and IPv6 entries are ignored (the IPv6 chain stays as it
// is). It reports whether the list changed; the next Egress(true)
// installs it.
func (m *Manager) SetEgressAllowUpdate(ips []string) bool {
	var norm []string
	for _, s := range ips {
		if ip := net.ParseIP(s).To4(); ip != nil && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsMulticast() {
			norm = append(norm, ip.String())
		}
	}
	slices.Sort(norm)
	norm = slices.Compact(norm)
	m.mu.Lock()
	defer m.mu.Unlock()
	if slices.Equal(norm, m.allowUpdate) {
		return false
	}
	m.allowUpdate = norm
	return true
}

// allowUpdateRules are the update holes outside lan, in 'iptables -S'
// order; callers hold m.mu.
func (m *Manager) allowUpdateRules(lan *net.IPNet) [][]string {
	var out [][]string
	for _, h := range m.allowUpdate {
		if ip := net.ParseIP(h); ip == nil || lan.Contains(ip) {
			continue
		}
		out = append(out, []string{"-d", h + "/32", "-p", "tcp", "--dport", UpdatePort, "-j", "RETURN"})
	}
	return out
}

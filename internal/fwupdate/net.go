// SPDX-License-Identifier: GPL-2.0-or-later

// Package fwupdate is the agent's self-update: it finds a newer signed
// udeco bundle (internal/fwbundle) in the latest GitHub release of the
// configured repository, or at the URL of the controller's upgrade
// command, verifies it against the release key baked into the build, and
// hands the checked payload to an Installer:
//
//   - a unit on stock firmware takes the agent alone (KindAgent): it is
//     staged next to the running agent and the launcher swaps it in, keeps
//     the previous one, and rolls back when the new one never gets a reply
//     under the device key (AgentInstaller, deploy/deco-ap.sh);
//   - a unit on udeco firmware takes the whole image (KindFirmware): the
//     A/B writer (ab.go) exists but the flash is gated on
//     abSlotSwitchVerified, false until CFE's slot selection is proven on a
//     bench unit; until then the signed manifest is verified and the
//     update reported for a CFE recovery flash, and the image is not
//     downloaded (FirmwareInstaller, a Reporter).
//
// Everything here refuses rather than guesses: the placeholder key, an
// unsigned or badly signed manifest, another device or kind, a downgrade
// or reinstall, a version below the bundle's min_from_version, a version a
// trial already rolled back, too little RAM for the payload, and any host
// other than GitHub's API and release hosts (or a LAN address, for the
// controller's upgrade command). The network is opened only for the
// duration of one check (Net.Open): the names are resolved, the egress
// firewall gets one tcp/443 hole per address (Fence), every connection is
// dialled to those addresses only, and the holes are removed when the
// check ends.
package fwupdate

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// The hosts a check against GitHub talks to: the REST API, the release
// download URLs (browser_download_url) and the two hosts those redirect
// to (release-assets.githubusercontent.com since 2025, objects. before).
const (
	APIHost     = "api.github.com"
	WebHost     = "github.com"
	AssetsHost  = "release-assets.githubusercontent.com"
	ObjectsHost = "objects.githubusercontent.com"
)

// GitHubHosts are the only names a GitHub check resolves and reaches.
var GitHubHosts = []string{APIHost, WebHost, AssetsHost, ObjectsHost}

// UserAgent is sent with every request (GitHub's API refuses requests
// without one).
const UserAgent = "udeco-ap"

// ErrHostNotAllowed: a URL or redirect names a host the check did not open.
var ErrHostNotAllowed = errors.New("fwupdate: host not allowed")

// Fence opens the agent's egress firewall for one check: Allow lets the
// agent's own TCP to each address's port 443 through, and Allow with no
// address takes those holes away again. Addresses on the LAN need no
// hole (the firewall lets the LAN through anyway).
type Fence interface {
	Allow(ctx context.Context, ips []netip.Addr) error
}

// Net is how a check reaches the network.
type Net struct {
	// Resolve returns a name's IPv4 addresses (the unit's own traffic has
	// no IPv6 way out: decosys' IPv6 egress chain drops it).
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// Fence is the egress firewall; nil: none to open.
	Fence Fence
	// Roots are the CAs a TLS server must chain to; nil: RootCAs().
	Roots *x509.CertPool
	// Dial replaces net.Dialer.DialContext (tests); it is only ever given
	// an address the check resolved.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Session is one check's network: the hosts it opened, their addresses,
// and an HTTP client that reaches nothing else. Close it when the check
// ends.
type Session struct {
	Client *http.Client
	ips    map[string][]netip.Addr // host -> addresses
	plain  map[string]bool         // hosts plain HTTP may reach (LAN addresses)
	fence  Fence
	once   sync.Once
}

// Open resolves hosts (names, or IPv4 literals taken as they are), opens
// the fence for their addresses and returns the session. A name that does
// not resolve is left out; Open fails when none does. A literal LAN
// address may also be reached over plain HTTP (the bundle's signature is
// what is trusted, never the transport).
func (n *Net) Open(ctx context.Context, hosts []string) (*Session, error) {
	s := &Session{ips: map[string][]netip.Addr{}, plain: map[string]bool{}, fence: n.Fence}
	var all []netip.Addr
	var errs []error
	for _, h := range hosts {
		h = strings.ToLower(h)
		if _, ok := s.ips[h]; ok {
			continue
		}
		if a, err := netip.ParseAddr(h); err == nil {
			if !a.Is4() {
				errs = append(errs, fmt.Errorf("%s: IPv4 only", h))
				continue
			}
			s.ips[h] = []netip.Addr{a}
			s.plain[h] = lanAddr(a)
			all = append(all, a)
			continue
		}
		if n.Resolve == nil {
			errs = append(errs, fmt.Errorf("%s: no resolver", h))
			continue
		}
		addrs, err := n.Resolve(ctx, h)
		var v4 []netip.Addr
		for _, a := range addrs {
			if a = a.Unmap(); a.Is4() && !a.IsUnspecified() && !a.IsLoopback() && !a.IsMulticast() {
				v4 = append(v4, a)
			}
		}
		if err == nil && len(v4) == 0 {
			err = errors.New("no IPv4 address")
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("resolving %s: %w", h, err))
			continue
		}
		s.ips[h] = v4
		all = append(all, v4...)
	}
	if len(s.ips) == 0 {
		return nil, fmt.Errorf("fwupdate: no host to reach: %w", errors.Join(errs...))
	}
	slices.SortFunc(all, func(a, b netip.Addr) int { return a.Compare(b) })
	all = slices.Compact(all)
	if n.Fence != nil {
		if err := n.Fence.Allow(ctx, all); err != nil {
			n.Fence.Allow(context.WithoutCancel(ctx), nil)
			return nil, fmt.Errorf("fwupdate: opening the egress firewall: %w", err)
		}
	}
	roots := n.Roots
	if roots == nil {
		roots = RootCAs()
	}
	dial := n.Dial
	if dial == nil {
		d := &net.Dialer{Timeout: 15 * time.Second}
		dial = d.DialContext
	}
	tr := &http.Transport{
		Proxy: nil, // never an environment proxy
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips := s.ips[strings.ToLower(host)]
			if len(ips) == 0 {
				return nil, fmt.Errorf("%w: %s", ErrHostNotAllowed, host)
			}
			var errs []error
			for _, ip := range ips {
				c, err := dial(ctx, "tcp4", net.JoinHostPort(ip.String(), port))
				if err == nil {
					return c, nil
				}
				errs = append(errs, err)
			}
			return nil, errors.Join(errs...)
		},
		TLSClientConfig:       &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       30 * time.Second,
	}
	s.Client = &http.Client{Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("fwupdate: more than 5 redirects")
		}
		return s.Allowed(req.URL)
	}}
	return s, nil
}

// Allowed reports whether u may be fetched in this session: https to a
// host it opened, or plain http to a LAN address it opened.
func (s *Session) Allowed(u *url.URL) error {
	h := strings.ToLower(u.Hostname())
	if _, ok := s.ips[h]; !ok {
		return fmt.Errorf("%w: %s", ErrHostNotAllowed, u.Host)
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && s.plain[h]:
	default:
		return fmt.Errorf("%w: %s over %s", ErrHostNotAllowed, u.Host, u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("%w: credentials in the URL", ErrHostNotAllowed)
	}
	return nil
}

// Addrs are the addresses the session opened, sorted.
func (s *Session) Addrs() []netip.Addr {
	var all []netip.Addr
	for _, a := range s.ips {
		all = append(all, a...)
	}
	slices.SortFunc(all, func(a, b netip.Addr) int { return a.Compare(b) })
	return slices.Compact(all)
}

// Close drops the session's connections and takes the fence's holes
// away. It runs once; later calls do nothing.
func (s *Session) Close() error {
	var err error
	s.once.Do(func() {
		s.Client.CloseIdleConnections()
		if s.fence != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			err = s.fence.Allow(ctx, nil)
		}
	})
	return err
}

// lanAddr: an address the unit reaches on its own LAN (RFC 1918, link
// local): the controller's, for an upgrade command that names one.
func lanAddr(a netip.Addr) bool { return a.IsPrivate() || a.IsLinkLocalUnicast() }

//go:embed roots.pem
var rootsPEM []byte

var (
	rootsOnce sync.Once
	roots     *x509.CertPool
)

// RootCAs is the pool a check verifies TLS servers with: the system's
// (x509.SystemCertPool) when it has any certificate, with the embedded
// roots (roots.pem: GitHub's chains' roots, copied from a system store,
// never fetched at build time) added; the embedded roots alone on a unit
// without a CA bundle, which the stock Deco X20 rootfs is.
func RootCAs() *x509.CertPool {
	rootsOnce.Do(func() {
		p, err := x509.SystemCertPool()
		if err != nil || p == nil || p.Equal(x509.NewCertPool()) {
			p = x509.NewCertPool()
		}
		p.AppendCertsFromPEM(rootsPEM)
		roots = p
	})
	return roots
}

// EmbeddedRoots is a pool of the embedded roots alone.
func EmbeddedRoots() *x509.CertPool {
	p := x509.NewCertPool()
	p.AppendCertsFromPEM(rootsPEM)
	return p
}

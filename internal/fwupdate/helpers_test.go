// SPDX-License-Identifier: GPL-2.0-or-later

package fwupdate

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dtechterminal/udeco/internal/fwbundle"
)

const testRepo = "owner/udeco"

var created = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

// testKey is a throwaway release key: its private half and the public
// key file the build would embed.
type testKey struct {
	priv ed25519.PrivateKey
	file []byte
}

func newTestKey(t *testing.T) testKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{priv: priv, file: fwbundle.FormatPublicKey(pub)}
}

// bundle is one signed asset set: the payload, its manifest and signature.
type bundle struct {
	m                    *fwbundle.Manifest
	payload, man, sig    []byte
	name, manName, sigNm string
}

func sign(t *testing.T, k testKey, m *fwbundle.Manifest, payload []byte) bundle {
	t.Helper()
	raw, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := fwbundle.Sign(k.priv, raw)
	if err != nil {
		t.Fatal(err)
	}
	mn := fwbundle.ManifestName(m.Image.Name)
	return bundle{m: m, payload: payload, man: raw, sig: sig, name: m.Image.Name, manName: mn, sigNm: fwbundle.SigName(mn)}
}

// fakeAgentGz is the gzip of a tiny ARM ELF "agent".
func fakeAgentGz(t *testing.T, seed byte) (gz, bin []byte) {
	t.Helper()
	bin = make([]byte, 8192)
	for i := range bin {
		bin[i] = byte(i*7) ^ seed
	}
	copy(bin, "\x7fELF\x01\x01\x01")
	binary.LittleEndian.PutUint16(bin[18:], 40) // EM_ARM
	var b bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
	zw.Write(bin)
	zw.Close()
	return b.Bytes(), bin
}

func agentBundle(t *testing.T, k testKey, version, minFrom string, seed byte) bundle {
	t.Helper()
	gz, _ := fakeAgentGz(t, seed)
	p := filepath.Join(t.TempDir(), "agent.gz")
	os.WriteFile(p, gz, 0o644)
	m, err := fwbundle.NewAgentManifest(fwbundle.DeviceDecoX20, version, minFrom, created, p)
	if err != nil {
		t.Fatal(err)
	}
	return sign(t, k, m, gz)
}

// The deco-x20 header's MD5 parameters (internal/fwbundle image.go),
// for a synthetic image that passes InspectImage.
var (
	md5Off, ivtStart, ivtEnd = 0x04, 0x130, 0x1B0
	tpSalt                   = []byte{0x7a, 0x2b, 0x15, 0xed, 0x9b, 0x98, 0x59, 0x6d, 0xe5, 0x04, 0xab, 0x44, 0xac, 0x2a, 0x9f, 0x4e}
)

func fakeImage(t *testing.T, seed byte) []byte {
	t.Helper()
	bOff, bSize, rOff, rSize, err := fwbundle.Regions(fwbundle.DeviceDecoX20)
	if err != nil {
		t.Fatal(err)
	}
	crcOff := rOff + rSize
	fw := make([]byte, crcOff+4+0x40)
	for i := int64(0x14); i < int64(len(fw)); i += 509 {
		fw[i] = byte(i) ^ seed
	}
	binary.BigEndian.PutUint32(fw, uint32(len(fw)))
	binary.LittleEndian.PutUint32(fw[crcOff:], ^crc32.ChecksumIEEE(fw[bOff:crcOff]))
	work := append([]byte(nil), fw...)
	clear(work[ivtStart:ivtEnd])
	h := md5.New()
	h.Write(tpSalt)
	h.Write(work[0x14:])
	copy(fw[md5Off:], h.Sum(nil))
	_ = bSize
	return fw
}

func firmwareBundle(t *testing.T, k testKey, version string, seed byte) bundle {
	t.Helper()
	img := fakeImage(t, seed)
	p := filepath.Join(t.TempDir(), "image.bin")
	os.WriteFile(p, img, 0o644)
	m, _, err := fwbundle.NewFirmwareManifest(fwbundle.DeviceDecoX20, version, "v0.0.0", created, p)
	if err != nil {
		t.Fatal(err)
	}
	return sign(t, k, m, img)
}

// testCA signs the fake GitHub's certificate for GitHub's host names.
func testTLS(t *testing.T) (*x509.CertPool, tls.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "udeco test root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "github"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: append([]string{"evil.example"}, GitHubHosts...), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return pool, tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
}

// fakeGitHub is api.github.com, github.com's release downloads (a 302 to
// release-assets.githubusercontent.com, as GitHub answers) and that host,
// all on one TLS server; and a LAN web server for upgrade URLs.
type fakeGitHub struct {
	t    *testing.T
	tls  *httptest.Server
	lan  *httptest.Server
	pool *x509.CertPool

	mu       sync.Mutex
	tag      string
	files    map[string][]byte // asset name -> bytes
	reqs     []string          // host+path of every request
	dialed   []string          // the addresses dialled
	etag     int
	apiCode  int         // != 0: the API answers this
	apiHdr   http.Header // with these headers
	redirect string      // != "": github.com redirects downloads to this host
	ips      map[string][]netip.Addr
	fence    [][]netip.Addr // every Allow call
}

func newFakeGitHub(t *testing.T) *fakeGitHub {
	t.Helper()
	g := &fakeGitHub{t: t, files: map[string][]byte{}, redirect: AssetsHost, ips: map[string][]netip.Addr{
		APIHost: {netip.MustParseAddr("140.82.112.6")}, WebHost: {netip.MustParseAddr("140.82.112.3")},
		AssetsHost:  {netip.MustParseAddr("185.199.108.133"), netip.MustParseAddr("185.199.109.133")},
		ObjectsHost: {netip.MustParseAddr("185.199.110.133")},
	}}
	pool, cert := testTLS(t)
	g.pool = pool
	g.tls = httptest.NewUnstartedServer(http.HandlerFunc(g.serve))
	g.tls.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	g.tls.StartTLS()
	g.lan = httptest.NewServer(http.HandlerFunc(g.serveLAN))
	t.Cleanup(func() { g.tls.Close(); g.lan.Close() })
	return g
}

func (g *fakeGitHub) release(tag string, bs ...bundle) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.tag, g.files = tag, map[string][]byte{}
	for _, b := range bs {
		g.files[b.name], g.files[b.manName], g.files[b.sigNm] = b.payload, b.man, b.sig
	}
	g.etag++
}

func (g *fakeGitHub) requests() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.reqs)
}

func (g *fakeGitHub) serve(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	host, _, _ := strings.Cut(r.Host, ":")
	g.reqs = append(g.reqs, host+r.URL.Path)
	if r.Header.Get("User-Agent") != UserAgent {
		http.Error(w, "no user agent", 403)
		return
	}
	switch host {
	case APIHost:
		if r.URL.Path != "/repos/"+testRepo+"/releases/latest" {
			http.NotFound(w, r)
			return
		}
		if g.apiCode != 0 {
			for k, v := range g.apiHdr {
				w.Header()[k] = v
			}
			w.WriteHeader(g.apiCode)
			return
		}
		if g.tag == "" {
			http.NotFound(w, r)
			return
		}
		etag := fmt.Sprintf(`"e%d"`, g.etag)
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		var rel Release
		rel.Tag = g.tag
		for n, b := range g.files {
			rel.Assets = append(rel.Assets, Asset{Name: n, Size: int64(len(b)),
				URL: "https://" + WebHost + "/" + testRepo + "/releases/download/" + g.tag + "/" + n})
		}
		slices.SortFunc(rel.Assets, func(a, b Asset) int { return strings.Compare(a.Name, b.Name) })
		w.Header().Set("ETag", etag)
		json.NewEncoder(w).Encode(rel)
	case WebHost:
		name, ok := strings.CutPrefix(r.URL.Path, "/"+testRepo+"/releases/download/"+g.tag+"/")
		if _, have := g.files[name]; !ok || !have {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, "https://"+g.redirect+"/12345/"+name+"?sig=x", http.StatusFound)
	case AssetsHost, ObjectsHost, "evil.example":
		b, ok := g.files[strings.TrimPrefix(r.URL.Path, "/12345/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	default:
		http.NotFound(w, r)
	}
}

func (g *fakeGitHub) serveLAN(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.reqs = append(g.reqs, "lan"+r.URL.Path)
	b, ok := g.files[strings.TrimPrefix(r.URL.Path, "/fw/")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Write(b)
}

// Allow is the fake egress firewall.
func (g *fakeGitHub) Allow(_ context.Context, ips []netip.Addr) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.fence = append(g.fence, slices.Clone(ips))
	return nil
}

func (g *fakeGitHub) fenceCalls() [][]netip.Addr {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.fence)
}

// lanIP is the address the LAN server stands for in URLs.
const lanIP = "192.168.0.9"

// net routes the resolved addresses to the fake servers, refusing any
// address it did not resolve: a test that reached anything else fails.
func (g *fakeGitHub) net() *Net {
	return &Net{
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			g.mu.Lock()
			defer g.mu.Unlock()
			if a, ok := g.ips[host]; ok {
				return a, nil
			}
			return nil, fmt.Errorf("no such host %s", host)
		},
		Fence: g,
		Roots: g.pool,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			g.mu.Lock()
			g.dialed = append(g.dialed, addr)
			known := false
			for _, as := range g.ips {
				for _, a := range as {
					known = known || strings.HasPrefix(addr, a.String()+":443")
				}
			}
			g.mu.Unlock()
			var d net.Dialer
			switch {
			case known:
				return d.DialContext(ctx, "tcp", g.tls.Listener.Addr().String())
			case strings.HasPrefix(addr, lanIP+":"):
				return d.DialContext(ctx, "tcp", g.lan.Listener.Addr().String())
			}
			g.t.Errorf("dialled %s, which no check resolved", addr)
			return nil, fmt.Errorf("refused %s", addr)
		},
	}
}

// updater is an Updater against g for kind, running cur.
func (g *fakeGitHub) updater(t *testing.T, k testKey, kind, cur string, inst Installer) *Updater {
	t.Helper()
	u, err := New(Options{Device: fwbundle.DeviceDecoX20, Kind: kind, Repo: testRepo, Key: k.file,
		Current: func() (string, error) { return cur, nil }, Net: g.net(), TmpDir: filepath.Join(t.TempDir(), "update"),
		MemAvailable: func() (int64, error) { return 512 << 20, nil }, Install: inst, Flash: true})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// fakeFlash is an MTD partition in memory: bad blocks, a block that
// reads back wrong, and a count of erases and writes.
type fakeFlash struct {
	data        []byte
	eb          int64
	bad         map[int64]bool
	flaky       int64 // != -1: the block at this offset reads back wrong
	erases      int
	writes      int
	closed      bool
	eraseFailAt int64
}

func newFakeFlash(size, eb int64) *fakeFlash {
	f := &fakeFlash{data: make([]byte, size), eb: eb, bad: map[int64]bool{}, flaky: -1, eraseFailAt: -1}
	for i := range f.data {
		f.data[i] = 0x5a // an older image
	}
	return f
}

func (f *fakeFlash) Size() int64                   { return int64(len(f.data)) }
func (f *fakeFlash) EraseSize() int64              { return f.eb }
func (f *fakeFlash) IsBad(off int64) (bool, error) { return f.bad[off], nil }
func (f *fakeFlash) Close() error                  { f.closed = true; return nil }
func (f *fakeFlash) Erase(off int64) error {
	if f.bad[off] {
		return fmt.Errorf("erase of a bad block %#x", off)
	}
	if off == f.eraseFailAt {
		return fmt.Errorf("erase failed at %#x", off)
	}
	f.erases++
	for i := off; i < off+f.eb; i++ {
		f.data[i] = 0xff
	}
	return nil
}
func (f *fakeFlash) WriteAt(p []byte, off int64) (int, error) {
	if f.bad[off] {
		return 0, fmt.Errorf("write to a bad block %#x", off)
	}
	f.writes++
	for i, b := range p { // NAND: a write only clears bits
		f.data[off+int64(i)] &= b
	}
	return len(p), nil
}
func (f *fakeFlash) ReadAt(p []byte, off int64) (int, error) {
	n := copy(p, f.data[off:])
	if off == f.flaky && n > 0 {
		p[0] ^= 1
	}
	return n, nil
}

type fakeMTD struct {
	parts map[string]*fakeFlash
	inUse map[string]bool
}

func (m *fakeMTD) Open(name string) (Flash, error) {
	f, ok := m.parts[name]
	if !ok {
		return nil, fmt.Errorf("no partition %s", name)
	}
	return f, nil
}
func (m *fakeMTD) InUse(name string) (bool, error) { return m.inUse[name], nil }

type fakeSlots struct {
	boot, root                    string
	switched, committed, reverted int
	switchErr                     error
}

func (s *fakeSlots) Inactive() (string, string, error) { return s.boot, s.root, nil }
func (s *fakeSlots) Switch() error                     { s.switched++; return s.switchErr }
func (s *fakeSlots) Commit() error                     { s.committed++; return nil }
func (s *fakeSlots) Revert() error                     { s.reverted++; return nil }

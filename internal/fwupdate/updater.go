// SPDX-License-Identifier: GPL-2.0-or-later

package fwupdate

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dtechterminal/udeco/internal/fwbundle"
)

// State is where a check left an update.
type State string

const (
	// StateCurrent: nothing newer than the running version.
	StateCurrent State = "current"
	// StateAvailable: a newer bundle whose manifest verifies; the payload
	// was not fetched (update_flash off, or an installer that cannot take
	// it: udeco firmware until A/B is proven, Reporter).
	StateAvailable State = "available"
	// StateInstalled: the installer took it (the agent restarts into it).
	StateInstalled State = "installed"
	// StateRefused: something did not check out; nothing was installed.
	StateRefused State = "refused"
)

// Result is what a check found and did.
type Result struct {
	State   State
	Version string // the bundle's version ("" before a manifest verified)
	Path    string // the payload, when installed
	Msg     string // one line for the event log and the controller's syslog
	Restart bool   // the agent must stop so the launcher can start the new one
}

// Installer takes a verified payload (path, already held to m).
type Installer interface {
	Install(ctx context.Context, m *fwbundle.Manifest, path string) (Result, error)
}

// Reporter is an Installer that may be unable to take any payload now
// (udeco firmware while the A/B switch is unproven). ReportOnly is asked
// once a manifest verifies: when it says so, its result is the check's
// and the payload is never downloaded. Downloaded, it would only hold RAM
// (/tmp is ramfs: unreclaimable until reboot, and R4's growth alarm).
type Reporter interface {
	ReportOnly(m *fwbundle.Manifest, cur string) (Result, bool)
}

// The errors a check is refused with.
var (
	ErrBusy      = errors.New("fwupdate: another update is in progress")
	ErrNotReady  = errors.New("fwupdate: not now")
	ErrNotBundle = errors.New("fwupdate: not a udeco update bundle")
	ErrLowMemory = errors.New("fwupdate: not enough free RAM for the payload")
	ErrFailed    = errors.New("fwupdate: this version was rolled back on this unit")
	ErrVersion   = errors.New("fwupdate: the running version is unknown")
)

// MemMargin is the RAM a download leaves free on top of twice the payload.
const MemMargin = 20 << 20

// Options are an Updater's edges.
type Options struct {
	Device string // fwbundle.DeviceDecoX20
	Kind   string // fwbundle.KindFirmware or fwbundle.KindAgent
	Repo   string // owner/name of the releases checked
	// Key is the release public key file (release-signing.pub); the
	// placeholder refuses every update.
	Key []byte
	// Current is the running version (vX.Y.Z).
	Current func() (string, error)
	// Failed is the version a trial rolled back on this unit ("": none):
	// never offered again.
	Failed func() string
	// Ready says whether an update may run now (nil: always). It is
	// asked before the network is opened and again before Install.
	Ready func() error
	Net   *Net
	// TmpDir is where payloads are downloaded (RAM: /tmp/udeco/update).
	TmpDir string
	// MemAvailable is /proc/meminfo's MemAvailable in bytes.
	MemAvailable func() (int64, error)
	Install      Installer
	// Flash: a release check installs what verifies (update_flash
	// auto); false only reports a verified newer version.
	Flash bool
	// InstallOnCommand: the controller's upgrade command (Fetch) installs
	// even with Flash off: the user asked for that version. udeco
	// firmware sets it (update_flash notify, its default).
	InstallOnCommand bool
	Now              func() time.Time
}

// Updater runs one check at a time.
type Updater struct {
	o    Options
	busy sync.Mutex
	rel  releases

	mu   sync.Mutex
	last *Result // the last check's result after a release was read
	tag  string  // its release tag
}

// New checks o's names and returns the updater.
func New(o Options) (*Updater, error) {
	if err := CheckRepo(o.Repo); err != nil {
		return nil, err
	}
	switch o.Kind {
	case fwbundle.KindFirmware:
		if _, err := fwbundle.FirmwareName(o.Device, "v0.0.0"); err != nil {
			return nil, err
		}
	case fwbundle.KindAgent:
		if _, err := fwbundle.AgentName(o.Device); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("fwupdate: kind %q", o.Kind)
	}
	if o.Net == nil || o.Install == nil || o.Current == nil || o.TmpDir == "" {
		return nil, errors.New("fwupdate: Net, Install, Current and TmpDir are required")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.MemAvailable == nil {
		o.MemAvailable = func() (int64, error) { return MemAvailable("/") }
	}
	return &Updater{o: o, rel: releases{repo: o.Repo}}, nil
}

// Repo is the repository checked.
func (u *Updater) Repo() string { return u.o.Repo }

// refused is a refusal's result.
func refused(version string, err error) (Result, error) {
	return Result{State: StateRefused, Version: version, Msg: err.Error()}, err
}

// begin takes the busy lock and checks what needs no network: the key,
// the running version, Ready. done releases the lock.
func (u *Updater) begin() (pub ed25519.PublicKey, cur string, done func(), err error) {
	if !u.busy.TryLock() {
		return nil, "", nil, ErrBusy
	}
	defer func() {
		if err != nil {
			u.busy.Unlock()
		}
	}()
	if pub, err = fwbundle.ParsePublicKey(u.o.Key); err != nil {
		return nil, "", nil, err
	}
	if cur, err = u.o.Current(); err == nil {
		_, err = fwbundle.ParseVersion(cur)
	}
	if err != nil {
		return nil, "", nil, fmt.Errorf("%w: %v", ErrVersion, err)
	}
	if err = u.ready(); err != nil {
		return nil, "", nil, err
	}
	return pub, cur, u.busy.Unlock, nil
}

func (u *Updater) ready() error {
	if u.o.Ready == nil {
		return nil
	}
	if err := u.o.Ready(); err != nil {
		return fmt.Errorf("%w: %v", ErrNotReady, err)
	}
	return nil
}

// Check looks at the repository's latest release and, when it has a
// newer bundle for this device and kind, verifies it and installs it (or
// reports it, with Flash off). An unchanged release (HTTP 304, or the
// same tag and assets) gives the last result again without another
// download.
func (u *Updater) Check(ctx context.Context) (Result, error) {
	pub, cur, done, err := u.begin()
	if err != nil {
		return refused("", err)
	}
	defer done()
	s, err := u.o.Net.Open(ctx, GitHubHosts)
	if err != nil {
		return refused("", err)
	}
	defer s.Close()
	rel, same, err := u.rel.latest(ctx, s.Client, u.o.Now())
	if err != nil {
		return refused("", err)
	}
	u.mu.Lock()
	last, lastTag := u.last, u.tag
	u.mu.Unlock()
	if same && last != nil && lastTag == rel.Tag && last.State != StateRefused {
		return *last, nil
	}
	r, err := u.fromRelease(ctx, s, rel, pub, cur, u.o.Flash)
	u.mu.Lock()
	u.last, u.tag = &r, rel.Tag
	u.mu.Unlock()
	return r, err
}

func (u *Updater) fromRelease(ctx context.Context, s *Session, rel *Release, pub ed25519.PublicKey, cur string, install bool) (Result, error) {
	c, err := fwbundle.CompareVersions(rel.Tag, cur)
	if err != nil {
		return refused("", fmt.Errorf("fwupdate: release tag %q: %w", rel.Tag, err))
	}
	if c <= 0 {
		return Result{State: StateCurrent, Version: rel.Tag, Msg: fmt.Sprintf("update: %s is current (latest release %s)", cur, rel.Tag)}, nil
	}
	img, err := u.imageName(rel.Tag)
	if err != nil {
		return refused(rel.Tag, err)
	}
	mname := fwbundle.ManifestName(img)
	ma, err := rel.asset(u.o.Repo, mname)
	if err != nil {
		return refused(rel.Tag, err)
	}
	sa, err := rel.asset(u.o.Repo, fwbundle.SigName(mname))
	if err != nil {
		return refused(rel.Tag, err)
	}
	ia, err := rel.asset(u.o.Repo, img)
	if err != nil {
		return refused(rel.Tag, err)
	}
	if ma.Size > fwbundle.MaxManifestSize || sa.Size != fwbundle.SignatureSize {
		return refused(rel.Tag, fmt.Errorf("%w: manifest %d bytes, signature %d", fwbundle.ErrInvalid, ma.Size, sa.Size))
	}
	m, err := u.manifest(ctx, s, ma.URL, sa.URL, pub, cur)
	if err != nil {
		return refused(rel.Tag, err)
	}
	if m.Version != rel.Tag {
		return refused(m.Version, fmt.Errorf("%w: the manifest is %s, the release %s", fwbundle.ErrInvalid, m.Version, rel.Tag))
	}
	if m.Image.Name != ia.Name || m.Image.Size != ia.Size {
		return refused(m.Version, fmt.Errorf("%w: asset %s is %d bytes, the manifest has %s, %d", fwbundle.ErrSize, ia.Name, ia.Size, m.Image.Name, m.Image.Size))
	}
	return u.finish(ctx, s, m, cur, ia.URL, install, ia.URL)
}

// Fetch is the controller's upgrade command: rawURL names a udeco bundle
// (its image, agent gzip or manifest; the manifest and signature sit
// beside it under their canonical names). A URL that is not one is
// refused before anything is fetched: a Ubiquiti image is never
// downloaded at all. Only GitHub's release hosts (https) and a LAN
// address (http or https) are reached. The command is the user's choice
// to install: it installs whatever Flash (update_flash) says, and is
// refused only with InstallOnCommand off.
func (u *Updater) Fetch(ctx context.Context, rawURL string) (Result, error) {
	mURL, sURL, base, err := BundleURLs(u.o.Device, u.o.Kind, rawURL)
	if err != nil {
		return refused("", err)
	}
	hosts, err := sourceHosts(mURL)
	if err != nil {
		return refused("", err)
	}
	pub, cur, done, err := u.begin()
	if err != nil {
		return refused("", err)
	}
	defer done()
	s, err := u.o.Net.Open(ctx, hosts)
	if err != nil {
		return refused("", err)
	}
	defer s.Close()
	m, err := u.manifest(ctx, s, mURL, sURL, pub, cur)
	if err != nil {
		return refused("", err)
	}
	if base != "" && base != m.Image.Name {
		return refused(m.Version, fmt.Errorf("%w: the URL names %s, the manifest %s", fwbundle.ErrInvalid, base, m.Image.Name))
	}
	mu, _ := url.Parse(mURL) // parsed by sourceHosts already
	img := *mu
	img.Path = path.Join(path.Dir(mu.Path), m.Image.Name)
	img.RawPath = ""
	return u.finish(ctx, s, m, cur, img.String(), u.o.Flash || u.o.InstallOnCommand, img.String())
}

// imageName is the payload asset of this kind for a release tag.
func (u *Updater) imageName(tag string) (string, error) {
	if u.o.Kind == fwbundle.KindFirmware {
		return fwbundle.FirmwareName(u.o.Device, tag)
	}
	return fwbundle.AgentName(u.o.Device)
}

// manifest fetches the manifest (at most fwbundle.MaxManifestSize) and
// its signature, verifies them and holds the manifest to this unit: the
// device and kind, newer than cur, cur not below min_from_version, not
// the version a trial rolled back.
func (u *Updater) manifest(ctx context.Context, s *Session, mURL, sURL string, pub ed25519.PublicKey, cur string) (*fwbundle.Manifest, error) {
	mb, err := get(ctx, s, mURL, fwbundle.MaxManifestSize)
	if err != nil {
		return nil, err
	}
	sig, err := get(ctx, s, sURL, fwbundle.SignatureSize)
	if err != nil {
		return nil, err
	}
	m, err := fwbundle.Verify(pub, mb, sig)
	if err != nil {
		return nil, err
	}
	if err := m.For(u.o.Device, u.o.Kind); err != nil {
		return nil, err
	}
	if err := m.CheckUpgrade(cur); err != nil {
		return nil, err
	}
	if u.o.Failed != nil {
		if f := u.o.Failed(); f != "" {
			if c, err := fwbundle.CompareVersions(m.Version, f); err == nil && c == 0 {
				return nil, fmt.Errorf("%w: %s", ErrFailed, f)
			}
		}
	}
	return m, nil
}

// finish downloads, verifies and installs a manifest's payload (install),
// or reports it (not install, or an installer that cannot take it now).
// link is the image's URL for the report: what the user hands the
// controller's custom upgrade to install it.
func (u *Updater) finish(ctx context.Context, s *Session, m *fwbundle.Manifest, cur, imgURL string, install bool, link string) (Result, error) {
	if !install {
		how := "update_flash is off"
		if u.o.InstallOnCommand {
			how = "install it with the Network app's custom firmware upgrade from " + link + " (or set update_flash auto)"
		}
		return Result{State: StateAvailable, Version: m.Version,
			Msg: fmt.Sprintf("update %s available (running %s): signature verified; %s; nothing downloaded", m.Version, cur, how)}, nil
	}
	if rp, ok := u.o.Install.(Reporter); ok {
		if r, only := rp.ReportOnly(m, cur); only {
			u.clearTmp() // a payload an earlier agent of this boot left
			return r, nil
		}
	}
	p, err := u.payload(ctx, s, m, imgURL)
	if err != nil {
		return refused(m.Version, err)
	}
	if err := u.ready(); err != nil {
		return refused(m.Version, err)
	}
	r, err := u.o.Install.Install(ctx, m, p)
	if r.Version == "" {
		r.Version = m.Version
	}
	if err != nil && r.State == "" {
		r.State, r.Msg = StateRefused, err.Error()
	}
	return r, err
}

// payload is the manifest's image in TmpDir, held to the manifest's size
// and SHA-256 as it streams in and then to its contents (CheckContents).
// A payload already there and good is kept (a check after a crash, or the
// same version again); anything else in TmpDir is removed first. It is
// refused unless MemAvailable has twice the payload and MemMargin.
func (u *Updater) payload(ctx context.Context, s *Session, m *fwbundle.Manifest, raw string) (string, error) {
	if err := os.MkdirAll(u.o.TmpDir, 0o700); err != nil {
		return "", err
	}
	dst := filepath.Join(u.o.TmpDir, m.Image.Name)
	if m.CheckContents(dst) == nil {
		return dst, nil
	}
	u.clearTmp()
	avail, err := u.o.MemAvailable()
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrLowMemory, err)
	}
	if need := 2*m.Image.Size + MemMargin; avail < need {
		return "", fmt.Errorf("%w: %d MB available, %d MB needed for %s", ErrLowMemory, avail>>20, need>>20, m.Image.Name)
	}
	u0, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if err := s.Allowed(u0); err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := s.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("fwupdate: %s: HTTP %d", m.Image.Name, resp.StatusCode)
	}
	if resp.ContentLength >= 0 && resp.ContentLength != m.Image.Size {
		return "", fmt.Errorf("%w: %s is %d bytes, the manifest %d", fwbundle.ErrSize, m.Image.Name, resp.ContentLength, m.Image.Size)
	}
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	err = m.CheckReader(io.TeeReader(resp.Body, f))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = m.CheckContents(dst)
	}
	if err != nil {
		os.Remove(dst)
		return "", err
	}
	return dst, nil
}

// clearTmp removes everything in TmpDir (RAM).
func (u *Updater) clearTmp() {
	if ents, err := os.ReadDir(u.o.TmpDir); err == nil {
		for _, e := range ents {
			os.RemoveAll(filepath.Join(u.o.TmpDir, e.Name()))
		}
	}
}

// get fetches a small file of at most max bytes.
func get(ctx context.Context, s *Session, raw string, max int64) ([]byte, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if err := s.Allowed(u); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := s.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fwupdate: %s: HTTP %d", path.Base(u.Path), resp.StatusCode)
	}
	if resp.ContentLength > max {
		return nil, fmt.Errorf("%w: %s is %d bytes, over %d", fwbundle.ErrInvalid, path.Base(u.Path), resp.ContentLength, max)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%w: %s is over %d bytes", fwbundle.ErrInvalid, path.Base(u.Path), max)
	}
	return b, nil
}

// BundleURLs takes the URL of an upgrade command apart without fetching
// anything: it must name, by its canonical name, a bundle of kind for
// dev (the firmware image udeco-fw-<dev>-<version>.bin, the agent gzip
// udeco-ap-<dev>-<arch>.gz, or either's manifest), over http or https,
// with no query and no credentials. It returns the manifest's URL, its
// signature's, and the payload's name when the URL named the payload.
func BundleURLs(dev, kind, raw string) (manifest, sig, payload string, err error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" {
		return "", "", "", fmt.Errorf("%w: %q is not a plain http(s) URL", ErrNotBundle, raw)
	}
	base := path.Base(u.Path)
	var mname string
	switch {
	case strings.HasSuffix(base, fwbundle.ManifestSuffix):
		mname = base
		if !bundleName(dev, kind, strings.TrimSuffix(base, fwbundle.ManifestSuffix), true) {
			return "", "", "", fmt.Errorf("%w: %s is not a %s manifest for %s", ErrNotBundle, base, kind, dev)
		}
	case bundleName(dev, kind, base, false):
		mname, payload = fwbundle.ManifestName(base), base
	default:
		return "", "", "", fmt.Errorf("%w: %s is not a udeco %s bundle for %s", ErrNotBundle, base, kind, dev)
	}
	m := *u
	m.Path = path.Join(path.Dir(u.Path), mname)
	m.RawPath = ""
	return m.String(), m.String() + fwbundle.SigSuffix, payload, nil
}

// CheckSource is Fetch's check of an upgrade URL, with no network: the
// canonical name of dev's kind bundle, on GitHub's release hosts (https)
// or a literal LAN IPv4 address.
func CheckSource(dev, kind, raw string) error {
	m, _, _, err := BundleURLs(dev, kind, raw)
	if err != nil {
		return err
	}
	_, err = sourceHosts(m)
	return err
}

// sourceHosts are the hosts a fetch from the manifest URL mURL may reach.
func sourceHosts(mURL string) ([]string, error) {
	mu, err := url.Parse(mURL)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotBundle, err)
	}
	host := strings.ToLower(mu.Hostname())
	switch a, aerr := netip.ParseAddr(host); {
	case slices.Contains(GitHubHosts, host):
		if mu.Scheme != "https" {
			return nil, fmt.Errorf("%w: %s over %s", ErrHostNotAllowed, host, mu.Scheme)
		}
		return GitHubHosts, nil
	case aerr == nil && a.Is4() && lanAddr(a):
		return []string{host}, nil
	}
	return nil, fmt.Errorf("%w: %s (only GitHub's release hosts and a LAN address)", ErrHostNotAllowed, mu.Host)
}

// bundleName: name is the canonical payload name of kind for dev (stem:
// without its extension, as a manifest's name has it).
func bundleName(dev, kind, name string, stem bool) bool {
	switch kind {
	case fwbundle.KindAgent:
		a, err := fwbundle.AgentName(dev)
		if err != nil {
			return false
		}
		if stem {
			a = strings.TrimSuffix(a, path.Ext(a))
		}
		return name == a
	case fwbundle.KindFirmware:
		pre := "udeco-fw-" + dev + "-"
		v, ok := strings.CutPrefix(name, pre)
		if !ok {
			return false
		}
		if !stem {
			if v, ok = strings.CutSuffix(v, ".bin"); !ok {
				return false
			}
		}
		want, err := fwbundle.FirmwareName(dev, v)
		if err != nil {
			return false
		}
		if stem {
			return name+".bin" == want
		}
		return name == want
	}
	return false
}

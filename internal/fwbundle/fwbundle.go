// SPDX-License-Identifier: GPL-2.0-or-later

// Package fwbundle is the signed release bundle udeco publishes for a
// device and the one place that checks it: the release pipeline
// (cmd/udeco-fwsign) makes and signs bundles with it, and an agent that
// updates itself verifies them with it before it writes anything.
//
// A release publishes, for device deco-x20:
//
//   - udeco-fw-deco-x20-<version>.bin: the whole CFE-flashable image (the
//     stock layout, its TP-Link MD5 and WFI CRC fixed up), with
//     udeco-fw-deco-x20-<version>.manifest.json (kind "firmware") and
//     udeco-fw-deco-x20-<version>.manifest.json.sig;
//   - udeco-ap-deco-x20-armv7.gz: the agent for a unit that keeps the stock
//     firmware, with udeco-ap-deco-x20-armv7.manifest.json (kind "agent")
//     and its .sig.
//
// The manifest is a JSON object (Manifest) and the .sig file the raw
// 64-byte ed25519 signature over the manifest's exact bytes, made with the
// udeco release key. Verify checks the signature before it decodes
// anything, and the decoding is strict: unknown fields, trailing data, a
// missing field, a name other than the canonical one or a value out of
// range are refused. CheckFile then holds a downloaded file to the
// manifest's size and SHA-256, and CheckContents also to what the manifest
// says is inside it (the firmware's bootfs and rootfs, the agent's
// unpacked binary).
//
// Versions are vMAJOR.MINOR.PATCH with an optional semver pre-release
// ("-rc.1"); CheckUpgrade refuses a downgrade, a reinstall of the same
// version and an update from a version below the manifest's
// min_from_version.
//
// Signing and verification use crypto/ed25519 only.
package fwbundle

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// The bundle format's constants.
const (
	// Schema is the manifest schema this package writes and accepts.
	Schema = 1

	// DeviceDecoX20 is the TP-Link Deco X20 V2.
	DeviceDecoX20 = "deco-x20"

	// KindFirmware is a whole flashable image; KindAgent is the agent
	// alone, gzipped, for a unit on stock firmware.
	KindFirmware = "firmware"
	KindAgent    = "agent"

	// ManifestSuffix replaces an asset's extension to name its manifest;
	// SigSuffix follows the manifest's name to name its signature.
	ManifestSuffix = ".manifest.json"
	SigSuffix      = ".sig"

	// MaxManifestSize bounds a manifest read from the network.
	MaxManifestSize = 64 << 10

	// SignatureSize is the size of a .sig file: one raw ed25519 signature.
	SignatureSize = ed25519.SignatureSize
)

// The errors a check fails with; each failure wraps one of them.
var (
	ErrInvalid        = errors.New("fwbundle: invalid manifest")
	ErrSchema         = errors.New("fwbundle: unsupported manifest schema")
	ErrDevice         = errors.New("fwbundle: wrong device")
	ErrKind           = errors.New("fwbundle: wrong kind")
	ErrSignature      = errors.New("fwbundle: bad signature")
	ErrKey            = errors.New("fwbundle: bad key")
	ErrPlaceholderKey = errors.New("fwbundle: the release key is the placeholder; no update is trusted")
	ErrSize           = errors.New("fwbundle: size mismatch")
	ErrHash           = errors.New("fwbundle: hash mismatch")
	ErrImage          = errors.New("fwbundle: not a valid image for the device")
	ErrNotNewer       = errors.New("fwbundle: not newer than the running version")
	ErrMinFrom        = errors.New("fwbundle: running version is below the bundle's min_from_version")
)

// File is the published asset: its canonical name, size and SHA-256.
type File struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Region is a part of a firmware image: its size and SHA-256.
type Region struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Binary is the agent binary inside a KindAgent gzip: the size and md5
// of the unpacked file (the md5 a stock-firmware deployment keeps next to
// the agent).
type Binary struct {
	Size int64  `json:"size"`
	MD5  string `json:"md5"`
}

// Manifest describes one asset of a release. Rootfs and BootfsSHA256 are
// set for KindFirmware only (BootfsSHA256 is the stock bootfs, which udeco
// never modifies), Binary for KindAgent only.
type Manifest struct {
	Schema         int     `json:"schema"`
	Device         string  `json:"device"`
	Version        string  `json:"version"`
	Kind           string  `json:"kind"`
	Image          File    `json:"image"`
	Rootfs         *Region `json:"rootfs,omitempty"`
	BootfsSHA256   string  `json:"bootfs_sha256,omitempty"`
	Binary         *Binary `json:"binary,omitempty"`
	MinFromVersion string  `json:"min_from_version"`
	Created        string  `json:"created"`
}

// device is what the format knows of a device.
type device struct {
	arch       string // the agent asset's arch suffix
	elfMachine uint16 // the agent binary's ELF e_machine
	maxImage   int64  // largest firmware image
	maxAgentGz int64  // largest agent gzip
	maxBinary  int64  // largest unpacked agent
	layout     *layout
}

var devices = map[string]device{
	DeviceDecoX20: {
		arch:       "armv7",
		elfMachine: 40, // EM_ARM
		maxImage:   64 << 20,
		maxAgentGz: 32 << 20,
		maxBinary:  64 << 20,
		layout:     &decoX20,
	},
}

func lookup(dev string) (device, error) {
	d, ok := devices[dev]
	if !ok {
		return device{}, fmt.Errorf("%w: unknown device %q", ErrDevice, dev)
	}
	return d, nil
}

// FirmwareName is the canonical name of a device's firmware image for a
// version: udeco-fw-<device>-<version>.bin.
func FirmwareName(dev, version string) (string, error) {
	if _, err := lookup(dev); err != nil {
		return "", err
	}
	if _, err := ParseVersion(version); err != nil {
		return "", err
	}
	return "udeco-fw-" + dev + "-" + version + ".bin", nil
}

// AgentName is the canonical name of a device's agent gzip:
// udeco-ap-<device>-<arch>.gz.
func AgentName(dev string) (string, error) {
	d, err := lookup(dev)
	if err != nil {
		return "", err
	}
	return "udeco-ap-" + dev + "-" + d.arch + ".gz", nil
}

// ManifestName is the name of an asset's manifest: the asset's name with
// its last extension replaced by ".manifest.json".
func ManifestName(asset string) string {
	if i := strings.LastIndexByte(asset, '.'); i > 0 {
		asset = asset[:i]
	}
	return asset + ManifestSuffix
}

// SigName is the name of a manifest's signature.
func SigName(manifest string) string { return manifest + SigSuffix }

// ParseManifest decodes and validates a manifest. It does not check a
// signature: Verify does, and is what a consumer of a downloaded bundle
// calls.
func ParseManifest(data []byte) (*Manifest, error) {
	if len(data) > MaxManifestSize {
		return nil, fmt.Errorf("%w: %d bytes, over %d", ErrInvalid, len(data), MaxManifestSize)
	}
	// the schema first, so a newer schema reads as that and not as an
	// unknown field
	var probe struct {
		Schema *int `json:"schema"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if probe.Schema == nil {
		return nil, fmt.Errorf("%w: no schema", ErrInvalid)
	}
	if *probe.Schema != Schema {
		return nil, fmt.Errorf("%w: schema %d, this build reads %d", ErrSchema, *probe.Schema, Schema)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing data after the manifest", ErrInvalid)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// Validate checks every field of m against the format.
func (m *Manifest) Validate() error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, a...)...)
	}
	if m.Schema != Schema {
		return fmt.Errorf("%w: schema %d, this build reads %d", ErrSchema, m.Schema, Schema)
	}
	d, err := lookup(m.Device)
	if err != nil {
		return err
	}
	v, err := ParseVersion(m.Version)
	if err != nil {
		return err
	}
	min, err := ParseVersion(m.MinFromVersion)
	if err != nil {
		return bad("min_from_version: %v", err)
	}
	if min.Compare(v) > 0 {
		return bad("min_from_version %s is above version %s", m.MinFromVersion, m.Version)
	}
	if _, err := time.Parse(time.RFC3339, m.Created); err != nil {
		return bad("created %q is not RFC 3339", m.Created)
	}
	if !isHex(m.Image.SHA256, sha256.Size) {
		return bad("image.sha256 %q is not a lower-case SHA-256", m.Image.SHA256)
	}
	switch m.Kind {
	case KindFirmware:
		name, _ := FirmwareName(m.Device, m.Version)
		if m.Image.Name != name {
			return bad("image.name %q, want %q", m.Image.Name, name)
		}
		if m.Image.Size < d.layout.minSize || m.Image.Size > d.maxImage {
			return bad("image.size %d out of range [%d, %d]", m.Image.Size, d.layout.minSize, d.maxImage)
		}
		if m.Binary != nil {
			return bad("a firmware manifest has no binary")
		}
		if m.Rootfs == nil {
			return bad("a firmware manifest needs rootfs")
		}
		if m.Rootfs.Size != d.layout.rootfsSize() {
			return bad("rootfs.size %d, the %s layout has %d", m.Rootfs.Size, m.Device, d.layout.rootfsSize())
		}
		if !isHex(m.Rootfs.SHA256, sha256.Size) {
			return bad("rootfs.sha256 %q is not a lower-case SHA-256", m.Rootfs.SHA256)
		}
		if !isHex(m.BootfsSHA256, sha256.Size) {
			return bad("bootfs_sha256 %q is not a lower-case SHA-256", m.BootfsSHA256)
		}
	case KindAgent:
		name, _ := AgentName(m.Device)
		if m.Image.Name != name {
			return bad("image.name %q, want %q", m.Image.Name, name)
		}
		if m.Image.Size <= 0 || m.Image.Size > d.maxAgentGz {
			return bad("image.size %d out of range (0, %d]", m.Image.Size, d.maxAgentGz)
		}
		if m.Rootfs != nil || m.BootfsSHA256 != "" {
			return bad("an agent manifest has no rootfs or bootfs")
		}
		if m.Binary == nil {
			return bad("an agent manifest needs binary")
		}
		if m.Binary.Size <= 0 || m.Binary.Size > d.maxBinary {
			return bad("binary.size %d out of range (0, %d]", m.Binary.Size, d.maxBinary)
		}
		if !isHex(m.Binary.MD5, 16) {
			return bad("binary.md5 %q is not a lower-case md5", m.Binary.MD5)
		}
	default:
		return fmt.Errorf("%w: kind %q", ErrKind, m.Kind)
	}
	return nil
}

// Marshal validates m and returns the bytes to publish and sign: indented
// JSON ending in a newline.
func (m *Manifest) Marshal() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Verify checks sig, a raw ed25519 signature, over the exact bytes of
// manifest with pub, and only then decodes and validates the manifest.
func Verify(pub ed25519.PublicKey, manifest, sig []byte) (*Manifest, error) {
	if err := checkPublicKey(pub); err != nil {
		return nil, err
	}
	if len(manifest) > MaxManifestSize {
		return nil, fmt.Errorf("%w: %d bytes, over %d", ErrInvalid, len(manifest), MaxManifestSize)
	}
	if len(sig) != SignatureSize {
		return nil, fmt.Errorf("%w: %d bytes, want %d", ErrSignature, len(sig), SignatureSize)
	}
	if !ed25519.Verify(pub, manifest, sig) {
		return nil, ErrSignature
	}
	return ParseManifest(manifest)
}

// For checks that m is a bundle of kind for device dev.
func (m *Manifest) For(dev, kind string) error {
	if m.Device != dev {
		return fmt.Errorf("%w: the bundle is for %q, this unit is %q", ErrDevice, m.Device, dev)
	}
	if m.Kind != kind {
		return fmt.Errorf("%w: the bundle is %q, want %q", ErrKind, m.Kind, kind)
	}
	return nil
}

// CheckUpgrade checks that installing m on a unit running version current
// is an upgrade: m's version is newer than current, and current is at
// least m's min_from_version.
func (m *Manifest) CheckUpgrade(current string) error {
	cur, err := ParseVersion(current)
	if err != nil {
		return fmt.Errorf("running version: %w", err)
	}
	v, err := ParseVersion(m.Version)
	if err != nil {
		return err
	}
	if v.Compare(cur) <= 0 {
		return fmt.Errorf("%w: bundle %s, running %s", ErrNotNewer, m.Version, current)
	}
	min, err := ParseVersion(m.MinFromVersion)
	if err != nil {
		return err
	}
	if cur.Compare(min) < 0 {
		return fmt.Errorf("%w: running %s, bundle needs %s", ErrMinFrom, current, m.MinFromVersion)
	}
	return nil
}

// CheckFile checks that the file at path has the manifest's image size and
// SHA-256, reading it once as a stream.
func (m *Manifest) CheckFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrSize, path)
	}
	if st.Size() != m.Image.Size {
		return fmt.Errorf("%w: %s has %d bytes, the manifest %d", ErrSize, path, st.Size(), m.Image.Size)
	}
	return m.CheckReader(f)
}

// CheckReader checks that r yields exactly the manifest's image: its size
// and SHA-256. It reads at most one byte more than that size.
func (m *Manifest) CheckReader(r io.Reader) error {
	return checkStream(r, m.Image.Size, m.Image.SHA256)
}

func checkStream(r io.Reader, size int64, want string) error {
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(r, size+1))
	if err != nil {
		return err
	}
	if n != size {
		return fmt.Errorf("%w: read %d bytes, want %d", ErrSize, n, size)
	}
	return hashEqual(h.Sum(nil), want)
}

func hashEqual(sum []byte, want string) error {
	got := hex.EncodeToString(sum)
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return fmt.Errorf("%w: got %s, want %s", ErrHash, got, want)
	}
	return nil
}

func isHex(s string, n int) bool {
	if len(s) != 2*n {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

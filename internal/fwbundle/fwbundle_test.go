// SPDX-License-Identifier: GPL-2.0-or-later

package fwbundle

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dtechterminal/udeco/internal/repotest"
)

var created = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

// fakeImage is a deco-x20 image that passes InspectImage: random
// contents, the size field, the TP-Link MD5 and the WFI CRC set as the
// stock tool sets them. Its bootfs is not a stock one.
func fakeImage(t *testing.T) []byte {
	t.Helper()
	l := decoX20
	fw := make([]byte, l.minSize+0x40)
	rand.Read(fw[0x14:])
	binary.BigEndian.PutUint32(fw, uint32(len(fw)))
	fixImage(fw)
	return fw
}

// fixImage recomputes the WFI CRC and the TP-Link MD5, as
// deco_fw_tool.py's fixcrc does.
func fixImage(fw []byte) {
	l := decoX20
	binary.LittleEndian.PutUint32(fw[l.crcOff:], ^crc32.ChecksumIEEE(fw[l.bootfsStart:l.crcOff]))
	work := append([]byte(nil), fw...)
	clear(work[l.ivtStart:l.ivtEnd])
	h := md5.New()
	h.Write(l.salt[:])
	h.Write(work[0x14:])
	copy(fw[l.md5Off:], h.Sum(nil))
}

func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// fakeAgent is a gzip of a tiny "ARM ELF" binary.
func fakeAgent(t *testing.T, machine uint16) (gz, bin []byte) {
	t.Helper()
	bin = make([]byte, 4096)
	rand.Read(bin)
	copy(bin, "\x7fELF\x01\x01\x01")
	binary.LittleEndian.PutUint16(bin[18:], machine)
	var b bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
	zw.Write(bin)
	zw.Close()
	return b.Bytes(), bin
}

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func firmwareBundle(t *testing.T, version string) (m *Manifest, raw []byte, path string) {
	t.Helper()
	path = writeFile(t, "image.bin", fakeImage(t))
	m, info, err := NewFirmwareManifest(DeviceDecoX20, version, "v0.0.0", created, path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Bootfs.Size != 0x340000 || info.Rootfs.Size != 0x1620000 {
		t.Errorf("regions %+v %+v", info.Bootfs, info.Rootfs)
	}
	raw, err = m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return m, raw, path
}

func TestRoundTripFirmware(t *testing.T) {
	pub, priv := newKey(t)
	m, raw, path := firmwareBundle(t, "v1.4.0")
	if m.Image.Name != "udeco-fw-deco-x20-v1.4.0.bin" {
		t.Errorf("name %s", m.Image.Name)
	}
	if got := ManifestName(m.Image.Name); got != "udeco-fw-deco-x20-v1.4.0.manifest.json" {
		t.Errorf("manifest name %s", got)
	}
	if got := SigName(ManifestName(m.Image.Name)); got != "udeco-fw-deco-x20-v1.4.0.manifest.json.sig" {
		t.Errorf("sig name %s", got)
	}
	sig, err := Sign(priv, raw)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(pub, raw, sig)
	if err != nil {
		t.Fatal(err)
	}
	if err := got.For(DeviceDecoX20, KindFirmware); err != nil {
		t.Error(err)
	}
	if err := got.CheckFile(path); err != nil {
		t.Error(err)
	}
	if err := got.CheckContents(path); err != nil {
		t.Error(err)
	}
	// the manifest carries every field the contract names
	var keys map[string]json.RawMessage
	json.Unmarshal(raw, &keys)
	for _, k := range []string{"schema", "device", "version", "kind", "image", "rootfs", "bootfs_sha256", "min_from_version", "created"} {
		if _, ok := keys[k]; !ok {
			t.Errorf("manifest has no %s", k)
		}
	}
	if _, ok := keys["binary"]; ok {
		t.Error("a firmware manifest has binary")
	}
}

func TestRoundTripAgent(t *testing.T) {
	pub, priv := newKey(t)
	gz, bin := fakeAgent(t, 40)
	path := writeFile(t, "agent.gz", gz)
	m, err := NewAgentManifest(DeviceDecoX20, "v1.4.0", "v1.0.0", created, path)
	if err != nil {
		t.Fatal(err)
	}
	if m.Image.Name != "udeco-ap-deco-x20-armv7.gz" || ManifestName(m.Image.Name) != "udeco-ap-deco-x20-armv7.manifest.json" {
		t.Errorf("names %s %s", m.Image.Name, ManifestName(m.Image.Name))
	}
	if m.Binary.Size != int64(len(bin)) {
		t.Errorf("binary size %d", m.Binary.Size)
	}
	raw, _ := m.Marshal()
	sig, _ := Sign(priv, raw)
	got, err := Verify(pub, raw, sig)
	if err != nil {
		t.Fatal(err)
	}
	if err := got.CheckContents(path); err != nil {
		t.Error(err)
	}
	if err := got.CheckBinary(bytes.NewReader(bin)); err != nil {
		t.Error(err)
	}
	if err := got.CheckBinary(bytes.NewReader(bin[:len(bin)-1])); !errors.Is(err, ErrSize) {
		t.Errorf("truncated binary: %v", err)
	}
	evil := append([]byte(nil), bin...)
	evil[100] ^= 1
	if err := got.CheckBinary(bytes.NewReader(evil)); !errors.Is(err, ErrHash) {
		t.Errorf("changed binary: %v", err)
	}
	if err := got.For(DeviceDecoX20, KindFirmware); !errors.Is(err, ErrKind) {
		t.Errorf("an agent bundle passed as firmware: %v", err)
	}
	// a binary for another CPU is not an agent for the device
	mips, _ := fakeAgent(t, 8)
	if _, err := NewAgentManifest(DeviceDecoX20, "v1.4.0", "v1.0.0", created, writeFile(t, "mips.gz", mips)); !errors.Is(err, ErrImage) {
		t.Errorf("MIPS binary: %v", err)
	}
}

func TestTamperedManifest(t *testing.T) {
	pub, priv := newKey(t)
	_, raw, _ := firmwareBundle(t, "v1.4.0")
	sig, _ := Sign(priv, raw)
	for name, edit := range map[string]func([]byte) []byte{
		"version": func(b []byte) []byte { return bytes.Replace(b, []byte(`"v1.4.0"`), []byte(`"v9.4.0"`), 1) },
		"space":   func(b []byte) []byte { return append(b, ' ') },
		"byte":    func(b []byte) []byte { b[len(b)/2] ^= 1; return b },
	} {
		if _, err := Verify(pub, edit(append([]byte(nil), raw...)), sig); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := append([]byte(nil), sig...)
	bad[0] ^= 1
	if _, err := Verify(pub, raw, bad); !errors.Is(err, ErrSignature) {
		t.Errorf("changed signature: %v", err)
	}
	if _, err := Verify(pub, raw, sig[:63]); !errors.Is(err, ErrSignature) {
		t.Errorf("short signature: %v", err)
	}
}

func TestWrongKey(t *testing.T) {
	_, priv := newKey(t)
	other, _ := newKey(t)
	_, raw, _ := firmwareBundle(t, "v1.4.0")
	sig, _ := Sign(priv, raw)
	if _, err := Verify(other, raw, sig); !errors.Is(err, ErrSignature) {
		t.Errorf("other key: %v", err)
	}
	if _, err := Verify(make(ed25519.PublicKey, 32), raw, sig); !errors.Is(err, ErrPlaceholderKey) {
		t.Errorf("zero key: %v", err)
	}
	if _, err := Verify(other[:31], raw, sig); !errors.Is(err, ErrKey) {
		t.Errorf("short key: %v", err)
	}
}

func TestTruncatedImage(t *testing.T) {
	m, _, path := firmwareBundle(t, "v1.4.0")
	data, _ := os.ReadFile(path)
	short := writeFile(t, "short.bin", data[:len(data)-1])
	if err := m.CheckFile(short); !errors.Is(err, ErrSize) {
		t.Errorf("truncated file: %v", err)
	}
	if err := m.CheckReader(bytes.NewReader(data[:len(data)-1])); !errors.Is(err, ErrSize) {
		t.Errorf("truncated stream: %v", err)
	}
	if err := m.CheckReader(bytes.NewReader(append(data, 0))); !errors.Is(err, ErrSize) {
		t.Errorf("longer stream: %v", err)
	}
	flipped := append([]byte(nil), data...)
	flipped[decoX20.rootfsStart+5] ^= 1
	if err := m.CheckFile(writeFile(t, "flip.bin", flipped)); !errors.Is(err, ErrHash) {
		t.Errorf("changed byte: %v", err)
	}
	// a changed byte with the checksums fixed again is still not the
	// manifest's image, and InspectImage takes it: only the hash tells
	fixImage(flipped)
	if _, err := InspectImage(DeviceDecoX20, bytes.NewReader(flipped), int64(len(flipped))); err != nil {
		t.Errorf("refixed image: %v", err)
	}
	if err := m.CheckContents(writeFile(t, "refix.bin", flipped)); !errors.Is(err, ErrHash) {
		t.Errorf("refixed image passed the manifest: %v", err)
	}
}

func TestInspectImageChecksums(t *testing.T) {
	fw := fakeImage(t)
	n := int64(len(fw))
	if _, err := InspectImage(DeviceDecoX20, bytes.NewReader(fw), n); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func([]byte){
		"md5":       func(b []byte) { b[decoX20.md5Off] ^= 1 },
		"crc":       func(b []byte) { b[decoX20.crcOff] ^= 1 },
		"bootfs":    func(b []byte) { b[decoX20.bootfsStart+9] ^= 1 },
		"size":      func(b []byte) { b[3] ^= 1 },
		"trailer":   func(b []byte) { b[len(b)-1] ^= 1 },
		"vendorhdr": func(b []byte) { b[0x20] ^= 1 },
	} {
		b := append([]byte(nil), fw...)
		edit(b)
		if _, err := InspectImage(DeviceDecoX20, bytes.NewReader(b), n); !errors.Is(err, ErrImage) {
			t.Errorf("%s changed: %v", name, err)
		}
	}
	// the IVT region is outside the MD5, as CFE has it
	b := append([]byte(nil), fw...)
	b[decoX20.ivtStart] ^= 1
	if _, err := InspectImage(DeviceDecoX20, bytes.NewReader(b), n); err != nil {
		t.Errorf("IVT changed: %v", err)
	}
	if _, err := InspectImage(DeviceDecoX20, bytes.NewReader(fw[:decoX20.crcOff]), decoX20.crcOff); !errors.Is(err, ErrImage) {
		t.Errorf("short image: %v", err)
	}
	if _, err := InspectImage("deco-x99", bytes.NewReader(fw), n); !errors.Is(err, ErrDevice) {
		t.Errorf("unknown device: %v", err)
	}
}

// A stock image given in UDECO_STOCK_FW (never in the repository) checks
// out, and its bootfs is the one stockBootfs lists.
func TestStockImage(t *testing.T) {
	p := os.Getenv("UDECO_STOCK_FW")
	if p == "" {
		t.Skip("UDECO_STOCK_FW not set")
	}
	info, err := inspectFile(DeviceDecoX20, p)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := StockBootfs(DeviceDecoX20, info.Bootfs.SHA256); !ok {
		t.Errorf("stock bootfs %s is not listed", info.Bootfs.SHA256)
	}
}

func TestUnknownFields(t *testing.T) {
	m, raw, _ := firmwareBundle(t, "v1.4.0")
	if _, err := ParseManifest(raw); err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	json.Unmarshal(raw, &obj)
	reencode := func(edit func(map[string]any)) []byte {
		c := map[string]any{}
		b, _ := json.Marshal(obj)
		json.Unmarshal(b, &c)
		edit(c)
		out, _ := json.Marshal(c)
		return out
	}
	cases := map[string]struct {
		data []byte
		want error
	}{
		"top-level field": {reencode(func(c map[string]any) { c["url"] = "http://x" }), ErrInvalid},
		"nested field":    {reencode(func(c map[string]any) { c["image"].(map[string]any)["path"] = "../x" }), ErrInvalid},
		"schema 2":        {reencode(func(c map[string]any) { c["schema"] = 2; c["future"] = true }), ErrSchema},
		"no schema":       {reencode(func(c map[string]any) { delete(c, "schema") }), ErrInvalid},
		"device":          {reencode(func(c map[string]any) { c["device"] = "deco-x60" }), ErrDevice},
		"kind":            {reencode(func(c map[string]any) { c["kind"] = "kernel" }), ErrKind},
		"name":            {reencode(func(c map[string]any) { c["image"].(map[string]any)["name"] = "../../etc/passwd" }), ErrInvalid},
		"sha":             {reencode(func(c map[string]any) { c["image"].(map[string]any)["sha256"] = strings.ToUpper(m.Image.SHA256) }), ErrInvalid},
		"rootfs size":     {reencode(func(c map[string]any) { c["rootfs"].(map[string]any)["size"] = 1 }), ErrInvalid},
		"no rootfs":       {reencode(func(c map[string]any) { delete(c, "rootfs") }), ErrInvalid},
		"no bootfs":       {reencode(func(c map[string]any) { delete(c, "bootfs_sha256") }), ErrInvalid},
		"binary":          {reencode(func(c map[string]any) { c["binary"] = map[string]any{"size": 1, "md5": strings.Repeat("0", 32)} }), ErrInvalid},
		"created":         {reencode(func(c map[string]any) { c["created"] = "yesterday" }), ErrInvalid},
		"version":         {reencode(func(c map[string]any) { c["version"] = "1.4.0" }), ErrInvalid},
		"min_from above":  {reencode(func(c map[string]any) { c["min_from_version"] = "v2.0.0" }), ErrInvalid},
		"size":            {reencode(func(c map[string]any) { c["image"].(map[string]any)["size"] = 1 }), ErrInvalid},
		"trailing":        {append(append([]byte(nil), raw...), []byte(`{}`)...), ErrInvalid},
		"array":           {[]byte(`[]`), ErrInvalid},
		"huge":            {make([]byte, MaxManifestSize+1), ErrInvalid},
	}
	for name, c := range cases {
		if _, err := ParseManifest(c.data); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	// what a signer refuses to sign
	_, priv := newKey(t)
	if _, err := Sign(priv, cases["top-level field"].data); err == nil {
		t.Error("signed a manifest with an unknown field")
	}
}

func TestCheckUpgrade(t *testing.T) {
	m, _, _ := firmwareBundle(t, "v1.4.0")
	m.MinFromVersion = "v1.2.0"
	for cur, want := range map[string]error{
		"v1.3.9":       nil,
		"v1.4.0-rc.1":  nil,
		"v1.2.0":       nil,
		"v1.4.0":       ErrNotNewer,
		"v1.4.1":       ErrNotNewer,
		"v2.0.0-rc.1":  ErrNotNewer,
		"v1.1.9":       ErrMinFrom,
		"v1.2.0-rc.1":  ErrMinFrom,
		"1.3.0":        ErrInvalid,
		"v1.3.0+build": ErrInvalid,
	} {
		if err := m.CheckUpgrade(cur); !errors.Is(err, want) && (want != nil || err != nil) {
			t.Errorf("from %s: %v, want %v", cur, err, want)
		}
	}
	if err := m.For("deco-x60", KindFirmware); !errors.Is(err, ErrDevice) {
		t.Errorf("other device: %v", err)
	}
}

func TestVersionOrder(t *testing.T) {
	// semver's own example order, then ours
	order := []string{
		"v1.0.0-alpha", "v1.0.0-alpha.1", "v1.0.0-alpha.beta", "v1.0.0-beta",
		"v1.0.0-beta.2", "v1.0.0-beta.11", "v1.0.0-rc.1", "v1.0.0",
		"v1.0.1", "v1.2.0-dev.7", "v1.2.0", "v1.10.0", "v2.0.0",
	}
	for i := range order {
		for j := range order {
			c, err := CompareVersions(order[i], order[j])
			if err != nil {
				t.Fatal(err)
			}
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if c != want {
				t.Errorf("compare %s %s = %d, want %d", order[i], order[j], c, want)
			}
		}
		if v, _ := ParseVersion(order[i]); v.String() != order[i] {
			t.Errorf("%s prints as %s", order[i], v)
		}
	}
	for _, bad := range []string{"", "v", "v1", "v1.2", "v1.2.3.4", "v01.2.3", "v1.2.3-", "v1.2.3-a..b", "v1.2.3-01", "v1.2.3-a_b", "V1.2.3", "v1.2.-3", "v1.2.3+meta", "v99999999999999999999.0.0"} {
		if _, err := ParseVersion(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("ParseVersion(%q) = %v", bad, err)
		}
	}
}

func TestPublicKeyFile(t *testing.T) {
	pub, _ := newKey(t)
	got, err := ParsePublicKey(FormatPublicKey(pub))
	if err != nil || !got.Equal(pub) {
		t.Fatalf("round trip: %v", err)
	}
	b64 := base64.StdEncoding.EncodeToString(pub)
	for name, c := range map[string]struct {
		file string
		want error
	}{
		"placeholder":         {"# PLACEHOLDER: replace me\n", ErrPlaceholderKey},
		"placeholder and key": {"# PLACEHOLDER\n" + b64 + "\n", ErrPlaceholderKey},
		"empty":               {"", ErrKey},
		"two keys":            {b64 + "\n" + b64 + "\n", ErrKey},
		"short":               {base64.StdEncoding.EncodeToString(pub[:31]) + "\n", ErrKey},
		"zero":                {base64.StdEncoding.EncodeToString(make([]byte, 32)), ErrPlaceholderKey},
		"not base64":          {"ssh-ed25519 AAAA\n", ErrKey},
	} {
		if _, err := ParsePublicKey([]byte(c.file)); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	seed, spub, err := GenerateSeed()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ParseSeed([]byte(seed + "\n"))
	if err != nil || !priv.Public().(ed25519.PublicKey).Equal(spub) {
		t.Fatalf("seed round trip: %v", err)
	}
	if _, err := ParseSeed([]byte(b64[:20])); !errors.Is(err, ErrKey) {
		t.Errorf("bad seed: %v", err)
	}
}

// The repository's release key file is the placeholder (no update is
// trusted) or a real key; either way it is never silently accepted as
// something else.
func TestRepoReleaseKey(t *testing.T) {
	_, err := ParsePublicKey([]byte(repotest.Read(t, "firmware/deco-x20/release-signing.pub")))
	if err != nil && !errors.Is(err, ErrPlaceholderKey) {
		t.Errorf("firmware/deco-x20/release-signing.pub: %v", err)
	}
}

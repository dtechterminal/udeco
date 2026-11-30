// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dtechterminal/udeco/internal/fwbundle"
)

type result struct {
	code           int
	stdout, stderr string
}

func runCmd(env map[string]string, args ...string) result {
	var o, e bytes.Buffer
	code := run(args, func(k string) string { return env[k] }, &o, &e)
	return result{code, o.String(), e.String()}
}

func must(t *testing.T, r result) result {
	t.Helper()
	if r.code != 0 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", r.code, r.stdout, r.stderr)
	}
	return r
}

func agentGz(t *testing.T, dir string) string {
	t.Helper()
	bin := make([]byte, 8192)
	rand.Read(bin)
	copy(bin, "\x7fELF\x01\x01\x01")
	binary.LittleEndian.PutUint16(bin[18:], 40)
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write(bin)
	zw.Close()
	p := filepath.Join(dir, "udeco-ap-linux-armv7.gz")
	if err := os.WriteFile(p, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// genkey, manifest, sign and verify, as the release workflow runs them.
func TestAgentBundle(t *testing.T) {
	dir := t.TempDir()
	seed, pub := filepath.Join(dir, "release.key"), filepath.Join(dir, "release.pub")
	r := must(t, runCmd(nil, "genkey", "-o", seed, "-pub", pub))
	st, err := os.Stat(seed)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("seed file: %v %v", st.Mode(), err)
	}
	lines := strings.Split(strings.TrimSpace(r.stdout), "\n")
	pubData, _ := os.ReadFile(pub)
	if !strings.Contains(string(pubData), lines[len(lines)-1]+"\n") {
		t.Errorf("printed key %q is not the one in the key file:\n%s", lines[len(lines)-1], pubData)
	}
	// genkey never overwrites a seed
	if r := runCmd(nil, "genkey", "-o", seed); r.code != 1 {
		t.Errorf("genkey over an existing seed: exit %d", r.code)
	}

	gz := agentGz(t, dir)
	must(t, runCmd(nil, "manifest", "-kind", "agent", "-version", "v1.5.0", "-created", "2026-11-30T10:00:00Z", gz))
	manifest := filepath.Join(dir, "udeco-ap-deco-x20-armv7.manifest.json")
	raw, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	m, err := fwbundle.ParseManifest(raw)
	if err != nil || m.Kind != fwbundle.KindAgent || m.Created != "2026-11-30T10:00:00Z" {
		t.Fatalf("manifest %+v: %v", m, err)
	}

	// no key: refused
	if r := runCmd(nil, "sign", manifest); r.code != 1 || !strings.Contains(r.stderr, fwbundle.SigningKeyEnv) {
		t.Errorf("sign with no key: %+v", r)
	}
	seedData, _ := os.ReadFile(seed)
	must(t, runCmd(map[string]string{fwbundle.SigningKeyEnv: string(seedData)}, "sign", manifest))
	sig, _ := os.ReadFile(manifest + ".sig")
	if len(sig) != fwbundle.SignatureSize {
		t.Fatalf("signature %d bytes", len(sig))
	}
	must(t, runCmd(nil, "verify", "-pub", pub, manifest, gz))

	// a changed asset, another key and the placeholder all fail
	data, _ := os.ReadFile(gz)
	changed := filepath.Join(dir, "changed.gz")
	os.WriteFile(changed, append(data, 0), 0o644)
	if r := runCmd(nil, "verify", "-pub", pub, manifest, changed); r.code != 1 {
		t.Errorf("changed asset: %+v", r)
	}
	other := filepath.Join(dir, "other.key")
	otherPub := filepath.Join(dir, "other.pub")
	must(t, runCmd(nil, "genkey", "-o", other, "-pub", otherPub))
	if r := runCmd(nil, "verify", "-pub", otherPub, manifest); r.code != 1 || !strings.Contains(r.stderr, "bad signature") {
		t.Errorf("other key: %+v", r)
	}
	placeholder := filepath.Join(dir, "placeholder.pub")
	os.WriteFile(placeholder, []byte("# "+fwbundle.PlaceholderMarker+": replace me\n"), 0o644)
	if r := runCmd(nil, "verify", "-pub", placeholder, manifest); r.code != 1 || !strings.Contains(r.stderr, "placeholder") {
		t.Errorf("placeholder key: %+v", r)
	}
	// sign with -key and -o, then a tampered manifest
	must(t, runCmd(nil, "sign", "-key", seed, "-o", filepath.Join(dir, "x.sig"), manifest))
	os.WriteFile(manifest, bytes.Replace(raw, []byte("v1.5.0"), []byte("v1.6.0"), 1), 0o644)
	if r := runCmd(nil, "verify", "-pub", pub, "-sig", filepath.Join(dir, "x.sig"), manifest); r.code != 1 {
		t.Errorf("tampered manifest: %+v", r)
	}
}

func TestUsage(t *testing.T) {
	gz := agentGz(t, t.TempDir())
	for _, args := range [][]string{
		nil,
		{"frobnicate"},
		{"manifest", gz},
		{"manifest", "-kind", "kernel", "-version", "v1.0.0", gz},
		{"manifest", "-kind", "agent", "-version", "v1.0.0", "-created", "today", gz},
		{"verify", "x"},
		{"genkey"},
		{"sign"},
	} {
		if r := runCmd(nil, args...); r.code != 2 {
			t.Errorf("%q: exit %d, want 2 (%s)", args, r.code, r.stderr)
		}
	}
	// a file that is no image for the device
	if r := runCmd(nil, "manifest", "-kind", "firmware", "-version", "v1.0.0", gz); r.code != 1 {
		t.Errorf("firmware manifest of a gzip: %+v", r)
	}
	if r := runCmd(nil, "manifest", "-kind", "agent", "-version", "1.0.0", gz); r.code != 1 {
		t.Errorf("version without v: %+v", r)
	}
}

// The stock image (UDECO_STOCK_FW, never in the repository) gets a
// manifest: its bootfs is the listed stock one.
func TestStockFirmwareManifest(t *testing.T) {
	p := os.Getenv("UDECO_STOCK_FW")
	if p == "" {
		t.Skip("UDECO_STOCK_FW not set")
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "m.json")
	r := must(t, runCmd(nil, "manifest", "-kind", "firmware", "-version", "v0.0.1", "-o", out, p))
	if !strings.Contains(r.stdout, "stock 1.3.0") {
		t.Errorf("stdout: %s", r.stdout)
	}
	seed, pub := filepath.Join(dir, "k"), filepath.Join(dir, "k.pub")
	must(t, runCmd(nil, "genkey", "-o", seed, "-pub", pub))
	must(t, runCmd(nil, "sign", "-key", seed, out))
	must(t, runCmd(nil, "verify", "-pub", pub, out, p))
}

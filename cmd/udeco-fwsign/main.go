// SPDX-License-Identifier: GPL-2.0-or-later

// Command udeco-fwsign makes, signs and verifies udeco release bundles
// (internal/fwbundle). The release workflow (.github/workflows/build.yml)
// runs it; tools/deco-fw/genkey.sh wraps its genkey.
//
//	udeco-fwsign manifest -kind firmware|agent -version vX.Y.Z [-device deco-x20]
//	                      [-min-from vX.Y.Z] [-created RFC3339] [-stock-bootfs SHA256] [-o FILE] ASSET
//	udeco-fwsign sign [-key FILE] [-o FILE] MANIFEST
//	udeco-fwsign verify -pub FILE [-sig FILE] MANIFEST [ASSET]
//	udeco-fwsign genkey -o SEEDFILE [-pub PUBFILE]
//
// manifest writes the manifest of ASSET (by default next to it, named
// after the asset's canonical release name). A firmware image must pass
// the device's image checks and carry a stock bootfs the project lists;
// -stock-bootfs names one more accepted bootfs SHA-256.
//
// sign signs a manifest's exact bytes with the release key's seed, read
// from -key or else from $UDECO_FW_SIGNING_KEY (base64), and writes the
// raw signature to MANIFEST.sig unless -o says otherwise.
//
// verify checks the signature with the public key file and, given ASSET,
// the asset's size, SHA-256 and contents.
//
// genkey makes a new release key: the seed (base64) goes to SEEDFILE,
// created with mode 0600 and never overwritten; the public key is printed
// in base64 and, with -pub, written as a public key file.
//
// Exit status: 0 done, 1 a check or an operation failed, 2 bad usage.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/dtechterminal/udeco/internal/fwbundle"
)

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

const usage = `usage:
  udeco-fwsign manifest -kind firmware|agent -version vX.Y.Z [-device deco-x20] [-min-from vX.Y.Z] [-created RFC3339] [-stock-bootfs SHA256] [-o FILE] ASSET
  udeco-fwsign sign [-key FILE] [-o FILE] MANIFEST    (key from $` + fwbundle.SigningKeyEnv + ` without -key)
  udeco-fwsign verify -pub FILE [-sig FILE] MANIFEST [ASSET]
  udeco-fwsign genkey -o SEEDFILE [-pub PUBFILE]
`

// errUsage is a usage error: exit status 2.
var errUsage = errors.New("usage")

func run(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cmds := map[string]func([]string, func(string) string, io.Writer, io.Writer) error{
		"manifest": cmdManifest,
		"sign":     cmdSign,
		"verify":   cmdVerify,
		"genkey":   cmdGenkey,
	}
	cmd, ok := cmds[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "udeco-fwsign: unknown command %q\n%s", args[0], usage)
		return 2
	}
	if err := cmd(args[1:], getenv, stdout, stderr); err != nil {
		if errors.Is(err, errUsage) || errors.Is(err, flag.ErrHelp) {
			if !errors.Is(err, flag.ErrHelp) {
				fmt.Fprintf(stderr, "udeco-fwsign %s: %v\n", args[0], err)
			}
			fmt.Fprint(stderr, usage)
			return 2
		}
		fmt.Fprintf(stderr, "udeco-fwsign %s: %v\n", args[0], err)
		return 1
	}
	return 0
}

func flags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func parse(fs *flag.FlagSet, args []string, minArgs, maxArgs int) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if n := fs.NArg(); n < minArgs || n > maxArgs {
		return fmt.Errorf("%w: %d arguments", errUsage, n)
	}
	return nil
}

func cmdManifest(args []string, _ func(string) string, stdout, stderr io.Writer) error {
	fs := flags("manifest", stderr)
	kind := fs.String("kind", "", "firmware or agent")
	dev := fs.String("device", fwbundle.DeviceDecoX20, "device")
	version := fs.String("version", "", "release version, vX.Y.Z")
	minFrom := fs.String("min-from", "v0.0.0", "lowest running version the bundle may update")
	createdS := fs.String("created", "", "creation time, RFC 3339 (default now; the CI passes the commit time)")
	stock := fs.String("stock-bootfs", "", "another accepted stock bootfs SHA-256 (firmware)")
	out := fs.String("o", "", "manifest file (default: next to ASSET, named after its release name)")
	if err := parse(fs, args, 1, 1); err != nil {
		return err
	}
	if *version == "" {
		return fmt.Errorf("%w: -version is required", errUsage)
	}
	created := time.Now()
	if *createdS != "" {
		t, err := time.Parse(time.RFC3339, *createdS)
		if err != nil {
			return fmt.Errorf("%w: -created: %v", errUsage, err)
		}
		created = t
	}
	asset := fs.Arg(0)
	var m *fwbundle.Manifest
	switch *kind {
	case fwbundle.KindFirmware:
		fm, info, err := fwbundle.NewFirmwareManifest(*dev, *version, *minFrom, created, asset)
		if err != nil {
			return err
		}
		if release, ok := fwbundle.StockBootfs(*dev, info.Bootfs.SHA256); ok {
			fmt.Fprintf(stdout, "bootfs %s: stock %s\n", info.Bootfs.SHA256, release)
		} else if *stock == info.Bootfs.SHA256 {
			fmt.Fprintf(stdout, "bootfs %s: accepted by -stock-bootfs\n", info.Bootfs.SHA256)
		} else {
			return fmt.Errorf("%s: bootfs %s is no stock bootfs this build lists for %s (udeco never modifies the bootfs; pass -stock-bootfs for a new stock release)", asset, info.Bootfs.SHA256, *dev)
		}
		m = fm
	case fwbundle.KindAgent:
		am, err := fwbundle.NewAgentManifest(*dev, *version, *minFrom, created, asset)
		if err != nil {
			return err
		}
		m = am
	default:
		return fmt.Errorf("%w: -kind %q (firmware or agent)", errUsage, *kind)
	}
	raw, err := m.Marshal()
	if err != nil {
		return err
	}
	path := *out
	if path == "" {
		path = filepath.Join(filepath.Dir(asset), fwbundle.ManifestName(m.Image.Name))
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s: %s %s %s, %d bytes, sha256 %s\n", path, m.Device, m.Kind, m.Version, m.Image.Size, m.Image.SHA256)
	return nil
}

func cmdSign(args []string, getenv func(string) string, stdout, stderr io.Writer) error {
	fs := flags("sign", stderr)
	keyFile := fs.String("key", "", "seed file (default: $"+fwbundle.SigningKeyEnv+")")
	out := fs.String("o", "", "signature file (default MANIFEST.sig)")
	if err := parse(fs, args, 1, 1); err != nil {
		return err
	}
	var seed []byte
	if *keyFile != "" {
		b, err := os.ReadFile(*keyFile)
		if err != nil {
			return err
		}
		seed = b
	} else if s := getenv(fwbundle.SigningKeyEnv); s != "" {
		seed = []byte(s)
	} else {
		return fmt.Errorf("no signing key: pass -key or set $%s", fwbundle.SigningKeyEnv)
	}
	priv, err := fwbundle.ParseSeed(seed)
	if err != nil {
		return err
	}
	manifest := fs.Arg(0)
	raw, err := readManifest(manifest)
	if err != nil {
		return err
	}
	sig, err := fwbundle.Sign(priv, raw)
	if err != nil {
		return fmt.Errorf("%s: %w", manifest, err)
	}
	path := *out
	if path == "" {
		path = fwbundle.SigName(manifest)
	}
	if err := os.WriteFile(path, sig, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s: signed\n", path)
	return nil
}

func cmdVerify(args []string, _ func(string) string, stdout, stderr io.Writer) error {
	fs := flags("verify", stderr)
	pubFile := fs.String("pub", "", "public key file (firmware/deco-x20/release-signing.pub)")
	sigFile := fs.String("sig", "", "signature file (default MANIFEST.sig)")
	if err := parse(fs, args, 1, 2); err != nil {
		return err
	}
	if *pubFile == "" {
		return fmt.Errorf("%w: -pub is required", errUsage)
	}
	pubData, err := os.ReadFile(*pubFile)
	if err != nil {
		return err
	}
	pub, err := fwbundle.ParsePublicKey(pubData)
	if err != nil {
		return fmt.Errorf("%s: %w", *pubFile, err)
	}
	manifest := fs.Arg(0)
	raw, err := readManifest(manifest)
	if err != nil {
		return err
	}
	sp := *sigFile
	if sp == "" {
		sp = fwbundle.SigName(manifest)
	}
	sig, err := os.ReadFile(sp)
	if err != nil {
		return err
	}
	m, err := fwbundle.Verify(pub, raw, sig)
	if err != nil {
		return fmt.Errorf("%s: %w", manifest, err)
	}
	fmt.Fprintf(stdout, "%s: signature good: %s %s %s\n", manifest, m.Device, m.Kind, m.Version)
	if fs.NArg() == 2 {
		if err := m.CheckContents(fs.Arg(1)); err != nil {
			return fmt.Errorf("%s: %w", fs.Arg(1), err)
		}
		fmt.Fprintf(stdout, "%s: matches the manifest\n", fs.Arg(1))
	}
	return nil
}

func cmdGenkey(args []string, _ func(string) string, stdout, stderr io.Writer) error {
	fs := flags("genkey", stderr)
	out := fs.String("o", "", "seed file to create (mode 0600, never overwritten)")
	pubFile := fs.String("pub", "", "public key file to write")
	if err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	if *out == "" {
		return fmt.Errorf("%w: -o is required", errUsage)
	}
	seed, pub, err := fwbundle.GenerateSeed()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(seed + "\n"); err != nil {
		f.Close()
		os.Remove(*out)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(*out)
		return err
	}
	if *pubFile != "" {
		if err := os.WriteFile(*pubFile, fwbundle.FormatPublicKey(pub), 0o644); err != nil {
			return err
		}
	}
	// the last line is the public key alone, for a script to take
	fmt.Fprintf(stdout, "seed written to %s (keep it secret; it is the CI secret %s)\n", *out, fwbundle.SigningKeyEnv)
	if *pubFile != "" {
		fmt.Fprintf(stdout, "public key written to %s\n", *pubFile)
	}
	fmt.Fprintln(stdout, fwbundle.FormatPublicKeyLine(pub))
	return nil
}

func readManifest(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, fwbundle.MaxManifestSize+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > fwbundle.MaxManifestSize {
		return nil, fmt.Errorf("%s: over %d bytes", path, fwbundle.MaxManifestSize)
	}
	return raw, nil
}

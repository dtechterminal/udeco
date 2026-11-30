// SPDX-License-Identifier: GPL-2.0-or-later

package fwbundle

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
)

// PlaceholderMarker is the word the repository's placeholder public key
// file carries in its comment line. A key file with it is refused, so a
// build made before the owner generated the release key trusts no update.
const PlaceholderMarker = "PLACEHOLDER"

// SigningKeyEnv is the environment variable that holds the release key's
// seed for signing (base64, 32 bytes): the CI's secret of that name.
const SigningKeyEnv = "UDECO_FW_SIGNING_KEY"

// ParsePublicKey reads a public key file: lines starting with "#" are
// comments, blank lines are skipped, and exactly one other line is the
// ed25519 public key in standard base64. A file whose comments carry
// PlaceholderMarker fails with ErrPlaceholderKey.
func ParsePublicKey(data []byte) (ed25519.PublicKey, error) {
	var keyLines []string
	for _, l := range strings.Split(string(data), "\n") {
		l = strings.TrimSpace(l)
		switch {
		case l == "":
		case strings.HasPrefix(l, "#"):
			if strings.Contains(l, PlaceholderMarker) {
				return nil, ErrPlaceholderKey
			}
		default:
			keyLines = append(keyLines, l)
		}
	}
	if len(keyLines) != 1 {
		return nil, fmt.Errorf("%w: %d key lines, want 1", ErrKey, len(keyLines))
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(keyLines[0])
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKey, err)
	}
	pub := ed25519.PublicKey(raw)
	if err := checkPublicKey(pub); err != nil {
		return nil, err
	}
	return pub, nil
}

func checkPublicKey(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: public key has %d bytes, want %d", ErrKey, len(pub), ed25519.PublicKeySize)
	}
	if bytes.Equal(pub, make([]byte, ed25519.PublicKeySize)) {
		return ErrPlaceholderKey
	}
	return nil
}

// FormatPublicKey is the public key file for pub, the form ParsePublicKey
// reads.
func FormatPublicKey(pub ed25519.PublicKey) []byte {
	return []byte("# udeco release signing key (ed25519 public key, base64).\n" +
		"# Made by tools/deco-fw/genkey.sh; the seed is the CI secret " + SigningKeyEnv + ".\n" +
		FormatPublicKeyLine(pub) + "\n")
}

// FormatPublicKeyLine is pub in standard base64, the key line of a public
// key file.
func FormatPublicKeyLine(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

// ParseSeed reads a signing key: an ed25519 seed (32 bytes) in standard
// base64, blanks around it ignored.
func ParseSeed(data []byte) (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, fmt.Errorf("%w: seed: %v", ErrKey, err)
	}
	if len(raw) != ed25519.SeedSize {
		return nil, fmt.Errorf("%w: seed has %d bytes, want %d", ErrKey, len(raw), ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(raw), nil
}

// GenerateSeed makes a new release key: its seed in base64 (what
// ParseSeed reads) and its public key.
func GenerateSeed() (seed string, pub ed25519.PublicKey, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, err
	}
	return base64.StdEncoding.EncodeToString(priv.Seed()), pub, nil
}

// Sign validates manifest and signs its exact bytes with priv.
func Sign(priv ed25519.PrivateKey, manifest []byte) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: private key has %d bytes", ErrKey, len(priv))
	}
	if _, err := ParseManifest(manifest); err != nil {
		return nil, err
	}
	return ed25519.Sign(priv, manifest), nil
}

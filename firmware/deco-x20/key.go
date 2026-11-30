// SPDX-License-Identifier: GPL-2.0-or-later

// Package decox20 carries the Deco X20 firmware's files that the agent
// needs at run time, embedded from this directory so there is one copy of
// each: the udeco release public key (release-signing.pub, which
// tools/deco-fw/genkey.sh writes and the release job verifies every
// signature with). The agent's updater (internal/fwupdate) trusts nothing
// else; while the file is the placeholder, fwbundle.ParsePublicKey refuses
// it and no update is ever trusted.
package decox20

import _ "embed"

// ReleaseSigningPub is release-signing.pub as it was at build time.
//
//go:embed release-signing.pub
var ReleaseSigningPub []byte

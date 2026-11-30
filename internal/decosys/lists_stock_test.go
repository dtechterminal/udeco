// SPDX-License-Identifier: GPL-2.0-or-later

//go:build !udecofw

package decosys

import "testing"

// stockLists: the test needs the TP-Link stop lists, which this build has.
func stockLists(*testing.T) {}

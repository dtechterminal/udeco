// SPDX-License-Identifier: GPL-2.0-or-later

//go:build !udecofw

package main

import "testing"

// stockOnly: the test is about the stock-firmware deployment (observe
// mode, the hand-back to TP-Link, the force-observe marker, sshd_port's
// 2222 default), which this build is.
func stockOnly(*testing.T) {}

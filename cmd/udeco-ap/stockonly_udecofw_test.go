// SPDX-License-Identifier: GPL-2.0-or-later

//go:build udecofw

package main

import "testing"

// stockOnly skips a test of the stock-firmware deployment: udeco firmware
// builds have no observe mode, no hand-back and no force-observe marker,
// and sshd_port defaults to 22 (fwmode_udecofw.go; their own tests are in
// fwmode_udecofw_test.go).
func stockOnly(t *testing.T) {
	t.Helper()
	t.Skip("udeco firmware build: stock-deployment behaviour")
}

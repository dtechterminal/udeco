// SPDX-License-Identifier: GPL-2.0-or-later

package fwbundle

import "testing"

// The two numbers every udeco image has been flashed with by hand
// (docs/deco/flashing.md): the installer computes the same ones.
func TestFlasherArgsDecoX20(t *testing.T) {
	size, off, err := FlasherArgs(DeviceDecoX20)
	if err != nil || size != 26607636 || off != 6164 {
		t.Errorf("FlasherArgs = %d, %d, %v; want 26607636, 6164", size, off, err)
	}
	if _, _, err := FlasherArgs("nope"); err == nil {
		t.Error("an unknown device has flasher arguments")
	}
}

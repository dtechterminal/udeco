// SPDX-License-Identifier: GPL-2.0-or-later

//go:build !unix

package fwupdate

import "errors"

// FreeSpace is not known off Unix.
func FreeSpace(string) (int64, error) {
	return 0, errors.New("fwupdate: free space unknown on this OS")
}

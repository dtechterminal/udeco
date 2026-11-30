// SPDX-License-Identifier: GPL-2.0-or-later

//go:build unix

package fwupdate

import "syscall"

// FreeSpace is what an unprivileged writer may still put on dir's
// filesystem, in bytes.
func FreeSpace(dir string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}

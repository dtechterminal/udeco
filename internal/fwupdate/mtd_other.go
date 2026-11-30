// SPDX-License-Identifier: GPL-2.0-or-later

//go:build !linux

package fwupdate

import "errors"

// LinuxMTD has no MTD to open off Linux.
type LinuxMTD struct{ Root string }

var errNoMTD = errors.New("fwupdate: no MTD devices on this OS")

func (LinuxMTD) Open(string) (Flash, error) { return nil, errNoMTD }
func (LinuxMTD) InUse(string) (bool, error) { return true, errNoMTD }

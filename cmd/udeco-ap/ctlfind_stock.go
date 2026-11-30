// SPDX-License-Identifier: GPL-2.0-or-later

//go:build !udecofw

package main

// The stock-firmware deployment (the default build): the inform goes to
// the session's URL, which starts as the config's inform_url (an IPv4
// literal deploy/deco-ap.sh writes), and the unit runs no L2 discovery
// (ctlfind.go).
const (
	// ctlfindFirmware: a udeco firmware build (build tag udecofw).
	ctlfindFirmware = false
	// ctlfindDefaultInformURL is inform_url's default: none here (the
	// key is required).
	ctlfindDefaultInformURL = ""
)

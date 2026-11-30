// SPDX-License-Identifier: GPL-2.0-or-later

//go:build udecofw

package main

// udeco firmware (build tag udecofw, firmware-design.md §3): the inform
// URL is resolved before each inform (DHCP option 43, DNS "unifi", the
// last L2 discovery request, the config), and the unit answers and
// announces UniFi L2 discovery (ctlfind.go).
const (
	ctlfindFirmware = true
	// ctlfindDefaultInformURL is inform_url's default, as on a UniFi AP:
	// a name, looked up through the lease's resolver before each inform.
	ctlfindDefaultInformURL = "http://unifi:8080/inform"
)

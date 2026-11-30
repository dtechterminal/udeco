// SPDX-License-Identifier: GPL-2.0-or-later

//go:build !linux

package dhcpc

import (
	"errors"
	"net"
)

// Open needs Linux (AF_PACKET).
func Open(ifname string, mac net.HardwareAddr) (Conn, error) {
	return nil, errors.New("dhcpc: raw DHCP sockets need Linux")
}

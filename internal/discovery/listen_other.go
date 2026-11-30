// SPDX-License-Identifier: GPL-2.0-or-later

//go:build !linux

package discovery

import (
	"context"
	"net"
	"strconv"
)

// Listen opens UDP Port (development hosts: no device binding, and
// broadcast sends as the platform allows).
func Listen(ctx context.Context, dev string) (net.PacketConn, error) {
	var lc net.ListenConfig
	return lc.ListenPacket(ctx, "udp4", ":"+strconv.Itoa(Port))
}

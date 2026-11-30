// SPDX-License-Identifier: GPL-2.0-or-later

//go:build linux

package dhcpc

import (
	"encoding/binary"
	"net"
	"testing"
)

// runBPF interprets the classic BPF subset clientFilter uses.
func runBPF(t *testing.T, pkt []byte) uint32 {
	var a, x uint32
	ld := func(off uint32, n int) uint32 {
		if int(off)+n > len(pkt) {
			return 0
		}
		switch n {
		case 1:
			return uint32(pkt[off])
		case 2:
			return uint32(binary.BigEndian.Uint16(pkt[off:]))
		}
		return binary.BigEndian.Uint32(pkt[off:])
	}
	for pc := 0; pc < len(clientFilter); pc++ {
		in := clientFilter[pc]
		switch in.Code {
		case 0x30: // ldb [k]
			a = ld(in.K, 1)
		case 0x28: // ldh [k]
			a = ld(in.K, 2)
		case 0x48: // ldh [x+k]
			a = ld(x+in.K, 2)
		case 0xb1: // ldxb 4*([k]&0xf)
			x = 4 * (ld(in.K, 1) & 0xf)
		case 0x15: // jeq #k
			if a == in.K {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case 0x45: // jset #k
			if a&in.K != 0 {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case 0x06: // ret #k
			return in.K
		default:
			t.Fatalf("opcode %#x not interpreted", in.Code)
		}
	}
	t.Fatal("filter ran off its end")
	return 0
}

func TestClientFilter(t *testing.T) {
	src, dst := net.IPv4(192, 168, 0, 1), net.IPv4bcast
	if runBPF(t, buildIPv4UDP(src, dst, ServerPort, ClientPort, make([]byte, 300))) == 0 {
		t.Error("a reply to port 68 is dropped")
	}
	if runBPF(t, buildIPv4UDP(src, dst, ClientPort, ServerPort, make([]byte, 300))) != 0 {
		t.Error("a datagram to port 67 is kept")
	}
	frag := buildIPv4UDP(src, dst, ServerPort, ClientPort, make([]byte, 300))
	frag[7] = 8 // fragment offset
	if runBPF(t, frag) != 0 {
		t.Error("a fragment is kept")
	}
	tcp := buildIPv4UDP(src, dst, ServerPort, ClientPort, nil)
	tcp[9] = 6
	if runBPF(t, tcp) != 0 {
		t.Error("TCP is kept")
	}
	opts := buildIPv4UDP(src, dst, ServerPort, ClientPort, nil)
	// a 24-byte header (one option word): the port is found past it
	long := append(append([]byte{0x46}, opts[1:20]...), 1, 1, 1, 1)
	long = append(long, opts[20:]...)
	if runBPF(t, long) == 0 {
		t.Error("a reply with IP options is dropped")
	}
}

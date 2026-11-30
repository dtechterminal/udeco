// SPDX-License-Identifier: GPL-2.0-or-later

package discovery

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// tlv is one TLV as the documented format writes it: the type, a 16-bit
// big-endian length, the value (packet-ubdp.c UB_TLV_TYPE/UB_TLV_LENGTH).
func tlv(t byte, v ...byte) []byte { return append([]byte{t, byte(len(v) >> 8), byte(len(v))}, v...) }

func str(t byte, s string) []byte { return tlv(t, []byte(s)...) }

// frame is a header (version, command, 16-bit big-endian payload length)
// and the TLVs.
func frame(ver, cmd byte, tlvs ...[]byte) []byte {
	p := bytes.Join(tlvs, nil)
	return append([]byte{ver, cmd, byte(len(p) >> 8), byte(len(p))}, p...)
}

var (
	testMAC = net.HardwareAddr{0x02, 0x00, 0x5e, 0x10, 0x20, 0x30}
	testID  = Identity{
		MAC: testMAC, IP: net.IPv4(192, 168, 0, 23), Netmask: net.CIDRMask(24, 32),
		Hostname: "deco-den", Platform: "UAL6", Model: "UAL6", Version: "6.6.77.15402",
		Firmware: "UAL6.udeco_6.6.77+15402", Uptime: 3725*time.Second + 400*time.Millisecond,
		Default: true, DHCP: true, DHCPBound: true,
	}
)

// goldenTLVs is testID's TLVs at counter 7, written field by field from
// the documented types (in the published U7PG2 frame's order).
func goldenTLVs() [][]byte {
	mac := []byte(testMAC)
	return [][]byte{
		tlv(0x02, append(append([]byte{}, mac...), 192, 168, 0, 23)...), // MAC and IP
		tlv(0x01, mac...),                    // MAC
		tlv(0x0a, 0x00, 0x00, 0x0e, 0x8d),    // uptime 3725 s
		str(0x0b, "deco-den"),                // hostname
		str(0x0c, "UAL6"),                    // product (platform)
		str(0x03, "UAL6.udeco_6.6.77+15402"), // firmware detailed
		str(0x16, "6.6.77.15402"),            // firmware (short version)
		str(0x15, "UAL6"),                    // model
		tlv(0x17, 1),                         // default: factory default
		tlv(0x18, 0),                         // locating
		tlv(0x19, 1),                         // DHCP client
		tlv(0x1a, 1),                         // DHCP client bound
		tlv(0x13, mac...),                    // MAC (source)
		tlv(0x12, 0, 0, 0, 7),                // counter
	}
}

func TestAnnouncementGolden(t *testing.T) {
	got, err := Announcement(testID, 7)
	if err != nil {
		t.Fatal(err)
	}
	want := frame(2, 0x06, goldenTLVs()...)
	if !bytes.Equal(got, want) {
		t.Fatalf("announcement\n got %s\nwant %s", hex.EncodeToString(got), hex.EncodeToString(want))
	}
}

func TestReplyGolden(t *testing.T) {
	v1, _ := Parse([]byte{1, 0, 0, 0})
	got, err := Reply(v1, testID, 7)
	if err != nil {
		t.Fatal(err)
	}
	if want := frame(1, 0x00, goldenTLVs()...); !bytes.Equal(got, want) {
		t.Fatalf("v1 reply\n got %s\nwant %s", hex.EncodeToString(got), hex.EncodeToString(want))
	}
	v2, _ := Parse([]byte{2, 8, 0, 0})
	got, _ = Reply(v2, testID, 7)
	if want := frame(2, 0x06, goldenTLVs()...); !bytes.Equal(got, want) {
		t.Fatalf("v2 reply\n got %s\nwant %s", hex.EncodeToString(got), hex.EncodeToString(want))
	}
}

// Adopted, no address, an ESSID, Locate on: no MAC+IP TLV, the ESSID after
// the model, default 0 (nmap: "managed/adopted").
func TestAnnouncementAdoptedNoIP(t *testing.T) {
	id := testID
	id.IP, id.Default, id.Locating, id.ESSID, id.DHCPBound = nil, false, true, "home", false
	got, err := Reply(&Packet{Version: 1}, id, 0x01020304)
	if err != nil {
		t.Fatal(err)
	}
	g := goldenTLVs()[1:]
	g = append(g[:7], append([][]byte{str(0x0d, "home")}, g[7:]...)...)
	g[8], g[9], g[11] = tlv(0x17, 0), tlv(0x18, 1), tlv(0x1a, 0)
	g[len(g)-1] = tlv(0x12, 1, 2, 3, 4)
	if want := frame(1, 0, g...); !bytes.Equal(got, want) {
		t.Fatalf("\n got %s\nwant %s", hex.EncodeToString(got), hex.EncodeToString(want))
	}
	p, err := Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	in := p.Info()
	if in.IP != nil || in.Default || !in.DefaultKnown || in.ESSID != "home" || in.MAC.String() != testMAC.String() {
		t.Fatalf("%+v", in)
	}
}

func TestIdentityLimits(t *testing.T) {
	if _, err := Announcement(Identity{}, 1); !errors.Is(err, ErrIdentity) {
		t.Fatalf("no MAC: %v", err)
	}
	id := testID
	id.Hostname, id.ESSID = strings.Repeat("h", 300), strings.Repeat("e", 300)
	id.Uptime = 200 * 365 * 24 * time.Hour // past uint32 seconds
	b, err := Announcement(id, 1)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	in := p.Info()
	if len(in.Hostname) != maxHostname || len(in.ESSID) != maxESSID || in.Uptime != 0xffffffff*time.Second {
		t.Fatalf("hostname %d essid %d uptime %s", len(in.Hostname), len(in.ESSID), in.Uptime)
	}
	if len(b) > 1400 {
		t.Fatalf("%d bytes", len(b))
	}
	id.Uptime = -time.Second
	b, _ = Announcement(id, 1)
	p, _ = Parse(b)
	if p.Info().Uptime != 0 {
		t.Fatal("negative uptime")
	}
}

// Every documented field decodes from a frame built by hand, the way
// another device's (or a controller's) frame would arrive.
func TestParseInfo(t *testing.T) {
	b := frame(2, 0x06, goldenTLVs()...)
	p, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if p.IsProbe() {
		t.Fatal("an announcement is no probe")
	}
	in := p.Info()
	if in.MAC.String() != testMAC.String() || !in.IP.Equal(net.IPv4(192, 168, 0, 23)) || in.Hostname != "deco-den" ||
		in.Platform != "UAL6" || in.Model != "UAL6" || in.Version != "6.6.77.15402" || in.Firmware != "UAL6.udeco_6.6.77+15402" ||
		in.Uptime != 3725*time.Second || !in.Default || !in.DefaultKnown {
		t.Fatalf("%+v", in)
	}
	// the 4-byte default flag in either order (nmap reads host order)
	for _, v := range [][]byte{{0, 0, 0, 1}, {1, 0, 0, 0}} {
		p, _ := Parse(frame(1, 0, tlv(0x17, v...)))
		if in := p.Info(); !in.Default || !in.DefaultKnown {
			t.Fatalf("% x: %+v", v, in)
		}
	}
	// a value of the wrong size is skipped (Wireshark: "unexpected length")
	p, _ = Parse(frame(1, 0, tlv(0x01, 1, 2, 3), tlv(0x02, 1, 2, 3, 4), tlv(0x0a, 1), tlv(0x17, 1, 1)))
	if in := p.Info(); in.MAC != nil || in.IP != nil || in.Uptime != 0 || in.DefaultKnown {
		t.Fatalf("%+v", in)
	}
	// the v1 model TLV (nmap: 0x14) when there is no 0x15
	p, _ = Parse(frame(1, 0, str(0x14, "U7PG2")))
	if p.Info().Model != "U7PG2" {
		t.Fatal(p.Info())
	}
	if v, ok := p.Get(0x14); !ok || string(v) != "U7PG2" {
		t.Fatal("Get")
	}
	if _, ok := p.Get(0x15); ok {
		t.Fatal("Get absent")
	}
}

func TestParseProbes(t *testing.T) {
	for _, c := range []struct {
		b     []byte
		probe bool
	}{
		{[]byte{1, 0, 0, 0}, true}, // the v1 probe (nmap PROBE_V1)
		{[]byte{2, 8, 0, 0}, true}, // the v2 probe (nmap PROBE_V2)
		{[]byte{2, 6, 0, 0}, false},
		{[]byte{1, 1, 0, 0}, false},
		{frame(1, 0, tlv(0x01, testMAC...)), false}, // a reply, not a request
	} {
		p, err := Parse(c.b)
		if err != nil {
			t.Fatalf("% x: %v", c.b, err)
		}
		if p.IsProbe() != c.probe {
			t.Errorf("% x: probe %v", c.b, p.IsProbe())
		}
	}
}

func TestParseRejects(t *testing.T) {
	for _, c := range []struct {
		b   []byte
		err error
	}{
		{nil, ErrShort},
		{[]byte{1, 0, 0}, ErrShort},
		{[]byte{3, 0, 0, 0}, ErrVersion},
		{[]byte{0, 0, 0, 0}, ErrVersion},
		{[]byte{1, 0, 0, 1}, ErrLength},             // says 1 byte, has none
		{[]byte{1, 0, 0, 0, 0}, ErrLength},          // trailing byte
		{[]byte{1, 0, 0, 2, 1, 0}, ErrTLV},          // a TLV header cut short
		{[]byte{1, 0, 0, 4, 1, 0, 2, 9}, ErrTLV},    // a value cut short
		{[]byte{1, 0, 0, 3, 1, 0xff, 0xff}, ErrTLV}, // a huge length
	} {
		if _, err := Parse(c.b); !errors.Is(err, c.err) {
			t.Errorf("% x: %v, want %v", c.b, err, c.err)
		}
	}
	many := make([][]byte, maxTLVs+1)
	for i := range many {
		many[i] = tlv(0x99)
	}
	if _, err := Parse(frame(1, 0, many...)); !errors.Is(err, ErrTooMany) {
		t.Errorf("too many: %v", err)
	}
	if _, err := Parse(frame(1, 0, many[:maxTLVs]...)); err != nil {
		t.Errorf("maxTLVs: %v", err)
	}
}

// Parse copies: a reused read buffer cannot change a parsed value.
func TestParseCopies(t *testing.T) {
	b := frame(1, 0, str(0x0b, "abc"))
	p, _ := Parse(b)
	b[len(b)-1] = 'X'
	if v, _ := p.Get(0x0b); string(v) != "abc" {
		t.Fatalf("%q", v)
	}
}

func TestMarshalLimits(t *testing.T) {
	if _, err := (&Packet{Version: 1, TLVs: []TLV{{1, make([]byte, 0x10000)}}}).Marshal(); err == nil {
		t.Fatal("a 64 KiB value")
	}
	if _, err := (&Packet{Version: 1, TLVs: []TLV{{1, make([]byte, 0x8000)}, {2, make([]byte, 0x8000)}}}).Marshal(); err == nil {
		t.Fatal("a payload over 64 KiB")
	}
}

// FuzzParse: no input panics; a frame that parses marshals back to the
// same bytes and parses again to the same frame.
func FuzzParse(f *testing.F) {
	f.Add([]byte{1, 0, 0, 0})
	f.Add([]byte{2, 8, 0, 0})
	f.Add(frame(2, 6, goldenTLVs()...))
	f.Add([]byte{1, 0, 0, 3, 1, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := Parse(b)
		if err != nil {
			return
		}
		_ = p.Info()
		_ = p.IsProbe()
		out, err := p.Marshal()
		if err != nil {
			t.Fatalf("% x: %v", b, err)
		}
		if !bytes.Equal(out, b) {
			t.Fatalf("round trip\n in % x\nout % x", b, out)
		}
	})
}

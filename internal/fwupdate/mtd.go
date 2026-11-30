// SPDX-License-Identifier: GPL-2.0-or-later

package fwupdate

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// MTDPart is one line of /proc/mtd: "mtdN: <size hex> <erasesize hex> "<name>"".
type MTDPart struct {
	Dev       string // mtdN
	Size      int64
	EraseSize int64
	Name      string
}

// ParseProcMTD reads /proc/mtd.
func ParseProcMTD(r io.Reader) ([]MTDPart, error) {
	var out []MTDPart
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		dev, rest, ok := strings.Cut(l, ":")
		if !ok || !strings.HasPrefix(dev, "mtd") {
			continue // the header line
		}
		if _, err := strconv.Atoi(strings.TrimPrefix(dev, "mtd")); err != nil {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 3 {
			return nil, fmt.Errorf("/proc/mtd: %q", l)
		}
		size, err1 := strconv.ParseInt(f[0], 16, 64)
		es, err2 := strconv.ParseInt(f[1], 16, 64)
		name := strings.Join(f[2:], " ")
		if err1 != nil || err2 != nil || len(name) < 2 || name[0] != '"' || name[len(name)-1] != '"' {
			return nil, fmt.Errorf("/proc/mtd: %q", l)
		}
		out = append(out, MTDPart{Dev: dev, Size: size, EraseSize: es, Name: name[1 : len(name)-1]})
	}
	return out, sc.Err()
}

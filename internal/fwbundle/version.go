// SPDX-License-Identifier: GPL-2.0-or-later

package fwbundle

import (
	"fmt"
	"strconv"
	"strings"
)

// Version is a release version: vMAJOR.MINOR.PATCH with an optional
// semver pre-release. Build metadata ("+...") is not accepted: a version
// names a release asset, and two names for one precedence would be two
// releases the updater cannot order.
type Version struct {
	Major, Minor, Patch uint64
	Pre                 []string // pre-release identifiers, nil for a release
}

// ParseVersion parses "vX.Y.Z" or "vX.Y.Z-pre.release" strictly: no
// leading zeros in a number, no empty identifier.
func ParseVersion(s string) (Version, error) {
	bad := func(why string) (Version, error) {
		return Version{}, fmt.Errorf("%w: version %q: %s", ErrInvalid, s, why)
	}
	rest, ok := strings.CutPrefix(s, "v")
	if !ok {
		return bad("does not start with v")
	}
	core, pre, hasPre := strings.Cut(rest, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return bad("not MAJOR.MINOR.PATCH")
	}
	var v Version
	for i, dst := range []*uint64{&v.Major, &v.Minor, &v.Patch} {
		if !numeric(parts[i]) {
			return bad("a number is empty, not decimal or has a leading zero")
		}
		n, err := strconv.ParseUint(parts[i], 10, 64)
		if err != nil {
			return bad(err.Error())
		}
		*dst = n
	}
	if hasPre {
		for _, id := range strings.Split(pre, ".") {
			if id == "" {
				return bad("empty pre-release identifier")
			}
			for _, c := range id {
				if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-') {
					return bad("pre-release has a character other than [0-9A-Za-z-]")
				}
			}
			if allDigits(id) && !numeric(id) {
				return bad("numeric pre-release identifier with a leading zero")
			}
			v.Pre = append(v.Pre, id)
		}
	}
	return v, nil
}

// Compare orders v and w by semver precedence: -1, 0 or +1.
func (v Version) Compare(w Version) int {
	for _, d := range [][2]uint64{{v.Major, w.Major}, {v.Minor, w.Minor}, {v.Patch, w.Patch}} {
		if d[0] != d[1] {
			if d[0] < d[1] {
				return -1
			}
			return 1
		}
	}
	// a release ranks above its pre-releases
	switch {
	case len(v.Pre) == 0 && len(w.Pre) == 0:
		return 0
	case len(v.Pre) == 0:
		return 1
	case len(w.Pre) == 0:
		return -1
	}
	for i := 0; i < len(v.Pre) && i < len(w.Pre); i++ {
		if c := comparePre(v.Pre[i], w.Pre[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(v.Pre) < len(w.Pre):
		return -1
	case len(v.Pre) > len(w.Pre):
		return 1
	}
	return 0
}

// String is the version as ParseVersion reads it.
func (v Version) String() string {
	s := fmt.Sprintf("v%d.%d.%d", v.Major, v.Minor, v.Patch)
	if len(v.Pre) > 0 {
		s += "-" + strings.Join(v.Pre, ".")
	}
	return s
}

// CompareVersions parses a and b and compares them (Version.Compare).
func CompareVersions(a, b string) (int, error) {
	va, err := ParseVersion(a)
	if err != nil {
		return 0, err
	}
	vb, err := ParseVersion(b)
	if err != nil {
		return 0, err
	}
	return va.Compare(vb), nil
}

// comparePre orders two pre-release identifiers: numeric ones by value and
// below alphanumeric ones, alphanumeric ones in ASCII order.
func comparePre(a, b string) int {
	na, nb := allDigits(a), allDigits(b)
	switch {
	case na && nb:
		if len(a) != len(b) { // no leading zeros: the longer is larger
			if len(a) < len(b) {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	case na:
		return -1
	case nb:
		return 1
	}
	return strings.Compare(a, b)
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// numeric is a decimal number with no leading zero.
func numeric(s string) bool { return allDigits(s) && (s == "0" || s[0] != '0') }

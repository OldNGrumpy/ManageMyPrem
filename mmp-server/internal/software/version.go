// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package software

import "strings"

// Compare orders two versions as dpkg does ([epoch:]upstream[-revision]; within each part, runs of non-digits
// compare with '~' before everything, even the end, and letters before other characters; runs of digits compare as
// numbers). It is used for every kind: it gives the expected order for rpm's [epoch:]version-release in the usual
// cases and for dotted Windows versions (1.10 > 1.9). It returns -1, 0 or 1; 0 also for versions that differ only
// in leading zeros.
func Compare(a, b string) int {
	ea, ua, ra := splitVersion(a)
	eb, ub, rb := splitVersion(b)
	if c := compareNum(ea, eb); c != 0 {
		return c
	}
	if c := verrevcmp(ua, ub); c != 0 {
		return c
	}
	return verrevcmp(ra, rb)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// splitVersion splits off a numeric epoch before the first ':' and a revision after the last '-'.
func splitVersion(s string) (epoch, upstream, revision string) {
	if i := strings.IndexByte(s, ':'); i > 0 && strings.Trim(s[:i], "0123456789") == "" {
		epoch, s = s[:i], s[i+1:]
	}
	if i := strings.LastIndexByte(s, '-'); i >= 0 {
		return epoch, s[:i], s[i+1:]
	}
	return epoch, s, ""
}

// compareNum compares two digit strings as numbers ("" is 0) without overflow.
func compareNum(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	switch {
	case len(a) != len(b):
		return sign(len(a) - len(b))
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

// order is dpkg's character weight in a non-digit run; 0 for the end of the string or a digit.
func order(s string, i int) int {
	if i >= len(s) {
		return 0
	}
	c := s[i]
	switch {
	case isDigit(c):
		return 0
	case c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z':
		return int(c)
	case c == '~':
		return -1
	}
	return int(c) + 256
}

func verrevcmp(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for i < len(a) && !isDigit(a[i]) || j < len(b) && !isDigit(b[j]) {
			ac, bc := order(a, i), order(b, j)
			if ac != bc {
				return sign(ac - bc)
			}
			i++
			j++
		}
		si := i
		for i < len(a) && isDigit(a[i]) {
			i++
		}
		sj := j
		for j < len(b) && isDigit(b[j]) {
			j++
		}
		if c := compareNum(a[min(si, len(a)):i], b[min(sj, len(b)):j]); c != 0 {
			return c
		}
	}
	return 0
}

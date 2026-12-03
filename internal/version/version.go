// Package version compares package versions and evaluates OSV ranges.
//
// The comparator is a generic dotted/alphanumeric ordering that handles
// SemVer and the common npm, PyPI, Maven, Go and Cargo schemes. Where it
// cannot decide (unversioned components, GIT ranges, versions with no
// digits) it returns Unknown instead of guessing "not affected".
package version

import (
	"strconv"
	"strings"
	"unicode"
)

// Result of matching a version against an advisory.
type Result int

const (
	NotAffected Result = iota
	Affected
	Unknown
)

func (r Result) String() string {
	switch r {
	case Affected:
		return "affected"
	case Unknown:
		return "unknown"
	}
	return "not affected"
}

// Event is one OSV range event; exactly one field is set.
type Event struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// Range is an OSV affected range.
type Range struct {
	Type   string  `json:"type"`
	Events []Event `json:"events"`
}

// Match decides whether version v is affected given an OSV affected
// entry's explicit versions list and ranges.
func Match(v string, versions []string, ranges []Range) Result {
	if v == "" {
		return Unknown
	}
	for _, av := range versions {
		if av == v || Compare(av, v) == 0 && comparable(av) && comparable(v) {
			return Affected
		}
	}
	if !comparable(v) {
		if len(ranges) > 0 {
			return Unknown
		}
		return NotAffected
	}

	result := NotAffected
	for _, r := range ranges {
		if r.Type != "SEMVER" && r.Type != "ECOSYSTEM" {
			// GIT ranges are commit hashes; we cannot place a package
			// version on them, so the answer is unknown unless an explicit
			// version or another range already matched.
			result = Unknown
			continue
		}
		if inRange(v, r.Events) {
			return Affected
		}
	}
	return result
}

// inRange walks events as half-open intervals [introduced, fixed) or
// closed intervals [introduced, last_affected].
func inRange(v string, events []Event) bool {
	var lo string
	open := false
	for _, e := range events {
		switch {
		case e.Introduced != "":
			lo, open = e.Introduced, true
		case e.Fixed != "" && open:
			if geLow(v, lo) && Compare(v, e.Fixed) < 0 {
				return true
			}
			open = false
		case e.LastAffected != "" && open:
			if geLow(v, lo) && Compare(v, e.LastAffected) <= 0 {
				return true
			}
			open = false
		case e.Limit != "" && open:
			if geLow(v, lo) && Compare(v, e.Limit) < 0 {
				return true
			}
			open = false
		}
	}
	return open && geLow(v, lo)
}

func geLow(v, lo string) bool { return lo == "0" || Compare(v, lo) >= 0 }

func comparable(v string) bool { return strings.IndexFunc(v, unicode.IsDigit) >= 0 }

type token struct {
	num bool
	n   uint64
	s   string
}

func tokenize(v string) []token {
	v = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(v), "v"), "V")
	if i := strings.IndexByte(v, '+'); i >= 0 { // build metadata never affects order
		v = v[:i]
	}
	var out []token
	i := 0
	for i < len(v) {
		c := rune(v[i])
		switch {
		case unicode.IsDigit(c):
			j := i
			for j < len(v) && unicode.IsDigit(rune(v[j])) {
				j++
			}
			n, _ := strconv.ParseUint(v[i:j], 10, 64)
			out = append(out, token{num: true, n: n})
			i = j
		case unicode.IsLetter(c):
			j := i
			for j < len(v) && unicode.IsLetter(rune(v[j])) {
				j++
			}
			out = append(out, token{s: strings.ToLower(v[i:j])})
			i = j
		default:
			i++
		}
	}
	return out
}

// Compare returns -1, 0 or 1. A trailing alphabetic segment marks a
// pre-release (2.0-beta9 < 2.0), a trailing numeric one a later release
// (2.0 < 2.0.1).
func Compare(a, b string) int {
	ta, tb := tokenize(a), tokenize(b)
	zero := token{num: true}
	for i := 0; i < len(ta) || i < len(tb); i++ {
		var x, y token
		switch {
		case i >= len(ta):
			if !tb[i].num {
				return 1 // b has a pre-release suffix
			}
			x, y = zero, tb[i]
		case i >= len(tb):
			if !ta[i].num {
				return -1
			}
			x, y = ta[i], zero
		default:
			x, y = ta[i], tb[i]
		}
		switch {
		case x.num && y.num:
			if x.n != y.n {
				return cmp(x.n < y.n)
			}
		case x.num != y.num:
			// numeric segments sort after alphabetic (1.0.1 > 1.0.rc1)
			if x.num {
				return 1
			}
			return -1
		default:
			if x.s != y.s {
				return cmp(x.s < y.s)
			}
		}
	}
	return 0
}

func cmp(less bool) int {
	if less {
		return -1
	}
	return 1
}

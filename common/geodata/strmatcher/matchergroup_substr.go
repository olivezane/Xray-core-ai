package strmatcher

import (
	"cmp"
	"slices"
	"strings"
)

// SubstrMatcherGroup searches each pattern and orders matches by position.
type SubstrMatcherGroup struct {
	patterns []string
	values   []uint32
}

// AddSubstrMatcher implements MatcherGroupForSubstr.AddSubstrMatcher.
func (g *SubstrMatcherGroup) AddSubstrMatcher(matcher SubstrMatcher, value uint32) {
	g.patterns = append(g.patterns, matcher.Pattern())
	g.values = append(g.values, value)
}

// Match implements MatcherGroup.Match.
func (g *SubstrMatcherGroup) Match(input string) []uint32 {
	type match struct {
		pos   int
		value uint32
	}
	matches := make([]match, 0, 8)
	for i, pattern := range g.patterns {
		if len(pattern) >= len(input) {
			if pattern == input {
				matches = append(matches, match{0, g.values[i]})
			}
			continue
		}
		for start := 0; ; {
			j := strings.Index(input[start:], pattern)
			if j < 0 {
				break
			}
			pos := start + j
			matches = append(matches, match{pos, g.values[i]})
			if len(pattern) == 0 {
				break // An empty rule matches once at the beginning.
			}
			start = pos + 1 // Also find overlapping occurrences.
		}
	}
	if len(matches) == 0 {
		return nil
	}
	// Preserve registration order at each position without packing two
	// potentially large indices into one uint32.
	if len(matches) > 1 {
		slices.SortStableFunc(matches, func(a, b match) int { return cmp.Compare(a.pos, b.pos) })
	}
	result := make([]uint32, len(matches))
	for i, m := range matches {
		result[i] = m.value
	}
	return result
}

// MatchAny implements MatcherGroup.MatchAny.
func (g *SubstrMatcherGroup) MatchAny(input string) bool {
	for _, pattern := range g.patterns {
		if strings.Contains(input, pattern) {
			return true
		}
	}
	return false
}

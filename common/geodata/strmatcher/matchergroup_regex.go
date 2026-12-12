package strmatcher

import (
	"strings"
	"sync"

	"github.com/MoeForge/moego/regexp"
)

// RegexMatcherGroup is an implementation of MatcherGroup for regular
// expressions. It also holds its patterns as one alternation, so an input that
// none of them can match is turned away by a single pass, however many patterns
// there are, instead of by running each pattern in turn. Only an input the
// alternation accepts is measured against the patterns themselves, each behind
// its own cheap prefilter, to find which of them match.
//
// Every pattern must be added before the first match, as for the other groups.
type RegexMatcherGroup struct {
	matchers []*RegexMatcher
	values   []uint32
	once     sync.Once
	union    *regexp.Regexp // every pattern as one alternation; nil if they cannot be one
}

// AddRegexMatcher implements MatcherGroupForRegex.AddRegexMatcher.
func (g *RegexMatcherGroup) AddRegexMatcher(matcher *RegexMatcher, value uint32) {
	g.matchers = append(g.matchers, matcher)
	g.values = append(g.values, value)
}

// Build compiles the alternation of the patterns added. Matching builds it on
// first use, so a caller with no build step of its own needs not call it, and
// calling it more than once does nothing.
//
// Patterns that cannot be compiled as one alternation, which two of them naming
// the same capture group would do, are matched one by one instead, with the
// same results.
func (g *RegexMatcherGroup) Build() {
	g.once.Do(func() {
		if len(g.matchers) == 0 {
			return
		}
		var b strings.Builder
		for i, m := range g.matchers {
			if i > 0 {
				b.WriteByte('|')
			}
			// A group of its own keeps each pattern's flags and alternatives to
			// itself. A pattern that would leak out of it, \Q with no \E, leaves
			// a parenthesis unclosed, so the alternation fails to compile rather
			// than match something else.
			b.WriteString("(?:")
			b.WriteString(m.Pattern())
			b.WriteByte(')')
		}
		g.union, _ = regexp.Compile(b.String())
	})
}

// Match implements MatcherGroup.Match. The values come in the order their
// patterns were added.
func (g *RegexMatcherGroup) Match(input string) []uint32 {
	g.Build()
	if g.union != nil && !g.union.MatchString(input) {
		return nil
	}
	var result []uint32
	for i, m := range g.matchers {
		if m.Match(input) {
			result = append(result, g.values[i])
		}
	}
	return result
}

// MatchAny implements MatcherGroup.MatchAny.
func (g *RegexMatcherGroup) MatchAny(input string) bool {
	g.Build()
	if g.union != nil {
		return g.union.MatchString(input)
	}
	for _, m := range g.matchers {
		if m.Match(input) {
			return true
		}
	}
	return false
}

// RegexMatcherSet is an implementation of MatcherSet for regular expressions.
// It matches like RegexMatcherGroup, for callers that only need to know whether
// some pattern matches.
type RegexMatcherSet struct {
	group RegexMatcherGroup
}

// AddRegexMatcher implements MatcherSetForRegex.AddRegexMatcher.
func (s *RegexMatcherSet) AddRegexMatcher(matcher *RegexMatcher) {
	s.group.AddRegexMatcher(matcher, 0)
}

// Build compiles the alternation of the patterns added, as
// RegexMatcherGroup.Build does.
func (s *RegexMatcherSet) Build() {
	s.group.Build()
}

// MatchAny implements MatcherSet.MatchAny.
func (s *RegexMatcherSet) MatchAny(input string) bool {
	return s.group.MatchAny(input)
}

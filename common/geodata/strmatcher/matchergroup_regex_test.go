package strmatcher_test

import (
	"slices"
	"sync"
	"testing"

	"github.com/xtls/xray-core/common"
	. "github.com/xtls/xray-core/common/geodata/strmatcher"
)

func newRegexGroup(t *testing.T, patterns []string) *RegexMatcherGroup {
	t.Helper()
	group := new(RegexMatcherGroup)
	for id, pattern := range patterns {
		matcher, err := Regex.New(pattern)
		common.Must(err)
		if err := AddMatcherToGroup(group, matcher, uint32(id)); err != nil {
			t.Fatalf("add %q: %v", pattern, err)
		}
	}
	return group
}

func TestRegexMatcherGroup(t *testing.T) {
	group := newRegexGroup(t, []string{
		`example\.com$`,
		`^www\.`,
		`\.cn$`,
	})
	group.Build()

	for _, test := range []struct {
		input  string
		output []uint32
	}{
		{"www.example.com", []uint32{0, 1}},
		{"example.com", []uint32{0}},
		{"www.example.cn", []uint32{1, 2}},
		{"api.example.org", nil},
		{"", nil},
	} {
		if got := group.Match(test.input); !slices.Equal(got, test.output) {
			t.Errorf("Match(%q) = %v, want %v", test.input, got, test.output)
		}
		if got, want := group.MatchAny(test.input), len(test.output) > 0; got != want {
			t.Errorf("MatchAny(%q) = %v, want %v", test.input, got, want)
		}
	}
}

// TestRegexMatcherGroupLazyBuild checks that a group matches without a Build of
// its own, for the callers that have no build step.
func TestRegexMatcherGroupLazyBuild(t *testing.T) {
	group := newRegexGroup(t, []string{`^a`, `b$`})
	if got := group.Match("ab"); !slices.Equal(got, []uint32{0, 1}) {
		t.Errorf("Match = %v, want [0 1]", got)
	}
	if !group.MatchAny("ab") {
		t.Error("MatchAny = false, want true")
	}
}

// TestRegexMatcherGroupConcurrentLazyBuild checks that a group reached by
// several goroutines at once builds its set once and matches correctly, as a
// matcher shared between connections does.
func TestRegexMatcherGroupConcurrentLazyBuild(t *testing.T) {
	group := newRegexGroup(t, regexBenchPatterns)
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				if got := group.Match("www.91porn.com"); !slices.Equal(got, []uint32{0}) {
					t.Errorf("Match = %v, want [0]", got)
					return
				}
				if group.MatchAny("www.google.com") {
					t.Error("MatchAny(www.google.com) = true, want false")
					return
				}
			}
		}()
	}
	wg.Wait()
}

// TestRegexMatcherGroupSameValue checks that every matcher reports its own
// value, even when several of them were added with the same one.
func TestRegexMatcherGroupSameValue(t *testing.T) {
	group := new(RegexMatcherGroup)
	for _, pattern := range []string{`^a`, `a$`, `b`} {
		matcher, err := Regex.New(pattern)
		common.Must(err)
		common.Must(AddMatcherToGroup(group, matcher, 7))
	}
	if got := group.Match("aa"); !slices.Equal(got, []uint32{7, 7}) {
		t.Errorf("Match = %v, want [7 7]", got)
	}
}

// TestRegexMatcherGroupNotASet checks the fallback for patterns that cannot be
// compiled as one set: two of them naming the same capture group.
func TestRegexMatcherGroupNotASet(t *testing.T) {
	group := newRegexGroup(t, []string{`(?P<host>example)\.com$`, `(?P<host>example)\.org$`})
	group.Build()

	for _, test := range []struct {
		input  string
		output []uint32
	}{
		{"example.com", []uint32{0}},
		{"example.org", []uint32{1}},
		{"example.net", nil},
	} {
		if got := group.Match(test.input); !slices.Equal(got, test.output) {
			t.Errorf("Match(%q) = %v, want %v", test.input, got, test.output)
		}
		if got, want := group.MatchAny(test.input), len(test.output) > 0; got != want {
			t.Errorf("MatchAny(%q) = %v, want %v", test.input, got, want)
		}
	}
}

// TestRegexMatcherGroupUnterminatedQuote checks patterns that \Q quotes to
// their end: inside an alternation the quote would swallow the patterns after
// it, so the group must still match each one as written.
func TestRegexMatcherGroupUnterminatedQuote(t *testing.T) {
	for _, patterns := range [][]string{
		{`\Qa.b`, `^c`},
		{`^c`, `\Qa.b`},
	} {
		group := newRegexGroup(t, patterns)
		quoted := uint32(slices.Index(patterns, `\Qa.b`))
		other := 1 - quoted
		for _, test := range []struct {
			input  string
			output []uint32
		}{
			{"xa.by", []uint32{quoted}},
			{"axb", nil},
			{"cat", []uint32{other}},
			{"a.b)|(c", []uint32{quoted}},
		} {
			if got := group.Match(test.input); !slices.Equal(got, test.output) {
				t.Errorf("%q: Match(%q) = %v, want %v", patterns, test.input, got, test.output)
			}
			if got, want := group.MatchAny(test.input), len(test.output) > 0; got != want {
				t.Errorf("%q: MatchAny(%q) = %v, want %v", patterns, test.input, got, want)
			}
		}
	}
}

// TestRegexMatcherGroupAgainstSimple checks the group against the same patterns
// matched one by one, over the geosite patterns of the benchmark.
func TestRegexMatcherGroupAgainstSimple(t *testing.T) {
	group := newRegexGroup(t, regexBenchPatterns)
	group.Build()

	simple := new(SimpleMatcherGroup)
	for id, pattern := range regexBenchPatterns {
		matcher, err := Regex.New(pattern)
		common.Must(err)
		simple.AddMatcher(matcher, uint32(id))
	}

	inputs := slices.Concat(regexBenchDomains, []string{
		"", "a", "91porn.com", "www.91porn.best", "91porn123.me", "aqdk001.com",
		"bilibili301.xyz", "byyum.com", "byyum22.com", "fiftymvapi.x", "gossipfuli1234.xyz",
		"kpkuang.bond", "rule34.xxx", "a12b.com", "zh.okaapps.com", "a.b.zh.okaapps.com",
		"cdn1-epicgames-12.file.myqcloud.com", "javdb123.com", "x.javdb1.com",
		"speed.coe.ad.abc.prod.hosts.ooklaserver.net", "ns-1.awsdns-01.co.uk",
	})
	for _, input := range inputs {
		want := simple.Match(input)
		if got := group.Match(input); !slices.Equal(got, want) && len(got)+len(want) > 0 {
			t.Errorf("Match(%q) = %v, want %v", input, got, want)
		}
		if got, want := group.MatchAny(input), simple.MatchAny(input); got != want {
			t.Errorf("MatchAny(%q) = %v, want %v", input, got, want)
		}
	}
}

func TestRegexMatcherSet(t *testing.T) {
	set := new(RegexMatcherSet)
	for _, pattern := range []string{`example\.com$`, `\.cn$`} {
		matcher, err := Regex.New(pattern)
		common.Must(err)
		common.Must(AddMatcherToSet(set, matcher))
	}
	for _, test := range []struct {
		input  string
		output bool
	}{
		{"www.example.com", true},
		{"www.example.cn", true},
		{"example.org", false},
		{"", false},
	} {
		if got := set.MatchAny(test.input); got != test.output {
			t.Errorf("MatchAny(%q) = %v, want %v", test.input, got, test.output)
		}
	}
}

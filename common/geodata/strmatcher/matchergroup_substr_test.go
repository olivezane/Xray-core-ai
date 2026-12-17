package strmatcher_test

import (
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	. "github.com/xtls/xray-core/common/geodata/strmatcher"
)

func TestSubstrMatcherGroup(t *testing.T) {
	patterns := []struct {
		pattern string
		mType   Type
	}{
		{
			pattern: "apis",
			mType:   Substr,
		},
		{
			pattern: "google",
			mType:   Substr,
		},
		{
			pattern: "apis",
			mType:   Substr,
		},
	}
	cases := []struct {
		input  string
		output []uint32
	}{
		{
			input:  "google.com",
			output: []uint32{1},
		},
		{
			input:  "apis.com",
			output: []uint32{0, 2},
		},
		{
			input:  "googleapis.com",
			output: []uint32{1, 0, 2},
		},
		{
			input:  "fonts.googleapis.com",
			output: []uint32{1, 0, 2},
		},
		{
			input:  "apis.googleapis.com",
			output: []uint32{0, 2, 1, 0, 2},
		},
	}
	matcherGroup := &SubstrMatcherGroup{}
	for id, entry := range patterns {
		matcher, err := entry.mType.New(entry.pattern)
		common.Must(err)
		common.Must(AddMatcherToGroup(matcherGroup, matcher, uint32(id)))
	}
	for _, test := range cases {
		if r := matcherGroup.Match(test.input); !reflect.DeepEqual(r, test.output) {
			t.Error("unexpected output: ", r, " for test case ", test)
		}
	}
}

// An empty pattern matches once, at the start, instead of finding itself at the
// same position forever.
func TestSubstrMatcherGroupEmptyPattern(t *testing.T) {
	g := &SubstrMatcherGroup{}
	g.AddSubstrMatcher(SubstrMatcher(""), 7)
	g.AddSubstrMatcher(SubstrMatcher("a"), 8)
	done := make(chan []uint32, 1)
	go func() { done <- g.Match("aba") }()
	select {
	case r := <-done:
		if want := []uint32{7, 8, 8}; !reflect.DeepEqual(r, want) {
			t.Errorf("Match = %v, want %v", r, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Match of an empty pattern did not return")
	}
}

// Matches keep the value of their own pattern past 65536 patterns, where the
// index no longer fits the 16 bits it used to be packed into.
func TestSubstrMatcherGroupManyPatterns(t *testing.T) {
	g := &SubstrMatcherGroup{}
	for i := range 1 << 16 {
		g.AddSubstrMatcher(SubstrMatcher("p"+strconv.Itoa(i)+"."), uint32(i))
	}
	g.AddSubstrMatcher(SubstrMatcher("target"), 1<<20)
	if r := g.Match("x.target.com"); !reflect.DeepEqual(r, []uint32{1 << 20}) {
		t.Errorf("Match = %v, want [%d]", r, 1<<20)
	}
}

// Occurrences that overlap are each a match, ordered by position.
func TestSubstrMatcherGroupOverlapping(t *testing.T) {
	g := &SubstrMatcherGroup{}
	g.AddSubstrMatcher(SubstrMatcher("aa"), 1)
	if r := g.Match("aaa"); !reflect.DeepEqual(r, []uint32{1, 1}) {
		t.Errorf("Match = %v, want [1 1]", r)
	}
}

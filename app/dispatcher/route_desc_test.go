package dispatcher

import (
	"testing"

	"github.com/xtls/xray-core/app/routing/decisions"
)

func TestDescribeRoute(t *testing.T) {
	for _, tc := range []struct {
		via       decisions.Via
		ruleTag   string
		ruleIndex int
		want      string
	}{
		{decisions.ByDefault, "", -1, "default"},
		{decisions.ByForced, "", -1, "forced"},
		{decisions.ByRule, "", 0, "rule #0"},
		{decisions.ByRule, "ads", 3, `rule "ads" (#3)`},
		{decisions.ByRule, "", -1, "rule"},
		{decisions.ByRule, "ads", -1, `rule "ads"`},
	} {
		if got := describeRoute(tc.via, tc.ruleTag, tc.ruleIndex); got != tc.want {
			t.Errorf("describeRoute(%v, %q, %d) = %q, want %q", tc.via, tc.ruleTag, tc.ruleIndex, got, tc.want)
		}
	}
}

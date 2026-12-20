package dispatcher

import (
	"strconv"

	"github.com/xtls/xray-core/app/routing/decisions"
)

// describeRoute says in words why an outbound was chosen, the same way in
// the routing line of the error log and on access-log lines: "default",
// "forced", "rule #0", or `rule "tag" (#0)`. A rule index below 0 (unknown)
// is left out.
func describeRoute(via decisions.Via, ruleTag string, ruleIndex int) string {
	switch via {
	case decisions.ByDefault:
		return "default"
	case decisions.ByForced:
		return "forced"
	}
	s := "rule"
	if ruleTag != "" {
		s += " " + strconv.Quote(ruleTag)
		if ruleIndex >= 0 {
			s += " (#" + strconv.Itoa(ruleIndex) + ")"
		}
	} else if ruleIndex >= 0 {
		s += " #" + strconv.Itoa(ruleIndex)
	}
	return s
}

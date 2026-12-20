package command

import feature_stats "github.com/xtls/xray-core/app/stats"

// Deps are what the stats service takes from the instance it runs in.
type Deps struct {
	// Stats holds the counters and online maps the service reports.
	Stats *feature_stats.Instance
}

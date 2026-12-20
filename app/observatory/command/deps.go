package command

import "github.com/xtls/xray-core/app/observatory"

// Deps are what the observatory service takes from the instance it runs in.
type Deps struct {
	// Observatory gives the outbound status the service reports.
	Observatory observatory.Observatory
}

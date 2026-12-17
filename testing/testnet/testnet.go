// Package testnet marks tests that need the public internet, so that they
// can be told apart from deterministic local tests.
package testnet

import "testing"

// RequireInternet skips the test under -short. Call it first in every test
// that reaches a host outside the machine, such as a public DNS resolver, so
// that `go test -short ./...` runs only tests whose result does not depend on
// the network or on third-party services.
func RequireInternet(t testing.TB) {
	t.Helper()
	if testing.Short() {
		t.Skip("needs the internet; skipped under -short")
	}
}

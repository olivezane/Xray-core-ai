package main

import (
	"github.com/xtls/xray-core/main/commands/base"
)

// main is the whole of the program's entry point: wire the build, hand over to
// the command tree. Everything a command needs is installed by bootstrap, so no
// command has to know how it was started.
func main() {
	serveDiagnostics()
	bootstrap()
	base.Execute()
}

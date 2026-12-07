package main

import (
	"errors"
	"flag"
	"io"
	"log"
	"os"

	"github.com/xtls/xray-core/main/commands/base"
	"github.com/xtls/xray-core/main/distro/all"
)

// bootstrap is the single initialization path of the program: it wires the build
// once, installs the commands and normalizes the arguments into the form the
// command tree expects. Every mode of the binary - command line, test harness,
// coverage - comes through here, so there is one set of wiring to keep correct
// and no command has to call all.Wire() itself.
func bootstrap() {
	// Wire before anything runs: the configuration formats, the connection
	// handling and the environment-backed settings must be in place whatever
	// command is used. Wire is idempotent.
	all.Wire()
	InstallRun()
	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds)

	os.Args = getArgsV4Compatible()

	base.RootCommand.Long = "Xray is a platform for building proxies."
	base.RootCommand.Commands = append(
		[]*base.Command{
			cmdRun,
			cmdLookup,
			cmdVersion,
		},
		base.RootCommand.Commands...,
	)
}

// getArgsV4Compatible rewrites the argument vector of the deprecated V4 form
// ("xray -c config.json") into the command form ("xray run -c config.json").
// The flag set below only recognizes the two options V4 accepted, so an unknown
// one still reaches the run command and is reported there.
func getArgsV4Compatible() []string {
	if len(os.Args) == 1 {
		return []string{os.Args[0], "run"}
	}
	if os.Args[1][0] != '-' {
		return os.Args
	}
	version := false
	fs := flag.NewFlagSet("", flag.ContinueOnError)
	fs.BoolVar(&version, "version", false, "")
	// Parse silently: this flag set exists only to classify the arguments, so it
	// must not print a usage message or an error for a flag it does not know.
	fs.Usage = func() {}
	fs.SetOutput(io.Discard)
	err := fs.Parse(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		return []string{os.Args[0], "help"}
	}
	if version {
		return []string{os.Args[0], "version"}
	}
	return append([]string{os.Args[0], "run"}, os.Args[1:]...)
}

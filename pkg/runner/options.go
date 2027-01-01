package runner

import (
	"flag"
	"fmt"
)

type Options struct {
	Verbose      bool
	RootList     string
	Debug        bool
	JsonOutput   bool
	WatchFile    bool
	OutputDir    string
	NatsSubject  string
	NatsUrl      string
	NatsCredFile string

	// RootDomains is an in-memory alternative to RootList for programs that
	// embed the runner. A non-nil slice turns root filtering on, even if it
	// is empty. The list can be replaced later with Runner.SetRootDomains.
	RootDomains []string

	// OnDomain, when set, receives every discovered domain instead of it
	// being printed or published to NATS. Names are lowercased, have any
	// leading "*." removed, are filtered against the root domains when a
	// root list is configured, and recently seen names are skipped. It is
	// called from many goroutines at once and must not block for long.
	OnDomain func(domain string)
}

func ParseOptions() (*Options, error) {
	options := &Options{}

	flag.StringVar(&options.RootList, "r", "", "Path to the list of root domains to filter against")
	flag.BoolVar(&options.WatchFile, "f", false, "Monitor the root domain file for updates and reload it. requires the -r flag")
	flag.BoolVar(&options.Verbose, "v", false, "Output go logs (500/429 errors) to command line")
	flag.BoolVar(&options.Debug, "debug", false, "Debug CT logs to see if you are keeping up")
	flag.BoolVar(&options.JsonOutput, "j", false, "JSONL output cert info")
	flag.StringVar(&options.OutputDir, "o", "", "Directory to store output files (one per hostname, requires -r flag)")
	flag.StringVar(&options.NatsSubject, "ns", "", "NATs subject to publish domains to (requires -nu)")
	flag.StringVar(&options.NatsUrl, "nu", "", "NATs URL to publish domains to (requires -ns)")
	flag.StringVar(&options.NatsCredFile, "nc", "", "NATs credentials file (optional)")
	flag.Parse()

	// Validate that output directory is only used with root list
	if options.OutputDir != "" && options.RootList == "" {
		return nil, fmt.Errorf("the -o flag requires the -r flag to be set")
	}

	if options.WatchFile && options.RootList == "" {
		return nil, fmt.Errorf("the -f flag requires the -r flag to be set")
	}

	return options, nil
}

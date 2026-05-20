package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/dns-guardian/dns-guardian/internal/config"
	"github.com/dns-guardian/dns-guardian/internal/lookup"
	"github.com/dns-guardian/dns-guardian/internal/reporter"
	"github.com/dns-guardian/dns-guardian/internal/validator"
)

// version is set at build time via -ldflags
var version = "dev"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "check":
		checkCmd()
	case "resolve":
		resolveCmd()
	case "watch":
		watchCmd()
	case "version":
		fmt.Printf("dns-guardian %s\n", version)
	case "help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

// checkCmd runs DNSSEC validation on configured domains
func checkCmd() {
	var configFile string
	var json bool
	var verbose bool

	fs := flag.NewFlagSet("dns-guardian check", flag.ContinueOnError)
	fs.StringVar(&configFile, "c", "config/domains.yaml", "Path to domains config")
	fs.BoolVar(&json, "j", false, "Output results as JSON")
	fs.BoolVar(&verbose, "v", false, "Verbose output")
	fs.Parse(os.Args[2:])

	cfg, err := config.Load(configFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "✗ Failed to load config: %v\n", err)
		os.Exit(1)
	}

	// Override with CLI flags
	if verbose {
		cfg.Settings.Verbose = true
	}

	if cfg.Settings.Verbose {
		fmt.Printf("[dns-guardian] Checking %d domain(s)...\n", len(cfg.Domains))
	}

	results := make([]*validator.Result, 0, len(cfg.Domains))
	for _, domain := range cfg.Domains {
		if cfg.Settings.Verbose {
			fmt.Printf("[dns-guardian] Checking %s...\n", domain.Name)
		}

		result, err := validator.Validate(domain.Name, cfg.Settings.Resolver, cfg.Settings.Timeout)
		if err != nil {
			if cfg.Settings.Verbose {
				fmt.Fprintf(os.Stderr, "[dns-guardian] ✗ Error checking %s: %v\n", domain.Name, err)
			}
			result = &validator.Result{
				Domain: domain.Name,
				Secure: false,
				Error:  err.Error(),
			}
		}
		results = append(results, result)
	}

	reporter.Output(results, json)
}

// resolveCmd performs DNS lookups for a domain
func resolveCmd() {
	var recordType string
	var resolver string

	fs := flag.NewFlagSet("dns-guardian resolve", flag.ContinueOnError)
	fs.StringVar(&recordType, "t", "A", "DNS record type (A, AAAA, MX, TXT, CNAME, NS, SOA, CAA)")
	fs.StringVar(&resolver, "r", "", "Custom DNS resolver (ip:port)")
	fs.Parse(os.Args[2:])

	if fs.NArg() < 1 {
		fmt.Fprintf(os.Stderr, "Usage: dns-guardian resolve [-t TYPE] [-r RESOLVER] <domain>\n")
		os.Exit(1)
	}

	domain := fs.Args()[0]
	results, err := lookup.Resolve(domain, strings.ToUpper(recordType), resolver)
	if err != nil {
		fmt.Fprintf(os.Stderr, "✗ Lookup failed: %v\n", err)
		os.Exit(1)
	}

	for _, r := range results {
		fmt.Println(r)
	}
}

// watchCmd continuously monitors domains for DNSSEC changes
func watchCmd() {
	var configFile string
	var interval string
	var json bool

	fs := flag.NewFlagSet("dns-guardian watch", flag.ContinueOnError)
	fs.StringVar(&configFile, "c", "config/domains.yaml", "Path to domains config")
	fs.StringVar(&interval, "i", "5m", "Check interval (e.g., 5m, 1h)")
	fs.BoolVar(&json, "j", false, "Output results as JSON")
	fs.Parse(os.Args[2:])

	cfg, err := config.Load(configFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "✗ Failed to load config: %v\n", err)
		os.Exit(1)
	}

	dur, err := time.ParseDuration(interval)
	if err != nil {
		fmt.Fprintf(os.Stderr, "✗ Invalid interval: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("🔄 Watching %d domain(s) every %s (DNSSEC status)\n", len(cfg.Domains), interval)
	fmt.Println("Press Ctrl+C to stop.\n")

	ticker := time.NewTicker(dur)
	defer ticker.Stop()

	// Run immediately
	runWatchCheck(cfg.Domains, cfg.Settings, json)

	for range ticker.C {
		runWatchCheck(cfg.Domains, cfg.Settings, json)
	}
}

func runWatchCheck(domains []config.Domain, settings config.Settings, json bool) {
	results := make([]*validator.Result, 0, len(domains))
	for _, domain := range domains {
		result, _ := validator.Validate(domain.Name, settings.Resolver, settings.Timeout)
		results = append(results, result)
	}
	reporter.Output(results, json)
}

func printUsage() {
	fmt.Println(`🔐 dns-guardian — DNSSEC validation and DNS monitoring tool

Usage:
  dns-guardian <command> [flags]

Commands:
  check      Validate DNSSEC for configured domains
  resolve    Perform DNS lookup for a domain
  watch      Continuously monitor DNSSEC status
  version    Show version information
  help       Show this help message

Examples:
  dns-guardian check -c config/domains.yaml
  dns-guardian resolve -t AAAA cloudflare.com
  dns-guardian watch -c config/domains.yaml -i 10m
  dns-guardian resolve -r 1.1.1.1:53 -t MX example.com

Run 'dns-guardian <command> -h' for more details on a command.`)
}
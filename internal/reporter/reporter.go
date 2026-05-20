package reporter

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/dns-guardian/dns-guardian/internal/validator"
)

// Output prints validation results to stdout, either as JSON or human-readable
func Output(results []*validator.Result, asJSON bool) {
	if asJSON {
		outputJSON(results)
	} else {
		outputHuman(results)
	}
}

// outputJSON prints results as formatted JSON
func outputJSON(results []*validator.Result) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(map[string]interface{}{
		"generated_at": time.Now().UTC().Format(time.RFC3339),
		"summary":      summarize(results),
		"results":      results,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "JSON encode error: %v\n", err)
		os.Exit(1)
	}
}

// outputHuman prints results as a formatted table
func outputHuman(results []*validator.Result) {
	summary := summarize(results)
	ts := time.Now().UTC().Format("15:04:05 MST")

	fmt.Printf("\n🔐 dns-guardian  —  %s\n", ts)
	fmt.Println(strings.Repeat("─", 56))
	fmt.Printf(" Checked: %d  |  ✅ Secure: %d  |  ⚠️  Insecure: %d\n",
		summary.total, summary.secure, summary.insecure)
	fmt.Println(strings.Repeat("─", 56))

	for _, r := range results {
		status := "🔴 INSECURE"
		if r.Secure {
			status = "🟢 SECURE"
		}

		fmt.Printf("\n%s  %s\n", status, r.Domain)
		if r.Error != "" {
			fmt.Printf("  └─ Error: %s\n", r.Error)
		}
		for _, msg := range r.Messages {
			fmt.Printf("  └─ %s\n", msg)
		}
	}

	fmt.Printf("\n%s\n\n", strings.Repeat("─", 56))
}

type summary struct {
	total    int
	secure   int
	insecure int
}

func summarize(results []*validator.Result) summary {
	s := summary{total: len(results)}
	for _, r := range results {
		if r.Secure {
			s.secure++
		} else if r.Error == "" {
			s.insecure++
		}
	}
	return s
}
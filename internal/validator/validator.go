package validator

import (
	"fmt"
	"net"
	"time"

	"github.com/miekg/dns"
)

// Result represents the validation result for a domain
type Result struct {
	Domain    string   `json:"domain"`
	Secure    bool     `json:"secure"`
	HasNSEC   bool     `json:"has_nsec"`
	HasNSEC3  bool     `json:"has_nsec3"`
	Error     string   `json:"error,omitempty"`
	Messages  []string `json:"messages,omitempty"`
	CheckedAt string   `json:"checked_at"`
}

// Validate performs DNSSEC validation for the given domain
func Validate(domain, resolver, timeout string) (*Result, error) {
	result := &Result{
		Domain:    domain,
		Secure:    false,
		HasNSEC:   false,
		HasNSEC3:  false,
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
	}

	// Parse timeout
	dur := 5 * time.Second
	if timeout != "" {
		var err error
		dur, err = time.ParseDuration(timeout)
		if err != nil {
			dur = 5 * time.Second
		}
	}

	// Create DNS client with timeout
	client := &dns.Client{
		Timeout: dur,
	}

	// Use custom resolver if specified
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), dns.TypeDNSKEY)

	var rtt time.Duration
	var err error
	var reply *dns.Msg

	if resolver != "" {
		// Parse resolver address
		host, port, err := net.SplitHostPort(resolver)
		if err != nil {
			// Assume it's just IP
			host = resolver
			port = "53"
		}
		reply, rtt, err = client.Exchange(msg, net.JoinHostPort(host, port))
	} else {
		// Use system default resolvers
		resolvers := []string{
			"8.8.8.8:53",
			"1.1.1.1:53",
		}
		for _, res := range resolvers {
			reply, rtt, err = client.Exchange(msg, res)
			if err == nil {
				break
			}
		}
	}

	if err != nil {
		result.Error = fmt.Sprintf("DNS lookup failed: %v", err)
		return result, nil
	}

	result.Messages = append(result.Messages, fmt.Sprintf("DNSKEY query completed in %v", rtt))

	// Check for AD (Authentic Data) bit - indicates DNSSEC validation was performed
	if reply.AuthenticatedData {
		result.Secure = true
		result.Messages = append(result.Messages, "DNSSEC validation: AD bit set ✓")
	} else {
		result.Messages = append(result.Messages, "DNSSEC validation: AD bit NOT set — domain may not be signed or uses insecure resolver")
	}

	// Check for presence of NSEC/NSEC3 records (proof of nonexistence)
	if hasNSEC(reply) {
		result.HasNSEC = true
		result.Messages = append(result.Messages, "NSEC records found (proof of insecurity)")
	}
	if hasNSEC3(reply) {
		result.HasNSEC3 = true
		result.Messages = append(result.Messages, "NSEC3 records found (proof of insecurity)")
	}

	// Check if domain is actually signed by looking for RRSIGs
	if hasRRSIG(reply) {
		result.Messages = append(result.Messages, "RRSIG records found — domain IS DNSSEC signed")
		result.Secure = true
	}

	return result, nil
}

// hasNSEC checks if the response contains NSEC records
func hasNSEC(msg *dns.Msg) bool {
	for _, section := range [][]dns.RR{msg.Answer, msg.Extra} {
		for _, rr := range section {
			if rr.Header().Rrtype == dns.TypeNSEC {
				return true
			}
		}
	}
	return false
}

// hasNSEC3 checks if the response contains NSEC3 records
func hasNSEC3(msg *dns.Msg) bool {
	for _, section := range [][]dns.RR{msg.Answer, msg.Extra} {
		for _, rr := range section {
			if rr.Header().Rrtype == dns.TypeNSEC3 {
				return true
			}
		}
	}
	return false
}

// hasRRSIG checks if the response contains RRSIG records
func hasRRSIG(msg *dns.Msg) bool {
	for _, section := range [][]dns.RR{msg.Answer, msg.Extra} {
		for _, rr := range section {
			if rr.Header().Rrtype == dns.TypeRRSIG {
				return true
			}
		}
	}
	return false
}
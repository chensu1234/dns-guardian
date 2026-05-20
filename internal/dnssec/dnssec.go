package dnssec

import (
	"fmt"
	"net"
	"time"

	"github.com/miekg/dns"
)

// DNSKEY represents a DNSKEY record for DNSSEC validation
type DNSKEY struct {
	Flags     uint16
	Protocol  uint8
	Algorithm uint8
	PublicKey string
}

// DS represents a DS record
type DS struct {
	KeyTag     uint16
	Algorithm  uint8
	DigestType uint8
	Digest     string
}

// FetchDNSKEY retrieves and parses DNSKEY records for a domain
func FetchDNSKEY(domain, resolver string) ([]DNSKEY, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), dns.TypeDNSKEY)

	client := &dns.Client{Timeout: 5 * time.Second}

	var reply *dns.Msg
	var err error

	if resolver != "" {
		host, port, e := net.SplitHostPort(resolver)
		if e != nil {
			host = resolver
			port = "53"
		}
		reply, _, err = client.Exchange(msg, net.JoinHostPort(host, port))
	} else {
		reply, _, err = client.Exchange(msg, "8.8.8.8:53")
	}

	if err != nil {
		return nil, fmt.Errorf("DNSKEY lookup failed: %w", err)
	}

	keys := make([]DNSKEY, 0)
	for _, rr := range reply.Answer {
		if key, ok := rr.(*dns.DNSKEY); ok {
			keys = append(keys, DNSKEY{
				Flags:     key.Flags,
				Protocol:  key.Protocol,
				Algorithm: key.Algorithm,
				PublicKey: key.PublicKey,
			})
		}
	}

	return keys, nil
}

// FetchDS retrieves and parses DS records for a domain
func FetchDS(domain, resolver string) ([]DS, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), dns.TypeDS)

	client := &dns.Client{Timeout: 5 * time.Second}

	var reply *dns.Msg
	var err error

	if resolver != "" {
		host, port, e := net.SplitHostPort(resolver)
		if e != nil {
			host = resolver
			port = "53"
		}
		reply, _, err = client.Exchange(msg, net.JoinHostPort(host, port))
	} else {
		reply, _, err = client.Exchange(msg, "8.8.8.8:53")
	}

	if err != nil {
		return nil, fmt.Errorf("DS lookup failed: %w", err)
	}

	records := make([]DS, 0)
	for _, rr := range reply.Answer {
		if ds, ok := rr.(*dns.DS); ok {
			records = append(records, DS{
				KeyTag:     ds.KeyTag,
				Algorithm:  ds.Algorithm,
				DigestType: ds.DigestType,
				Digest:     ds.Digest,
			})
		}
	}

	return records, nil
}

// AlgorithmName returns a human-readable name for a DNSSEC algorithm number
func AlgorithmName(id uint8) string {
	names := map[uint8]string{
		1:  "RSA MD5 (deprecated)",
		2:  "Diffie-Hellman",
		5:  "RSA/SHA-1 (deprecated)",
		7:  "RSA/SHA-1 (NSEC3)",
		8:  "RSA/SHA-256",
		10: "RSA/SHA-512",
		13: "ECDSA Curve P-256 with SHA-256",
		14: "ECDSA Curve P-384 with SHA-384",
		15: "Ed25519",
		16: "Ed448",
	}
	if name, ok := names[id]; ok {
		return name
	}
	return fmt.Sprintf("Unknown (%d)", id)
}
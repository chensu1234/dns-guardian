package lookup

import (
	"fmt"
	"net"
	"strings"

	"github.com/miekg/dns"
)

// Resolve performs a DNS lookup for the given domain and record type
func Resolve(domain, recordType, resolver string) ([]string, error) {
	// Map common record types
	rt, ok := typeMap[strings.ToUpper(recordType)]
	if !ok {
		return nil, fmt.Errorf("unsupported record type: %s", recordType)
	}

	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), rt)

	var reply *dns.Msg
	var err error

	if resolver != "" {
		host, port, e := net.SplitHostPort(resolver)
		if e != nil {
			host = resolver
			port = "53"
		}
		reply, _, err = new(dns.Client).Exchange(msg, net.JoinHostPort(host, port))
	} else {
		// Use public resolvers
		for _, res := range []string{"8.8.8.8:53", "1.1.1.1:53"} {
			reply, _, err = new(dns.Client).Exchange(msg, res)
			if err == nil {
				break
			}
		}
	}

	if err != nil {
		return nil, fmt.Errorf("lookup failed: %w", err)
	}

	if len(reply.Answer) == 0 {
		return []string{"(no records found)"}, nil
	}

	results := make([]string, 0, len(reply.Answer))
	for _, rr := range reply.Answer {
		results = append(results, rr.String())
	}

	return results, nil
}

// typeMap maps record type names to dns.Type constants
var typeMap = map[string]uint16{
	"A":    dns.TypeA,
	"AAAA": dns.TypeAAAA,
	"MX":   dns.TypeMX,
	"TXT":  dns.TypeTXT,
	"CNAME": dns.TypeCNAME,
	"NS":   dns.TypeNS,
	"SOA":  dns.TypeSOA,
	"CAA":  dns.TypeCAA,
	"DNSKEY": dns.TypeDNSKEY,
	"DS":   dns.TypeDS,
	"RRSIG": dns.TypeRRSIG,
	"NSEC": dns.TypeNSEC,
	"NSEC3": dns.TypeNSEC3,
	"ANY":  dns.TypeANY,
}
package util

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
)

func TestExtractDomainsUsesSANOnly(t *testing.T) {
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: "display.example.com"}}
	if got := ExtractDomains(cert); len(got) != 0 {
		t.Fatalf("CN-only certificates must not authorize a hostname: %v", got)
	}
	cert.DNSNames = []string{"*.example.com", "*.example.com", "example.com"}
	domains := ExtractDomains(cert)
	if len(domains) != 2 {
		t.Fatalf("expected deduplicated SANs: %v", domains)
	}
	for _, domain := range domains {
		if domain != "*.example.com" && domain != "example.com" {
			t.Fatalf("unexpected certificate domain: %s", domain)
		}
	}
}

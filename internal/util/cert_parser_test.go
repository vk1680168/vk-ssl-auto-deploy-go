package util

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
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

func TestCertificateStatusUsesExactExpiration(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		offset time.Duration
		status string
	}{
		{-time.Second, "expired"}, {0, "expired"}, {time.Second, "warning"}, {15 * 24 * time.Hour, "valid"},
	} {
		leaf := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(tc.offset)}
		der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		info, err := parseCertificateInfoAt(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), "test", now)
		if err != nil || info.Status != tc.status {
			t.Fatalf("offset=%s info=%+v error=%v", tc.offset, info, err)
		}
	}
}

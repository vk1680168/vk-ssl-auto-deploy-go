package api

import (
	"errors"
	"testing"

	"vk-ssl-auto-deploy-go/internal/service"
)

func TestEnrichLocalCertsWithAutoRenewalExpireTimes(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		certs := []service.LocalCertInfo{{FileName: "example.com"}, {FileName: "missing.com"}}
		available := enrichLocalCertsWithAutoRenewalExpireTimes(certs, map[string]int64{"example.com": 1893456000000}, nil)
		if !available {
			t.Fatal("available = false, want true")
		}
		if certs[0].AutoRenewalExpireTime != 1893456000000 {
			t.Errorf("expire time = %d", certs[0].AutoRenewalExpireTime)
		}
		if certs[1].AutoRenewalExpireTime != 0 {
			t.Errorf("missing expire time = %d, want 0", certs[1].AutoRenewalExpireTime)
		}
	})

	t.Run("remote failure", func(t *testing.T) {
		certs := []service.LocalCertInfo{{FileName: "example.com"}}
		available := enrichLocalCertsWithAutoRenewalExpireTimes(certs, nil, errors.New("remote unavailable"))
		if available {
			t.Fatal("available = true, want false")
		}
	})
}

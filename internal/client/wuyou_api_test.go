package client

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"vk-ssl-auto-deploy-go/internal/config"
)

func newTestWuyouAPIClient(server *httptest.Server, cfg *config.Config) *WuyouAPIClient {
	client := NewWuyouAPIClient(cfg)
	client.baseURL = server.URL
	client.httpClient = server.Client()
	return client
}

func TestCertItemUnmarshalAutoRenewalExpireTime(t *testing.T) {
	tests := []struct {
		name string
		json string
		want int64
	}{
		{name: "missing", json: `{}`, want: 0},
		{name: "null", json: `{"auto_renewal_expire_time":null}`, want: 0},
		{name: "zero", json: `{"auto_renewal_expire_time":0}`, want: 0},
		{name: "seconds", json: `{"auto_renewal_expire_time":1893456000}`, want: 1893456000},
		{name: "milliseconds", json: `{"auto_renewal_expire_time":1893456000000}`, want: 1893456000000},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var item CertItem
			if err := json.Unmarshal([]byte(tt.json), &item); err != nil {
				t.Fatalf("json.Unmarshal() error = %v", err)
			}
			if item.AutoRenewalExpireTime != tt.want {
				t.Fatalf("AutoRenewalExpireTime = %d, want %d", item.AutoRenewalExpireTime, tt.want)
			}
		})
	}
}

func TestCertListDomainFiltering(t *testing.T) {
	var mu sync.Mutex
	requests := make([]CertListRequest, 0, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req CertListRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
		}
		mu.Lock()
		requests = append(requests, req)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"msg":"success","data":{"total":0,"rows":[]}}`))
	}))
	defer server.Close()

	cfg := &config.Config{Key: "test-key", Domains: []string{"a.example.com", "b.example.com"}}
	client := newTestWuyouAPIClient(server, cfg)

	if _, err := client.GetCertList(1, 100); err != nil {
		t.Fatalf("GetCertList() error = %v", err)
	}
	if _, err := client.GetAllCertList(1, 100); err != nil {
		t.Fatalf("GetAllCertList() error = %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(requests) != 2 {
		t.Fatalf("request count = %d, want 2", len(requests))
	}
	if requests[0].Domains != "a.example.com,b.example.com" {
		t.Errorf("filtered domains = %q", requests[0].Domains)
	}
	if requests[1].Domains != "" {
		t.Errorf("unfiltered domains = %q, want empty", requests[1].Domains)
	}
}

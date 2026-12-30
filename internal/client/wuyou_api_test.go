package client

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"vk-ssl-auto-deploy-go/internal/config"
)

func newTestWuyouAPIClient(server *httptest.Server, cfg *config.Config) *WuyouAPIClient {
	client := NewWuyouAPIClient(cfg)
	client.baseURLs = []string{server.URL + "/http"}
	client.httpClient = server.Client()
	return client
}

func TestCertListHostFallback(t *testing.T) {
	const success = `{"code":0,"data":{"total":1}}`
	const denied = `{"code":403,"msg":"invalid key"}`
	type reply struct {
		status int
		body   string
	}
	ok := reply{200, success}
	unavailable := reply{503, "unavailable"}
	tests := []struct {
		name      string
		replies   []reply
		wantCalls []int
		wantCode  int
		wantErr   string
	}{
		{"primary", []reply{ok, ok}, []int{1}, 0, ""},
		{"second", []reply{unavailable, ok, ok}, []int{1, 2}, 0, ""},
		{"third", []reply{unavailable, {500, denied}, ok}, []int{1, 2, 3}, 0, ""},
		{"all failed", []reply{unavailable, {502, "bad gateway"}}, []int{1, 2}, 0, "HTTP 502"},
		{"client error", []reply{{403, denied}, ok}, []int{1}, 0, "HTTP 403"},
		{"fallback forbidden", []reply{unavailable, {403, `{"error":"Forbidden"}`}, ok}, []int{1, 2}, 0, "HTTP 403"},
		{"false success", []reply{{401, success}, ok}, []int{1}, 0, "HTTP 401"},
		{"missing code", []reply{unavailable, {200, `{"error":"Forbidden"}`}, ok}, []int{1, 2}, 0, "code"},
		{"null code", []reply{{200, `{"code":null}`}, ok}, []int{1}, 0, "code"},
		{"business error", []reply{{200, denied}, ok}, []int{1}, 403, ""},
		{"invalid JSON", []reply{{200, "{"}, ok}, []int{1}, 0, "unexpected end of JSON input"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := NewWuyouAPIClient(&config.Config{Key: "test-key"})
			client.baseURLs = nil
			var mu sync.Mutex
			var calls []int
			var firstBody string
			for i, response := range tt.replies {
				host, response := i+1, response
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method != "POST" || r.URL.Path != "/http/api/listCert" {
						t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					}
					body, err := io.ReadAll(r.Body)
					if err != nil || len(body) == 0 {
						t.Errorf("read request body: %q, %v", body, err)
					}
					mu.Lock()
					calls = append(calls, host)
					if len(calls) == 1 {
						firstBody = string(body)
					} else if string(body) != firstBody {
						t.Error("request body changed on retry")
					}
					mu.Unlock()
					w.WriteHeader(response.status)
					_, _ = io.WriteString(w, response.body)
				}))
				t.Cleanup(server.Close)
				client.baseURLs = append(client.baseURLs, server.URL+"/http")
			}

			result, err := client.GetCertList(1, 100)
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(calls, tt.wantCalls) {
				t.Errorf("hosts = %v, want %v", calls, tt.wantCalls)
			}
			if tt.wantErr != "" {
				if result != nil || client.preferredHost.Load() != 0 {
					t.Error("failed request returned a result or changed the preferred host")
				}
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("error = %v, want %q", err, tt.wantErr)
				}
			} else if err != nil || result == nil || result.Code != tt.wantCode {
				t.Errorf("result = %+v, error = %v, want code %d", result, err, tt.wantCode)
			}
		})
	}
}

func TestDownloadCertsRejectsForbidden(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":"Forbidden"}`)
	}))
	defer server.Close()

	client := newTestWuyouAPIClient(server, &config.Config{Key: "test-key"})
	result, err := client.DownloadCerts([]string{"cert-1"})
	if result != nil || err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("download = %+v, error = %v, want HTTP 403", result, err)
	}
}

func TestDownloadCertsHostFallback(t *testing.T) {
	for _, failure := range []string{"disconnect", "timeout", "truncated"} {
		t.Run(failure, func(t *testing.T) {
			primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				switch failure {
				case "disconnect":
					panic(http.ErrAbortHandler)
				case "timeout":
					<-r.Context().Done()
				case "truncated":
					w.Header().Set("Content-Length", "100")
					_, _ = io.WriteString(w, "{")
				}
			}))
			defer primary.Close()
			backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req CertDownloadRequest
				if r.URL.Path != "/http/api/certDownload" || json.NewDecoder(r.Body).Decode(&req) != nil ||
					req.Key != "test-key" || !slices.Equal(req.CertIDs, []string{"cert-1"}) {
					t.Errorf("unexpected download: %s %+v", r.URL.Path, req)
				}
				_, _ = io.WriteString(w, `{"code":0,"data":{"total":1}}`)
			}))
			defer backup.Close()

			client := newTestWuyouAPIClient(primary, &config.Config{Key: "test-key"})
			client.httpClient.Timeout = time.Second
			client.baseURLs = append(client.baseURLs, backup.URL+"/http")
			result, err := client.DownloadCerts([]string{"cert-1"})
			if err != nil || result == nil || result.Data.Total != 1 {
				t.Fatalf("download = %+v, error = %v", result, err)
			}
		})
	}
}

func TestPreferredHostRotation(t *testing.T) {
	var mu sync.Mutex
	var calls []int
	var available int // 0 表示全部不可用
	client := NewWuyouAPIClient(&config.Config{Key: "test-key"})
	client.baseURLs = nil
	for i := 1; i <= 3; i++ {
		host := i
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			if len(calls) >= 3 {
				t.Error("unexpected extra request")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			calls = append(calls, host)
			if host != available {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = io.WriteString(w, `{"code":0}`)
		}))
		t.Cleanup(server.Close)
		client.baseURLs = append(client.baseURLs, server.URL+"/http")
	}

	steps := []struct {
		download  bool
		available int
		want      []int
	}{
		{false, 2, []int{1, 2}},
		{true, 2, []int{2}},
		{true, 3, []int{2, 3}},
		{false, 0, []int{3, 1, 2}},
		{false, 1, []int{3, 1}},
		{true, 1, []int{1}},
	}
	for _, step := range steps {
		mu.Lock()
		available, calls = step.available, nil
		mu.Unlock()
		var err error
		if step.download {
			_, err = client.DownloadCerts([]string{"cert-1"})
		} else {
			_, err = client.GetAllCertList(1, 100)
		}
		mu.Lock()
		got := calls
		mu.Unlock()
		if !slices.Equal(got, step.want) || (err != nil) != (step.available == 0) {
			t.Fatalf("available = %d, hosts = %v, error = %v, want hosts %v", step.available, got, err, step.want)
		}
	}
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

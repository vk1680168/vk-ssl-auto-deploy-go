package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vk-ssl-auto-deploy-go/internal/config"
	"vk-ssl-auto-deploy-go/internal/service"
	"vk-ssl-auto-deploy-go/internal/util"
	"vk-ssl-auto-deploy-go/web"
)

type webConsoleMock struct {
	calls  int
	listen string
}

func (m *webConsoleMock) Prepare(_ context.Context, listen string) (*service.WebConsoleInfo, error) {
	m.calls++
	m.listen = listen
	return &service.WebConsoleInfo{URL: "http://8.8.8.8:19001/admin", Port: 19001}, nil
}

func TestWebConsoleRequiresAuthenticationAndReadsConfiguredPassword(t *testing.T) {
	for _, tc := range []struct{ config, password string }{
		{`{}`, "admin@123456"},
		{`{"password":"custom-admin-secret"}`, "custom-admin-secret"},
	} {
		t.Run(tc.password, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(tc.config), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			s := NewServer(cfg, nil, nil, web.WebFS, "test")
			mock := &webConsoleMock{}
			s.webConsole = mock
			s.SetListenAddr("0.0.0.0:19001")
			router := s.SetupRouter()
			t.Cleanup(func() { util.SetBroadcaster(nil) })
			for _, password := range []string{"", "wrong-password"} {
				req := httptest.NewRequest("POST", "/admin/api/system/web-console", nil)
				req.Header.Set("X-Password", password)
				w := httptest.NewRecorder()
				router.ServeHTTP(w, req)
				if w.Code != http.StatusUnauthorized || mock.calls != 0 || strings.Contains(w.Body.String(), tc.password) {
					t.Fatalf("unauthorized console response: %d %s", w.Code, w.Body.String())
				}
			}
			// The requested port cannot override the backend's actual listener.
			req := httptest.NewRequest("POST", "/admin/api/system/web-console", strings.NewReader(`{"port":22}`))
			req.Header.Set("X-Password", tc.password)
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)
			var response struct {
				Code int                    `json:"code"`
				Data service.WebConsoleInfo `json:"data"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			if response.Code != 0 || response.Data.Password != tc.password || response.Data.Port != 19001 || mock.listen != "0.0.0.0:19001" || mock.calls != 1 {
				t.Fatalf("wrong console response: %+v, mock=%+v", response, mock)
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("password response can be cached")
			}
			w = httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest("GET", "/admin/api/system/web-console", nil))
			if mock.calls != 1 || w.Code != http.StatusNotFound {
				t.Fatal("GET request changed firewall")
			}
		})
	}
}

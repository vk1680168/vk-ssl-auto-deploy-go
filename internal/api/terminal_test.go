package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"vk-ssl-auto-deploy-go/internal/config"
	"vk-ssl-auto-deploy-go/internal/service"
	"vk-ssl-auto-deploy-go/internal/util"
	"vk-ssl-auto-deploy-go/web"
)

func terminalServer(t *testing.T) (*httptest.Server, *config.Config) {
	t.Helper()
	dir := t.TempDir()
	cfg, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Update("", filepath.Join(dir, "certs"), "", "secret", false, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	cert := service.NewCertService(cfg)
	s := NewServer(cfg, cert, service.NewScheduler(cert), web.WebFS, "test-version")
	srv := httptest.NewServer(s.SetupRouter())
	t.Cleanup(func() { srv.Close(); util.SetBroadcaster(nil) })
	return srv, cfg
}

func TestTerminalRoutesRequireAuthenticationAndUnknownTaskIsNotSuccess(t *testing.T) {
	srv, _ := terminalServer(t)
	for _, path := range []string{"/admin/api/cert/tasks/missing", "/admin/api/logs/ws"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("%s unauthenticated status=%d", path, resp.StatusCode)
		}
	}
	req, _ := http.NewRequest("GET", srv.URL+"/admin/api/cert/tasks/missing", nil)
	req.Header.Set("X-Password", "secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("unknown task status=%d", resp.StatusCode)
	}
	req, _ = http.NewRequest("GET", srv.URL+"/api/cert/status", nil)
	req.Header.Set("X-Password", "secret")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var status struct {
		Data struct {
			Version string `json:"version"`
		}
	}
	json.NewDecoder(resp.Body).Decode(&status)
	if status.Data.Version != "test-version" {
		t.Fatalf("status version=%s", status.Data.Version)
	}
}

func TestAuthenticatedLogStreamAcknowledgesThenBroadcasts(t *testing.T) {
	srv, _ := terminalServer(t)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/admin/api/logs/ws", http.Header{"X-Password": []string{"secret"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var welcome map[string]interface{}
	if err := conn.ReadJSON(&welcome); err != nil {
		t.Fatal(err)
	}
	util.LogInfo("terminal-test-message")
	var message map[string]interface{}
	if err := conn.ReadJSON(&message); err != nil {
		t.Fatal(err)
	}
	if message["message"] != "terminal-test-message" || message["type"] != "info" {
		t.Fatalf("wrong message: %+v", message)
	}
}

func TestDownloadCertRejectsIncompleteAndSetsLength(t *testing.T) {
	srv, cfg := terminalServer(t)
	os.MkdirAll(cfg.GetCertSaveDir(), 0700)
	os.WriteFile(filepath.Join(cfg.GetCertSaveDir(), "example.com.crt"), []byte("test-cert"), 0600)
	request := func() *http.Response {
		req, _ := http.NewRequest("GET", srv.URL+"/admin/api/cert/download/example.com", nil)
		req.Header.Set("X-Password", "secret")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	resp := request()
	resp.Body.Close()
	if resp.StatusCode == 200 {
		t.Fatal("incomplete ZIP reported successful")
	}
	for _, ext := range []string{"key", "pem"} {
		os.WriteFile(filepath.Join(cfg.GetCertSaveDir(), "example.com."+ext), []byte("test-data"), 0600)
	}
	resp = request()
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.ContentLength <= 0 || resp.Header.Get("Content-Type") != "application/zip" {
		t.Fatalf("ZIP response: %d, %d", resp.StatusCode, resp.ContentLength)
	}
}

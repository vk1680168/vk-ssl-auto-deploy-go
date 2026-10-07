package api

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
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
	if err := os.MkdirAll(cfg.GetCertSaveDir(), 0700); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := deploymentCertificate(t, "example.com", []string{"example.com"})
	otherCert, otherKey := deploymentCertificate(t, "example.com", []string{"example.com"})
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
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing certificate status=%d", resp.StatusCode)
	}
	write := func(ext string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(cfg.GetCertSaveDir(), "example.com."+ext), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("crt", certPEM)
	resp = request()
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("incomplete certificate status=%d", resp.StatusCode)
	}
	write("key", keyPEM)
	write("pem", certPEM)
	resp = request()
	data, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 || resp.ContentLength <= 0 || resp.Header.Get("Content-Type") != "application/zip" {
		t.Fatalf("ZIP response: %d, %d", resp.StatusCode, resp.ContentLength)
	}
	if int64(len(data)) != resp.ContentLength {
		t.Fatalf("ZIP length=%d, want %d", len(data), resp.ContentLength)
	}
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]byte{"example.com.crt": certPEM, "example.com.key": keyPEM, "example.com.pem": certPEM}
	if len(archive.File) != len(want) {
		t.Fatalf("ZIP files=%d, want %d", len(archive.File), len(want))
	}
	for _, entry := range archive.File {
		f, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(f)
		f.Close()
		if err != nil || !bytes.Equal(content, want[entry.Name]) {
			t.Fatalf("incorrect ZIP entry %s: %v", entry.Name, err)
		}
		delete(want, entry.Name)
	}

	for _, tc := range []struct {
		name string
		crt  []byte
		key  []byte
		pem  []byte
	}{
		{"mismatched key", certPEM, otherKey, certPEM},
		{"different pem", certPEM, keyPEM, otherCert},
		{"empty pem", certPEM, keyPEM, nil},
		{"invalid certificate", []byte("invalid"), keyPEM, []byte("invalid")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			write("crt", tc.crt)
			write("key", tc.key)
			write("pem", tc.pem)
			resp := request()
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Content-Disposition") != "" {
				t.Fatalf("invalid certificate download: status=%d, disposition=%q", resp.StatusCode, resp.Header.Get("Content-Disposition"))
			}
		})
	}
}

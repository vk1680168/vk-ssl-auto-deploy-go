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
	var failure struct {
		Repairable  bool   `json:"repairable"`
		RepairToken string `json:"repairToken"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&failure); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !failure.Repairable || failure.RepairToken == "" {
		t.Fatalf("incomplete certificate status=%d, repairable=%v", resp.StatusCode, failure.Repairable)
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

func downloadRepairToken(t *testing.T, srv *httptest.Server, fileName string) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/admin/api/cert/download/"+fileName, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Password", "secret")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var failure struct {
		Repairable  bool   `json:"repairable"`
		RepairToken string `json:"repairToken"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&failure); err != nil || !failure.Repairable || failure.RepairToken == "" {
		t.Fatalf("missing download repair state: %+v, %v", failure, err)
	}
	return failure.RepairToken
}

func TestRepairDownloadRouteRequiresAuthAndDoesNotRepeatFailedRepair(t *testing.T) {
	srv, cfg := terminalServer(t)
	token := downloadRepairToken(t, srv, "example.com")
	request := func(name, password string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/admin/api/cert/download/"+name, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Password", password)
		req.Header.Set("X-Cert-Repair-Token", token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	resp := request("example.com", "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated repair status=%d", resp.StatusCode)
	}
	for _, name := range []string{"..invalid", "example.com"} {
		resp = request(name, "secret")
		var failure struct {
			Msg        string `json:"msg"`
			Repairable bool   `json:"repairable"`
		}
		err := json.NewDecoder(resp.Body).Decode(&failure)
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusBadRequest || failure.Repairable || resp.Header.Get("Content-Disposition") != "" {
			t.Fatalf("failed repair status=%d, response=%+v, error=%v", resp.StatusCode, failure, err)
		}
		if name == "example.com" && !strings.Contains(failure.Msg, "未配置 API Key") {
			t.Fatalf("missing repair error details: %s", failure.Msg)
		}
	}

	cert, key := deploymentCertificate(t, "example.com", []string{"example.com"})
	if err := os.MkdirAll(cfg.GetCertSaveDir(), 0700); err != nil {
		t.Fatal(err)
	}
	for ext, data := range map[string][]byte{".crt": cert, ".pem": cert, ".key": key} {
		if err := os.WriteFile(filepath.Join(cfg.GetCertSaveDir(), "example.com"+ext), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	// A concurrent repair may have completed before the POST; healthy files can be downloaded without API credentials.
	resp = request("example.com", "secret")
	data, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || resp.ContentLength != int64(len(data)) || resp.Header.Get("Content-Type") != "application/zip" {
		t.Fatalf("repaired ZIP response: status=%d, error=%v", resp.StatusCode, err)
	}
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(archive.File) != 3 {
		t.Fatalf("invalid repaired ZIP: %v", err)
	}
}

func TestRepairDownloadRejectsMissingOrStaleState(t *testing.T) {
	for _, scenario := range []string{"missing token", "invalid token", "deleted file", "changed file", "changed directory", "different file name"} {
		t.Run(scenario, func(t *testing.T) {
			srv, cfg := terminalServer(t)
			originalDir := cfg.GetCertSaveDir()
			if err := os.MkdirAll(originalDir, 0700); err != nil {
				t.Fatal(err)
			}
			crt, _ := deploymentCertificate(t, "example.com", []string{"example.com"})
			crtPath := filepath.Join(originalDir, "example.com.crt")
			if err := os.WriteFile(crtPath, crt, 0644); err != nil {
				t.Fatal(err)
			}
			token := downloadRepairToken(t, srv, "example.com")
			fileName := "example.com"
			switch scenario {
			case "missing token":
				token = ""
			case "invalid token":
				token = "invalid-state"
			case "deleted file":
				if err := os.Remove(crtPath); err != nil {
					t.Fatal(err)
				}
			case "changed file":
				if err := os.WriteFile(crtPath, []byte("changed"), 0644); err != nil {
					t.Fatal(err)
				}
			case "changed directory":
				if err := cfg.Update("", t.TempDir(), "", "secret", false, nil, nil, nil); err != nil {
					t.Fatal(err)
				}
			case "different file name":
				fileName = "other.com"
			}
			req, err := http.NewRequest(http.MethodPost, srv.URL+"/admin/api/cert/download/"+fileName, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-Password", "secret")
			req.Header.Set("X-Cert-Repair-Token", token)
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var failure struct {
				Repairable bool   `json:"repairable"`
				Msg        string `json:"msg"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&failure); err != nil || resp.StatusCode != http.StatusConflict || failure.Repairable || !strings.Contains(failure.Msg, "已变更") {
				t.Fatalf("stale repair response: status=%d, body=%+v, error=%v", resp.StatusCode, failure, err)
			}
			if resp.Header.Get("Content-Disposition") != "" {
				t.Fatal("stale repair returned a ZIP")
			}
		})
	}
}

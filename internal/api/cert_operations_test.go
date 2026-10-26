package api

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vk-ssl-auto-deploy-go/internal/service"
)

func certOperationRequest(t *testing.T, base, method, path, body string) (int, *service.CertOperation) {
	t.Helper()
	req, err := http.NewRequest(method, base+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Password", "secret")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var result struct {
		Code int                    `json:"code"`
		Data *service.CertOperation `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	return result.Code, result.Data
}

func TestCertOperationAPIAuthenticationAndValidation(t *testing.T) {
	srv, _ := terminalServer(t)
	for _, tc := range []struct{ method, path string }{
		{"POST", "/admin/api/cert/delete"}, {"POST", "/admin/api/cert/delete-expired"},
		{"GET", "/admin/api/cert/operations"}, {"POST", "/admin/api/cert/restore"},
	} {
		req, _ := http.NewRequest(tc.method, srv.URL+tc.path, strings.NewReader(`{}`))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s returned %d", tc.path, resp.StatusCode)
		}
	}
	for _, body := range []string{`{}`, `{"fileName":42}`, `invalid`} {
		if code, _ := certOperationRequest(t, srv.URL, "POST", "/admin/api/cert/delete", body); code == 0 {
			t.Fatal("invalid body accepted")
		}
	}
	code, op := certOperationRequest(t, srv.URL, "POST", "/admin/api/cert/delete", `{"fileName":"../outside"}`)
	if code == 0 || op == nil || op.Stats.Failed != 1 {
		t.Fatalf("traversal result: %d %+v", code, op)
	}
	code, op = certOperationRequest(t, srv.URL, "POST", "/admin/api/cert/restore", `{"backupId":"../outside"}`)
	if code == 0 || op == nil || op.Stats.Failed != 1 {
		t.Fatalf("backup traversal result: %d %+v", code, op)
	}
}

func TestCertOperationAPIInvalidDirectoryKeepsHistoryAvailable(t *testing.T) {
	srv, cfg := terminalServer(t)
	certDir := cfg.GetCertSaveDir()
	if err := os.MkdirAll(certDir, 0700); err != nil {
		t.Fatal(err)
	}
	cert, key := deploymentCertificate(t, "example.com", []string{"example.com"})
	for name, data := range map[string][]byte{"example.com.crt": cert, "example.com.key": key, "example.com.pem": cert} {
		if err := os.WriteFile(filepath.Join(certDir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	code, deleted := certOperationRequest(t, srv.URL, "POST", "/admin/api/cert/delete", `{"fileName":"example.com"}`)
	if code != 0 {
		t.Fatal(deleted.Message)
	}
	invalidDir := filepath.Join(certDir, "invalid\x00directory")
	if err := cfg.Update("", invalidDir, "configured", "secret", false, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	code, failed := certOperationRequest(t, srv.URL, "POST", "/admin/api/cert/delete-expired", `{}`)
	if code == 0 || failed.CertDir != invalidDir || failed.Phase != "completed" {
		t.Fatalf("invalid path response: %d %+v", code, failed)
	}
	request, _ := http.NewRequest("GET", srv.URL+"/admin/api/cert/operations", nil)
	request.Header.Set("X-Password", "secret")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var records struct {
		Code int                        `json:"code"`
		Data service.CertOperationsPage `json:"data"`
	}
	if err := json.NewDecoder(response.Body).Decode(&records); err != nil {
		t.Fatal(err)
	}
	if records.Code != 0 || records.Data.Total != 2 || records.Data.CertDirError == "" || records.Data.CertDir != invalidDir {
		t.Fatalf("history hidden by invalid directory: %+v", records)
	}
	if records.Data.Items[0].OperationID != failed.OperationID {
		t.Fatal("scan failure absent from history")
	}
	item := records.Data.Items[1].Items[0]
	if item.Recoverable || item.RestoreReason == "" {
		t.Fatalf("restore offered for an invalid directory: %+v", item)
	}
}

func TestCertOperationAPIDeleteRestoreRecordsAndNginxCommand(t *testing.T) {
	for _, mode := range []string{"unconfigured", "passed", "failed"} {
		t.Run(mode, func(t *testing.T) {
			srv, cfg := terminalServer(t)
			if err := os.MkdirAll(cfg.GetCertSaveDir(), 0700); err != nil {
				t.Fatal(err)
			}
			cert, key := deploymentCertificate(t, "example.com", []string{"example.com", "www.example.com"})
			files := map[string][]byte{"example.com-2.crt": cert, "example.com-2.key": key, "example.com-2.pem": cert}
			for name, data := range files {
				if err := os.WriteFile(filepath.Join(cfg.GetCertSaveDir(), name), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			commandLog := filepath.Join(t.TempDir(), "nginx-fixture")
			if mode != "unconfigured" {
				binary, err := os.Executable()
				if err != nil {
					t.Fatal(err)
				}
				if err := cfg.Update("", cfg.GetCertSaveDir(), binary, "secret", false, nil, nil, nil); err != nil {
					t.Fatal(err)
				}
				t.Setenv("VK_SSL_API_TEST_NGINX_DUMP", commandLog)
				if mode == "failed" {
					t.Setenv("VK_SSL_API_TEST_NGINX_CERT", filepath.Join(cfg.GetCertSaveDir(), "example.com-2.pem"))
				}
			}
			code, op := certOperationRequest(t, srv.URL, "POST", "/admin/api/cert/delete", `{"fileName":"example.com-2"}`)
			if op == nil || op.OperationID == "" || len(op.Items) != 1 || op.Items[0].BackupID == "" {
				t.Fatalf("missing operation data: %+v", op)
			}
			if mode == "failed" {
				if code == 0 || op.NginxCheck != "failed" || op.Items[0].Rollback != "restored" || !strings.Contains(op.NginxOutput, "cannot load certificate") {
					t.Fatalf("failure response: %+v", op)
				}
			} else {
				if code != 0 {
					t.Fatalf("delete failed: %+v", op)
				}
				body, _ := json.Marshal(map[string]string{"backupId": op.Items[0].BackupID})
				if code, restored := certOperationRequest(t, srv.URL, "POST", "/admin/api/cert/restore", string(body)); code != 0 {
					t.Fatalf("restore failed: %+v", restored)
				}
			}
			for name, want := range files {
				got, err := os.ReadFile(filepath.Join(cfg.GetCertSaveDir(), name))
				if err != nil || string(got) != string(want) {
					t.Fatalf("file not restored: %s %v", name, err)
				}
			}
			if mode != "unconfigured" {
				commands, err := os.ReadFile(commandLog + ".commands")
				if err != nil || strings.TrimSpace(string(commands)) != "-t" {
					t.Fatalf("expected exactly one -t, no scan/reload: %s %v", commands, err)
				}
			}
			req, _ := http.NewRequest("GET", srv.URL+"/admin/api/cert/operations?page=1&pageSize=1000", nil)
			req.Header.Set("X-Password", "secret")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var records struct {
				Code int                        `json:"code"`
				Data service.CertOperationsPage `json:"data"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&records); err != nil {
				t.Fatal(err)
			}
			if records.Code != 0 || records.Data.PageSize != 100 || records.Data.Total != 1 || records.Data.CertDir == "" || records.Data.NginxConfigured != (mode != "unconfigured") {
				t.Fatalf("records: %+v", records)
			}
			if len(records.Data.Items) != 1 || records.Data.Items[0].OperationID != op.OperationID || records.Data.Items[0].Type != "delete" {
				t.Fatalf("Web history includes a restore event: %+v", records.Data.Items)
			}
			item := records.Data.Items[0].Items[0]
			if item.Recoverable || item.Restored != (mode != "failed") {
				t.Fatalf("incorrect restore status in deletion history: %+v", item)
			}
			if item.Restored && item.RestoreReason != "已恢复" {
				t.Fatalf("successful restore displayed as a conflict: %+v", item)
			}
		})
	}
}

package cli

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vk-ssl-auto-deploy-go/internal/service"
)

func TestDeployPayloadAndStaleSelectionError(t *testing.T) {
	full := service.NginxServerBlock{ServerNames: []string{"a.example"}, MatchLevel: "full", Writable: true, BaotaSiteName: "a", ConfigFile: "a.conf", BlockHash: "original"}
	partial := service.NginxServerBlock{ServerNames: []string{"a.example", "other.example"}, MatchLevel: "partial", Writable: true, ConfigFile: "b.conf", BlockHash: "partial"}
	scan := scanResult{Matched: []service.NginxServerBlock{full}, PartialMatched: []service.NginxServerBlock{partial}, BaotaDetected: true, BaotaMappingSafe: true}
	submits := 0
	a, _, runner := testApp(t, "1,2\nfalse\ny\n", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "scan-servers") {
			json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": scan})
			return
		}
		if strings.Contains(r.URL.Path, "deploy-ssl") {
			submits++
			var body struct {
				FileName     string
				Servers      []service.NginxServerBlock
				BaotaMapping bool
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if r.Method != "POST" || body.FileName != "cert" || len(body.Servers) != 2 || body.Servers[0].BlockHash != "original" || body.BaotaMapping {
				t.Errorf("wrong deployment: %+v", body)
			}
			fmt.Fprint(w, `{"code":500,"msg":"站点匹配校验失败","error":"Nginx配置已变化，请重新扫描后再部署"}`)
			return
		}
		t.Errorf("unexpected route: %s", r.URL.Path)
	})
	runner.active = true
	err := a.deployCert("cert")
	if err == nil || !strings.Contains(err.Error(), "重新扫描") || submits != 1 {
		t.Fatalf("err=%v submits=%d", err, submits)
	}
	// The defaults are offered but cancelling confirmation must not write.
	a.in = bufio.NewReader(strings.NewReader("\n\nn\n"))
	if err := a.deployCert("cert"); err != nil {
		t.Fatal(err)
	}
	if submits != 1 {
		t.Fatal("cancelled deployment submitted")
	}
}

func TestPasswordChangeRefreshesAPIAuthentication(t *testing.T) {
	expected := "admin@123456"
	var a *App
	a, _, runner := testApp(t, "", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Password") != expected {
			t.Error("stale authentication")
		}
		if r.Method == "POST" {
			var patch map[string]json.RawMessage
			json.NewDecoder(r.Body).Decode(&patch)
			c, _ := a.readConfig()
			if err := c.Patch(patch); err != nil {
				t.Error(err)
			}
			expected = c.GetPassword()
		}
		fmt.Fprint(w, `{"code":0,"data":{}}`)
	})
	runner.active = true
	if err := a.saveField("password", "visible-new-password"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.call("GET", "/api/cert/status", nil, nil); err != nil {
		t.Fatal(err)
	}
	if expected != "visible-new-password" {
		t.Fatal("new password not saved")
	}
}

func TestDeployRecordRestoreAndDelete(t *testing.T) {
	for _, choice := range []string{"1", "2"} {
		t.Run(choice, func(t *testing.T) {
			submitted := ""
			a, _, _ := testApp(t, "1\n"+choice+"\ny\n", func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "GET" {
					fmt.Fprint(w, `{"code":0,"data":[{"id":"record-1","modifiedFiles":["nginx.conf"],"backupFiles":{"nginx.conf":"backup.conf"}}]}`)
					return
				}
				submitted = r.URL.Path
				var body map[string]string
				json.NewDecoder(r.Body).Decode(&body)
				if body["id"] != "record-1" {
					t.Error("wrong record ID")
				}
				fmt.Fprint(w, `{"code":0,"msg":"完成"}`)
			})
			if err := a.deployRecords(); err != nil {
				t.Fatal(err)
			}
			want := "/admin/api/nginx/deploy-restore"
			if choice == "2" {
				want = "/admin/api/nginx/deploy-record/delete"
			}
			if submitted != want {
				t.Fatalf("%s want %s", submitted, want)
			}
		})
	}
}

func TestUninstallOnlyRemovesInstalledFiles(t *testing.T) {
	root := t.TempDir()
	paths := map[string]string{"program": "binary", "unit": "service", "vk-ssl": "# vk-ssl managed launcher",
		"config.json": "config", "cert.key": "key", "backup.conf": "backup"}
	for name, data := range paths {
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := removeInstallation(filepath.Join(root, "program"), filepath.Join(root, "unit"), filepath.Join(root, "vk-ssl")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"program", "unit", "vk-ssl"} {
		if _, err := os.Stat(filepath.Join(root, name)); !os.IsNotExist(err) {
			t.Fatalf("%s not removed", name)
		}
	}
	for _, name := range []string{"config.json", "cert.key", "backup.conf"} {
		data, err := os.ReadFile(filepath.Join(root, name))
		if err != nil || string(data) != paths[name] {
			t.Fatalf("%s changed", name)
		}
	}
}

func TestInvalidZIPPreservesExistingExport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cert.zip")
	os.WriteFile(path, []byte("original"), 0600)
	a, _, _ := testApp(t, path+"\ny\n", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"code":500,"msg":"证书不存在"}`) })
	if err := a.exportCert("missing"); err == nil {
		t.Fatal("invalid ZIP accepted")
	}
	data, _ := os.ReadFile(path)
	if string(data) != "original" {
		t.Fatal("failed download overwrote original")
	}
}

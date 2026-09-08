package cli

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testApp(t *testing.T, handler http.HandlerFunc) (*app, *bytes.Buffer) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	var output bytes.Buffer
	return &app{options: options{addr: server.URL, baota: "auto"}, http: server.Client(), password: "secret", loaded: true, out: &output, errOut: &output}, &output
}

func TestLegacyUpgradeRequiresReinstallWithoutSubmittingTask(t *testing.T) {
	for _, checkOnly := range []bool{false, true} {
		calls := 0
		a, output := testApp(t, func(w http.ResponseWriter, r *http.Request) {
			calls++
			if r.Method != "GET" || r.URL.Path != "/admin/api/system/update/check" {
				t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			}
			fmt.Fprint(w, `{"code":0,"data":{"currentVersion":"2.6.0","hasUpdate":true,"requiresReinstall":true,"reinstallMessage":"请手动卸载旧程序后重新安装"}}`)
		})
		a.options.check, a.options.yes = checkOnly, true
		err := a.upgrade(context.Background())
		if checkOnly {
			if err != nil || !strings.Contains(output.String(), "手动卸载") {
				t.Fatalf("check: %v, %s", err, output.String())
			}
		} else if err == nil || !strings.Contains(err.Error(), "手动卸载") {
			t.Fatalf("upgrade: %v", err)
		}
		if calls != 1 {
			t.Fatalf("submitted an update: %d requests", calls)
		}
	}
}

func TestCLIOptionsAndNoAccidentalActions(t *testing.T) {
	o, args, err := parseOptions([]string{"cert", "export", "example.com", "--out", "cert with spaces.zip", "--config", "custom.json"})
	if err != nil || o.out != "cert with spaces.zip" || len(args) != 3 {
		t.Fatalf("parse: %+v %v %v", o, args, err)
	}
	if err := validateOptions(o, args); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--unknown"}, {"--baota", "invalid"}, {"--addr", "http://user:password@localhost"}, {"--out"}} {
		if _, _, err := parseOptions(args); err == nil {
			t.Fatalf("accepted invalid arguments: %v", args)
		}
	}
	o, args, err = parseOptions([]string{"cert", "update", "--check"})
	if err != nil {
		t.Fatal(err)
	}
	if validateOptions(o, args) == nil {
		t.Fatal("--check on cert update must not trigger a task")
	}
	if code := Run([]string{"nginx", "deploy"}, "test"); code != 2 {
		t.Fatalf("missing params exit=%d", code)
	}
	a, _ := testApp(t, func(w http.ResponseWriter, r *http.Request) { t.Error("noninteractive prompt contacted server") })
	if err := a.deployNginx(context.Background(), "example.com"); err == nil {
		t.Fatal("noninteractive deploy selected sites implicitly")
	}
	if err := a.confirm("restore"); err == nil {
		t.Fatal("noninteractive confirmation was implicit")
	}
}

func TestCredentialsReadOnlyAndVisibleConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	a := &app{options: options{config: path}}
	if a.credentials() == nil {
		t.Fatal("expected missing config error")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("CLI created config")
	}
	var submitted map[string]interface{}
	a, output := testApp(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Password") != "secret" {
			t.Error("missing authentication")
		}
		if r.Method == "POST" {
			if err := json.NewDecoder(r.Body).Decode(&submitted); err != nil {
				t.Error(err)
			}
			fmt.Fprint(w, `{"code":0,"msg":"success"}`)
			return
		}
		fmt.Fprint(w, `{"code":0,"data":{"key":"api-secret","password":"password-secret","certSaveDir":"certs","nginxDir":"","domains":[],"callbackCommand":[],"enableAPI":false,"callbackIpWhitelist":[]}}`)
	})
	if err := a.configCommand(context.Background(), []string{"show"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "api-secret") || !strings.Contains(output.String(), "password-secret") {
		t.Fatal("config values were hidden")
	}
	output.Reset()
	a.interactive = true
	a.in = bufio.NewReader(strings.NewReader("new-api-key\n"))
	if err := a.configCommand(context.Background(), []string{"edit"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "API Key [api-secret]") || strings.Contains(output.String(), "管理后台口令") || strings.Contains(output.String(), "证书保存目录") || strings.Contains(output.String(), "********") {
		t.Fatal("edit must show the current API Key and only prompt for that field")
	}
	if submitted["key"] != "new-api-key" || submitted["password"] != "password-secret" || submitted["certSaveDir"] != "certs" {
		t.Fatalf("API Key edit changed unrelated fields: %+v", submitted)
	}
}

func TestCertificateTaskFailureAndLostTask(t *testing.T) {
	for _, lost := range []bool{false, true} {
		t.Run(fmt.Sprint(lost), func(t *testing.T) {
			a, _ := testApp(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/admin/api/logs/ws":
					w.WriteHeader(404)
				case "/admin/api/cert/tasks":
					fmt.Fprint(w, `{"code":0,"data":{"taskId":"task-123"}}`)
				default:
					if lost {
						w.WriteHeader(404)
						fmt.Fprint(w, `{"code":404,"msg":"任务不存在"}`)
					} else {
						fmt.Fprint(w, `{"code":0,"data":{"taskId":"task-123","phase":"error","result":{"success":false,"message":"保存失败"}}}`)
					}
				}
			})
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			err := a.updateCerts(ctx)
			if err == nil {
				t.Fatal("failed task reported success")
			}
			if lost && !strings.Contains(err.Error(), "结果无法确认") {
				t.Fatal(err)
			}
		})
	}
}

func certZIP(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, ext := range []string{"crt", "key", "pem"} {
		w, err := z.Create("example.com." + ext)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte("certificate data"))
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestZIPDownloadAtomicCompletionAndFailures(t *testing.T) {
	data := certZIP(t)
	for _, scenario := range []string{"known", "unknown", "truncated", "invalid", "existing"} {
		t.Run(scenario, func(t *testing.T) {
			a, output := testApp(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/zip")
				if scenario != "unknown" {
					w.Header().Set("Content-Length", fmt.Sprint(len(data)))
				} else {
					w.(http.Flusher).Flush()
				}
				if scenario == "truncated" {
					w.Write(data[:20])
					return
				}
				if scenario == "invalid" {
					w.Write(bytes.Repeat([]byte{'x'}, len(data)))
					return
				}
				w.Write(data)
			})
			a.options.out = filepath.Join(t.TempDir(), "cert.zip")
			if scenario == "existing" {
				os.WriteFile(a.options.out, []byte("old"), 0600)
			}
			err := a.exportCert(context.Background(), "example.com")
			if scenario == "known" || scenario == "unknown" {
				if err != nil {
					t.Fatal(err)
				}
				got, _ := os.ReadFile(a.options.out)
				if !bytes.Equal(got, data) {
					t.Fatal("wrong ZIP")
				}
				if !strings.Contains(output.String(), "100%") {
					t.Fatal("missing completion percentage")
				}
				if scenario == "unknown" && !strings.Contains(output.String(), "大小未知") {
					t.Fatal("unknown total was fabricated")
				}
			} else {
				if err == nil {
					t.Fatal("expected failure")
				}
				if strings.Contains(output.String(), "100%") {
					t.Fatal("failed download reached 100%")
				}
				got, readErr := os.ReadFile(a.options.out)
				if scenario == "existing" {
					if string(got) != "old" {
						t.Fatal("overwrote existing file")
					}
				} else if !os.IsNotExist(readErr) {
					t.Fatal("partial output file remained")
				}
			}
			leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(a.options.out), ".vk-ssl-zip-*"))
			if len(leftovers) != 0 {
				t.Fatal("temporary file leaked")
			}
		})
	}
}

func TestProgressNonTTYAndZeroUnknownTotal(t *testing.T) {
	var b bytes.Buffer
	p := &progress{out: &b, total: 100, bucket: -1}
	for i := 0; i < 100; i++ {
		p.Write([]byte{1})
	}
	p.show(true)
	if strings.ContainsAny(b.String(), "\r\x1b") {
		t.Fatal("terminal escape in redirected output")
	}
	if lines := strings.Count(b.String(), "\n"); lines > 11 {
		t.Fatalf("progress spam: %d", lines)
	}
	if strings.Count(b.String(), "100%") != 1 {
		t.Fatal("completion percentage is not distinct")
	}
}

func TestConfigSnapshotRequiresCompletePayload(t *testing.T) {
	var input map[string]interface{}
	json.Unmarshal([]byte(`{"key":"k"}`), &input)
	if validateConfigSnapshot(input) == nil {
		t.Fatal("partial config could erase other fields")
	}
}

func TestTerminalRejectsWholeConfigApplyAndNoninteractiveSetup(t *testing.T) {
	a, _ := testApp(t, func(w http.ResponseWriter, r *http.Request) { t.Error("rejected operation contacted backend") })
	for _, cmd := range [][]string{{"config", "apply"}, {"config", "key"}, {"config", "edit"}, {"nginx", "setup"}} {
		if err := a.dispatch(context.Background(), cmd); err == nil {
			t.Fatalf("accepted unsupported operation: %v", cmd)
		}
	}
	if _, _, err := parseOptions([]string{"config", "apply", "--file", "config.json"}); err == nil {
		t.Fatal("whole-config file input is still accepted")
	}
}

const terminalConfigFixture = `{"key":"original-key","password":"keep-password","certSaveDir":"/custom/certs","nginxDir":"/old/nginx","domains":["example.com"],"callbackCommand":["echo keep"],"enableAPI":true,"callbackIpWhitelist":["127.0.0.1"]}`

func TestNginxSetupOnlyChangesNginxPath(t *testing.T) {
	for _, tc := range []struct {
		name, input, detected string
		failDetection         bool
	}{
		{"enter-detects", "\n", "/detected/nginx", false},
		{"auto-detects", "auto\n", "/detected/nginx", false},
		{"manual", "/custom path/nginx\n", "", false},
		{"detection-failure", "\n", "", true},
		{"empty-detection", "\n", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var submitted map[string]interface{}
			detected := false
			a, _ := testApp(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/admin/api/detect-nginx":
					detected = true
					if tc.failDetection {
						fmt.Fprint(w, `{"code":500,"msg":"未找到 Nginx"}`)
						return
					}
					json.NewEncoder(w).Encode(map[string]interface{}{"code": 0, "data": map[string]string{"nginxPath": tc.detected}})
				case r.URL.Path == "/admin/api/config" && r.Method == "GET":
					fmt.Fprintf(w, `{"code":0,"data":%s}`, terminalConfigFixture)
				case r.URL.Path == "/admin/api/config" && r.Method == "POST":
					if err := json.NewDecoder(r.Body).Decode(&submitted); err != nil {
						t.Error(err)
					}
					fmt.Fprint(w, `{"code":0,"msg":"success"}`)
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
			})
			a.interactive = true
			a.in = bufio.NewReader(strings.NewReader(tc.input))
			err := a.nginxCommand(context.Background(), []string{"setup"})
			if tc.name == "detection-failure" || tc.name == "empty-detection" {
				if err == nil || submitted != nil {
					t.Fatalf("failed detection saved config: %v, %+v", err, submitted)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var want map[string]interface{}
			json.Unmarshal([]byte(terminalConfigFixture), &want)
			want["nginxDir"] = tc.detected
			if tc.name == "manual" {
				want["nginxDir"] = strings.TrimSpace(tc.input)
			}
			gotJSON, _ := json.Marshal(submitted)
			wantJSON, _ := json.Marshal(want)
			if !bytes.Equal(gotJSON, wantJSON) || detected != (tc.name != "manual") {
				t.Fatalf("unexpected config: %s, detected=%v", gotJSON, detected)
			}
		})
	}
}

func TestSimplifiedMenuEditsKeyThenDetectsNginxAtOptionThree(t *testing.T) {
	var cfg map[string]interface{}
	json.Unmarshal([]byte(terminalConfigFixture), &cfg)
	saves, detections, certLists, certUpdates := 0, 0, 0, 0
	a, output := testApp(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin/api/config":
			if r.Method == "POST" {
				saves++
				if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
					t.Error(err)
				}
				fmt.Fprint(w, `{"code":0,"msg":"success"}`)
			} else {
				json.NewEncoder(w).Encode(map[string]interface{}{"code": 0, "data": cfg})
			}
		case "/admin/api/detect-nginx":
			detections++
			fmt.Fprint(w, `{"code":0,"data":{"nginxPath":"/usr/sbin/nginx"}}`)
		case "/admin/api/certs/local":
			certLists++
			fmt.Fprint(w, `{"code":0,"data":[]}`)
		case "/admin/api/logs/ws":
			w.WriteHeader(404)
		case "/admin/api/cert/tasks":
			certUpdates++
			fmt.Fprint(w, `{"code":0,"data":{"taskId":"latest"}}`)
		case "/admin/api/cert/tasks/latest":
			fmt.Fprint(w, `{"code":0,"data":{"taskId":"latest","phase":"done","result":{"success":true,"message":"完成"}}}`)
		default:
			t.Errorf("unexpected request: %s", r.URL.Path)
		}
	})
	a.interactive = true
	a.in = bufio.NewReader(strings.NewReader("2\nnew-key\n3\n\n4\n5\n0\n"))
	if err := a.menu(context.Background()); err != nil {
		t.Fatal(err)
	}
	if saves != 2 || detections != 1 || certLists != 1 || certUpdates != 1 || cfg["key"] != "new-key" || cfg["nginxDir"] != "/usr/sbin/nginx" || cfg["password"] != "keep-password" {
		t.Fatalf("wrong menu behavior: saves=%d detections=%d lists=%d updates=%d cfg=%+v", saves, detections, certLists, certUpdates, cfg)
	}
	for _, label := range []string{"2. 配置 API Key", "3. 设置 Nginx 目录", "4. 获取最新证书", "5. 本机证书列表", "6. 部署证书到 Nginx", "7. 导出证书ZIP", "8. Nginx管理", "9. 查看运行日志", "10. 程序升级", "11. 服务管理"} {
		if !strings.Contains(output.String(), label) {
			t.Fatalf("missing menu item %s", label)
		}
	}
}

func TestMenuUsesBackendAndReturnsWithoutStartingAnotherServer(t *testing.T) {
	calls := 0
	a, output := testApp(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path == "/api/cert/status" {
			fmt.Fprint(w, `{"code":0,"data":{"version":"test","isRunning":false}}`)
		} else {
			fmt.Fprint(w, `{"code":0,"data":{"scheduledExecutionTime":{"hour":3,"minute":15}}}`)
		}
	})
	a.interactive = true
	a.in = bufio.NewReader(strings.NewReader("1\n0\n"))
	if err := a.menu(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || !strings.Contains(output.String(), "03:15") {
		t.Fatalf("menu did not show backend schedule: calls=%d", calls)
	}
}

func TestInteractiveNginxSelectionPreservesExplicitBaotaChoice(t *testing.T) {
	var submitted struct {
		Servers []struct {
			ServerNames []string `json:"serverNames"`
		} `json:"servers"`
		BaotaMapping bool `json:"baotaMapping"`
	}
	a, _ := testApp(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin/api/nginx/scan-servers":
			fmt.Fprint(w, `{"code":0,"data":{"matched":[{"serverNames":["a.example.com"],"writable":true,"baotaSiteName":"a"}],"partialMatched":[{"serverNames":["b.example.com"],"writable":true}],"baotaDetected":true,"baotaMappingSafe":true}}`)
		case "/admin/api/logs/ws":
			w.WriteHeader(404)
		case "/admin/api/nginx/deploy-ssl":
			if err := json.NewDecoder(r.Body).Decode(&submitted); err != nil {
				t.Error(err)
			}
			fmt.Fprint(w, `{"code":0,"msg":"部署成功"}`)
		default:
			t.Errorf("unexpected API: %s", r.URL.Path)
		}
	})
	a.interactive = true
	a.in = bufio.NewReader(strings.NewReader("3\n2\nfalse\ny\n"))
	if err := a.deployNginx(context.Background(), "example.com"); err != nil {
		t.Fatal(err)
	}
	if len(submitted.Servers) != 1 || submitted.Servers[0].ServerNames[0] != "b.example.com" || submitted.BaotaMapping {
		t.Fatalf("wrong selection: %+v", submitted)
	}
}

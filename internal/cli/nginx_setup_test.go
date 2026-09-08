package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestAutomaticNginxSetupTestsBeforeSavingAndPreservesConfig(t *testing.T) {
	for _, tc := range []struct {
		name, detected, existing                               string
		detectFailure, testFailure, missingResult, saveFailure bool
		changedDuringTest                                      bool
	}{
		{name: "valid-path-with-spaces", detected: "/custom nginx/sbin/nginx"},
		{name: "already-configured", existing: "/custom/nginx"},
		{name: "not-detected", detectFailure: true},
		{name: "empty-detected-path", detected: "  "},
		{name: "invalid-nginx-config", detected: "/usr/sbin/nginx", testFailure: true},
		{name: "missing-test-result", detected: "/usr/sbin/nginx", missingResult: true},
		{name: "save-failure", detected: "/usr/sbin/nginx", saveFailure: true},
		{name: "configured-during-test", detected: "/usr/sbin/nginx", changedDuringTest: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cfg, submitted map[string]interface{}
			if err := json.Unmarshal([]byte(terminalConfigFixture), &cfg); err != nil {
				t.Fatal(err)
			}
			cfg["nginxDir"] = tc.existing
			var calls []string
			a, output := testApp(t, func(w http.ResponseWriter, r *http.Request) {
				calls = append(calls, r.Method+" "+r.URL.Path)
				switch {
				case r.Method == "GET" && r.URL.Path == "/admin/api/config":
					json.NewEncoder(w).Encode(map[string]interface{}{"code": 0, "data": cfg})
				case r.Method == "GET" && r.URL.Path == "/admin/api/detect-nginx":
					if tc.detectFailure {
						fmt.Fprint(w, `{"code":500,"msg":"未找到 Nginx"}`)
						return
					}
					json.NewEncoder(w).Encode(map[string]interface{}{"code": 0, "data": map[string]string{"nginxPath": tc.detected}})
				case r.Method == "POST" && r.URL.Path == "/admin/api/test-nginx":
					var body map[string]string
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["nginxPath"] != tc.detected {
						t.Errorf("wrong path sent for validation: %v, %v", body, err)
					}
					if tc.testFailure {
						fmt.Fprint(w, `{"code":500,"msg":"Nginx配置测试失败"}`)
						return
					}
					if tc.missingResult {
						fmt.Fprint(w, `{"code":0,"data":{}}`)
						return
					}
					// A Web edit while testing must survive the subsequent save.
					cfg["key"] = "changed-during-test"
					cfg["certSaveDir"] = "/updated certificate directory"
					if tc.changedDuringTest {
						cfg["nginxDir"] = "/manually/selected/nginx"
					}
					fmt.Fprint(w, `{"code":0,"data":{"code":0,"success":true}}`)
				case r.Method == "POST" && r.URL.Path == "/admin/api/config":
					if err := json.NewDecoder(r.Body).Decode(&submitted); err != nil {
						t.Error(err)
					}
					if tc.saveFailure {
						fmt.Fprint(w, `{"code":500,"msg":"无法保存配置"}`)
						return
					}
					fmt.Fprint(w, `{"code":0,"msg":"success"}`)
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
			})
			o, commands, err := parseOptions([]string{"nginx", "setup", "--auto"})
			if err != nil {
				t.Fatal(err)
			}
			if err := validateOptions(o, commands); err != nil {
				t.Fatal(err)
			}
			a.options.auto = o.auto
			// No terminal or input reader: installer calls must never prompt.
			err = a.dispatch(context.Background(), commands)
			wantError := tc.existing == "" && (tc.detectFailure || strings.TrimSpace(tc.detected) == "" || tc.testFailure || tc.missingResult || tc.saveFailure)
			if (err != nil) != wantError {
				t.Fatalf("result=%v, output=%s", err, output.String())
			}
			wantSave := tc.existing == "" && !tc.detectFailure && strings.TrimSpace(tc.detected) != "" && !tc.testFailure && !tc.missingResult && !tc.changedDuringTest
			if (submitted != nil) != wantSave {
				t.Fatalf("unexpected config write: %v; calls=%v", submitted, calls)
			}
			if wantSave {
				cfg["nginxDir"] = tc.detected
				if !reflect.DeepEqual(submitted, cfg) {
					t.Fatalf("unrelated or recent settings lost: got=%v want=%v", submitted, cfg)
				}
				wantCalls := []string{"GET /admin/api/config", "GET /admin/api/detect-nginx", "POST /admin/api/test-nginx", "GET /admin/api/config", "POST /admin/api/config"}
				if !reflect.DeepEqual(calls, wantCalls) {
					t.Fatalf("saved before testing or refreshing config: %v", calls)
				}
			}
			if tc.existing != "" && len(calls) != 1 {
				t.Fatalf("existing path should skip auto-detection: %v", calls)
			}
			if wantError && strings.Contains(output.String(), "已自动设置路径") {
				t.Fatal("failed setup reported success")
			}
		})
	}
}

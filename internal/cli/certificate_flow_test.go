package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestFirstAPIKeySaveFetchesCertificatesAndListsAfterSuccess(t *testing.T) {
	for _, tc := range []struct {
		name, initialKey, input                  string
		wantSave, wantFetch, saveFail, fetchFail bool
	}{
		{"first-key", "", "new-key\n", true, true, false, false},
		{"whitespace-key", " \t ", "new-key\n", true, true, false, false},
		{"replace-key", "old-key", "new-key\n", true, false, false, false},
		{"keep-key", "old-key", "\n", false, false, false, false},
		{"keep-empty", "", "\n", false, false, false, false},
		{"clear-key", "old-key", "-\n", true, false, false, false},
		{"clear-empty", "", "-\n", true, false, false, false},
		{"save-fails", "", "new-key\n", true, false, true, false},
		{"fetch-fails-after-save", "", "new-key\n", true, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cfg, submitted map[string]interface{}
			json.Unmarshal([]byte(terminalConfigFixture), &cfg)
			cfg["key"] = tc.initialKey
			var calls []string
			fetches, lists := 0, 0
			a, output := testApp(t, func(w http.ResponseWriter, r *http.Request) {
				calls = append(calls, r.Method+" "+r.URL.Path)
				switch r.URL.Path {
				case "/admin/api/config":
					if r.Method == "GET" {
						json.NewEncoder(w).Encode(map[string]interface{}{"code": 0, "data": cfg})
						return
					}
					if err := json.NewDecoder(r.Body).Decode(&submitted); err != nil {
						t.Error(err)
					}
					if tc.saveFail {
						fmt.Fprint(w, `{"code":500,"msg":"保存失败"}`)
						return
					}
					cfg = submitted
					fmt.Fprint(w, `{"code":0,"msg":"配置保存成功"}`)
				case "/admin/api/logs/ws":
					w.WriteHeader(404)
				case "/admin/api/cert/tasks":
					fetches++
					if cfg["key"] != "new-key" {
						t.Error("fetch started before API Key was saved")
					}
					fmt.Fprint(w, `{"code":0,"data":{"taskId":"initial-fetch"}}`)
				case "/admin/api/cert/tasks/initial-fetch":
					fmt.Fprintf(w, `{"code":0,"data":{"result":{"success":%v,"message":"获取结果"}}}`, !tc.fetchFail)
				case "/admin/api/certs/local":
					lists++
					json.NewEncoder(w).Encode(map[string]interface{}{"code": 0, "data": selectionCertificates()})
				default:
					t.Errorf("unexpected request: %s", r.URL.Path)
				}
			})
			a.interactive = true
			a.in = bufio.NewReader(strings.NewReader(tc.input))
			err := a.configCommand(context.Background(), []string{"key"})
			if (err != nil) != (tc.saveFail || tc.fetchFail) {
				t.Fatalf("unexpected result: %v", err)
			}
			if (submitted != nil) != tc.wantSave || (fetches == 1) != tc.wantFetch || fetches > 1 {
				t.Fatalf("unexpected save/fetch: submitted=%v, fetches=%d, calls=%v", submitted, fetches, calls)
			}
			if tc.wantSave {
				var want map[string]interface{}
				json.Unmarshal([]byte(terminalConfigFixture), &want)
				want["key"] = strings.TrimSpace(tc.input)
				if want["key"] == "-" {
					want["key"] = ""
				}
				if !reflect.DeepEqual(submitted, want) {
					t.Fatalf("unrelated config was changed: %v", submitted)
				}
			}
			if tc.fetchFail && cfg["key"] != "new-key" {
				t.Fatal("failed certificate fetch reverted the saved key")
			}
			if tc.wantFetch && !tc.fetchFail {
				wantCalls := []string{"GET /admin/api/config", "GET /admin/api/config", "POST /admin/api/config", "GET /admin/api/logs/ws", "POST /admin/api/cert/tasks", "GET /admin/api/cert/tasks/initial-fetch", "GET /admin/api/certs/local"}
				if !reflect.DeepEqual(calls, wantCalls) {
					t.Fatalf("incorrect first-setup sequence: %v", calls)
				}
				wantNumbers := map[int]string{1: "a.example.com", 2: "b.example.com", 3: "z.example.com"}
				if lists != 1 || !reflect.DeepEqual(numberedCertificates(output.String()), wantNumbers) {
					t.Fatalf("missing numbered certificate list: %s", output.String())
				}
			} else if lists != 0 {
				t.Fatal("certificate list was shown without a successful fetch")
			}
		})
	}
}

func TestFetchCertificateMenuListsOnlyCompletedSuccessfulTask(t *testing.T) {
	for _, scenario := range []string{"success", "fetch-fails", "list-fails"} {
		t.Run(scenario, func(t *testing.T) {
			polls, lists := 0, 0
			a, output := testApp(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/admin/api/logs/ws":
					w.WriteHeader(404)
				case "/admin/api/cert/tasks":
					fmt.Fprint(w, `{"code":0,"data":{"taskId":"menu-fetch"}}`)
				case "/admin/api/cert/tasks/menu-fetch":
					polls++
					if polls == 1 {
						fmt.Fprint(w, `{"code":0,"data":{"phase":"running"}}`)
						return
					}
					fmt.Fprintf(w, `{"code":0,"data":{"result":{"success":%v,"message":"获取结果"}}}`, scenario != "fetch-fails")
				case "/admin/api/certs/local":
					lists++
					if polls != 2 {
						t.Error("list requested before task completion")
					}
					if scenario == "list-fails" {
						fmt.Fprint(w, `{"code":500,"msg":"列表读取失败"}`)
						return
					}
					json.NewEncoder(w).Encode(map[string]interface{}{"code": 0, "data": selectionCertificates()})
				default:
					t.Errorf("unexpected request: %s", r.URL.Path)
				}
			})
			a.interactive = true
			a.in = bufio.NewReader(strings.NewReader("3\n0\n"))
			if err := a.menu(context.Background()); err != nil {
				t.Fatal(err)
			}
			if polls != 2 || (lists == 1) != (scenario != "fetch-fails") {
				t.Fatalf("wrong menu sequence: polls=%d lists=%d", polls, lists)
			}
			if scenario == "success" && len(numberedCertificates(output.String())) != 3 {
				t.Fatalf("menu did not automatically show certificates: %s", output.String())
			}
			if scenario == "list-fails" && !strings.Contains(output.String(), "获取最新证书已完成，但读取本机证书列表失败") {
				t.Fatalf("list failure should not be mistaken for a failed fetch: %s", output.String())
			}
		})
	}
}

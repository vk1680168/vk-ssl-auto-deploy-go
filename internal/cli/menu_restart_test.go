package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

type upgradeTransport func(*http.Request) (*http.Response, error)

func (f upgradeTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestUpgradeOnlyQueuesMenuRestartAfterVerifiedLocalCompletion(t *testing.T) {
	for _, tc := range []struct {
		name, addr, current, task, phase, backend, wantRestart string
		wantError                                              bool
	}{
		{"local-update", "http://127.0.0.1:18001", "3.0.5", "job", "done", "3.0.6", "3.0.6", false},
		{"same-terminal-version", "http://127.0.0.1:18001", "v3.0.6", "job", "done", "3.0.6", "", false},
		{"remote-update", "https://remote.example.com", "3.0.5", "job", "done", "3.0.6", "", false},
		{"failed-update", "http://127.0.0.1:18001", "3.0.5", "job", "error", "3.0.6", "", true},
		{"wrong-task", "http://127.0.0.1:18001", "3.0.5", "other-job", "done", "3.0.6", "", true},
		{"wrong-backend-version", "http://127.0.0.1:18001", "3.0.5", "job", "done", "3.0.5", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, output := testApp(t, func(http.ResponseWriter, *http.Request) { t.Fatal("unexpected real HTTP request") })
			a.options.addr, a.version = tc.addr, tc.current
			a.http.Transport = upgradeTransport(func(r *http.Request) (*http.Response, error) {
				body := ""
				switch r.URL.Path {
				case "/admin/api/system/update/state":
					body = fmt.Sprintf(`{"code":0,"data":{"hasState":true,"state":{"taskId":%q,"phase":%q,"message":"任务结果"}}}`, tc.task, tc.phase)
				case "/api/cert/status":
					body = fmt.Sprintf(`{"code":0,"data":{"version":%q}}`, tc.backend)
				default:
					t.Fatalf("unexpected API: %s", r.URL.Path)
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
			})
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			err := a.waitUpgrade(ctx, "job", "v3.0.6")
			if (err != nil) != tc.wantError || a.upgradedVersion != tc.wantRestart {
				t.Fatalf("completion error=%v, queued version=%q, want=%q", err, a.upgradedVersion, tc.wantRestart)
			}
			if tc.wantError && strings.Contains(output.String(), "[SUCCESS]") {
				t.Fatal("unverified update reported success")
			}
		})
	}
}

func TestMenuRestartPreservesConnectionSettingsAndUsesNewExecutable(t *testing.T) {
	a, _ := testApp(t, func(http.ResponseWriter, *http.Request) { t.Fatal("restart contacted backend") })
	a.version = "3.0.5"
	a.executablePath = filepath.Join(t.TempDir(), "custom install", "vk-ssl-auto-deploy")
	a.options.config = filepath.Join("relative config", "config.json")
	a.options.addr = "http://127.0.0.1:19001"
	a.options.timeout = 37 * time.Second
	a.options.yes = true
	a.options.check = true
	a.password = "do-not-copy-password-into-arguments"
	t.Setenv("VK_SSL_RESTART_FIXTURE", "preserve-environment")
	var inspected, replaced string
	var arguments, environment []string
	a.restartOps = &menuRestartOps{
		version: func(_ context.Context, path string) (string, error) {
			inspected = path
			return "v3.0.6", nil
		},
		replace: func(path string, args, env []string) error {
			replaced, arguments, environment = path, args, env
			return nil
		},
	}
	if err := a.restartMenu(context.Background(), "3.0.6"); err != nil {
		t.Fatal(err)
	}
	config, _ := filepath.Abs(a.options.config)
	want := []string{a.executablePath, "cli", "--config", config, "--addr", a.options.addr, "--timeout", "37s"}
	if inspected != a.executablePath || replaced != a.executablePath || !reflect.DeepEqual(arguments, want) {
		t.Fatalf("restart path=%q inspected=%q args=%v", replaced, inspected, arguments)
	}
	if !strings.Contains(strings.Join(environment, "\n"), "VK_SSL_RESTART_FIXTURE=preserve-environment") {
		t.Fatal("restart lost environment")
	}
	if a.version == "3.0.6" {
		t.Fatal("old process version was relabeled instead of replacing the executable")
	}
}

func TestMenuRestartRefusesMissingOldOrUnreadableExecutable(t *testing.T) {
	for _, tc := range []struct{ name, path, version string }{
		{"missing-path", "", "3.0.6"},
		{"old-binary", "program", "3.0.5"},
		{"probe-failure", "program", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := testApp(t, func(http.ResponseWriter, *http.Request) {})
			a.executablePath = tc.path
			a.restartOps = &menuRestartOps{
				version: func(context.Context, string) (string, error) {
					if tc.version == "" {
						return "", os.ErrNotExist
					}
					return tc.version, nil
				},
				replace: func(string, []string, []string) error { t.Fatal("unverified executable was started"); return nil },
			}
			if err := a.restartMenu(context.Background(), "3.0.6"); err == nil || !strings.Contains(err.Error(), "后台已升级") {
				t.Fatalf("restart error=%v", err)
			}
		})
	}
}

func TestMenuRestartReportsExecFailureAndHonorsCancellation(t *testing.T) {
	a, _ := testApp(t, func(http.ResponseWriter, *http.Request) {})
	a.executablePath = "program"
	a.options.timeout = time.Minute
	calls := 0
	a.restartOps = &menuRestartOps{
		version: func(context.Context, string) (string, error) { return "3.0.6", nil },
		replace: func(string, []string, []string) error { calls++; return errors.New("exec failed") },
	}
	if err := a.restartMenu(context.Background(), "3.0.6"); err == nil || !strings.Contains(err.Error(), "自动切换终端失败") {
		t.Fatalf("exec error=%v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := a.restartMenu(ctx, "3.0.6"); !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("cancelled restart error=%v, exec calls=%d", err, calls)
	}
}

func TestTerminalVersionProbeParsesInstalledBinaryOutput(t *testing.T) {
	for _, value := range []string{"3.0.6", "v3.0.6", "3.0.6-rc.1"} {
		version, err := parseTerminalVersion("vk-ssl-auto-deploy-go " + value + " (built at test)\n")
		if err != nil || version != value {
			t.Fatalf("version=%q, %v", version, err)
		}
	}
	for _, output := range []string{"", "3.0.6", "other-program 3.0.6 (built at test)", "vk-ssl-auto-deploy-go 3.0.6 (built at "} {
		if _, err := parseTerminalVersion(output); err == nil {
			t.Fatalf("accepted invalid program identity: %q", output)
		}
	}
}

func TestMenuExitsOldLoopWhenSwitchingToUpdatedExecutable(t *testing.T) {
	a, output := testApp(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/api/certs/local" {
			t.Fatalf("unexpected API: %s", r.URL.Path)
		}
		fmt.Fprint(w, `{"code":0,"data":[]}`)
	})
	a.version, a.upgradedVersion, a.executablePath = "3.0.5", "3.0.6", "updated-program"
	a.interactive = true
	a.options.timeout = time.Minute
	a.in = bufio.NewReader(strings.NewReader("4\n0\n"))
	calls := 0
	a.restartOps = &menuRestartOps{
		version: func(context.Context, string) (string, error) { return "3.0.6", nil },
		replace: func(string, []string, []string) error { calls++; return nil },
	}
	if err := a.menu(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || strings.Count(output.String(), "VK SSL 终端管理") != 1 {
		t.Fatalf("old menu resumed after restart: calls=%d, output=%s", calls, output.String())
	}
}

func TestUpgradeFromMenuSwitchesAfterBackendVersionVerification(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("upgrade entrypoint is Linux-only")
	}
	a, output := testApp(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin/api/system/update/check":
			fmt.Fprint(w, `{"code":0,"data":{"currentVersion":"3.0.5","latestVersion":"3.0.6","hasUpdate":true}}`)
		case "/admin/api/system/update/execute":
			fmt.Fprint(w, `{"code":0,"data":{"taskId":"job","targetVersion":"3.0.6"}}`)
		case "/admin/api/system/update/state":
			fmt.Fprint(w, `{"code":0,"data":{"hasState":true,"state":{"taskId":"job","phase":"done"}}}`)
		case "/api/cert/status":
			fmt.Fprint(w, `{"code":0,"data":{"version":"3.0.6"}}`)
		default:
			t.Fatalf("unexpected API: %s", r.URL.Path)
		}
	})
	a.version, a.executablePath = "3.0.5", "updated-program"
	a.options.yes, a.interactive, a.options.timeout = true, true, time.Minute
	a.in = bufio.NewReader(strings.NewReader("8\n"))
	calls := 0
	a.restartOps = &menuRestartOps{
		version: func(context.Context, string) (string, error) { return "3.0.6", nil },
		replace: func(string, []string, []string) error { calls++; return nil },
	}
	if err := a.menu(context.Background()); err != nil || calls != 1 {
		t.Fatalf("menu upgrade error=%v, restart calls=%d", err, calls)
	}
	if strings.Count(output.String(), "VK SSL 终端管理") != 1 || !strings.Contains(output.String(), "更新完成，后台版本: 3.0.6") {
		t.Fatalf("stale menu after successful upgrade: %s", output.String())
	}
}

package service

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestAutoUpdateMinimumVersion(t *testing.T) {
	for _, tc := range []struct {
		version               string
		supported, recognized bool
	}{
		{"2.6.0", false, true}, {"2.9.9", false, true}, {"v2.9.9", false, true},
		{"3.0.0-rc.1", false, true}, {"v3.0.0-rc.1+build.1", false, true},
		{"3.0.0", true, true}, {"v3.0.0", true, true}, {"3.0.0+build.1", true, true},
		{"3.0.1-rc.1", true, true}, {"3.10.0", true, true}, {"10.0.0", true, true},
		{"", false, false}, {"dev", false, false}, {"3.0", false, false}, {"03.0.0", false, false},
		{"3.0.0-", false, false}, {"3.0.0 garbage", false, false},
	} {
		t.Run(tc.version, func(t *testing.T) {
			supported, recognized := autoUpdateVersion(tc.version)
			if supported != tc.supported || recognized != tc.recognized {
				t.Fatalf("gate(%q) = %v, %v", tc.version, supported, recognized)
			}
			s := NewUpdateService(tc.version)
			if supported {
				if s.ReinstallMessage() != "" {
					t.Fatal(s.ReinstallMessage())
				}
				return
			}
			if !strings.Contains(s.ReinstallMessage(), "手动卸载旧程序后重新安装") {
				t.Fatal("missing reinstall guidance")
			}
			// Rejection must precede network, platform checks, locks and process launch.
			s.packageJSONURL = ":invalid"
			check, err := s.Check(context.Background())
			if err != nil || !check.RequiresReinstall || check.ReinstallMessage != s.ReinstallMessage() {
				t.Fatalf("check: %+v, %v", check, err)
			}
			if id, err := s.StartUpdateJob(context.Background(), "3.0.0", "invalid", ""); id != "" || err == nil || err.Error() != s.ReinstallMessage() {
				t.Fatalf("start: %q, %v", id, err)
			}
		})
	}
}

func TestSupportedVersionStillChecksForUpdates(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		fmt.Fprint(w, `{"version":"3.1.0"}`)
	}))
	defer srv.Close()
	s := NewUpdateService("3.0.0")
	s.packageJSONURL = srv.URL
	for i := 0; i < 2; i++ {
		check, err := s.Check(context.Background())
		if err != nil || check.RequiresReinstall || check.ReinstallMessage != "" || !check.HasUpdate || check.LatestVersion != "3.1.0" {
			t.Fatalf("check: %+v, %v", check, err)
		}
	}
	if calls != 1 {
		t.Fatalf("cache requests = %d", calls)
	}
}

func TestUpdateEnvironmentConfigSurvivesDifferentWorkingDirectory(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "config with spaces.json")
	if err := os.WriteFile(path, []byte("original configuration"), 0600); err != nil {
		t.Fatal(err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	serviceDir := filepath.Join(root, "service working directory")
	if err := os.Mkdir(serviceDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(serviceDir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(cwd)
	relative, err := filepath.Rel(serviceDir, path)
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{path, relative, "." + string(filepath.Separator) + relative} {
		args, err := updateEnvironment("job", "3.1.0", "http://127.0.0.1:18001", input)
		if err != nil {
			t.Fatal(err)
		}
		var resolved string
		for _, arg := range args {
			if strings.HasPrefix(arg, "--setenv=VK_SSL_CONFIG_PATH=") {
				resolved = strings.TrimPrefix(arg, "--setenv=VK_SSL_CONFIG_PATH=")
			}
		}
		if !filepath.IsAbs(resolved) {
			t.Fatalf("relative worker config: %q", resolved)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestUpdateConfigWorker$")
		cmd.Dir = t.TempDir()
		cmd.Env = append(os.Environ(), "VK_SSL_TEST_CONFIG_WORKER="+resolved)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("worker: %v: %s", err, output)
		}
	}
	if _, err := updateEnvironment("job", "3.1.0", "", ""); err == nil {
		t.Fatal("accepted empty config path")
	}
}

func TestUpdateConfigWorker(t *testing.T) {
	path := os.Getenv("VK_SSL_TEST_CONFIG_WORKER")
	if path == "" {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "original configuration" {
		t.Fatalf("wrong config: %q, %v", data, err)
	}
}

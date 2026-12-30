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
	"time"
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
			s.sites = []string{":invalid"}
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

func TestSelfHostedUpdate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/vk-ssl/package.json" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		fmt.Fprint(w, `{"version":"3.1.4"}`)
	}))
	defer srv.Close()
	base := srv.URL + "/vk-ssl"
	t.Setenv("VK_SSL_DOWNLOAD_BASE", base+"/")
	s := NewUpdateService("3.1.3")
	check, err := s.Check(context.Background())
	if err != nil || !check.HasUpdate || check.SourceURL != base+"/package.json" {
		t.Fatalf("check: %+v, %v", check, err)
	}
	args, err := s.updateEnvironment("job", check.LatestVersion, "http://localhost", "config.json")
	if err != nil || !strings.Contains(strings.Join(args, "\n"), "--setenv=VK_SSL_DOWNLOAD_BASE="+base+"\n") {
		t.Fatalf("update environment: %v, %v", args, err)
	}
	if s.UpdateCommand() != "curl -fsSL '"+base+"'/update.sh | VK_SSL_DOWNLOAD_BASE='"+base+"' bash" {
		t.Fatal(s.UpdateCommand())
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
	s.sites = []string{srv.URL}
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

func TestUpdateCheckDoesNotForwardProxyReferer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/package.json":
			http.Redirect(w, r, "/raw/package.json?signature=public-file", http.StatusFound)
		case "/raw/package.json":
			if r.Referer() != "" {
				http.Redirect(w, r, "/favicon.ico", http.StatusFound)
				return
			}
			if r.URL.Query().Get("signature") != "public-file" {
				t.Error("redirect lost the signed download query")
			}
			fmt.Fprint(w, `{"version":"3.1.0"}`)
		case "/favicon.ico":
			http.Error(w, "invalid Referer header", http.StatusForbidden)
		default:
			t.Errorf("unexpected request: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	s := NewUpdateService("3.0.3")
	s.sites = []string{srv.URL}
	check, err := s.Check(context.Background())
	if err != nil || !check.HasUpdate || check.LatestVersion != "3.1.0" {
		t.Fatalf("redirected update check: %+v, %v", check, err)
	}
}

func TestUpdateCheckRetriesAfterFailure(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			http.Error(w, "invalid Referer header", http.StatusForbidden)
			return
		}
		fmt.Fprint(w, `{"version":"3.1.0"}`)
	}))
	defer srv.Close()
	s := NewUpdateService("3.0.3")
	s.sites = []string{srv.URL}
	if _, err := s.Check(context.Background()); err == nil {
		t.Fatal("failed download reported success")
	}
	check, err := s.Check(context.Background())
	if err != nil || !check.HasUpdate || calls != 2 {
		t.Fatalf("failed check was cached: calls=%d, result=%+v, err=%v", calls, check, err)
	}
}

func TestUpdateCheckLimitsRedirects(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		http.Redirect(w, r, "/package.json", http.StatusFound)
	}))
	defer srv.Close()
	if _, err := fetchLatestVersionFromPackageJSON(context.Background(), srv.URL); err == nil {
		t.Fatal("redirect loop reported success")
	}
	if calls != 10 {
		t.Fatalf("redirect limit: requests=%d, want 10", calls)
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
		args, err := NewUpdateService("3.0.0").updateEnvironment("job", "3.1.0", "http://127.0.0.1:18001", input)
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
	if _, err := NewUpdateService("3.0.0").updateEnvironment("job", "3.1.0", "", ""); err == nil {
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

func TestDownloadSiteOrder(t *testing.T) {
	for _, pair := range [][2]string{{primaryDownloadBase, cdnDownloadBase}, {cdnDownloadBase, primaryDownloadBase}} {
		t.Setenv("VK_SSL_DOWNLOAD_BASE", pair[0]+"/")
		s := NewUpdateService("3.2.0")
		if len(s.sites) != 2 || s.sites[1] != pair[1] || !strings.Contains(s.UpdateCommand(), pair[0]) {
			t.Fatal(s.UpdateCommand())
		}
	}
	if got := downloadSites(primaryDownloadBase + "/private"); len(got) != 1 {
		t.Fatalf("unexpected public fallback: %v", got)
	}
}

func TestUpdateFailoverAndRecovery(t *testing.T) {
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.URL.Path)
		switch len(calls) {
		case 1:
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		case 4:
			fmt.Fprint(w, `{"version":"bad"}`)
		default:
			fmt.Fprint(w, `{"version":"3.2.1"}`)
		}
	}))
	defer srv.Close()
	a, b := srv.URL+"/main", srv.URL+"/cdn"
	s := NewUpdateService("3.2.0")
	s.sites = []string{a, b}
	for _, want := range []string{b, b, a} {
		s.lastChecked = time.Time{}
		check, err := s.Check(context.Background())
		if err != nil || check.SourceURL != want+"/package.json" || !check.HasUpdate {
			t.Fatalf("result: %+v, err: %v", check, err)
		}
		args, err := s.updateEnvironment("job", check.LatestVersion, "http://localhost", "config.json")
		if err != nil || !strings.Contains(strings.Join(args, "\n"), "--setenv=VK_SSL_DOWNLOAD_BASE="+want+"\n--setenv=VK_SSL_DOWNLOAD_FALLBACK="+s.sites[1]+"\n") {
			t.Fatalf("worker sites: %v, %v", args, err)
		}
	}
	if strings.Join(calls, ",") != "/main/package.json,/cdn/package.json,/cdn/package.json,/cdn/package.json,/main/package.json" {
		t.Fatal(calls)
	}
}

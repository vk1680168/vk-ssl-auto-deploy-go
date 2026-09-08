package cli

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vk-ssl-auto-deploy-go/internal/config"
	"vk-ssl-auto-deploy-go/internal/service"
)

type fakeRunner struct {
	active bool
	calls  []string
	start  func() error
	stop   func() error
}

func (f *fakeRunner) Output(ctx context.Context, name string, args ...string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	if name != "systemctl" {
		return "", nil
	}
	switch args[0] {
	case "is-active":
		if f.active {
			return "active", nil
		}
		return "inactive", errors.New("inactive")
	case "start", "restart":
		if f.start != nil {
			if err := f.start(); err != nil {
				return "", err
			}
		}
		f.active = true
	case "stop":
		f.active = false
		if f.stop != nil {
			return "", f.stop()
		}
	}
	return "", nil
}
func (f *fakeRunner) Stream(context.Context, io.Writer, string, ...string) error { return nil }

func testApp(t *testing.T, input string, handler http.HandlerFunc) (*App, *bytes.Buffer, *fakeRunner) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if handler != nil {
		server := httptest.NewServer(handler)
		t.Cleanup(server.Close)
		u, _ := url.Parse(server.URL)
		port, _ := strconv.Atoi(u.Port())
		if err := c.Edit(func(v *config.Values) error { v.Port = port; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	out := &bytes.Buffer{}
	runner := &fakeRunner{}
	a := &App{in: bufio.NewReader(strings.NewReader(input)), out: out, configPath: path, version: "test",
		host: "127.0.0.1", runner: runner, api: newAPIClient(), lock: func() (func(), error) { return func() {}, nil }}
	return a, out, runner
}

func TestMenuNavigationEOFAndVisibleSecrets(t *testing.T) {
	a, out, runner := testApp(t, "x\n2\n1\nfull-api-key\n4\nfull-password\n0\n0\n", nil)
	if err := a.menu(); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"无效选项", "full-api-key", "full-password", "API Key", "后台口令"} {
		if !strings.Contains(out.String(), s) {
			t.Fatalf("missing %s in %s", s, out)
		}
	}
	c, _ := a.readConfig()
	if c.GetKey() != "full-api-key" || c.GetPassword() != "full-password" {
		t.Fatal("input was not saved")
	}
	for _, call := range runner.calls {
		if strings.Contains(call, "start") {
			t.Fatal("menu started service")
		}
	}
	a.in = bufio.NewReader(strings.NewReader(""))
	if err := a.menu(); err != nil {
		t.Fatal(err)
	}
	if err := checkTerminal(false, true); err == nil {
		t.Fatal("non-TTY allowed")
	}
}

func TestKeepClearAndCancel(t *testing.T) {
	a, _, runner := testApp(t, "\n:clear\nn\n", nil)
	_, changed, err := a.editValue(configFields[0])
	if err != nil || changed {
		t.Fatal("blank edited value")
	}
	value, changed, err := a.editValue(configFields[0])
	if err != nil || !changed || value != "" {
		t.Fatal("clear failed")
	}
	if err := a.uninstall(); err != nil {
		t.Fatal(err)
	}
	if len(runner.calls) > 0 {
		t.Fatal("cancelled uninstall ran commands")
	}
}

func TestAPIAuthBusinessErrorsAndNoRetry(t *testing.T) {
	var calls atomic.Int32
	a, _, _ := testApp(t, "", func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("X-Password") != "admin@123456" {
			t.Error("missing auth")
		}
		switch r.URL.Path {
		case "/timeout":
			time.Sleep(80 * time.Millisecond)
			fmt.Fprint(w, `{"code":0}`)
		case "/bad":
			fmt.Fprint(w, `{"code":500,"msg":"部署失败","error":"配置已变化"}`)
		case "/http":
			w.WriteHeader(401)
			fmt.Fprint(w, `{"code":401,"msg":"口令错误"}`)
		case "/invalid":
			fmt.Fprint(w, `{"msg":"missing code"}`)
		default:
			fmt.Fprint(w, `{"code":0,"data":{"value":"ok"}}`)
		}
	})
	for _, path := range []string{"/bad", "/http", "/invalid"} {
		if _, err := a.call("POST", path, map[string]string{"fileName": "test"}, nil); err == nil {
			t.Fatalf("accepted %s", path)
		}
	}
	before := calls.Load()
	if _, err := a.callTimeout("POST", "/timeout", nil, nil, 20*time.Millisecond); err == nil {
		t.Fatal("timeout succeeded")
	}
	// Wait for the single handler to finish; the client must not resubmit.
	time.Sleep(100 * time.Millisecond)
	if calls.Load() != before+1 {
		t.Fatalf("mutation retried %d times", calls.Load()-before)
	}
}
func TestAPIUnavailable(t *testing.T) {
	a, _, _ := testApp(t, "", nil)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	c, _ := a.readConfig()
	c.Edit(func(v *config.Values) error { v.Port = port; return nil })
	if _, err := a.callTimeout("GET", "/api/cert/status", nil, nil, time.Second); err == nil {
		t.Fatal("unavailable service accepted")
	}
}

func TestCertListAndZIPExport(t *testing.T) {
	var zipped bytes.Buffer
	z := zip.NewWriter(&zipped)
	f, _ := z.Create("example.key")
	f.Write([]byte("key"))
	z.Close()
	target := filepath.Join(t.TempDir(), "certificate.zip")
	a, out, _ := testApp(t, target+"\n", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "download") {
			w.Header().Set("Content-Type", "application/zip")
			w.Write(zipped.Bytes())
			return
		}
		fmt.Fprint(w, `{"code":0,"autoRenewalExpireTimeAvailable":false,"data":[{"domain":"later","domains":["later"],"remainingDays":30},{"domain":"early","domains":["early"],"remainingDays":2}]}`)
	})
	list, err := a.loadCerts()
	if err != nil {
		t.Fatal(err)
	}
	if list.items[0].Domain != "early" {
		t.Fatal("list not sorted")
	}
	visible := a.showCerts(list, "EARLY")
	if len(visible) != 1 || !strings.Contains(out.String(), "暂不可用") {
		t.Fatal("filter or unavailable renewal incorrect")
	}
	if err := a.exportCert("example"); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(target)
	if !bytes.Equal(data, zipped.Bytes()) {
		t.Fatal("invalid export")
	}
	if info, _ := os.Stat(target); info.Mode().Perm()&0077 != 0 && os.PathSeparator == '/' {
		t.Fatal("insecure export permissions")
	}
	// Existing export stays intact when overwrite is cancelled.
	a.in = bufio.NewReader(strings.NewReader(target + "\nn\n"))
	if err := a.exportCert("example"); err != nil {
		t.Fatal(err)
	}
}

func TestSelectionsAndBaotaDefaults(t *testing.T) {
	full := service.NginxServerBlock{MatchLevel: "full", Writable: true, BaotaSiteName: "a"}
	partial := service.NginxServerBlock{MatchLevel: "partial", Writable: true}
	unmatched := service.NginxServerBlock{MatchLevel: "none", Writable: true}
	redirect := full
	redirect.RedirectOnly = true
	sites := []service.NginxServerBlock{full, partial, unmatched, redirect}
	picked, err := parseSelection("1,2,1", sites)
	if err != nil || len(picked) != 2 {
		t.Fatal("multiselect failed")
	}
	for _, s := range []string{"", "3", "4", "5", "x"} {
		if _, err := parseSelection(s, sites); err == nil {
			t.Fatalf("accepted %q", s)
		}
	}
	scan := scanResult{Matched: []service.NginxServerBlock{full}, BaotaDetected: true, BaotaMappingSafe: true}
	if !baotaDefault(scan) {
		t.Fatal("safe baota not defaulted")
	}
	scan.BaotaMappingSafe = false
	if baotaDefault(scan) {
		t.Fatal("unsafe mapping defaulted")
	}
	scan.BaotaMappingSafe = true
	scan.Matched = nil
	if baotaDefault(scan) {
		t.Fatal("empty selection defaulted")
	}
}

func TestPortConflictAndRollback(t *testing.T) {
	a, _, runner := testApp(t, "", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"code":0,"data":{"isRunning":false}}`) })
	original, _ := a.readConfig()
	oldPort := original.GetPort()
	occupied, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	port := occupied.Addr().(*net.TCPAddr).Port
	if err := a.changePort(port); err == nil {
		t.Fatal("occupied port accepted")
	}
	occupied.Close()
	runner.active = true
	starts := 0
	runner.start = func() error {
		starts++
		if starts == 1 {
			return errors.New("new listener failed")
		}
		return nil
	}
	err = a.changePort(port)
	if err == nil || !strings.Contains(err.Error(), "已恢复端口") {
		t.Fatalf("rollback: %v", err)
	}
	current, _ := a.readConfig()
	if current.GetPort() != oldPort || !runner.active || starts != 2 {
		t.Fatalf("rollback did not restore state: %d %t %d", current.GetPort(), runner.active, starts)
	}
	for _, bad := range []int{-1, 0, 65536} {
		if a.changePort(bad) == nil {
			t.Fatal("invalid port accepted")
		}
	}
}

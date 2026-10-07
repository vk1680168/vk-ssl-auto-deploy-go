package service

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"vk-ssl-auto-deploy-go/internal/client"
	"vk-ssl-auto-deploy-go/internal/config"
)

type taskAPI struct {
	rows     []client.CertItem
	response *client.CertDownloadResponse
	err      error
	wait     chan struct{}
}

func (m *taskAPI) GetCertList(int, int) (*client.CertListResponse, error) {
	if m.wait != nil {
		<-m.wait
	}
	return certListResponse(len(m.rows), m.rows...), nil
}
func (m *taskAPI) GetAllCertList(int, int) (*client.CertListResponse, error) {
	return certListResponse(0), nil
}
func (m *taskAPI) DownloadCerts([]string) (*client.CertDownloadResponse, error) {
	return m.response, m.err
}

func taskService(t *testing.T, m *taskAPI) *CertService {
	t.Helper()
	dir := t.TempDir()
	cfg, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Update("key", filepath.Join(dir, "certs"), "", "pw", false, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	s := NewCertService(cfg)
	s.apiClient = m
	return s
}

// testCertPEM 生成自签名证书与私钥（PEM），notAfter 为零值时默认 90 天后过期。
func testCertPEM(t *testing.T, notAfter time.Time, domains ...string) (string, string) {
	t.Helper()
	if notAfter.IsZero() {
		notAfter = time.Now().Add(90 * 24 * time.Hour)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), DNSNames: domains,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: priv}))
}

func downloadFor(t *testing.T, ids ...string) *client.CertDownloadResponse {
	t.Helper()
	r := &client.CertDownloadResponse{}
	for _, id := range ids {
		c := client.DownloadCert{ID: id, Domains: []string{id + ".example.com"}}
		c.CertData.Pem, c.CertData.Key = testCertPEM(t, time.Time{}, id+".example.com")
		r.Data.Certs = append(r.Data.Certs, c)
	}
	return r
}

func TestCertTaskReservesBeforeReturningAndKeepsResult(t *testing.T) {
	m := &taskAPI{wait: make(chan struct{})}
	s := taskService(t, m)
	id, err := s.StartDeployTask()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.StartDeployTask(); err == nil {
		t.Fatal("duplicate task accepted")
	}
	if r := s.ExecuteDeployTask(); r.Success || !strings.Contains(r.Message, "执行中") {
		t.Fatalf("scheduled task must use same lock: %+v", r)
	}
	close(m.wait)
	deadline := time.Now().Add(time.Second)
	for s.IsRunning() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	task, ok := s.GetTask(id)
	if !ok || task.Result == nil || !task.Result.Success || task.Phase != "done" || task.Percent != 100 {
		t.Fatalf("unexpected final task: %+v", task)
	}
	if task.Result.EndTime.IsZero() {
		t.Fatal("result published before completion")
	}
	task.Result.Message = "mutated"
	again, _ := s.GetTask(id)
	if again.Result.Message == "mutated" {
		t.Fatal("result snapshot aliases live state")
	}
	if _, ok := s.GetTask("previous-server-task"); ok {
		t.Fatal("unknown task found")
	}
}

func TestCertTaskCountsRequestedCertificatesAndFailures(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		resp                    *client.CertDownloadResponse
		err                     error
		wantSuccess, wantFailed int
	}{
		{"complete", downloadFor(t, "a", "b"), nil, 2, 0},
		{"missing", downloadFor(t, "a"), nil, 1, 1},
		{"duplicate", downloadFor(t, "a", "a", "b"), nil, 1, 1},
		{"unexpected", downloadFor(t, "a", "b", "extra"), nil, 2, 0},
		{"network", nil, errors.New("network unavailable"), 0, 2},
		{"api", &client.CertDownloadResponse{Code: 500, Msg: "denied"}, nil, 0, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &taskAPI{rows: []client.CertItem{{ID: "a", Domains: []string{"a.example.com"}}, {ID: "b", Domains: []string{"b.example.com"}}}, response: tc.resp, err: tc.err}
			s := taskService(t, m)
			r := s.ExecuteDeployTask()
			if r.Stats.DownloadedCerts != tc.wantSuccess || r.Stats.FailedCerts != tc.wantFailed || r.Success != (tc.wantFailed == 0) {
				t.Fatalf("incorrect result: %+v", r)
			}
			task, _ := s.GetTask(s.taskOrder[0])
			if task.Processed != 2 || task.Percent != 100 {
				t.Fatalf("incorrect progress: %+v", task)
			}
			if _, err := os.Stat(filepath.Join(s.GetCertDir(), "extra.example.com.crt")); !os.IsNotExist(err) {
				t.Fatal("unrequested certificate was saved")
			}
		})
	}
}

func TestCertTaskSaveAndPostDeploymentFailures(t *testing.T) {
	for _, kind := range []string{"save", "nginx", "callback"} {
		t.Run(kind, func(t *testing.T) {
			s := taskService(t, &taskAPI{rows: []client.CertItem{{ID: "a", Domains: []string{"a.example.com"}}}, response: downloadFor(t, "a")})
			switch kind {
			case "save":
				if err := os.WriteFile(s.GetCertDir(), []byte("not a directory"), 0600); err != nil {
					t.Fatal(err)
				}
			case "nginx":
				s.config.NginxDir = filepath.Join(t.TempDir(), "missing-nginx")
			case "callback":
				s.config.CallbackCommand = []string{"exit 7"}
				if runtime.GOOS == "windows" {
					s.config.CallbackCommand = []string{"exit /b 7"}
				}
			}
			r := s.ExecuteDeployTask()
			if r.Success {
				t.Fatalf("%s failure was reported successful: %+v", kind, r)
			}
		})
	}
}

func TestCertTaskRetainsBoundedHistory(t *testing.T) {
	s := taskService(t, &taskAPI{})
	var first string
	for i := 0; i < 21; i++ {
		s.ExecuteDeployTask()
		if i == 0 {
			first = s.taskOrder[0]
		}
	}
	if len(s.tasks) != 20 {
		t.Fatalf("retained %d tasks", len(s.tasks))
	}
	if _, ok := s.GetTask(first); ok {
		t.Fatal("old task not evicted")
	}
}

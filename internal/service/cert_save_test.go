package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vk-ssl-auto-deploy-go/internal/client"
)

func TestValidateCertPair(t *testing.T) {
	certPEM, keyPEM := testCertPEM(t, time.Time{}, "example.com", "*.example.com", "xn--0zwm56d.com", "xn--bcher-kva.example") // 测试.com, bücher.example
	_, otherKey := testCertPEM(t, time.Time{}, "example.com")
	expiredPEM, expiredKey := testCertPEM(t, time.Now().Add(-time.Minute), "example.com")
	dotPEM, dotKey := testCertPEM(t, time.Time{}, "*.example.com.")
	spacePEM, spaceKey := testCertPEM(t, time.Time{}, " *.example.com")

	for _, tc := range []struct {
		name      string
		cert, key string
		domains   []string
		wantErr   string
	}{
		{"match", certPEM, keyPEM, []string{"example.com", "*.example.com"}, ""},
		{"case and trailing dot", certPEM, keyPEM, []string{"EXAMPLE.com."}, ""},
		{"idn", certPEM, keyPEM, []string{"测试.com"}, ""},
		{"idn lower", certPEM, keyPEM, []string{"bücher.example"}, ""},
		{"idn upper", certPEM, keyPEM, []string{"BÜCHER.example"}, ""},
		{"wildcard covers subdomain", certPEM, keyPEM, []string{"www.example.com"}, ""},
		{"other domain", certPEM, keyPEM, []string{"other.com"}, "域名不匹配"},
		{"wildcard requires exact san", certPEM, keyPEM, []string{"*.www.example.com"}, "域名不匹配"},
		{"wildcard san trailing dot", dotPEM, dotKey, []string{"*.example.com"}, "域名不匹配"},
		{"wildcard san whitespace", spacePEM, spaceKey, []string{"*.example.com"}, "域名不匹配"},
		{"no domains", certPEM, keyPEM, nil, "未指定"},
		{"key mismatch", certPEM, otherKey, []string{"example.com"}, "私钥校验失败"},
		{"expired", expiredPEM, expiredKey, []string{"example.com"}, "有效期"},
		{"not pem", "test-certificate", "test-private-key", []string{"example.com"}, "私钥校验失败"},
		{"empty", "", keyPEM, []string{"example.com"}, "为空"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateCertPair(tc.cert, tc.key, tc.domains)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestSaveCertFilesRejectsWithoutTouchingExisting(t *testing.T) {
	s := taskService(t, &taskAPI{})
	domains := []string{"a.example.com"}
	oldCert, oldKey := testCertPEM(t, time.Now().Add(60*24*time.Hour), domains...)
	if err := s.SaveCertFiles("a.example.com", domains, oldCert, oldKey, CertSaveOptions{RejectOlder: true}); err != nil {
		t.Fatal(err)
	}

	wrongCert, wrongKey := testCertPEM(t, time.Now().Add(90*24*time.Hour), "b.example.com")
	olderCert, olderKey := testCertPEM(t, time.Now().Add(30*24*time.Hour), domains...)
	_, mismatchedKey := testCertPEM(t, time.Time{}, domains...)
	for name, pair := range map[string][2]string{
		"wrong domain": {wrongCert, wrongKey},
		"older":        {olderCert, olderKey},
		"mismatch":     {oldCert, mismatchedKey},
	} {
		if err := s.SaveCertFiles("a.example.com", domains, pair[0], pair[1], CertSaveOptions{RejectOlder: true}); err == nil {
			t.Fatalf("%s: certificate accepted", name)
		}
	}
	assertSavedPair(t, s.GetCertDir(), "a.example.com", oldCert, oldKey)

	// 回调推送允许主动回退到较早过期的证书。
	if err := s.SaveCertFiles("a.example.com", domains, olderCert, olderKey, CertSaveOptions{}); err != nil {
		t.Fatal(err)
	}
	newCert, newKey := testCertPEM(t, time.Now().Add(90*24*time.Hour), domains...)
	if err := s.SaveCertFiles("a.example.com", domains, newCert, newKey, CertSaveOptions{RejectOlder: true}); err != nil {
		t.Fatal(err)
	}
	assertSavedPair(t, s.GetCertDir(), "a.example.com", newCert, newKey)
}

func assertSavedPair(t *testing.T, dir, name, certPEM, keyPEM string) {
	t.Helper()
	for ext, want := range map[string]string{".crt": certPEM, ".pem": certPEM, ".key": keyPEM} {
		got, err := os.ReadFile(filepath.Join(dir, name+ext))
		if err != nil || string(got) != want {
			t.Fatalf("%s%s not as expected (err=%v)", name, ext, err)
		}
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("temporary file left behind: %s", e.Name())
		}
	}
}

func TestSaveCertFilesRejectOlderKeepsSameNameCRTBaseline(t *testing.T) {
	s := taskService(t, &taskAPI{})
	cert, key := testCertPEM(t, time.Now().Add(90*24*time.Hour), "*.example.com")
	if err := s.SaveCertFiles("example.com", []string{"*.example.com"}, cert, key, CertSaveOptions{}); err != nil {
		t.Fatal(err)
	}
	olderCert, olderKey := testCertPEM(t, time.Now().Add(30*24*time.Hour), "example.com")
	if err := s.SaveCertFiles("example.com", []string{"example.com"}, olderCert, olderKey, CertSaveOptions{RejectOlder: true}); err == nil {
		t.Fatal("changed domain set bypassed the existing CRT downgrade protection")
	}
	assertSavedPair(t, s.GetCertDir(), "example.com", cert, key)
}

func TestCertTaskRejectsCertificateForAnotherDomain(t *testing.T) {
	resp := downloadFor(t, "a", "b")
	resp.Data.Certs[1].CertData = resp.Data.Certs[0].CertData // ID b 返回了 a 的证书
	s := taskService(t, &taskAPI{rows: []client.CertItem{
		{ID: "a", Domains: []string{"a.example.com"}},
		{ID: "b", Domains: []string{"b.example.com"}},
	}, response: resp})
	r := s.ExecuteDeployTask()
	if r.Success || r.Stats.DownloadedCerts != 1 || r.Stats.FailedCerts != 1 {
		t.Fatalf("mismatched certificate not rejected: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(s.GetCertDir(), "b.example.com.crt")); !os.IsNotExist(err) {
		t.Fatal("certificate for another domain was saved")
	}
}

func TestDedupeRemoteCertsKeepsLatestIssuance(t *testing.T) {
	certs := dedupeRemoteCerts([]client.CertItem{
		{ID: "new", Domains: []string{"*.example.com", "example.com"}, ExpireTime: 200},
		{ID: "old", Domains: []string{"Example.com", "*.example.com"}, ExpireTime: 100},
		{ID: "apex", Domains: []string{"example.com"}, ExpireTime: 50},
	})
	if len(certs) != 2 || certs[0].ID != "new" || certs[1].ID != "apex" {
		t.Fatalf("unexpected dedupe result: %+v", certs)
	}
}

func TestCertTaskRejectsCertificateExpiringBeforeRemoteRecord(t *testing.T) {
	for _, tc := range []struct {
		name       string
		remote     time.Time
		wantFailed int
	}{
		{"shorter than record", time.Now().Add(90 * 24 * time.Hour), 1},
		{"matches record", time.Now().Add(20 * 24 * time.Hour), 0},
		{"within tolerance", time.Now().Add(20*24*time.Hour + 12*time.Hour), 0},
	} {
		for unit, ts := range map[string]int64{"seconds": tc.remote.Unix(), "milliseconds": tc.remote.UnixMilli()} {
			t.Run(tc.name+"/"+unit, func(t *testing.T) {
				resp := &client.CertDownloadResponse{}
				c := client.DownloadCert{ID: "a"}
				c.CertData.Pem, c.CertData.Key = testCertPEM(t, time.Now().Add(20*24*time.Hour), "a.example.com")
				resp.Data.Certs = append(resp.Data.Certs, c)
				s := taskService(t, &taskAPI{rows: []client.CertItem{
					{ID: "a", Domains: []string{"a.example.com"}, ExpireTime: ts},
				}, response: resp})
				r := s.ExecuteDeployTask()
				if r.Stats.FailedCerts != tc.wantFailed {
					t.Fatalf("unexpected result: %+v", r)
				}
			})
		}
	}
}

type pagedTaskAPI struct {
	taskAPI
	t         *testing.T
	pages     map[int][]client.CertItem
	total     int
	requested []string
}

func (m *pagedTaskAPI) GetCertList(pageIndex, _ int) (*client.CertListResponse, error) {
	return certListResponse(m.total, m.pages[pageIndex]...), nil
}

func (m *pagedTaskAPI) DownloadCerts(ids []string) (*client.CertDownloadResponse, error) {
	m.requested = append(m.requested, ids...)
	return downloadFor(m.t, ids...), nil
}

func TestCertTaskReadsAllPages(t *testing.T) {
	m := &pagedTaskAPI{total: 2, pages: map[int][]client.CertItem{
		1: {{ID: "a", Domains: []string{"a.example.com"}, ExpireTime: 100}},
		2: {{ID: "b", Domains: []string{"b.example.com"}, ExpireTime: 100}},
	}}
	m.t = t
	s := taskService(t, &m.taskAPI)
	s.apiClient = m
	r := s.ExecuteDeployTask()
	if !r.Success || r.Stats.TotalCerts != 2 || r.Stats.DownloadedCerts != 2 || len(m.requested) != 2 {
		t.Fatalf("pages not fully processed: %+v requested=%v", r, m.requested)
	}
}

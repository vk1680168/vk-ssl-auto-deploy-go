package service

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"vk-ssl-auto-deploy-go/internal/client"
)

type repairAPI struct {
	autoRenewalAPIClientMock
	response       *client.CertDownloadResponse
	downloadErr    error
	requested      [][]string
	beforeDownload func()
}

func (m *repairAPI) DownloadCerts(ids []string) (*client.CertDownloadResponse, error) {
	m.requested = append(m.requested, append([]string{}, ids...))
	if m.beforeDownload != nil {
		m.beforeDownload()
	}
	return m.response, m.downloadErr
}

func repairFixture(t *testing.T, domains ...string) (*CertService, *repairAPI, string, string) {
	t.Helper()
	s := taskService(t, &taskAPI{})
	cert, key := testCertPEM(t, time.Time{}, domains...)
	if err := s.SaveCertFiles(GenerateFileName(domains), domains, cert, key, CertSaveOptions{}); err != nil {
		t.Fatal(err)
	}
	remote := client.DownloadCert{ID: "target", Domains: domains}
	remote.CertData.Pem, remote.CertData.Key = cert, key
	m := &repairAPI{
		autoRenewalAPIClientMock: autoRenewalAPIClientMock{allResponses: map[int]*client.CertListResponse{
			1: certListResponse(1, client.CertItem{ID: "target", Domains: domains}),
		}},
		response: &client.CertDownloadResponse{},
	}
	m.response.Data.Certs = []client.DownloadCert{remote}
	s.apiClient = m
	return s, m, cert, key
}

func repairCertForDownload(s *CertService, fileName string) ([]CertFile, error) {
	files, token, err := s.PrepareCertDownload(fileName)
	if err == nil || token == "" {
		return files, err
	}
	return s.RepairCertFiles(fileName, token)
}

func TestRepairCertFilesReplacesIncompleteOrInvalidGroups(t *testing.T) {
	for _, scenario := range []string{"missing key", "empty key", "mismatched key", "missing pem", "invalid crt", "different pem", "all missing"} {
		t.Run(scenario, func(t *testing.T) {
			s, m, cert, key := repairFixture(t, "example.com")
			otherCert, otherKey := testCertPEM(t, time.Now().Add(30*24*time.Hour), "example.com")
			path := func(ext string) string { return filepath.Join(s.GetCertDir(), "example.com"+ext) }
			var err error
			switch scenario {
			case "missing key":
				err = os.Remove(path(".key"))
			case "empty key":
				err = os.WriteFile(path(".key"), nil, 0600)
			case "mismatched key":
				err = os.WriteFile(path(".key"), []byte(otherKey), 0600)
			case "missing pem":
				err = os.Remove(path(".pem"))
			case "invalid crt":
				err = os.WriteFile(path(".crt"), []byte("broken"), 0644)
			case "different pem":
				err = os.WriteFile(path(".pem"), []byte(otherCert), 0644)
			case "all missing":
				for _, ext := range []string{".crt", ".key", ".pem"} {
					if err = os.Remove(path(ext)); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			files, err := repairCertForDownload(s, "example.com")
			if err != nil || len(files) != 3 {
				t.Fatalf("repair failed: %v, files=%d", err, len(files))
			}
			assertSavedPair(t, s.GetCertDir(), "example.com", cert, key)
			want := map[string]string{"example.com.crt": cert, "example.com.key": key, "example.com.pem": cert}
			for _, file := range files {
				if string(file.Data) != want[file.Name] {
					t.Fatalf("wrong snapshot content for %s", file.Name)
				}
			}
			if !reflect.DeepEqual(m.requested, [][]string{{"target"}}) || m.filteredCalls != 0 {
				t.Fatalf("unexpected remote requests: %v, filtered=%d", m.requested, m.filteredCalls)
			}
		})
	}
}

func TestRepairCertFilesKeepsHealthyIncludingExpiredAndRejectsInvalidNames(t *testing.T) {
	s, m, _, _ := repairFixture(t, "example.com")
	cert, key := testCertPEM(t, time.Now().Add(-time.Minute), "example.com")
	for ext, data := range map[string]string{".crt": cert, ".pem": cert, ".key": key} {
		if err := os.WriteFile(filepath.Join(s.GetCertDir(), "example.com"+ext), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.RepairCertFiles("example.com", ""); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", "../example.com", `a\example.com`} {
		if _, err := repairCertForDownload(s, name); err == nil {
			t.Fatalf("invalid name accepted: %q", name)
		}
	}
	if len(m.allCalls) != 0 || len(m.requested) != 0 {
		t.Fatal("healthy files or invalid names triggered remote calls")
	}
	assertSavedPair(t, s.GetCertDir(), "example.com", cert, key)
}

func TestRepairCertFilesPaginatesAndSelectsLatestMatchingDomainGroup(t *testing.T) {
	domains := []string{"example.com", "*.example.com"}
	s, m, cert, key := repairFixture(t, domains...)
	if err := os.Remove(filepath.Join(s.GetCertDir(), "example.com.key")); err != nil {
		t.Fatal(err)
	}
	m.allResponses = map[int]*client.CertListResponse{
		1: certListResponse(4,
			client.CertItem{ID: "old", Domains: domains, ExpireTime: time.Now().Add(30 * 24 * time.Hour).UnixMilli()},
			client.CertItem{ID: "apex-only", Domains: []string{"example.com"}, ExpireTime: time.Now().Add(120 * 24 * time.Hour).UnixMilli()}),
		2: certListResponse(4,
			client.CertItem{ID: "other", Domains: []string{"other.com"}},
			client.CertItem{ID: "target", Domains: domains, ExpireTime: time.Now().Add(90 * 24 * time.Hour).Unix()}),
	}
	if _, err := repairCertForDownload(s, "example.com"); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(m.allCalls, []int{1, 2}) || !reflect.DeepEqual(m.requested, [][]string{{"target"}}) {
		t.Fatalf("wrong certificate selection: pages=%v requests=%v", m.allCalls, m.requested)
	}
	assertSavedPair(t, s.GetCertDir(), "example.com", cert, key)
}

func TestRepairCertFilesFailuresPreserveExistingFiles(t *testing.T) {
	for _, scenario := range []string{
		"no key", "list error", "empty list response", "list rejected", "not found", "download error", "empty download response", "download rejected",
		"wrong ID", "missing ID", "duplicate ID", "missing private key", "mismatched key", "wrong domains", "expired", "older", "older than record", "lost wildcard",
	} {
		t.Run(scenario, func(t *testing.T) {
			s, m, cert, _ := repairFixture(t, "example.com", "*.example.com")
			if err := os.WriteFile(filepath.Join(s.GetCertDir(), "example.com.key"), nil, 0600); err != nil {
				t.Fatal(err)
			}
			remote := &m.response.Data.Certs[0]
			switch scenario {
			case "no key":
				if err := s.config.Update("", s.GetCertDir(), "", "pw", false, nil, nil, nil); err != nil {
					t.Fatal(err)
				}
			case "list error":
				m.allErr = errors.New("offline")
			case "empty list response":
				m.allResponses[1] = nil
			case "list rejected":
				m.allResponses[1].Code, m.allResponses[1].Msg = 500, "denied"
			case "not found":
				m.allResponses[1] = certListResponse(0)
			case "download error":
				m.downloadErr = errors.New("offline")
			case "empty download response":
				m.response = nil
			case "download rejected":
				m.response.Code, m.response.Msg = 500, "denied"
			case "wrong ID":
				remote.ID = "other"
			case "missing ID":
				m.response.Data.Certs = nil
			case "duplicate ID":
				m.response.Data.Certs = append(m.response.Data.Certs, *remote)
			case "missing private key":
				remote.CertData.Key = ""
			case "mismatched key":
				_, remote.CertData.Key = testCertPEM(t, time.Time{}, "example.com", "*.example.com")
			case "wrong domains":
				remote.CertData.Pem, remote.CertData.Key = testCertPEM(t, time.Time{}, "other.com")
			case "expired":
				remote.CertData.Pem, remote.CertData.Key = testCertPEM(t, time.Now().Add(-time.Minute), "example.com", "*.example.com")
			case "older":
				remote.CertData.Pem, remote.CertData.Key = testCertPEM(t, time.Now().Add(30*24*time.Hour), "example.com", "*.example.com")
			case "older than record":
				m.allResponses[1].Data.Rows[0].ExpireTime = time.Now().Add(120 * 24 * time.Hour).UnixMilli()
			case "lost wildcard":
				m.allResponses[1].Data.Rows[0].Domains = []string{"example.com"}
				remote.CertData.Pem, remote.CertData.Key = testCertPEM(t, time.Time{}, "example.com")
			}
			files, err := repairCertForDownload(s, "example.com")
			if err == nil || files != nil || !strings.Contains(err.Error(), "自动重新拉取失败") || !strings.Contains(err.Error(), "example.com.key") {
				t.Fatalf("expected repair error with original failure, got %v", err)
			}
			assertSavedPair(t, s.GetCertDir(), "example.com", cert, "")
			if len(m.requested) > 1 || scenario == "no key" && len(m.allCalls) != 0 {
				t.Fatalf("unexpected retries: %v, pages=%v", m.requested, m.allCalls)
			}
		})
	}
}

func TestRepairCertFilesRejectsAmbiguousFileNameWithoutReadableCertificate(t *testing.T) {
	s, m, _, key := repairFixture(t, "example.com")
	for _, ext := range []string{".crt", ".pem"} {
		if err := os.WriteFile(filepath.Join(s.GetCertDir(), "example.com"+ext), []byte("broken"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	m.allResponses[1] = certListResponse(2,
		client.CertItem{ID: "apex", Domains: []string{"example.com"}},
		client.CertItem{ID: "wildcard", Domains: []string{"*.example.com"}})
	if _, err := repairCertForDownload(s, "example.com"); err == nil || !strings.Contains(err.Error(), "多组同名证书") {
		t.Fatalf("ambiguous repair accepted: %v", err)
	}
	if len(m.requested) != 0 {
		t.Fatal("ambiguous repair downloaded a certificate")
	}
	assertSavedPair(t, s.GetCertDir(), "example.com", "broken", key)
}

func TestRepairCertFilesRechecksAfterConcurrentUpdate(t *testing.T) {
	s, m, _, _ := repairFixture(t, "example.com")
	if err := os.Remove(filepath.Join(s.GetCertDir(), "example.com.key")); err != nil {
		t.Fatal(err)
	}
	newCert, newKey := testCertPEM(t, time.Now().Add(120*24*time.Hour), "example.com")
	m.beforeDownload = func() {
		if err := s.SaveCertFiles("example.com", []string{"example.com"}, newCert, newKey, CertSaveOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	files, err := repairCertForDownload(s, "example.com")
	if err != nil || len(files) != 3 || string(files[0].Data) != newCert {
		t.Fatalf("did not use concurrent update: %v", err)
	}
	assertSavedPair(t, s.GetCertDir(), "example.com", newCert, newKey)
}

func TestRepairCertFilesConcurrentRequestsShareOneRepair(t *testing.T) {
	s, m, cert, key := repairFixture(t, "example.com")
	if err := os.Remove(filepath.Join(s.GetCertDir(), "example.com.key")); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if files, err := repairCertForDownload(s, "example.com"); err != nil || len(files) != 3 {
				t.Errorf("concurrent repair failed: %v", err)
			}
		}()
	}
	wg.Wait()
	if len(m.requested) != 1 {
		t.Fatalf("downloaded %d times, want once", len(m.requested))
	}
	assertSavedPair(t, s.GetCertDir(), "example.com", cert, key)
}

func TestRepairCertFilesDoesNotUndoConcurrentDeletion(t *testing.T) {
	s, m, _, _ := repairFixture(t, "example.com")
	if err := os.Remove(filepath.Join(s.GetCertDir(), "example.com.key")); err != nil {
		t.Fatal(err)
	}
	m.beforeDownload = func() {
		op := s.CertOperations().Delete("example.com", false, "127.0.0.1")
		if !op.Success || op.Stats.Success != 1 {
			t.Fatalf("concurrent deletion failed: %+v", op)
		}
	}
	if files, err := repairCertForDownload(s, "example.com"); err == nil || files != nil {
		t.Fatalf("repair undid a concurrent deletion: %v", err)
	}
	for _, ext := range certGroupExtensions {
		if _, err := os.Stat(filepath.Join(s.GetCertDir(), "example.com"+ext)); !os.IsNotExist(err) {
			t.Fatalf("deleted file was recreated: %s (%v)", ext, err)
		}
	}
}

func TestRepairCertFilesDoesNotUndoDeletionBeforeRepairRequest(t *testing.T) {
	s, m, _, _ := repairFixture(t, "example.com")
	if err := os.Remove(filepath.Join(s.GetCertDir(), "example.com.key")); err != nil {
		t.Fatal(err)
	}
	_, token, err := s.PrepareCertDownload("example.com")
	if err == nil || token == "" {
		t.Fatal("expected initial download to fail")
	}
	if op := s.CertOperations().Delete("example.com", false, "127.0.0.1"); !op.Success {
		t.Fatalf("deletion failed: %+v", op)
	}
	if files, err := s.RepairCertFiles("example.com", token); !errors.Is(err, ErrCertRepairConflict) || files != nil {
		t.Fatalf("repair recreated files deleted between GET and POST: %v", err)
	}
	if len(m.requested) != 0 {
		t.Fatal("stale repair requested remote certificate data")
	}
	for _, ext := range certGroupExtensions {
		if _, err := os.Stat(filepath.Join(s.GetCertDir(), "example.com"+ext)); !os.IsNotExist(err) {
			t.Fatalf("deleted file was recreated: %s (%v)", ext, err)
		}
	}
}

func TestRepairCertFilesQueuedRequestRejectsChangedState(t *testing.T) {
	s, m, _, _ := repairFixture(t, "example.com")
	if err := os.Remove(filepath.Join(s.GetCertDir(), "example.com.key")); err != nil {
		t.Fatal(err)
	}
	_, token, err := s.PrepareCertDownload("example.com")
	if err == nil || token == "" {
		t.Fatal("expected initial download to fail")
	}
	s.repairMu.Lock()
	var once sync.Once
	unlock := func() { once.Do(s.repairMu.Unlock) }
	defer unlock()
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		close(started)
		_, err := s.RepairCertFiles("example.com", token)
		done <- err
	}()
	<-started
	if op := s.CertOperations().Delete("example.com", false, "127.0.0.1"); !op.Success {
		t.Fatalf("deletion failed: %+v", op)
	}
	unlock()
	select {
	case err := <-done:
		if !errors.Is(err, ErrCertRepairConflict) {
			t.Fatalf("queued repair ignored the original state: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("queued repair did not finish")
	}
	if len(m.requested) != 0 {
		t.Fatal("queued stale repair contacted the remote API")
	}
}

func TestRepairCertFilesRejectsDowngradeWhenOnlyPEMReadable(t *testing.T) {
	for _, missing := range []bool{true, false} {
		name := "invalid crt"
		if missing {
			name = "missing crt"
		}
		t.Run(name, func(t *testing.T) {
			s, m, cert, key := repairFixture(t, "example.com")
			crtPath := filepath.Join(s.GetCertDir(), "example.com.crt")
			var err error
			if missing {
				err = os.Remove(crtPath)
			} else {
				err = os.WriteFile(crtPath, []byte("broken"), 0644)
			}
			if err != nil {
				t.Fatal(err)
			}
			m.response.Data.Certs[0].CertData.Pem, m.response.Data.Certs[0].CertData.Key = testCertPEM(t, time.Now().Add(30*24*time.Hour), "example.com")
			if files, err := repairCertForDownload(s, "example.com"); err == nil || files != nil || !strings.Contains(err.Error(), "早于本地证书") {
				t.Fatalf("downgrade accepted with readable PEM: %v", err)
			}
			assertOperationFiles(t, s.GetCertDir(), map[string]string{"example.com.pem": cert, "example.com.key": key})
			if missing {
				if _, err := os.Stat(crtPath); !os.IsNotExist(err) {
					t.Fatalf("rejected repair created CRT: %v", err)
				}
			} else {
				assertOperationFiles(t, s.GetCertDir(), map[string]string{"example.com.crt": "broken"})
			}
		})
	}
}

func TestRepairCertFilesDoesNotOverwriteConcurrentFileChange(t *testing.T) {
	s, m, cert, _ := repairFixture(t, "example.com")
	keyPath := filepath.Join(s.GetCertDir(), "example.com.key")
	if err := os.WriteFile(keyPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	m.beforeDownload = func() {
		if err := os.WriteFile(keyPath, []byte("changed during download"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if files, err := repairCertForDownload(s, "example.com"); err == nil || files != nil || !strings.Contains(err.Error(), "文件已变更") {
		t.Fatalf("repair overwrote a concurrent change: %v", err)
	}
	assertSavedPair(t, s.GetCertDir(), "example.com", cert, "changed during download")
}

func TestRepairCertFilesStopsWhenDirectoryChanges(t *testing.T) {
	s, m, cert, _ := repairFixture(t, "example.com")
	originalDir := s.GetCertDir()
	if err := os.WriteFile(filepath.Join(originalDir, "example.com.key"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	newDir := t.TempDir()
	m.beforeDownload = func() {
		if err := s.config.Update("key", newDir, "", "pw", false, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if files, err := repairCertForDownload(s, "example.com"); err == nil || files != nil || !strings.Contains(err.Error(), "保存目录已变更") {
		t.Fatalf("repair ignored a changed directory: %v", err)
	}
	assertSavedPair(t, originalDir, "example.com", cert, "")
	entries, err := os.ReadDir(newDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("repair wrote into the new directory: %v", err)
	}
}

func TestRepairCertFilesDoesNotReplaceSymbolicLinks(t *testing.T) {
	s, m, cert, _ := repairFixture(t, "example.com")
	keyPath := filepath.Join(s.GetCertDir(), "example.com.key")
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "original.key")
	if err := os.WriteFile(target, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, keyPath); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if files, err := repairCertForDownload(s, "example.com"); err == nil || files != nil || !errors.Is(err, errUnsafeCertFile) {
		t.Fatalf("unsafe repair accepted: %v", err)
	}
	if len(m.allCalls) != 0 || len(m.requested) != 0 {
		t.Fatal("unsafe file group triggered remote calls")
	}
	if info, err := os.Lstat(keyPath); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("repair replaced the symbolic link: %v", err)
	}
	assertOperationFiles(t, s.GetCertDir(), map[string]string{"example.com.crt": cert, "example.com.pem": cert})
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "broken" {
		t.Fatalf("repair changed the link target: %v", err)
	}
}

func TestRepairCertFilesRejectsDowngradeWithOlderCRTAndNewerPEM(t *testing.T) {
	s, _, oldCert, _ := repairFixture(t, "example.com")
	newCert, newKey := testCertPEM(t, time.Now().Add(120*24*time.Hour), "example.com")
	for ext, data := range map[string]string{".pem": newCert, ".key": newKey} {
		if err := os.WriteFile(filepath.Join(s.GetCertDir(), "example.com"+ext), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := repairCertForDownload(s, "example.com")
	if err == nil || files != nil || !strings.Contains(err.Error(), "早于本地证书") {
		t.Fatalf("repair downgraded a newer paired PEM: %v", err)
	}
	assertOperationFiles(t, s.GetCertDir(), map[string]string{"example.com.crt": oldCert, "example.com.pem": newCert, "example.com.key": newKey})
}

func TestRepairCertFilesPreservesDomainsFromPairedPEM(t *testing.T) {
	for _, sharedKey := range []bool{false, true} {
		name := "different private keys"
		if sharedKey {
			name = "shared key with later expiring CRT"
		}
		t.Run(name, func(t *testing.T) {
			s, m, crt, key := repairFixture(t, "example.com")
			wildcard, wildcardKey := testCertPEM(t, time.Now().Add(120*24*time.Hour), "example.com", "*.example.com")
			m.response.Data.Certs[0].CertData.Pem, m.response.Data.Certs[0].CertData.Key = testCertPEM(t, time.Now().Add(150*24*time.Hour), "example.com")
			if sharedKey {
				pair, err := tls.X509KeyPair([]byte(crt), []byte(key))
				if err != nil {
					t.Fatal(err)
				}
				leaf, err := x509.ParseCertificate(pair.Certificate[0])
				if err != nil {
					t.Fatal(err)
				}
				leaf.DNSNames = []string{"example.com", "*.example.com"}
				leaf.NotAfter = time.Now().Add(60 * 24 * time.Hour)
				der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, leaf.PublicKey, pair.PrivateKey)
				if err != nil {
					t.Fatal(err)
				}
				wildcard = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
				wildcardKey = key
			}
			for ext, data := range map[string]string{".pem": wildcard, ".key": wildcardKey} {
				if err := os.WriteFile(filepath.Join(s.GetCertDir(), "example.com"+ext), []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			files, err := repairCertForDownload(s, "example.com")
			if err == nil || files != nil || !strings.Contains(err.Error(), "域名不匹配") {
				t.Fatalf("repair removed wildcard coverage from a paired PEM: %v", err)
			}
			assertOperationFiles(t, s.GetCertDir(), map[string]string{"example.com.crt": crt, "example.com.pem": wildcard, "example.com.key": wildcardKey})
		})
	}
}

func TestRepairCertFilesIgnoresUnrelatedUnpairedPEMExpiry(t *testing.T) {
	s, m, _, _ := repairFixture(t, "example.com")
	unrelated, _ := testCertPEM(t, time.Now().Add(365*24*time.Hour), "unrelated.com")
	if err := os.WriteFile(filepath.Join(s.GetCertDir(), "example.com.pem"), []byte(unrelated), 0644); err != nil {
		t.Fatal(err)
	}
	newCert, newKey := testCertPEM(t, time.Now().Add(120*24*time.Hour), "example.com")
	m.response.Data.Certs[0].CertData.Pem, m.response.Data.Certs[0].CertData.Key = newCert, newKey
	if files, err := repairCertForDownload(s, "example.com"); err != nil || len(files) != 3 {
		t.Fatalf("unrelated PEM prevented repair: %v", err)
	}
	assertSavedPair(t, s.GetCertDir(), "example.com", newCert, newKey)
}

func TestRepairCertFilesPreservesPEMDomainsWithoutUsableKey(t *testing.T) {
	for _, missing := range []bool{true, false} {
		name := "damaged key"
		if missing {
			name = "missing key"
		}
		t.Run(name, func(t *testing.T) {
			s, m, crt, _ := repairFixture(t, "example.com")
			wildcard, _ := testCertPEM(t, time.Now().Add(120*24*time.Hour), "example.com", "*.example.com")
			if err := os.WriteFile(filepath.Join(s.GetCertDir(), "example.com.pem"), []byte(wildcard), 0644); err != nil {
				t.Fatal(err)
			}
			keyPath := filepath.Join(s.GetCertDir(), "example.com.key")
			var err error
			if missing {
				err = os.Remove(keyPath)
			} else {
				err = os.WriteFile(keyPath, []byte("broken"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			m.response.Data.Certs[0].CertData.Pem, m.response.Data.Certs[0].CertData.Key = testCertPEM(t, time.Now().Add(150*24*time.Hour), "example.com")
			if files, err := repairCertForDownload(s, "example.com"); err == nil || files != nil || !strings.Contains(err.Error(), "域名不匹配") {
				t.Fatalf("repair removed wildcard coverage without a usable key: %v", err)
			}
			assertOperationFiles(t, s.GetCertDir(), map[string]string{"example.com.crt": crt, "example.com.pem": wildcard})
			if missing {
				if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
					t.Fatalf("rejected repair created a key: %v", err)
				}
			} else {
				assertOperationFiles(t, s.GetCertDir(), map[string]string{"example.com.key": "broken"})
			}
		})
	}
}

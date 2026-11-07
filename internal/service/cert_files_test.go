package service

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestReadCertFilesWaitsForSaveAndKeepsSnapshot(t *testing.T) {
	s := taskService(t, &taskAPI{})
	domains := []string{"example.com"}
	oldCert, oldKey := testCertPEM(t, time.Time{}, domains...)
	newCert, newKey := testCertPEM(t, time.Time{}, domains...)
	if err := s.SaveCertFiles("example.com", domains, oldCert, oldKey, CertSaveOptions{}); err != nil {
		t.Fatal(err)
	}

	// 停在保存已替换 CRT、尚未替换私钥和 PEM 的时刻。
	nginxDeploymentMu.Lock()
	var unlockOnce sync.Once
	unlock := func() { unlockOnce.Do(nginxDeploymentMu.Unlock) }
	defer unlock()
	write := func(ext, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(s.GetCertDir(), "example.com"+ext), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(".crt", newCert)

	type readResult struct {
		files []CertFile
		err   error
	}
	started, done := make(chan struct{}), make(chan struct{})
	result := make(chan readResult, 1)
	go func() {
		defer close(done)
		close(started)
		files, err := s.ReadCertFiles("example.com")
		result <- readResult{files, err}
	}()
	defer func() { unlock(); <-done }()
	<-started
	select {
	case got := <-result:
		t.Fatalf("download did not wait for the save to finish: %v", got.err)
	case <-time.After(50 * time.Millisecond):
	}

	write(".key", newKey)
	write(".pem", newCert)
	unlock()
	var got readResult
	select {
	case got = <-result:
	case <-time.After(2 * time.Second):
		t.Fatal("download did not resume after save")
	}
	if got.err != nil {
		t.Fatal(got.err)
	}
	// 文件组读取完成后再次保存，不应改变即将打包的内存内容。
	if err := s.SaveCertFiles("example.com", domains, oldCert, oldKey, CertSaveOptions{}); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"example.com.crt": newCert, "example.com.key": newKey, "example.com.pem": newCert}
	if len(got.files) != len(want) {
		t.Fatalf("snapshot files=%d", len(got.files))
	}
	for _, file := range got.files {
		if string(file.Data) != want[file.Name] {
			t.Fatalf("snapshot contains the wrong version of %s", file.Name)
		}
		delete(want, file.Name)
	}
}

func TestReadCertFilesChecksCertificateIdentityAndAllowsExpired(t *testing.T) {
	s := taskService(t, &taskAPI{})
	if err := os.MkdirAll(s.GetCertDir(), 0700); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := testCertPEM(t, time.Now().Add(-time.Minute), "example.com")
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	leaf.SerialNumber.Add(leaf.SerialNumber, big.NewInt(1))
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, leaf.PublicKey, pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	otherCert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	for _, tc := range []struct {
		name    string
		pem     string
		wantErr bool
	}{
		{"expired but consistent", certPEM, false},
		{"same certificate with CRLF", strings.ReplaceAll(certPEM, "\n", "\r\n"), false},
		{"different certificate with same key", otherCert, true},
		{"different certificate chain", certPEM + otherCert, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for ext, content := range map[string]string{".crt": certPEM, ".key": keyPEM, ".pem": tc.pem} {
				if err := os.WriteFile(filepath.Join(s.GetCertDir(), "example.com"+ext), []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			files, err := s.ReadCertFiles("example.com")
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "内容不一致") || files != nil {
					t.Fatalf("expected inconsistent files to be rejected, got %v", err)
				}
			} else if err != nil || len(files) != 3 {
				t.Fatalf("valid file set rejected: %v", err)
			}
		})
	}
}

func TestPrepareCertDownloadKeepsExistingFileNameCompatibility(t *testing.T) {
	s := taskService(t, &taskAPI{})
	cert, key := testCertPEM(t, time.Time{}, "example.com")
	fileName := " manual.example.com"
	if err := s.SaveCertFiles(fileName, []string{"example.com"}, cert, key, CertSaveOptions{}); err != nil {
		t.Fatal(err)
	}
	files, token, err := s.PrepareCertDownload(fileName)
	if err != nil || len(files) != 3 || token != "" {
		t.Fatalf("existing valid file group can no longer be downloaded: %v", err)
	}
	if err := os.Remove(filepath.Join(s.GetCertDir(), fileName+".key")); err != nil {
		t.Fatal(err)
	}
	if _, token, err := s.PrepareCertDownload(fileName); err == nil || token != "" {
		t.Fatalf("ineligible file name was allowed to trigger automatic replacement: %v", err)
	}
}

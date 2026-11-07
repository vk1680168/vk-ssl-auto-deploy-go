package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestRepairCertFilesWindowsPreservesPrivateKeyAccessRestrictions(t *testing.T) {
	s, _, cert, key := repairFixture(t, "example.com")
	dir := s.GetCertDir()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	// Model a certificate directory readable by ordinary users, with a separately protected key.
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + user.User.Sid.String() + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GR;;;BU)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "example.com.key")
	if err := protectPrivateCertPath(keyPath, false); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "example.com.pem")); err != nil {
		t.Fatal(err)
	}
	if _, err := repairCertForDownload(s, "example.com"); err != nil {
		t.Fatal(err)
	}
	assertSavedPair(t, dir, "example.com", cert, key)
	sd, err = windows.GetNamedSecurityInfo(keyPath, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	sddl := sd.String()
	if !strings.HasPrefix(sddl, "D:P") {
		t.Fatalf("repaired key inherits directory permissions: %s", sddl)
	}
	for _, broadGroup := range []string{";;;WD)", ";;;BU)", ";;;AU)"} {
		if strings.Contains(sddl, broadGroup) {
			t.Fatalf("repaired key is readable by a broad group: %s", sddl)
		}
	}
}

func TestRepairCertFilesWindowsRenameFailureRestoresExistingFiles(t *testing.T) {
	s, m, cert, key := repairFixture(t, "example.com")
	dir := s.GetCertDir()
	if err := os.Remove(filepath.Join(dir, "example.com.pem")); err != nil {
		t.Fatal(err)
	}
	m.response.Data.Certs[0].CertData.Pem, m.response.Data.Certs[0].CertData.Key = testCertPEM(t, time.Now().Add(120*24*time.Hour), "example.com")
	keyPath, err := windows.UTF16PtrFromString(filepath.Join(dir, "example.com.key"))
	if err != nil {
		t.Fatal(err)
	}
	// Reads succeed, but replacing the key fails after the CRT has already been replaced.
	handle, err := windows.CreateFile(keyPath, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(handle)
	files, err := repairCertForDownload(s, "example.com")
	if err == nil || files != nil || !strings.Contains(err.Error(), "替换证书文件失败") {
		t.Fatalf("expected replacement failure: %v", err)
	}
	assertOperationFiles(t, dir, map[string]string{"example.com.crt": cert, "example.com.key": key})
	if _, err := os.Stat(filepath.Join(dir, "example.com.pem")); !os.IsNotExist(err) {
		t.Fatalf("failed repair created PEM: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("failed repair left temporary files: %v (%d entries)", err, len(entries))
	}
}

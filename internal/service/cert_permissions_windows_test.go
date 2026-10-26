package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestCertOperationUnreadableDirectoryIsRecordedWindows(t *testing.T) {
	s, store := operationFixture(t, "configured")
	dir := s.GetCertDir()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	// Deny directory listing while allowing attribute queries used by settings().
	sd, err := windows.SecurityDescriptorFromString("D:P(D;;0x1;;;WD)(A;;FA;;;" + user.User.Sid.String() + ")")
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
	t.Cleanup(func() {
		if err := protectPrivateCertPath(dir, true); err != nil {
			t.Error(err)
		}
	})
	if _, err := os.ReadDir(dir); !os.IsPermission(err) {
		t.Fatalf("fixture did not deny directory reads: %v", err)
	}
	store.testNginx = func(string) *NginxResult { t.Fatal("failed scan executed Nginx"); return nil }
	result := store.Delete("", true, "192.0.2.10")
	if err := protectPrivateCertPath(dir, true); err != nil {
		t.Fatal(err)
	}
	assertCertScanFailureRecorded(t, s, result)
}

func TestCertOperationInvalidWindowsDirectoryIsRecorded(t *testing.T) {
	s, store := operationFixture(t, "")
	dir := filepath.Join(s.GetCertDir(), "invalid<directory>")
	if err := s.config.Update("", dir, "", "pw", false, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	result := store.Delete("", true, "ip")
	assertCertScanFailureRecorded(t, s, result)
	page, err := store.List(1, 20)
	if err != nil || page.CertDirError == "" || page.CertDir != dir {
		t.Fatalf("invalid setting hides history or loses the path: %+v %v", page, err)
	}
}

func TestCertBackupWindowsPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if err := privateCertDir(dir); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "certificate.key")
	if _, err := publishCertFile(file, []byte("private key"), 0600, false); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, file} {
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		sddl := sd.String()
		if !strings.HasPrefix(sddl, "D:P") {
			t.Fatalf("DACL inherits untrusted permissions: %s", sddl)
		}
		for _, broadGroup := range []string{";;;WD)", ";;;BU)", ";;;AU)"} {
			if strings.Contains(sddl, broadGroup) {
				t.Fatalf("private files readable by broad group: %s", sddl)
			}
		}
	}
}

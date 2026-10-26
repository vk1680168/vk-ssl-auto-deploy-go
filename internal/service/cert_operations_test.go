package service

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func operationFixture(t *testing.T, nginx string) (*CertService, *CertOperationService) {
	t.Helper()
	s := taskService(t, &taskAPI{})
	if err := s.config.Update("secret-api-token", s.GetCertDir(), nginx, "secret-password", false, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(s.GetCertDir(), 0700); err != nil {
		t.Fatal(err)
	}
	return s, s.CertOperations()
}

func operationPair(t *testing.T, dir, name string, expiry time.Time) map[string]string {
	t.Helper()
	cert, key := testCertPEM(t, expiry, "example.com", "www.example.com")
	files := map[string]string{name + ".crt": cert, name + ".key": key, name + ".pem": cert}
	for file, content := range files {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return files
}

func assertOperationFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for file, content := range files {
		got, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil || string(got) != content {
			t.Fatalf("%s not restored byte-for-byte: %v", file, err)
		}
	}
}

func TestCertOperationDeleteBackupRestoreAndConflict(t *testing.T) {
	s, store := operationFixture(t, " \t ")
	files := operationPair(t, s.GetCertDir(), "example.com-2", time.Now().Add(-time.Hour))
	store.testNginx = func(string) *NginxResult { t.Fatal("unconfigured nginx was executed"); return nil }
	op := store.Delete("example.com-2", false, "192.0.2.1")
	if !op.Success || op.Stats.Success != 1 || op.NginxCheck != "skipped" {
		t.Fatalf("delete: %+v", op)
	}
	id := op.Items[0].BackupID
	manifest, backup, err := store.loadBackup(id)
	if err != nil || len(manifest.Files) != 3 {
		t.Fatalf("backup: %v", err)
	}
	for name, content := range files {
		if string(backup[name]) != content {
			t.Fatal("backup differs")
		}
		if _, err := os.Stat(filepath.Join(s.GetCertDir(), name)); !os.IsNotExist(err) {
			t.Fatalf("not deleted: %s", name)
		}
	}
	// Restart and change destination: restore uses the current directory.
	restarted := newCertOperationService(s.config, s.nginxService)
	if err := restarted.Reconcile(); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(t.TempDir(), "new-certs")
	if err := s.config.Update("", destination, "", "pw", false, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	page, err := restarted.List(1, 20)
	if err != nil || page.Total != 1 || !page.Items[0].Items[0].Recoverable || page.CertDir != destination {
		t.Fatalf("page: %+v %v", page, err)
	}
	restored := restarted.Restore(id, "192.0.2.2")
	if !restored.Success {
		t.Fatalf("restore: %+v", restored)
	}
	assertOperationFiles(t, destination, files)
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(filepath.Join(destination, "example.com-2.key"))
		if info.Mode().Perm() != 0600 {
			t.Fatal("key permissions")
		}
		info, _ = os.Stat(store.root)
		if info.Mode().Perm() != 0700 {
			t.Fatal("backup directory permissions")
		}
	}
	conflict := restarted.Restore(id, "192.0.2.2")
	if conflict.Success || !strings.Contains(conflict.Message, "冲突") {
		t.Fatalf("overwrite allowed: %+v", conflict)
	}
	assertOperationFiles(t, destination, files)
	if _, _, err := restarted.loadBackup(id); err != nil {
		t.Fatal("backup was removed", err)
	}
}

func TestCertOperationDeletionRecordsPaginateWithoutRestoreEvents(t *testing.T) {
	s, store := operationFixture(t, "")
	operationPair(t, s.GetCertDir(), "a", time.Now().Add(-time.Hour))
	var deletionIDs []string
	for _, expiredOnly := range []bool{false, true, false} {
		deleted := store.Delete("a", expiredOnly, "ip")
		if !deleted.Success {
			t.Fatal(deleted.Message)
		}
		deletionIDs = append(deletionIDs, deleted.OperationID)
		if restored := store.Restore(deleted.Items[0].BackupID, "ip"); !restored.Success {
			t.Fatal(restored.Message)
		}
	}
	// Failed restores are also hidden from the Web list, without deleting them.
	if result := store.Restore("missing-backup", "ip"); result.Success {
		t.Fatal("invalid backup restored")
	}
	restarted := newCertOperationService(s.config, s.nginxService)
	if err := restarted.Reconcile(); err != nil {
		t.Fatal(err)
	}
	journal, err := restarted.List(1, 100)
	if err != nil || journal.Total != 7 {
		t.Fatalf("restore events were not retained: %+v %v", journal, err)
	}
	for page, wantIDs := range [][]string{{deletionIDs[2], deletionIDs[1]}, {deletionIDs[0]}, {}} {
		visible, err := restarted.ListDeletionRecords(page+1, 2)
		if err != nil {
			t.Fatal(err)
		}
		if visible.Total != 3 || len(visible.Items) != len(wantIDs) {
			t.Fatalf("page %d has incorrect count: %+v", page+1, visible)
		}
		for i, op := range visible.Items {
			if op.OperationID != wantIDs[i] || op.Type == "restore" {
				t.Fatalf("page %d item %d is incorrect: %+v", page+1, i, op)
			}
		}
	}
	if visible, err := restarted.ListDeletionRecords(1, 100); err != nil || visible.Items[1].Type != "delete_expired" {
		t.Fatalf("batch cleanup missing: %+v %v", visible, err)
	}

	t.Run("only restore events", func(t *testing.T) {
		_, store := operationFixture(t, "")
		store.Restore("missing-backup", "ip")
		visible, err := store.ListDeletionRecords(1, 20)
		if err != nil || visible.Total != 0 || len(visible.Items) != 0 {
			t.Fatalf("restore-only journal should have an empty Web list: %+v %v", visible, err)
		}
	})
}

func TestCertOperationRestoredDisplayRequiresMatchingFilesAndHistory(t *testing.T) {
	for _, tc := range []struct {
		name        string
		restored    bool
		recoverable bool
		reason      string
	}{
		{"completed restore", true, false, "已恢复"},
		{"originally missing pem", true, false, "已恢复"},
		{"identical files without restore event", false, false, "冲突"},
		{"restore in another directory", false, false, "冲突"},
		{"changed certificate", false, false, "冲突"},
		{"missing key", false, false, "冲突"},
		{"all files removed again", false, true, ""},
		{"damaged backup", false, false, "备份校验失败"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, store := operationFixture(t, "")
			dir := s.GetCertDir()
			files := operationPair(t, dir, "a", time.Time{})
			if tc.name == "originally missing pem" {
				if err := os.Remove(filepath.Join(dir, "a.pem")); err != nil {
					t.Fatal(err)
				}
				delete(files, "a.pem")
			}
			deleted := store.Delete("a", false, "ip")
			if !deleted.Success {
				t.Fatal(deleted.Message)
			}
			id := deleted.Items[0].BackupID
			if tc.name != "identical files without restore event" {
				if restored := store.Restore(id, "ip"); !restored.Success {
					t.Fatal(restored.Message)
				}
			}
			switch tc.name {
			case "completed restore":
				// A rejected repeat request must neither overwrite files nor erase
				// the successful restore state displayed on the deletion record.
				if retry := store.Restore(id, "ip"); retry.Success || !strings.Contains(retry.Message, "冲突") {
					t.Fatalf("repeat restore: %+v", retry)
				}
				assertOperationFiles(t, dir, files)
			case "identical files without restore event", "restore in another directory":
				if tc.name == "restore in another directory" {
					dir = t.TempDir()
					if err := s.config.Update("", dir, "", "pw", false, nil, nil, nil); err != nil {
						t.Fatal(err)
					}
				}
				for name, content := range files {
					if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
						t.Fatal(err)
					}
				}
			case "changed certificate":
				operationPair(t, dir, "a", time.Time{})
			case "missing key", "all files removed again":
				for name := range files {
					if tc.name == "all files removed again" || name == "a.key" {
						if err := os.Remove(filepath.Join(dir, name)); err != nil {
							t.Fatal(err)
						}
					}
				}
			case "damaged backup":
				if err := os.WriteFile(filepath.Join(store.root, "backups", id, "a.key"), []byte("damaged"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			restarted := newCertOperationService(s.config, s.nginxService)
			if err := restarted.Reconcile(); err != nil {
				t.Fatal(err)
			}
			page, err := restarted.ListDeletionRecords(1, 20)
			if err != nil {
				t.Fatal(err)
			}
			if page.Total != 1 || len(page.Items) != 1 || page.Items[0].OperationID != deleted.OperationID {
				t.Fatalf("restore must update the deletion row without adding rows: %+v", page)
			}
			item := page.Items[0].Items[0]
			if item.Restored != tc.restored || item.Recoverable != tc.recoverable || !strings.Contains(item.RestoreReason, tc.reason) {
				t.Fatalf("incorrect restore display: %+v", item)
			}
			if tc.recoverable && item.RestoreReason != "" {
				t.Fatalf("recoverable backup retained a stale reason: %+v", item)
			}
		})
	}
}

func TestCertOperationHiddenRestoreStillAllowsInterruptedRecovery(t *testing.T) {
	s, store := operationFixture(t, "")
	files := operationPair(t, s.GetCertDir(), "a", time.Time{})
	deleted := store.Delete("a", false, "ip")
	if !deleted.Success {
		t.Fatal(deleted.Message)
	}
	id := deleted.Items[0].BackupID
	store.fault = func(stage, path string) error {
		if stage == "restore" && filepath.Base(path) == "a.key" {
			panic("simulated crash")
		}
		return nil
	}
	interruptOperation(t, func() { store.Restore(id, "ip") })
	restarted := newCertOperationService(s.config, s.nginxService)
	if err := restarted.Reconcile(); err != nil {
		t.Fatal(err)
	}
	visible, err := restarted.ListDeletionRecords(1, 20)
	if err != nil {
		t.Fatal(err)
	}
	if visible.Total != 1 || len(visible.Items) != 1 || visible.Items[0].OperationID != deleted.OperationID || !visible.Items[0].Items[0].Recoverable || visible.Items[0].Items[0].Restored {
		t.Fatalf("hidden restore history no longer permits repair from the delete record: %+v", visible)
	}
	if restored := restarted.Restore(id, "ip"); !restored.Success {
		t.Fatal(restored.Message)
	}
	assertOperationFiles(t, s.GetCertDir(), files)
	visible, err = restarted.ListDeletionRecords(1, 20)
	if err != nil || visible.Total != 1 || visible.Items[0].Items[0].Recoverable || !visible.Items[0].Items[0].Restored {
		t.Fatalf("completed restore state was lost: %+v %v", visible, err)
	}
}

func TestCertOperationReusedBackupRepairsLatestRestore(t *testing.T) {
	for _, scenario := range []string{"interrupted", "rollback failed"} {
		t.Run(scenario, func(t *testing.T) {
			s, store := operationFixture(t, "")
			originalDir := s.GetCertDir()
			files := operationPair(t, originalDir, "a", time.Time{})
			deleted := store.Delete("a", false, "ip")
			if !deleted.Success {
				t.Fatal(deleted.Message)
			}
			id := deleted.Items[0].BackupID
			if restored := store.Restore(id, "ip"); !restored.Success {
				t.Fatal(restored.Message)
			}

			// Reusing a retained backup in a new configured directory is allowed.
			destination := filepath.Join(t.TempDir(), "new-target")
			if err := s.config.Update("", destination, "", "pw", false, nil, nil, nil); err != nil {
				t.Fatal(err)
			}
			store.fault = func(stage, path string) error {
				if stage == "restore" && filepath.Base(path) == "a.key" {
					if scenario == "interrupted" {
						panic("simulated crash")
					}
					return errors.New("restore failed")
				}
				if stage == "restore_rollback" {
					return errors.New("rollback failed")
				}
				return nil
			}
			if scenario == "interrupted" {
				interruptOperation(t, func() { store.Restore(id, "ip") })
			} else if restored := store.Restore(id, "ip"); restored.Success || restored.Items[0].Rollback != "failed" {
				t.Fatalf("expected incomplete rollback: %+v", restored)
			}
			restarted := newCertOperationService(s.config, s.nginxService)
			if err := restarted.Reconcile(); err != nil {
				t.Fatal(err)
			}
			page, err := restarted.List(1, 20)
			if err != nil {
				t.Fatal(err)
			}
			if !page.Items[0].Items[0].Recoverable {
				t.Fatalf("older success blocked the latest recovery: %+v", page.Items[0].Items[0])
			}

			// A rejected conflicting attempt must not consume the repair eligibility.
			crtPath := filepath.Join(destination, "a.crt")
			if err := os.WriteFile(crtPath, []byte("conflicting certificate"), 0600); err != nil {
				t.Fatal(err)
			}
			if restored := restarted.Restore(id, "ip"); restored.Success {
				t.Fatal("conflict overwritten")
			}
			if err := os.WriteFile(crtPath, []byte(files["a.crt"]), 0600); err != nil {
				t.Fatal(err)
			}
			if restored := restarted.Restore(id, "ip"); !restored.Success {
				t.Fatalf("latest restore cannot be repaired: %+v", restored)
			}
			assertOperationFiles(t, originalDir, files)
			assertOperationFiles(t, destination, files)

			// Once recovery completes, its success supersedes the old interruption.
			keyPath := filepath.Join(destination, "a.key")
			if err := os.Remove(keyPath); err != nil {
				t.Fatal(err)
			}
			if restored := restarted.Restore(id, "ip"); restored.Success {
				t.Fatal("old interruption incorrectly allowed a normal partial restore")
			}
			if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
				t.Fatal("normal conflicting restore wrote a file")
			}
		})
	}
}

func TestCertOperationRecoveryIsScopedToDirectory(t *testing.T) {
	for _, scenario := range []string{"other directory completed", "other directory partial"} {
		t.Run(scenario, func(t *testing.T) {
			s, store := operationFixture(t, "")
			originalDir := s.GetCertDir()
			files := operationPair(t, originalDir, "a", time.Time{})
			deleted := store.Delete("a", false, "ip")
			if !deleted.Success {
				t.Fatal(deleted.Message)
			}
			id := deleted.Items[0].BackupID
			store.fault = func(stage, path string) error {
				if stage == "restore" && filepath.Base(path) == "a.key" {
					panic("simulated crash")
				}
				return nil
			}
			interruptOperation(t, func() { store.Restore(id, "ip") })
			restarted := newCertOperationService(s.config, s.nginxService)
			if err := restarted.Reconcile(); err != nil {
				t.Fatal(err)
			}
			otherDir := t.TempDir()
			if err := s.config.Update("", otherDir, "", "pw", false, nil, nil, nil); err != nil {
				t.Fatal(err)
			}
			if scenario == "other directory partial" {
				if err := os.WriteFile(filepath.Join(otherDir, "a.crt"), []byte(files["a.crt"]), 0600); err != nil {
					t.Fatal(err)
				}
				page, err := restarted.List(1, 20)
				if err != nil {
					t.Fatal(err)
				}
				if page.Items[0].Items[0].Recoverable {
					t.Fatal("interruption in directory A allows a conflicting restore in B")
				}
				if restored := restarted.Restore(id, "ip"); restored.Success {
					t.Fatal("repair exemption leaked to another directory")
				}
				if _, err := os.Stat(filepath.Join(otherDir, "a.key")); !os.IsNotExist(err) {
					t.Fatal("conflicting restore wrote private key")
				}
			} else {
				if restored := restarted.Restore(id, "ip"); !restored.Success {
					t.Fatal(restored.Message)
				}
				assertOperationFiles(t, otherDir, files)
			}
			if err := s.config.Update("", originalDir, "", "pw", false, nil, nil, nil); err != nil {
				t.Fatal(err)
			}
			page, err := restarted.List(1, 20)
			if err != nil {
				t.Fatal(err)
			}
			if !page.Items[0].Items[0].Recoverable {
				t.Fatal("directory B record blocks the unfinished restoration in A")
			}
			if restored := restarted.Restore(id, "ip"); !restored.Success {
				t.Fatal(restored.Message)
			}
			assertOperationFiles(t, originalDir, files)
		})
	}
}

func TestCertOperationDirectoryResolutionFailureIsRecorded(t *testing.T) {
	for _, action := range []string{"delete", "delete_expired", "restore"} {
		t.Run(action, func(t *testing.T) {
			s, store := operationFixture(t, "configured")
			originalDir := s.GetCertDir()
			files := operationPair(t, originalDir, "a", time.Time{})
			invalidDir := filepath.Join(originalDir, "invalid\x00directory")
			if err := s.config.Update("", invalidDir, "configured", "pw", false, nil, nil, nil); err != nil {
				t.Fatal(err)
			}
			store.testNginx = func(string) *NginxResult { t.Fatal("invalid path executed Nginx"); return nil }
			var result *CertOperation
			if action == "restore" {
				result = store.Restore("unused-backup", "192.0.2.10")
			} else {
				result = store.Delete("a", action == "delete_expired", "192.0.2.10")
			}
			if result.Success || result.Phase != "completed" || result.CertDir != invalidDir {
				t.Fatalf("invalid path not retained as a completed failure: %+v", result)
			}
			restarted := newCertOperationService(s.config, s.nginxService)
			if err := restarted.Reconcile(); err != nil {
				t.Fatal(err)
			}
			// The invalid current setting must not hide historical records.
			page, err := restarted.List(1, 20)
			if err != nil {
				t.Fatal(err)
			}
			if page.Total != 1 || page.CertDir != invalidDir || page.Items[0].OperationID != result.OperationID || page.Items[0].Message != result.Message {
				t.Fatalf("failed operation unavailable: %+v", page)
			}
			assertOperationFiles(t, originalDir, files)
		})
	}
}

func TestCertOperationRecoveryDirectoryAliases(t *testing.T) {
	for _, aliasKind := range []string{"relative", "windows case", "symlink"} {
		t.Run(aliasKind, func(t *testing.T) {
			if aliasKind == "windows case" && runtime.GOOS != "windows" {
				t.Skip("Windows path alias")
			}
			s, store := operationFixture(t, "")
			dir := s.GetCertDir()
			alias := dir
			switch aliasKind {
			case "relative":
				var err error
				alias, err = filepath.Rel(filepath.Dir(s.config.GetFilePath()), dir)
				if err != nil {
					t.Fatal(err)
				}
			case "windows case":
				alias = strings.ToUpper(dir)
			case "symlink":
				alias = filepath.Join(t.TempDir(), "alias")
				if err := os.Symlink(dir, alias); err != nil {
					t.Skipf("symlinks unavailable: %v", err)
				}
			}
			files := operationPair(t, dir, "a", time.Time{})
			deleted := store.Delete("a", false, "ip")
			if !deleted.Success {
				t.Fatal(deleted.Message)
			}
			id := deleted.Items[0].BackupID
			store.fault = func(stage, path string) error {
				if stage == "restore" && filepath.Base(path) == "a.key" {
					panic("simulated crash")
				}
				return nil
			}
			interruptOperation(t, func() { store.Restore(id, "ip") })
			restarted := newCertOperationService(s.config, s.nginxService)
			if err := restarted.Reconcile(); err != nil {
				t.Fatal(err)
			}
			if err := s.config.Update("", alias, "", "pw", false, nil, nil, nil); err != nil {
				t.Fatal(err)
			}
			page, err := restarted.List(1, 20)
			if err != nil || !page.Items[0].Items[0].Recoverable {
				t.Fatalf("same directory alias lost recovery state: %+v %v", page, err)
			}
			if restored := restarted.Restore(id, "ip"); !restored.Success {
				t.Fatal(restored.Message)
			}
			assertOperationFiles(t, dir, files)
		})
	}
}

func TestCertOperationDirectoryLinkErrorsAreRecorded(t *testing.T) {
	for _, scenario := range []string{"dangling", "loop"} {
		t.Run(scenario, func(t *testing.T) {
			s, store := operationFixture(t, "")
			link := filepath.Join(t.TempDir(), "link")
			target := filepath.Join(t.TempDir(), "missing")
			if scenario == "loop" {
				target = link
			}
			if err := os.Symlink(target, link); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
			if err := s.config.Update("", link, "", "pw", false, nil, nil, nil); err != nil {
				t.Fatal(err)
			}
			result := store.Delete("", true, "ip")
			assertCertScanFailureRecorded(t, s, result)
			if result.CertDir != link {
				t.Fatalf("unresolvable configured path lost: %q", result.CertDir)
			}
		})
	}
}

func TestCertOperationInvalidPathAndJournalFailure(t *testing.T) {
	for _, scenario := range []string{"write failure", "store unavailable"} {
		t.Run(scenario, func(t *testing.T) {
			s, store := operationFixture(t, "")
			originalDir := s.GetCertDir()
			files := operationPair(t, originalDir, "a", time.Time{})
			invalidDir := filepath.Join(originalDir, "invalid\x00directory")
			if err := s.config.Update("", invalidDir, "", "pw", false, nil, nil, nil); err != nil {
				t.Fatal(err)
			}
			if scenario == "store unavailable" {
				if err := os.WriteFile(store.root, []byte("occupied"), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				store.fault = func(stage, path string) error {
					if stage == "record" {
						return errors.New("journal unavailable")
					}
					return nil
				}
			}
			result := store.Delete("", true, "ip")
			if result.Success || result.Phase != "abnormal" || result.CertDir != invalidDir || !strings.Contains(result.Message, "扫描证书目录失败") {
				t.Fatalf("path failure lost: %+v", result)
			}
			if scenario == "write failure" && !strings.Contains(result.Message, "journal unavailable") {
				t.Fatal("journal write failure not reported")
			}
			if scenario == "store unavailable" && !strings.Contains(result.Message, "记录目录不可用") {
				t.Fatal("journal initialization failure not reported")
			}
			assertOperationFiles(t, originalDir, files)
		})
	}
}

func assertCertScanFailureRecorded(t *testing.T, s *CertService, result *CertOperation) {
	t.Helper()
	if result.Success || result.Phase != "completed" || result.Message == "" || result.NginxCheck != "not_run" {
		t.Fatalf("expected completed scan failure: %+v", result)
	}
	if result.Stats != (CertOperationStats{}) || len(result.Items) != 0 {
		t.Fatalf("scan failure invented certificate results: %+v", result)
	}
	restarted := newCertOperationService(s.config, s.nginxService)
	if err := restarted.Reconcile(); err != nil {
		t.Fatal(err)
	}
	page, err := restarted.List(1, 20)
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 {
		t.Fatalf("scan failure missing from durable records: %+v", page)
	}
	recorded := page.Items[0]
	if recorded.OperationID != result.OperationID || recorded.Success || recorded.Phase != "completed" || recorded.Message != result.Message || recorded.SourceIP != result.SourceIP || recorded.Type != "delete_expired" {
		t.Fatalf("scan failure changed after restart: %+v", recorded)
	}
}

func TestCertOperationScanDirectoryValidation(t *testing.T) {
	for _, scenario := range []string{"regular file", "file ancestor", "missing directory", "missing parents", "empty directory", "read failure", "read and journal failure"} {
		t.Run(scenario, func(t *testing.T) {
			s, store := operationFixture(t, "configured")
			dir := s.GetCertDir()
			store.testNginx = func(string) *NginxResult { t.Fatal("scan-only operation must not execute Nginx"); return nil }
			switch scenario {
			case "file ancestor":
				parent := filepath.Join(t.TempDir(), "not-directory")
				if err := os.WriteFile(parent, []byte("not a directory"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := s.config.Update("", filepath.Join(parent, "nested", "certs"), "configured", "pw", false, nil, nil, nil); err != nil {
					t.Fatal(err)
				}
			case "missing parents":
				if err := s.config.Update("", filepath.Join(dir, "missing", "nested", "certs"), "configured", "pw", false, nil, nil, nil); err != nil {
					t.Fatal(err)
				}
			case "regular file", "missing directory":
				if err := os.Remove(dir); err != nil {
					t.Fatal(err)
				}
				if scenario == "regular file" {
					if err := os.WriteFile(dir, []byte("not a directory"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			case "read failure", "read and journal failure":
				files := operationPair(t, dir, "a", time.Now().Add(-time.Hour))
				defer assertOperationFiles(t, dir, files)
				store.fault = func(stage, path string) error {
					if stage == "scan" {
						return os.ErrPermission
					}
					if stage == "record" && scenario == "read and journal failure" {
						return errors.New("journal unavailable")
					}
					return nil
				}
			}
			result := store.Delete("", true, "192.0.2.10")
			switch scenario {
			case "regular file", "file ancestor", "read failure":
				assertCertScanFailureRecorded(t, s, result)
				if !strings.Contains(result.Message, "扫描证书目录失败") {
					t.Fatalf("missing failed stage: %s", result.Message)
				}
				if scenario == "regular file" {
					data, err := os.ReadFile(dir)
					if err != nil || string(data) != "not a directory" {
						t.Fatal("invalid directory target was modified")
					}
				}
			case "read and journal failure":
				if result.Success || result.Phase != "abnormal" || !strings.Contains(result.Message, "扫描证书目录失败") || !strings.Contains(result.Message, "journal unavailable") {
					t.Fatalf("failure details lost: %+v", result)
				}
			default:
				if !result.Success || result.Stats != (CertOperationStats{}) || len(result.Items) != 0 {
					t.Fatalf("empty scan should remain a successful no-op: %+v", result)
				}
			}
		})
	}
}

func TestCertOperationExpiryScanAndMissingFiles(t *testing.T) {
	s, store := operationFixture(t, "configured-nginx")
	now := time.Now().Truncate(time.Second)
	store.now = func() time.Time { return now }
	for name, expiry := range map[string]time.Time{"just-expired": now.Add(-time.Second), "exact": now, "future": now.Add(time.Second), "missing-pem": now.Add(-time.Hour)} {
		operationPair(t, s.GetCertDir(), name, expiry)
	}
	if err := os.Remove(filepath.Join(s.GetCertDir(), "missing-pem.pem")); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"broken.crt": "broken", "orphan.key": "private", "unrelated.txt": "keep"} {
		if err := os.WriteFile(filepath.Join(s.GetCertDir(), name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(s.GetCertDir(), "directory.crt"), 0700); err != nil {
		t.Fatal(err)
	}
	calls := 0
	store.testNginx = func(path string) *NginxResult {
		calls++
		for _, name := range []string{"just-expired", "exact", "missing-pem"} {
			if _, err := os.Stat(filepath.Join(s.GetCertDir(), name+".crt")); !os.IsNotExist(err) {
				t.Fatal("test ran before whole batch deleted")
			}
		}
		return &NginxResult{Success: true}
	}
	op := store.Delete("ignored-search", true, "ip")
	if !op.Success || op.Stats.Success != 3 || op.Stats.Skipped != 4 || calls != 1 {
		t.Fatalf("scan result: %+v calls=%d", op, calls)
	}
	for _, item := range op.Items {
		if item.FileName == "missing-pem" {
			if len(item.Missing) != 1 {
				t.Fatal("missing file not recorded")
			}
			if restored := store.Restore(item.BackupID, "ip"); !restored.Success {
				t.Fatal(restored.Message)
			}
			if _, err := os.Stat(filepath.Join(s.GetCertDir(), "missing-pem.pem")); !os.IsNotExist(err) {
				t.Fatal("restore invented missing file")
			}
		}
	}
}

func TestCertOperationNginxFailureRollsBackWholeBatch(t *testing.T) {
	for _, reason := range []string{"direct certificate reference", "include reference", "inherited private key", "baota symlink target", "context deadline exceeded", "permission denied", "configuration already broken"} {
		t.Run(reason, func(t *testing.T) {
			s, store := operationFixture(t, "configured")
			files := operationPair(t, s.GetCertDir(), "a", time.Now().Add(-time.Hour))
			for name, content := range operationPair(t, s.GetCertDir(), "b", time.Now().Add(-time.Hour)) {
				files[name] = content
			}
			calls := 0
			store.testNginx = func(string) *NginxResult {
				calls++
				return &NginxResult{Message: reason, Error: "exit status 1", Output: "nginx diagnostic"}
			}
			op := store.Delete("", true, "ip")
			if op.Success || op.Stats.Success != 0 || op.Stats.Failed != 2 || calls != 1 || op.NginxCheck != "failed" {
				t.Fatalf("batch: %+v calls=%d", op, calls)
			}
			for _, item := range op.Items {
				if item.Rollback != "restored" {
					t.Fatalf("not restored: %+v", item)
				}
			}
			assertOperationFiles(t, s.GetCertDir(), files)
		})
	}
	t.Run("missing executable uses real runner", func(t *testing.T) {
		s, store := operationFixture(t, filepath.Join(t.TempDir(), "missing-nginx"))
		files := operationPair(t, s.GetCertDir(), "a", time.Time{})
		op := store.Delete("a", false, "ip")
		if op.Success || op.NginxCheck != "failed" {
			t.Fatalf("%+v", op)
		}
		assertOperationFiles(t, s.GetCertDir(), files)
	})
}

func TestCertOperationTransactionFaults(t *testing.T) {
	for _, scenario := range []struct{ stage, path string }{
		{"backup_read", "b.key"}, {"backup", "b.key"}, {"record", "preparing"}, {"record", "backed_up"}, {"record", "deleting"},
		{"delete", "b.key"}, {"record", "testing"}, {"record", "completed"},
	} {
		t.Run(scenario.stage+"-"+scenario.path, func(t *testing.T) {
			s, store := operationFixture(t, "configured")
			files := operationPair(t, s.GetCertDir(), "a", time.Now().Add(-time.Hour))
			for name, content := range operationPair(t, s.GetCertDir(), "b", time.Now().Add(-time.Hour)) {
				files[name] = content
			}
			store.testNginx = func(string) *NginxResult { return &NginxResult{Success: true} }
			fired := false
			store.fault = func(stage, path string) error {
				if !fired && stage == scenario.stage && filepath.Base(path) == scenario.path {
					fired = true
					return errors.New("injected storage failure")
				}
				return nil
			}
			op := store.Delete("", true, "ip")
			if !fired || op.Success || op.Stats.Success != 0 {
				t.Fatalf("fault not handled: %+v", op)
			}
			assertOperationFiles(t, s.GetCertDir(), files)
			page, err := store.List(1, 100)
			if err != nil || page.Total != 1 || page.Items[0].Success {
				t.Fatalf("journal: %+v %v", page, err)
			}
		})
	}
}

func TestCertOperationRollbackFailureCanBeRepairedWithoutOverwrite(t *testing.T) {
	s, store := operationFixture(t, "configured")
	files := operationPair(t, s.GetCertDir(), "a", time.Now().Add(-time.Hour))
	others := operationPair(t, s.GetCertDir(), "b", time.Now().Add(-time.Hour))
	store.testNginx = func(string) *NginxResult { return &NginxResult{Message: "nginx failed"} }
	store.fault = func(stage, path string) error {
		if stage == "rollback" && strings.HasSuffix(path, "a.key") {
			return errors.New("cannot restore key")
		}
		return nil
	}
	op := store.Delete("", true, "ip")
	if op.Success || op.Phase != "abnormal" || op.Items[0].Rollback != "failed" || op.Items[1].Rollback != "restored" {
		t.Fatalf("rollback result: %+v", op)
	}
	assertOperationFiles(t, s.GetCertDir(), others)
	store.fault = nil
	page, err := store.List(1, 20)
	if err != nil || !page.Items[0].Items[0].Recoverable {
		t.Fatalf("recovery missing: %+v %v", page, err)
	}
	// Conflicting existing CRT must prevent filling even the missing KEY.
	if err := os.WriteFile(filepath.Join(s.GetCertDir(), "a.crt"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if restored := store.Restore(op.Items[0].BackupID, "ip"); restored.Success {
		t.Fatal("conflicting repair accepted")
	}
	if _, err := os.Stat(filepath.Join(s.GetCertDir(), "a.key")); !os.IsNotExist(err) {
		t.Fatal("repair was partially applied")
	}
	if err := os.WriteFile(filepath.Join(s.GetCertDir(), "a.crt"), []byte(files["a.crt"]), 0600); err != nil {
		t.Fatal(err)
	}
	if restored := store.Restore(op.Items[0].BackupID, "ip"); !restored.Success {
		t.Fatalf("repair: %+v", restored)
	}
	assertOperationFiles(t, s.GetCertDir(), files)
}

func interruptOperation(t *testing.T, action func()) {
	t.Helper()
	defer func() {
		if recover() != "simulated crash" {
			t.Fatal("operation did not reach simulated crash")
		}
	}()
	action()
}

func TestCertOperationRestartReconcilesEveryDeletePhase(t *testing.T) {
	for _, scenario := range []struct{ stage, path string }{
		{"backup", "a.key"}, {"record", "deleting"}, {"delete", "a.key"}, {"record", "testing"}, {"record", "completed"}, {"rollback", "a.key"},
	} {
		t.Run(scenario.stage+"-"+scenario.path, func(t *testing.T) {
			s, store := operationFixture(t, "configured")
			files := operationPair(t, s.GetCertDir(), "a", time.Now().Add(-time.Hour))
			store.testNginx = func(string) *NginxResult {
				return &NginxResult{Success: scenario.stage != "rollback", Message: "nginx failed"}
			}
			store.fault = func(stage, path string) error {
				if stage == scenario.stage && filepath.Base(path) == scenario.path {
					panic("simulated crash")
				}
				return nil
			}
			interruptOperation(t, func() { store.Delete("a", false, "ip") })
			restarted := newCertOperationService(s.config, s.nginxService)
			if err := restarted.Reconcile(); err != nil {
				t.Fatal(err)
			}
			page, err := restarted.List(1, 20)
			if err != nil || page.Total != 1 || page.Items[0].Phase != "interrupted" || page.Items[0].Success {
				t.Fatalf("reconcile: %+v %v", page, err)
			}
			item := page.Items[0].Items[0]
			if scenario.stage == "backup" {
				if item.Recoverable {
					t.Fatal("incomplete backup marked recoverable")
				}
			} else if item.Recoverable {
				if restored := restarted.Restore(item.BackupID, "ip"); !restored.Success {
					t.Fatal(restored.Message)
				}
			}
			assertOperationFiles(t, s.GetCertDir(), files)
		})
	}
}

func TestCertOperationRestoreFailureAndInterruptedRestore(t *testing.T) {
	for _, scenario := range []string{"write failure", "commit record failure", "rollback failure", "interrupted", "target race"} {
		t.Run(scenario, func(t *testing.T) {
			s, store := operationFixture(t, "")
			files := operationPair(t, s.GetCertDir(), "a", time.Now().Add(-time.Hour))
			deleted := store.Delete("a", false, "ip")
			id := deleted.Items[0].BackupID
			fired := false
			store.fault = func(stage, path string) error {
				if scenario == "rollback failure" && stage == "restore_rollback" {
					return errors.New("rollback failed")
				}
				if !fired && (stage == "restore" && filepath.Base(path) == "a.key" || scenario == "commit record failure" && stage == "record" && path == "completed") {
					if scenario == "commit record failure" && stage != "record" {
						return nil
					}
					fired = true
					if scenario == "interrupted" {
						panic("simulated crash")
					}
					if scenario == "target race" {
						return os.WriteFile(path, []byte("concurrent writer"), 0600)
					}
					return errors.New("restore fault")
				}
				return nil
			}
			if scenario == "interrupted" {
				interruptOperation(t, func() { store.Restore(id, "ip") })
			} else {
				result := store.Restore(id, "ip")
				if result.Success || result.Stats.Failed != 1 {
					t.Fatalf("unexpected restore: %+v", result)
				}
			}
			restarted := newCertOperationService(s.config, s.nginxService)
			if err := restarted.Reconcile(); err != nil {
				t.Fatal(err)
			}
			if scenario == "target race" {
				content, _ := os.ReadFile(filepath.Join(s.GetCertDir(), "a.key"))
				if string(content) != "concurrent writer" {
					t.Fatal("concurrent file overwritten or rolled back")
				}
				return
			}
			if result := restarted.Restore(id, "ip"); !result.Success {
				t.Fatalf("subsequent recovery failed: %+v", result)
			}
			assertOperationFiles(t, s.GetCertDir(), files)
		})
	}
}

func TestCertOperationRejectsUnsafePathsAndCorruptBackup(t *testing.T) {
	s, store := operationFixture(t, "")
	files := operationPair(t, s.GetCertDir(), "a", time.Time{})
	for _, name := range []string{"../a", `..\a`, "/a", `C:\a`, "a:stream", "", "a\x00"} {
		if op := store.Delete(name, false, "ip"); op.Success {
			t.Fatalf("unsafe name accepted: %q", name)
		}
	}
	assertOperationFiles(t, s.GetCertDir(), files)
	deleted := store.Delete("a", false, "ip")
	id := deleted.Items[0].BackupID
	if err := os.WriteFile(filepath.Join(store.root, "backups", id, "a.key"), []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	if op := store.Restore(id, "ip"); op.Success || !strings.Contains(op.Message, "校验") {
		t.Fatalf("corrupt backup restored: %+v", op)
	}
	if op := store.Restore("../escape", "ip"); op.Success {
		t.Fatal("backup path traversal")
	}
}

func TestCertOperationRejectsSymlinkFiles(t *testing.T) {
	s, store := operationFixture(t, "")
	files := operationPair(t, s.GetCertDir(), "a", time.Time{})
	outside := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(outside, []byte(files["a.key"]), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(s.GetCertDir(), "a.key")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(s.GetCertDir(), "a.key")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if op := store.Delete("a", false, "ip"); op.Success {
		t.Fatal("followed symlink")
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatal("outside file removed")
	}
}

func TestCertOperationWaitsForRenewalAndBlocksReaders(t *testing.T) {
	s, store := operationFixture(t, "configured")
	operationPair(t, s.GetCertDir(), "a", time.Now().Add(-time.Hour))
	nginxDeploymentMu.Lock()
	result := make(chan *CertOperation, 1)
	go func() { result <- store.Delete("", true, "ip") }()
	// Simulate a save already holding the common mutex.
	files := operationPair(t, s.GetCertDir(), "a", time.Now().Add(time.Hour))
	nginxDeploymentMu.Unlock()
	if op := <-result; !op.Success || op.Stats.Skipped != 1 {
		t.Fatalf("renewed certificate deleted: %+v", op)
	}
	assertOperationFiles(t, s.GetCertDir(), files)
	entered, release := make(chan struct{}), make(chan struct{})
	store.testNginx = func(string) *NginxResult { close(entered); <-release; return &NginxResult{Message: "rollback"} }
	go func() { result <- store.Delete("a", false, "ip") }()
	<-entered
	readDone := make(chan error, 1)
	go func() { _, err := s.ReadCertFiles("a"); readDone <- err }()
	select {
	case err := <-readDone:
		close(release)
		t.Fatalf("download observed tentative deletion: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	<-result
	if err := <-readDone; err != nil {
		t.Fatal(err)
	}
}

func TestCertOperationDiagnosticsExcludeSecrets(t *testing.T) {
	s, store := operationFixture(t, "configured")
	operationPair(t, s.GetCertDir(), "a", time.Time{})
	store.testNginx = func(string) *NginxResult {
		return &NginxResult{Message: "secret-api-token", Output: "secret-password\n-----BEGIN PRIVATE KEY-----\nprivate-content\n-----END PRIVATE KEY-----"}
	}
	op := store.Delete("a", false, "ip")
	data, _ := json.Marshal(op)
	for _, secret := range []string{"secret-api-token", "secret-password", "private-content"} {
		if strings.Contains(string(data), secret) {
			t.Fatal("secret exposed")
		}
	}
}

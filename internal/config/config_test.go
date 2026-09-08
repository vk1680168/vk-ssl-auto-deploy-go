package config

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestUpdateFailurePreservesMemoryAndExistingFile(t *testing.T) {
	dir := t.TempDir()
	cfg, err := Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(cfg.filePath)
	if err != nil {
		t.Fatal(err)
	}
	// A missing parent reliably fails on root and Windows alike.
	cfg.filePath = filepath.Join(dir, "missing", "config.json")
	if err := cfg.Update("new-key", "new-dir", "", "new-password", true, nil, nil, nil); err == nil {
		t.Fatal("expected save failure")
	}
	if cfg.GetKey() != "" || cfg.GetPassword() != "admin@123456" {
		t.Fatal("failed update changed in-memory config")
	}
	after, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	if string(before) != string(after) {
		t.Fatal("old config changed")
	}
}

func TestConcurrentConfigSnapshots(t *testing.T) {
	cfg, err := Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 10; n++ {
				if err := cfg.Update("k", "dir", "", "pw", false, []string{"example.com"}, nil, nil); err != nil {
					t.Error(err)
				}
				m := cfg.Snapshot()
				m["domains"].([]string)[0] = "mutated"
			}
		}()
	}
	wg.Wait()
	if cfg.GetDomains()[0] != "example.com" {
		t.Fatal("snapshot aliases live slices")
	}
}

package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
)

func TestReadDefaultsAndDoesNotCreate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if _, err := Read(path); !os.IsNotExist(err) {
		t.Fatalf("Read: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("Read created file")
	}
	if err := os.WriteFile(path, []byte(`{"key":"original"}`), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.GetPort() != 16869 || c.GetPassword() != "admin@123456" {
		t.Fatalf("%+v", c.Snapshot())
	}
}

func TestPatchPreservesPortAndOtherFields(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	err = c.Edit(func(v *Values) error {
		v.Port = 8443
		v.Key = "full-key"
		v.Password = "full-password"
		v.Domains = []string{"a.example"}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Patch(map[string]json.RawMessage{"nginxDir": json.RawMessage(`"/usr/sbin/nginx"`), "port": json.RawMessage("6001")}); err != nil {
		t.Fatal(err)
	}
	reloaded, err := Read(c.filePath)
	if err != nil {
		t.Fatal(err)
	}
	v := reloaded.Snapshot()
	if v.Key != "full-key" || v.Password != "full-password" || v.Port != 8443 || v.Domains[0] != "a.example" {
		t.Fatalf("%+v", v)
	}
	if err := c.Update("next", v.CertSaveDir, v.NginxDir, v.Password, v.EnableAPI, v.Domains, v.CallbackCommand, v.CallbackIPWhitelist); err != nil {
		t.Fatal(err)
	}
	if c.GetPort() != 8443 {
		t.Fatal("legacy Update reset port")
	}
	snapshot := c.Snapshot()
	snapshot.Domains[0] = "mutated"
	if c.GetDomains()[0] != "a.example" {
		t.Fatal("snapshot shares slice")
	}
}

func TestFailedSaveLeavesMemoryAndDisk(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	before := c.Snapshot()
	disk, _ := os.ReadFile(path)
	c.filePath = dir // Renaming a temporary file onto an existing directory must fail.
	if err := c.Edit(func(v *Values) error { v.Password = "new"; return nil }); err == nil {
		t.Fatal("expected save error")
	}
	if !reflect.DeepEqual(before, c.Snapshot()) {
		t.Fatal("memory changed after failed save")
	}
	after, _ := os.ReadFile(path)
	if string(disk) != string(after) {
		t.Fatal("disk changed after failed save")
	}
}

func TestInvalidPortAndPatchAreTransactional(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	before := c.Snapshot()
	for _, port := range []int{-1, 65536} {
		if err := c.Edit(func(v *Values) error { v.Port = port; return nil }); err == nil {
			t.Fatal("accepted invalid port")
		}
	}
	if err := c.Patch(map[string]json.RawMessage{"key": json.RawMessage("[]")}); err == nil {
		t.Fatal("accepted invalid key")
	}
	if !reflect.DeepEqual(before, c.Snapshot()) {
		t.Fatal("invalid edit changed config")
	}
}

func TestConcurrentPartialEdits(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for key, value := range map[string]string{"key": "k", "password": "p", "nginxDir": "/n", "certSaveDir": "/c"} {
		wg.Add(1)
		go func(key, value string) {
			defer wg.Done()
			raw, _ := json.Marshal(value)
			if err := c.Patch(map[string]json.RawMessage{key: raw}); err != nil {
				t.Error(err)
			}
		}(key, value)
	}
	wg.Wait()
	v := c.Snapshot()
	if v.Key != "k" || v.Password != "p" || v.NginxDir != "/n" || v.CertSaveDir != "/c" {
		t.Fatalf("%+v", v)
	}
}

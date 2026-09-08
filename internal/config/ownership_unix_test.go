//go:build unix

package config

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestSavePreservesOwnership(t *testing.T) {
	for _, differentOwner := range []bool{false, true} {
		name := "current-user"
		if differentOwner {
			name = "service-user"
		}
		t.Run(name, func(t *testing.T) {
			if differentOwner && os.Geteuid() != 0 {
				t.Skip("changing ownership to a service user requires root")
			}
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(`{"key":"original"}`), 0600); err != nil {
				t.Fatal(err)
			}
			if differentOwner {
				// Numeric IDs need not correspond to an account on the test host.
				if err := os.Chown(path, 65534, 65534); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			c, err := Read(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.Edit(func(v *Values) error { v.Key = "updated"; return nil }); err != nil {
				t.Fatal(err)
			}
			after, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			oldOwner, newOwner := before.Sys().(*syscall.Stat_t), after.Sys().(*syscall.Stat_t)
			if oldOwner.Uid != newOwner.Uid || oldOwner.Gid != newOwner.Gid || after.Mode().Perm() != 0600 {
				t.Fatalf("metadata changed: uid=%d gid=%d mode=%o", newOwner.Uid, newOwner.Gid, after.Mode().Perm())
			}
			if os.SameFile(before, after) {
				t.Fatal("save no longer replaces the file atomically")
			}
			reloaded, err := Read(path)
			if err != nil {
				t.Fatal(err)
			}
			if reloaded.GetKey() != "updated" {
				t.Fatal("new configuration not saved")
			}
		})
	}
}

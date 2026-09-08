//go:build unix

package config

import (
	"fmt"
	"os"
	"syscall"
)

func preserveOwnership(f *os.File, original os.FileInfo) error {
	if original == nil {
		return nil
	}
	owner, ok := original.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("无法读取原配置文件的属主")
	}
	current, err := f.Stat()
	if err != nil {
		return err
	}
	created := current.Sys().(*syscall.Stat_t)
	uid, gid := -1, -1
	if created.Uid != owner.Uid {
		uid = int(owner.Uid)
	}
	if created.Gid != owner.Gid {
		gid = int(owner.Gid)
	}
	if uid == -1 && gid == -1 {
		return nil
	}
	if err := f.Chown(uid, gid); err != nil {
		return fmt.Errorf("保留配置文件属主失败: %w", err)
	}
	return nil
}

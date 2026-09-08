//go:build linux

package cli

import (
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"syscall"
)

func isolateCommand(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func platformCheck() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("管理菜单需要 root 权限，请运行 sudo vk-ssl")
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return fmt.Errorf("未找到 systemctl，需要 systemd 环境")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return fmt.Errorf("当前系统未运行 systemd，无法管理服务")
	}
	return nil
}

func lockMaintenance() (func(), error) {
	f, err := os.OpenFile(maintenanceLock, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("其他安装、升级或维护操作正在执行，请稍后再试")
	}
	return func() { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN); _ = f.Close() }, nil
}

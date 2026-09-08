package cli

import "syscall"

func replaceMenuProcess(executable string, args, env []string) error {
	// 替换旧终端进程，继承当前终端输入输出，避免新版退出后又返回旧菜单。
	return syscall.Exec(executable, args, env)
}

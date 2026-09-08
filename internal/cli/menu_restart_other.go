//go:build !linux

package cli

import "fmt"

func replaceMenuProcess(string, []string, []string) error {
	return fmt.Errorf("当前系统不支持自动切换终端进程")
}

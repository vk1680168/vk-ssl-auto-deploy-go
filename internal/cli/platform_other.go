//go:build !linux

package cli

import (
	"fmt"
	"os/exec"
)

func isolateCommand(*exec.Cmd) {}

func platformCheck() error             { return fmt.Errorf("终端菜单仅支持 Linux") }
func lockMaintenance() (func(), error) { return nil, platformCheck() }

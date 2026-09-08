package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type menuRestartOps struct {
	version func(context.Context, string) (string, error)
	replace func(string, []string, []string) error
}

func installedTerminalVersion(ctx context.Context, executable string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, executable, "-version").Output()
	if err != nil {
		return "", err
	}
	return parseTerminalVersion(string(output))
}

func parseTerminalVersion(output string) (string, error) {
	text := strings.TrimSpace(output)
	rest, hasPrefix := strings.CutPrefix(text, "vk-ssl-auto-deploy-go ")
	version, build, hasBuild := strings.Cut(rest, " (built at ")
	if !hasPrefix || !hasBuild || version == "" || strings.ContainsAny(version, " \t\r\n") || !strings.HasSuffix(build, ")") {
		return "", fmt.Errorf("无法识别磁盘上的终端程序版本")
	}
	return version, nil
}

func (a *app) restartMenu(ctx context.Context, version string) error {
	if a.executablePath == "" {
		return fmt.Errorf("后台已升级到 %s，但无法确定终端程序路径；请退出后重新运行 vk-ssl", version)
	}
	ops := a.restartOps
	if ops == nil {
		ops = &menuRestartOps{version: installedTerminalVersion, replace: replaceMenuProcess}
	}
	installed, err := ops.version(ctx, a.executablePath)
	if err != nil {
		return fmt.Errorf("后台已升级到 %s，但无法检查新版终端：%w；请退出后重新运行 vk-ssl", version, err)
	}
	if strings.TrimPrefix(installed, "v") != strings.TrimPrefix(version, "v") {
		return fmt.Errorf("后台已升级到 %s，但当前路径的终端程序版本为 %s，未自动切换；请使用已更新的 vk-ssl 程序", version, installed)
	}
	configPath, err := filepath.Abs(a.options.config)
	if err != nil {
		return fmt.Errorf("后台已升级，但无法确定终端配置路径: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// 只保留全局连接参数，绝不能再次执行 upgrade 子命令。
	args := []string{a.executablePath, "cli", "--config", configPath, "--addr", a.options.addr, "--timeout", a.options.timeout.String()}
	a.log("INFO", "正在切换到新版终端 v%s...", strings.TrimPrefix(version, "v"))
	if err := ops.replace(a.executablePath, args, os.Environ()); err != nil {
		return fmt.Errorf("后台已升级到 %s，但自动切换终端失败: %w；请退出后重新运行 vk-ssl", version, err)
	}
	return nil
}

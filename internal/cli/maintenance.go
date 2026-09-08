package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"vk-ssl-auto-deploy-go/internal/service"
)

func (a *App) maintenance() error {
	for {
		fmt.Fprintln(a.out, "\n系统维护\n1 检查更新\n2 升级\n3 卸载（保留数据）\n0 返回")
		s, err := a.read("请选择: ")
		if err != nil {
			return err
		}
		switch s {
		case "0":
			return nil
		case "1", "2":
			update := service.NewUpdateService(a.version)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			check, err := update.Check(ctx)
			cancel()
			if err != nil {
				a.result(err)
				continue
			}
			fmt.Fprintf(a.out, "当前版本: %s\n最新版本: %s\n", check.CurrentVersion, check.LatestVersion)
			if !check.HasUpdate {
				fmt.Fprintln(a.out, "当前已是最新版本")
				continue
			}
			if s == "1" {
				continue
			}
			ok, err := a.confirm("开始升级？运行中的后台服务会短暂重启，配置和证书将保留")
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
			err = update.StartUpdate(ctx)
			cancel()
			if err != nil {
				a.result(err)
				continue
			}
			err = a.followUpdate()
			if err != nil {
				a.result(err)
			} else if a.exited {
				return nil
			}
		case "3":
			if err := a.uninstall(); err != nil {
				return err
			}
			if a.exited {
				return nil
			}
		default:
			fmt.Fprintln(a.out, "无效选项")
		}
	}
}

type updateProgress struct {
	Phase   string `json:"phase"`
	Percent int    `json:"percent"`
	Message string `json:"message"`
}

func (a *App) followUpdate() error {
	fmt.Fprintln(a.out, "升级任务已提交。Ctrl+C 停止等待，后台升级继续；日志: journalctl -u vk-ssl-auto-deploy-update")
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	timer := time.NewTimer(20 * time.Minute)
	defer timer.Stop()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	previous := ""
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
			return fmt.Errorf("等待超时，请查看升级日志确认结果；不会重复提交升级")
		case <-ticker.C:
			data, err := os.ReadFile("/tmp/vk-ssl-auto-deploy-update.state.json")
			if err != nil {
				continue
			}
			var state updateProgress
			if json.Unmarshal(data, &state) != nil {
				continue
			}
			text := fmt.Sprintf("[%s] %d%% %s", state.Phase, state.Percent, state.Message)
			if text != previous {
				fmt.Fprintln(a.out, text)
				previous = text
			}
			if state.Phase == "error" {
				return fmt.Errorf("升级失败: %s", state.Message)
			}
			if state.Phase == "done" {
				a.exited = true
				fmt.Fprintln(a.out, "升级完成，请重新输入 vk-ssl 使用新版本菜单。")
				return nil
			}
			active, _ := a.output("systemctl", "is-active", "vk-ssl-auto-deploy-update")
			if strings.TrimSpace(active) == "failed" || strings.TrimSpace(active) == "inactive" {
				return fmt.Errorf("升级任务已退出但未报告完成，请查看 journalctl -u vk-ssl-auto-deploy-update")
			}
		}
	}
}

func (a *App) uninstall() error {
	fmt.Fprintln(a.out, "将停止并移除 vk-ssl-auto-deploy 服务、程序和 vk-ssl 入口。\n配置、证书、Nginx 配置与部署备份全部保留；卸载后自动更新停止。")
	ok, err := a.confirm("确认卸载？")
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	unlock, err := a.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := a.output("systemctl", "stop", serviceName); err != nil {
		return err
	}
	if _, err := a.output("systemctl", "disable", serviceName); err != nil {
		return err
	}
	if err := removeInstallation("/vk-ssl/"+serviceName,
		"/etc/systemd/system/"+serviceName+".service", "/usr/local/bin/vk-ssl"); err != nil {
		return err
	}
	if _, err := a.output("systemctl", "daemon-reload"); err != nil {
		return err
	}
	a.exited = true
	fmt.Fprintln(a.out, "卸载完成。保留数据目录:", filepath.Dir(a.configPath), "以及配置中的证书目录。")
	return nil
}

// Only remove exact installed files; never recursively remove data directories.
func removeInstallation(binary, unit, launcher string) error {
	for _, path := range []string{unit, binary} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	data, err := os.ReadFile(launcher)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if strings.Contains(string(data), "# vk-ssl managed launcher") {
		return os.Remove(launcher)
	}
	return nil
}

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"vk-ssl-auto-deploy-go/internal/config"
)

type configField struct {
	label, key string
	kind       string
}

var configFields = []configField{
	{"API Key", "key", "text"}, {"证书保存目录", "certSaveDir", "required"},
	{"Nginx 路径", "nginxDir", "text"}, {"后台口令", "password", "required"},
	{"域名过滤", "domains", "list"}, {"回调命令", "callbackCommand", "commands"},
	{"开启证书接收 API", "enableAPI", "bool"}, {"IP 白名单", "callbackIpWhitelist", "list"},
}

func (a *App) configuration() error {
	for {
		c, err := a.readConfig()
		if err != nil {
			return err
		}
		v := c.Snapshot()
		if a.active() {
			if _, err := a.call("GET", "/admin/api/config", nil, &v); err != nil {
				return err
			}
		}
		// Deliberately render the actual key and password, as requested.
		raw, _ := json.MarshalIndent(v, "", "  ")
		fmt.Fprintf(a.out, "\n当前配置（完整原值）:\n%s\n", raw)
		for i, field := range configFields {
			fmt.Fprintf(a.out, "%d 修改%s\n", i+1, field.label)
		}
		fmt.Fprintln(a.out, "9 修改服务端口\n0 返回")
		s, err := a.read("请选择: ")
		if err != nil {
			return err
		}
		if s == "0" {
			return nil
		}
		if s == "9" {
			next, err := a.read("新端口（回车保留）: ")
			if err != nil {
				return err
			}
			if next == "" {
				continue
			}
			port, err := strconv.Atoi(next)
			if err != nil || port < 1 || port > 65535 {
				fmt.Fprintln(a.out, "端口必须在 1–65535 之间")
				continue
			}
			ok, err := a.confirm(fmt.Sprintf("将端口改为 %d；运行中的服务会重启", port))
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			if err := a.changePort(port); err != nil {
				if a.exited {
					return err
				}
				a.result(err)
			} else {
				fmt.Fprintf(a.out, "端口已保存，后台地址: http://服务器IP:%d/admin\n", port)
			}
			if a.exited {
				return nil
			}
			continue
		}
		i, err := strconv.Atoi(s)
		if err != nil || i < 1 || i > len(configFields) {
			fmt.Fprintln(a.out, "无效选项")
			continue
		}
		f := configFields[i-1]
		value, changed, err := a.editValue(f)
		if err != nil {
			return err
		}
		if !changed {
			continue
		}
		if err := a.saveField(f.key, value); err != nil {
			a.result(err)
			continue
		}
		fmt.Fprintf(a.out, "%s已保存: %v\n", f.label, value)
	}
}

func (a *App) editValue(field configField) (any, bool, error) {
	if field.kind == "commands" {
		fmt.Fprintln(a.out, "逐行输入回调命令；单独输入 . 结束，首行回车保留原值，首行 :clear 清空。")
		values := []string{}
		for {
			s, err := a.read("> ")
			if err != nil {
				return nil, false, err
			}
			if len(values) == 0 && s == "" {
				return nil, false, nil
			}
			if len(values) == 0 && s == ":clear" {
				return values, true, nil
			}
			if s == "." {
				return values, len(values) > 0, nil
			}
			if s != "" {
				values = append(values, s)
			}
		}
	}
	prompt := "新" + field.label + "（回车保留"
	if field.kind != "required" && field.kind != "bool" {
		prompt += "，:clear 清空"
	}
	if field.kind == "list" {
		prompt += "，多项用逗号分隔"
	}
	if field.kind == "bool" {
		prompt += "，输入 true/false"
	}
	s, err := a.read(prompt + "）: ")
	if err != nil || s == "" {
		return nil, false, err
	}
	if field.kind == "required" && s == ":clear" {
		fmt.Fprintln(a.out, "此项不能为空")
		return nil, false, nil
	}
	switch field.kind {
	case "bool":
		b, err := strconv.ParseBool(s)
		if err != nil {
			fmt.Fprintln(a.out, "请输入 true 或 false")
			return nil, false, nil
		}
		return b, true, nil
	case "list":
		values := []string{}
		if s != ":clear" {
			for _, value := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '，' }) {
				value = strings.TrimSpace(value)
				if value == "" {
					continue
				}
				if field.key == "callbackIpWhitelist" && net.ParseIP(value) == nil {
					if _, _, err := net.ParseCIDR(value); err != nil {
						fmt.Fprintln(a.out, "无效 IP/CIDR:", value)
						return nil, false, nil
					}
				}
				values = append(values, value)
			}
		}
		return values, true, nil
	default:
		if s == ":clear" {
			s = ""
		}
		return s, true, nil
	}
}

func (a *App) saveField(key string, value any) error {
	unlock, err := a.lock()
	if err != nil {
		return err
	}
	defer unlock()
	patch := map[string]any{key: value}
	if a.active() {
		_, err := a.call("POST", "/admin/api/config", patch, nil)
		// Future requests reload the saved password instead of retaining stale credentials.
		return err
	}
	c, err := a.readConfig()
	if err != nil {
		return err
	}
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return c.Patch(map[string]json.RawMessage{key: b})
}

var explicitPort = regexp.MustCompile(`(^|\s)--?port(=|\s)`)

func (a *App) changePort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("端口必须在 1–65535 之间")
	}
	if a.portOverride != 0 {
		return fmt.Errorf("当前使用 -port 覆盖连接端口，请移除该参数后修改配置")
	}
	unlock, err := a.lock()
	if err != nil {
		return err
	}
	defer unlock()
	c, err := a.readConfig()
	if err != nil {
		return err
	}
	previous := c.GetPort()
	if previous == port {
		return nil
	}
	start, err := a.output("systemctl", "show", "-p", "ExecStart", serviceName)
	if err != nil {
		return err
	}
	if explicitPort.MatchString(start) {
		return fmt.Errorf("systemd 启动命令显式指定了 -port，请先移除该参数后使用菜单修改端口")
	}
	probe, err := net.Listen("tcp4", net.JoinHostPort("0.0.0.0", strconv.Itoa(port)))
	if err != nil {
		return fmt.Errorf("端口 %d 不可用: %w", port, err)
	}
	probe.Close()
	wasActive := a.active()
	return a.applyPortChange(previous, wasActive, func() error {
		// Re-read after stopping so a last Web save is not overwritten.
		current, err := a.readConfig()
		if err != nil {
			return err
		}
		return current.Edit(func(v *config.Values) error { v.Port = port; return nil })
	})
}

// applyPortChange keeps service recovery independent of a failed atomic save.
// save must leave the original configuration intact when it returns an error.
func (a *App) applyPortChange(previous int, wasActive bool, save func() error) error {
	// Keep the signal handler installed through recovery, including repeated
	// signals after an SSH disconnect. Recovery uses an independent context.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
	defer stop()
	err := a.applyPortChangeContext(ctx, previous, wasActive, save)
	if ctx.Err() != nil {
		a.exited = true
	}
	return err
}

func (a *App) applyPortChangeContext(ctx context.Context, previous int, wasActive bool, save func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var err error
	if wasActive {
		_, err = a.outputContext(ctx, "systemctl", "stop", serviceName)
	}
	if err == nil {
		err = ctx.Err()
	}
	saved := false
	if err == nil {
		err = save()
		saved = err == nil
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && wasActive {
		_, err = a.outputContext(ctx, "systemctl", "start", serviceName)
		if err == nil {
			err = a.waitReadyContext(ctx)
		}
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		return nil
	}
	cause := err
	if saved {
		if wasActive {
			if _, stopErr := a.output("systemctl", "stop", serviceName); stopErr != nil {
				return fmt.Errorf("端口修改失败: %v；回滚前停止服务失败: %w", cause, stopErr)
			}
		}
		restore, restoreErr := a.readConfig()
		if restoreErr == nil {
			restoreErr = restore.Edit(func(v *config.Values) error { v.Port = previous; return nil })
		}
		if restoreErr != nil {
			return fmt.Errorf("端口修改失败: %v；恢复配置失败: %w", cause, restoreErr)
		}
	}
	if wasActive {
		if _, restartErr := a.output("systemctl", "start", serviceName); restartErr != nil {
			return fmt.Errorf("端口修改失败: %v；已保留或恢复端口 %d，但启动失败: %w", cause, previous, restartErr)
		}
		if readyErr := a.waitReadyContext(context.Background()); readyErr != nil {
			return fmt.Errorf("端口修改失败: %v；已保留或恢复端口 %d，但服务未就绪: %w", cause, previous, readyErr)
		}
	}
	return fmt.Errorf("修改失败，已恢复端口 %d 和原运行状态: %w", previous, cause)
}

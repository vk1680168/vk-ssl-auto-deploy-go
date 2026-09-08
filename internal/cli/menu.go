package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/mattn/go-isatty"
	"vk-ssl-auto-deploy-go/internal/config"
)

const serviceName = "vk-ssl-auto-deploy"
const maintenanceLock = "/run/lock/vk-ssl-auto-deploy-maintenance.lock"

type commandRunner interface {
	Output(context.Context, string, ...string) (string, error)
	Stream(context.Context, io.Writer, string, ...string) error
}

type commands struct{}

func (commands) Output(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	// Noninteractive commands must not receive terminal signals directly;
	// cancellation and recovery are controlled by the caller's context.
	isolateCommand(cmd)
	b, err := cmd.CombinedOutput()
	if err != nil {
		return string(b), fmt.Errorf("%s: %w %s", name, err, strings.TrimSpace(string(b)))
	}
	return string(b), nil
}
func (commands) Stream(ctx context.Context, w io.Writer, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = w, w
	return cmd.Run()
}

type App struct {
	in                             *bufio.Reader
	out                            io.Writer
	configPath, version, buildTime string
	host                           string
	portOverride                   int
	runner                         commandRunner
	api                            *apiClient
	lock                           func() (func(), error)
	exited                         bool
}

func Run(args []string, version, buildTime string) error {
	flags := flag.NewFlagSet("vk-ssl", flag.ContinueOnError)
	cfgPath := flags.String("config", "/vk-ssl/config.json", "配置文件路径")
	host := flags.String("host", "127.0.0.1", "本机服务地址（特殊监听地址时指定）")
	port := flags.Int("port", 0, "连接现有服务的端口（默认读取配置）")
	showVersion := flags.Bool("version", false, "显示版本")
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "用法: vk-ssl [选项]，或 vk-ssl-auto-deploy menu [选项]\n中文数字菜单，需要 Linux、systemd 和 root 权限。")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *showVersion {
		fmt.Printf("%s (built at %s)\n", version, buildTime)
		return nil
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("未知参数: %s", flags.Arg(0))
	}
	if err := checkTerminal(isatty.IsTerminal(os.Stdin.Fd()), isatty.IsTerminal(os.Stdout.Fd())); err != nil {
		return err
	}
	if runtime.GOOS != "linux" {
		return fmt.Errorf("终端菜单仅支持 Linux；其他平台请继续使用 Web 后台")
	}
	if err := platformCheck(); err != nil {
		return err
	}
	if *port < 0 || *port > 65535 {
		return fmt.Errorf("端口必须在 1–65535 之间")
	}
	if !localHost(*host) {
		return fmt.Errorf("-host 必须是本机 IP 地址，菜单不支持远程管理")
	}
	abs, err := filepath.Abs(*cfgPath)
	if err != nil {
		return err
	}
	a := &App{in: bufio.NewReader(os.Stdin), out: os.Stdout, configPath: abs,
		version: version, buildTime: buildTime, host: *host, portOverride: *port,
		runner: commands{}, api: newAPIClient(), lock: lockMaintenance}
	return a.menu()
}

func checkTerminal(input, output bool) error {
	if !input || !output {
		return fmt.Errorf("管理菜单需要交互终端；请在 SSH 终端中输入 vk-ssl（帮助: vk-ssl -help）")
	}
	return nil
}

func (a *App) read(prompt string) (string, error) {
	fmt.Fprint(a.out, prompt)
	s, err := a.in.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(s), nil
}
func (a *App) confirm(message string) (bool, error) {
	s, err := a.read(message + " [y/N]: ")
	return strings.EqualFold(s, "y") || strings.EqualFold(s, "yes"), err
}
func (a *App) result(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, io.EOF) {
		return err
	}
	fmt.Fprintln(a.out, "操作未完成:", err)
	return nil
}
func (a *App) output(name string, args ...string) (string, error) {
	return a.outputContext(context.Background(), name, args...)
}
func (a *App) outputContext(parent context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, 45*time.Second)
	defer cancel()
	return a.runner.Output(ctx, name, args...)
}
func (a *App) active() bool {
	_, err := a.output("systemctl", "is-active", "--quiet", serviceName)
	return err == nil
}
func (a *App) readConfig() (*config.Config, error) { return config.Read(a.configPath) }

func (a *App) menu() error {
	for !a.exited {
		state := "已停止/未就绪"
		active := a.active()
		if active {
			state = "运行中"
		}
		fmt.Fprintf(a.out, "\n========== VK SSL 终端管理 %s ==========\n服务: %s\n", a.version, state)
		if c, err := a.readConfig(); err == nil {
			base, _, _ := a.endpoint()
			fmt.Fprintf(a.out, "配置: %s\n配置端口: %d  后台（服务器本机）: %s/admin\n", a.configPath, c.GetPort(), base)
			if active {
				var status struct {
					IsRunning bool `json:"isRunning"`
				}
				if _, err := a.call("GET", "/api/cert/status", nil, &status); err == nil {
					task := "空闲"
					if status.IsRunning {
						task = "执行中"
					}
					fmt.Fprintln(a.out, "证书任务:", task)
				} else {
					fmt.Fprintln(a.out, "后台连接:", err)
				}
			}
		} else {
			fmt.Fprintln(a.out, "配置读取失败:", err)
		}
		fmt.Fprintln(a.out, "1 服务管理\n2 配置管理\n3 证书管理\n4 Nginx 部署\n5 续期与部署记录\n6 日志\n7 系统维护\n0 退出")
		s, err := a.read("请选择: ")
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		switch s {
		case "0":
			return nil
		case "1":
			err = a.services()
		case "2":
			err = a.configuration()
		case "3":
			err = a.certificates()
		case "4":
			err = a.nginx()
		case "5":
			err = a.records()
		case "6":
			err = a.logs()
		case "7":
			err = a.maintenance()
		default:
			fmt.Fprintln(a.out, "无效选项，请重新输入")
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err = a.result(err); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) ensureService() error {
	if a.active() {
		return nil
	}
	ok, err := a.confirm("后台服务未运行，是否启动后继续？")
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("已取消，证书操作需要后台服务运行")
	}
	unlock, err := a.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := a.output("systemctl", "start", serviceName); err != nil {
		return err
	}
	return a.waitReady()
}

func (a *App) waitReady() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return a.waitReadyContext(ctx)
}

func (a *App) waitReadyContext(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("服务未就绪，请查看日志: %w", err)
		}
		var status any
		if _, err := a.outputContext(ctx, "systemctl", "is-active", "--quiet", serviceName); err == nil {
			if _, err := a.callTimeoutContext(ctx, "GET", "/api/cert/status", nil, &status, 2*time.Second); err == nil {
				return nil
			}
		}
		timer := time.NewTimer(300 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("服务未就绪，请查看日志: %w", ctx.Err())
		case <-timer.C:
		}
	}
}

func (a *App) services() error {
	for {
		fmt.Fprintln(a.out, "\n服务管理\n1 查看状态\n2 启动\n3 停止\n4 重启\n5 开启开机自启\n6 关闭开机自启\n0 返回")
		s, err := a.read("请选择: ")
		if err != nil {
			return err
		}
		if s == "0" {
			return nil
		}
		action := map[string]string{"1": "status", "2": "start", "3": "stop", "4": "restart", "5": "enable", "6": "disable"}[s]
		if action == "" {
			fmt.Fprintln(a.out, "无效选项")
			continue
		}
		if action == "stop" || action == "restart" {
			ok, err := a.confirm("即将" + map[string]string{"stop": "停止", "restart": "重启"}[action] + "后台服务")
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
		}
		var unlock func()
		if action != "status" {
			unlock, err = a.lock()
			if err != nil {
				a.result(err)
				continue
			}
		}
		args := []string{action, serviceName}
		if action == "status" {
			args = append(args, "--no-pager", "--full")
		}
		text, runErr := a.output("systemctl", args...)
		fmt.Fprintln(a.out, text)
		if runErr == nil && (action == "start" || action == "restart") {
			runErr = a.waitReady()
		}
		if unlock != nil {
			unlock()
		}
		if action == "status" { // systemctl returns nonzero for a stopped unit.
			enabled, _ := a.output("systemctl", "is-enabled", serviceName)
			fmt.Fprintln(a.out, "开机自启:", strings.TrimSpace(enabled))
		} else if runErr == nil {
			fmt.Fprintln(a.out, "操作完成")
		} else {
			a.result(runErr)
		}
	}
}

func (a *App) logs() error {
	for {
		fmt.Fprintln(a.out, "\n1 最近日志（100 条）\n2 实时日志（Ctrl+C 返回）\n0 返回")
		s, err := a.read("请选择: ")
		if err != nil {
			return err
		}
		if s == "0" {
			return nil
		}
		args := []string{"-u", serviceName, "-n", "100", "--no-pager"}
		if s == "2" {
			args = append(args, "-f")
		} else if s != "1" {
			fmt.Fprintln(a.out, "无效选项")
			continue
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		err = a.runner.Stream(ctx, a.out, "journalctl", args...)
		cancelled := ctx.Err() != nil
		stop()
		if !cancelled {
			a.result(err)
		}
	}
}

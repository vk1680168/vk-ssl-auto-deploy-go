package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"
)

type usageError struct{ message string }

func (e usageError) Error() string { return e.message }
func usage(message string) error   { return usageError{message} }

type options struct {
	addr, config, filter, baota          string
	yes, allMatched, follow, check, help bool
	auto                                 bool
	expectedVersion                      string
	timeout                              time.Duration
	supplied                             map[string]bool
}

type app struct {
	options         options
	version         string
	password        string
	loaded          bool
	http            *http.Client
	in              *bufio.Reader
	interactive     bool
	out             io.Writer
	errOut          io.Writer
	mu              sync.Mutex
	inputContext    context.Context
	executablePath  string
	upgradedVersion string
	restartOps      *menuRestartOps
}

// parseOptions allows flags before or after subcommands (including positional
// certificate names), while the server's existing flag parser stays unchanged.
func parseOptions(args []string) (options, []string, error) {
	var o options
	o.supplied = make(map[string]bool)
	f := flag.NewFlagSet("vk-ssl", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&o.addr, "addr", "http://127.0.0.1:16001", "后台地址")
	f.StringVar(&o.config, "config", "", "配置路径")
	f.StringVar(&o.filter, "filter", "", "域名过滤")
	f.StringVar(&o.expectedVersion, "expect-version", "", "状态检查预期版本")
	f.DurationVar(&o.timeout, "timeout", 2*time.Minute, "单次请求超时")
	f.StringVar(&o.baota, "baota", "auto", "auto|on|off")
	f.BoolVar(&o.yes, "yes", false, "确认操作")
	f.BoolVar(&o.allMatched, "all-matched", false, "选择全部完全匹配站点")
	f.BoolVar(&o.auto, "auto", false, "自动检测并测试 Nginx，未配置时保存路径")
	f.BoolVar(&o.follow, "follow", false, "持续查看")
	f.BoolVar(&o.check, "check", false, "仅检查更新")
	f.BoolVar(&o.help, "help", false, "帮助")
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") {
			positional = append(positional, a)
			continue
		}
		if a == "-h" {
			a = "--help"
		}
		name := strings.SplitN(strings.TrimLeft(a, "-"), "=", 2)[0]
		o.supplied[name] = true
		v := f.Lookup(name)
		if v == nil {
			return o, nil, usage("未知参数: " + a)
		}
		flags = append(flags, a)
		if _, ok := v.Value.(interface{ IsBoolFlag() bool }); !ok && !strings.Contains(a, "=") {
			i++
			if i >= len(args) {
				return o, nil, usage("缺少参数值: " + a)
			}
			flags = append(flags, args[i])
		}
	}
	if err := f.Parse(flags); err != nil {
		return o, nil, usage(err.Error())
	}
	u, err := url.Parse(o.addr)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return o, nil, usage("--addr 必须是 http://主机:端口 或 https://主机:端口")
	}
	if o.timeout <= 0 {
		return o, nil, usage("--timeout 必须大于0")
	}
	o.addr = strings.TrimRight(o.addr, "/")
	if o.baota != "auto" && o.baota != "on" && o.baota != "off" {
		return o, nil, usage("--baota 必须为 auto、on 或 off")
	}
	if o.config == "" {
		exe, err := os.Executable()
		if err != nil {
			return o, nil, err
		}
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		o.config = filepath.Join(filepath.Dir(exe), "config.json")
	}
	return o, positional, nil
}

func Run(args []string, version string) int {
	o, commands, err := parseOptions(args)
	a := &app{options: o, version: version, in: bufio.NewReader(os.Stdin), interactive: term.IsTerminal(int(os.Stdin.Fd())), out: os.Stdout, errOut: os.Stderr,
		http: &http.Client{Timeout: o.timeout, CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}}
	if err != nil {
		a.printLog("", "ERROR", err.Error())
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	a.inputContext = ctx
	if o.help {
		a.help()
		return 0
	}
	if err = validateOptions(o, commands); err != nil {
		a.log("ERROR", "%v", err)
		return 2
	}
	// 在升级替换磁盘文件前记住实际路径，重启时不能执行旧进程的 /proc/self/exe。
	if executable, err := os.Executable(); err == nil {
		if resolved, err := filepath.EvalSymlinks(executable); err == nil {
			executable = resolved
		}
		a.executablePath = executable
	}
	if len(commands) == 0 {
		err = a.menu(ctx)
	} else {
		err = a.dispatch(ctx, commands)
	}
	if err == nil {
		return 0
	}
	a.log("ERROR", "%v", err)
	var u usageError
	if errors.As(err, &u) {
		return 2
	}
	return 1
}

func (a *app) log(level, format string, args ...interface{}) {
	a.printLog(time.Now().Format("2006/01/02 15:04:05"), level, fmt.Sprintf(format, args...))
}

func (a *app) credentials() error {
	if a.loaded {
		return nil
	}
	b, err := os.ReadFile(a.options.config)
	if err != nil {
		return fmt.Errorf("读取配置失败: %w；请指定 --config，或先启动已安装服务", err)
	}
	var c struct {
		Password string `json:"password"`
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return fmt.Errorf("配置JSON无效: %w", err)
	}
	a.password = c.Password
	if a.password == "" {
		a.password = "admin@123456"
	}
	a.loaded = true
	return nil
}

func (a *app) request(ctx context.Context, method, path string, body interface{}) (*http.Response, error) {
	if err := a.credentials(); err != nil {
		return nil, err
	}
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.options.addr+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Password", a.password)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("后台连接失败: %w；可使用 vk-ssl service start 启动服务", err)
	}
	return resp, nil
}

type apiResponse struct {
	Code                           int             `json:"code"`
	Msg                            string          `json:"msg"`
	Data                           json.RawMessage `json:"data"`
	AutoRenewalExpireTimeAvailable *bool           `json:"autoRenewalExpireTimeAvailable"`
}

func (a *app) callAPI(ctx context.Context, method, path string, body interface{}) (*apiResponse, error) {
	resp, err := a.request(ctx, method, path, body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var envelope apiResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("后台响应无效 (HTTP %d): %w", resp.StatusCode, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || envelope.Code != 0 {
		return nil, fmt.Errorf("%s (HTTP %d, code %d)", envelope.Msg, resp.StatusCode, envelope.Code)
	}
	return &envelope, nil
}

func (a *app) api(ctx context.Context, method, path string, body, target interface{}) error {
	envelope, err := a.callAPI(ctx, method, path, body)
	if err != nil {
		return err
	}
	if target != nil {
		return json.Unmarshal(envelope.Data, target)
	}
	if envelope.Msg != "success" {
		a.log("SUCCESS", "%s", envelope.Msg)
	}
	return nil
}

func (a *app) confirm(summary string, defaultYes bool) error {
	a.log("INFO", "%s", summary)
	if a.options.yes {
		return nil
	}
	if !a.interactive {
		return usage("此操作需要 --yes；非交互调用不会读取输入")
	}
	label := "确定继续？[y/N]: "
	if defaultYes {
		label = "确定继续？[Y/n]: "
	}
	s, err := a.prompt(label)
	if err != nil {
		return err
	}
	if s == "" && defaultYes {
		return nil
	}
	if !strings.EqualFold(s, "y") && !strings.EqualFold(s, "yes") {
		return fmt.Errorf("操作已取消")
	}
	return nil
}

func (a *app) prompt(label string) (string, error) {
	if !a.interactive {
		return "", usage("此操作需要交互终端，请使用带完整参数的子命令")
	}
	fmt.Fprint(a.out, label)
	ctx := a.inputContext
	if ctx == nil {
		ctx = context.Background()
	}
	type answer struct {
		text string
		err  error
	}
	answers := make(chan answer, 1)
	go func() { value, err := a.in.ReadString('\n'); answers <- answer{value, err} }()
	select {
	case <-ctx.Done():
		fmt.Fprintln(a.out)
		return "", ctx.Err()
	case result := <-answers:
		return strings.TrimSpace(result.text), result.err
	}
}

func (a *app) system(ctx context.Context, name string, args ...string) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("%s 环境暂不支持 systemd 服务管理和系统日志", runtime.GOOS)
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = a.out, a.errOut
	if name == "journalctl" && terminalLogColorsEnabled(a.out) {
		output := &terminalLogWriter{out: a.out}
		cmd.Stdout = output
		err := cmd.Run()
		flushErr := output.Flush()
		if err != nil {
			return err
		}
		return flushErr
	}
	return cmd.Run()
}

func (a *app) dispatch(ctx context.Context, cmd []string) error {
	if len(cmd) == 0 {
		return usage("缺少命令")
	}
	switch cmd[0] {
	case "help":
		a.help()
		return nil
	case "status":
		if len(cmd) != 1 {
			return usage("用法: vk-ssl status")
		}
		return a.status(ctx)
	case "config":
		return a.configCommand(ctx, cmd[1:])
	case "web":
		if len(cmd) != 1 {
			return usage("用法: vk-ssl web")
		}
		return a.webConsole(ctx)
	case "cert":
		return a.certCommand(ctx, cmd[1:])
	case "nginx":
		return a.nginxCommand(ctx, cmd[1:])
	case "upgrade":
		if len(cmd) != 1 {
			return usage("用法: vk-ssl upgrade [--check] [--yes]")
		}
		return a.upgrade(ctx)
	case "logs":
		if len(cmd) != 1 {
			return usage("用法: vk-ssl logs [--follow]")
		}
		args := []string{"-u", "vk-ssl-auto-deploy", "-o", "cat", "-n", "100", "--no-pager"}
		if a.options.follow {
			args = append(args, "-f")
		}
		return a.system(ctx, "journalctl", args...)
	case "service":
		if len(cmd) != 2 {
			return usage("用法: vk-ssl service status|start|stop|restart")
		}
		switch cmd[1] {
		case "status", "start", "stop", "restart":
			return a.system(ctx, "systemctl", cmd[1], "vk-ssl-auto-deploy", "--no-pager")
		default:
			return usage("未知服务操作")
		}
	default:
		return usage("未知命令: " + strings.Join(cmd, " ") + "；输入 vk-ssl --help 查看帮助")
	}
}

func (a *app) help() {
	fmt.Fprintln(a.out, `vk-ssl - SSL证书终端管理
  vk-ssl                         中文数字菜单
  status                         状态、版本、定时任务
  web                            显示 Web 控制台地址和口令，自动放行本机防火墙端口
  config show                    查看配置（明文）
  config key                     配置 API Key，首次设置后自动获取证书（config edit 同义）
  nginx setup                    设置 Nginx 目录（回车自动检测）
  nginx setup --auto             自动检测并测试 Nginx，未配置时保存路径
  cert list [--filter 域名]       本机证书列表（含序号）
  cert update                    获取最新证书，成功后显示本机证书列表
  nginx detect | test            检测/测试 Nginx
  nginx deploy [证书名或序号] [--all-matched] [--baota auto|on|off] [--yes]
  nginx records                  部署记录
  nginx restore|delete 记录ID [--yes]
  logs [--follow]                最近100条/持续系统日志
  upgrade [--check] [--yes]       检查/执行程序升级
  service status|start|stop|restart
全局参数（可放在命令前后）:
  --addr http://127.0.0.1:16001  后台地址
  --config 路径                 只读获取本机访问口令
  --timeout 2m                  单次 HTTP 请求超时
  --help                        显示帮助
终端只配置 API Key 和 Nginx 目录，其他配置请在 Web 管理后台修改。
Ctrl+C 停止查看/等待，已提交的后台任务继续执行。`)
}

func validateOptions(o options, commands []string) error {
	allowed := map[string]bool{"addr": true, "config": true, "help": true, "timeout": true}
	command := strings.Join(commands, " ")
	var extra []string
	switch {
	case command == "status":
		extra = []string{"expect-version"}
	case command == "cert list":
		extra = []string{"filter"}
	case command == "nginx setup":
		extra = []string{"auto"}
	case command == "nginx deploy", strings.HasPrefix(command, "nginx deploy "):
		extra = []string{"all-matched", "baota", "yes"}
	case strings.HasPrefix(command, "nginx restore "), strings.HasPrefix(command, "nginx delete "):
		extra = []string{"yes"}
	case command == "logs":
		extra = []string{"follow"}
	case command == "upgrade":
		extra = []string{"yes", "check"}
	}
	for _, name := range extra {
		allowed[name] = true
	}
	for name := range o.supplied {
		if !allowed[name] {
			return usage("参数 --" + name + " 不适用于此命令")
		}
	}
	return nil
}

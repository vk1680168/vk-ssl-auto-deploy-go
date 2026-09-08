package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"vk-ssl-auto-deploy-go/internal/service"
)

func (a *app) status(ctx context.Context) error {
	var status struct {
		Version   string `json:"version"`
		IsRunning bool   `json:"isRunning"`
	}
	if err := a.api(ctx, "GET", "/api/cert/status", nil, &status); err != nil {
		return err
	}
	if a.options.expectedVersion != "" && strings.TrimPrefix(status.Version, "v") != strings.TrimPrefix(a.options.expectedVersion, "v") {
		return fmt.Errorf("后台版本不符，预期 %s，实际 %s", a.options.expectedVersion, status.Version)
	}
	var schedule service.ScheduleInfo
	if err := a.api(ctx, "GET", "/api/cert/schedule-info", nil, &schedule); err != nil {
		return err
	}
	a.log("SUCCESS", "后台已连接: %s", a.options.addr)
	fmt.Fprintf(a.out, "后台版本: %s（终端版本: %s）\n任务执行中: %v\n每日执行: %02d:%02d\n下次执行: %s\n", status.Version, a.version, status.IsRunning, schedule.ScheduledExecutionTime.Hour, schedule.ScheduledExecutionTime.Minute, schedule.NextExecutionTime.Format("2006-01-02 15:04:05 MST"))
	return nil
}

var configFields = []string{
	"key", "certSaveDir", "nginxDir", "password", "domains", "callbackCommand", "enableAPI", "callbackIpWhitelist",
}

func validateConfigSnapshot(m map[string]interface{}) error {
	for _, key := range configFields {
		v, exists := m[key]
		if !exists {
			return fmt.Errorf("后台配置不完整，缺少字段: %s", key)
		}
		switch key {
		case "domains", "callbackCommand", "callbackIpWhitelist":
			list, ok := v.([]interface{})
			if !ok {
				return fmt.Errorf("后台配置字段 %s 必须是字符串数组", key)
			}
			for _, item := range list {
				if _, ok := item.(string); !ok {
					return fmt.Errorf("后台配置字段 %s 必须是字符串数组", key)
				}
			}
		case "enableAPI":
			if _, ok := v.(bool); !ok {
				return fmt.Errorf("后台配置字段 enableAPI 必须是布尔值")
			}
		default:
			if _, ok := v.(string); !ok {
				return fmt.Errorf("后台配置字段 %s 必须是字符串", key)
			}
		}
	}
	return nil
}

func (a *app) configCommand(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return usage("用法: config show|key（config edit 同样只配置 API Key）")
	}
	switch args[0] {
	case "apply":
		return usage("终端仅支持配置 API Key 和 Nginx 目录，其他配置请在 Web 管理后台修改")
	case "show":
		var cfg map[string]interface{}
		if err := a.api(ctx, "GET", "/admin/api/config", nil, &cfg); err != nil {
			return err
		}
		b, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			return err
		}
		fmt.Fprintln(a.out, string(b))
		return nil
	case "key", "edit":
		if !a.interactive {
			return usage("配置 API Key 需要交互终端")
		}
		var cfg struct {
			Key string `json:"key"`
		}
		if err := a.api(ctx, "GET", "/admin/api/config", nil, &cfg); err != nil {
			return err
		}
		input, err := a.prompt(fmt.Sprintf("API Key [%s]（回车保留，输入 - 清空）: ", cfg.Key))
		if err != nil {
			return err
		}
		if input == "" {
			a.log("INFO", "API Key 未修改")
			return nil
		}
		if input == "-" {
			input = ""
		}
		return a.saveConfigValue(ctx, "key", input)
	default:
		return usage("未知配置操作")
	}
}

// The backend expects a complete configuration. Read it after prompting so
// other settings changed while the user was typing are retained.
func (a *app) saveConfigValue(ctx context.Context, key, value string) error {
	if key != "key" && key != "nginxDir" {
		return usage("终端仅支持配置 API Key 和 Nginx 目录")
	}
	var cfg map[string]interface{}
	if err := a.api(ctx, "GET", "/admin/api/config", nil, &cfg); err != nil {
		return err
	}
	if err := validateConfigSnapshot(cfg); err != nil {
		return err
	}
	cfg[key] = value
	return a.api(ctx, "POST", "/admin/api/config", cfg, nil)
}

func (a *app) setupNginx(ctx context.Context) error {
	if !a.interactive {
		return usage("设置 Nginx 目录需要交互终端")
	}
	input, err := a.prompt("Nginx 可执行文件路径（如 /usr/sbin/nginx，回车自动检测）: ")
	if err != nil {
		return err
	}
	if input == "" || strings.EqualFold(input, "auto") {
		var result struct {
			NginxPath string `json:"nginxPath"`
		}
		if err := a.api(ctx, "GET", "/admin/api/detect-nginx", nil, &result); err != nil {
			return fmt.Errorf("自动检测失败，请重新设置并手动输入 Nginx 路径: %w", err)
		}
		input = strings.TrimSpace(result.NginxPath)
		if input == "" {
			return fmt.Errorf("未检测到 Nginx 路径，请重新设置并手动输入")
		}
		a.log("INFO", "检测到 Nginx 路径: %s", input)
	}
	return a.saveConfigValue(ctx, "nginxDir", input)
}

func (a *app) certCommand(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usage("用法: cert list|update|export")
	}
	switch args[0] {
	case "list":
		if len(args) != 1 {
			return usage("用法: cert list [--filter 域名]")
		}
		var certs []service.LocalCertInfo
		if err := a.api(ctx, "GET", "/admin/api/certs/local", nil, &certs); err != nil {
			return err
		}
		sort.SliceStable(certs, func(i, j int) bool { return certs[i].RemainingDays < certs[j].RemainingDays })
		w := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "证书名\t域名\t过期时间\t剩余天数\t状态")
		for _, c := range certs {
			if a.options.filter != "" && !strings.Contains(strings.ToLower(strings.Join(c.Domains, ",")), strings.ToLower(a.options.filter)) {
				continue
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\n", c.FileName, strings.Join(c.Domains, ","), c.NotAfter.Format("2006-01-02"), c.RemainingDays, c.Status)
		}
		return w.Flush()
	case "update":
		if len(args) != 1 {
			return usage("用法: cert update")
		}
		return a.updateCerts(ctx)
	case "export":
		if len(args) != 2 || a.options.out == "" {
			return usage("用法: cert export 证书名 --out 文件.zip [--overwrite]")
		}
		return a.exportCert(ctx, args[1])
	default:
		return usage("未知证书操作")
	}
}

type scanResult struct {
	Matched             []service.NginxServerBlock `json:"matched"`
	Partial             []service.NginxServerBlock `json:"partialMatched"`
	Unmatched           []service.NginxServerBlock `json:"unmatched"`
	BaotaDetected       bool                       `json:"baotaDetected"`
	BaotaMappingSafe    bool                       `json:"baotaMappingSafe"`
	BaotaMappingMessage string                     `json:"baotaMappingMessage"`
}

func (a *app) nginxCommand(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usage("用法: nginx setup|detect|test|deploy|records|restore|delete")
	}
	switch args[0] {
	case "setup":
		if len(args) != 1 {
			return usage("用法: nginx setup")
		}
		return a.setupNginx(ctx)
	case "detect", "test":
		if len(args) != 1 {
			return usage("detect/test 不接受位置参数")
		}
		path, method := "/admin/api/detect-nginx", "GET"
		if args[0] == "test" {
			path, method = "/admin/api/test-nginx", "POST"
		}
		var result map[string]interface{}
		if err := a.api(ctx, method, path, nil, &result); err != nil {
			return err
		}
		for _, key := range []string{"nginxPath", "output", "message"} {
			if v, ok := result[key].(string); ok && v != "" {
				fmt.Fprintln(a.out, v)
			}
		}
		return nil
	case "records":
		if len(args) != 1 {
			return usage("用法: nginx records")
		}
		var records []service.DeployRecord
		if err := a.api(ctx, "GET", "/admin/api/nginx/deploy-records", nil, &records); err != nil {
			return err
		}
		for _, r := range records {
			fmt.Fprintf(a.out, "%s  %s  %s  成功=%v\n  %s\n", r.ID, r.Time, r.CertFileName, r.Success, r.Message)
		}
		return nil
	case "restore", "delete":
		if len(args) != 2 {
			return usage("用法: nginx restore|delete 记录ID [--yes]")
		}
		if err := a.confirm(fmt.Sprintf("%s 部署记录 %s", args[0], args[1])); err != nil {
			return err
		}
		path := "/admin/api/nginx/deploy-restore"
		if args[0] == "delete" {
			path = "/admin/api/nginx/deploy-record/delete"
		}
		return a.api(ctx, "POST", path, map[string]string{"id": args[1]}, nil)
	case "deploy":
		if len(args) != 2 {
			return usage("用法: nginx deploy 证书名 [--all-matched] [--baota auto|on|off] [--yes]")
		}
		return a.deployNginx(ctx, args[1])
	default:
		return usage("未知 Nginx 操作")
	}
}

func (a *app) deployNginx(ctx context.Context, name string) error {
	if !a.interactive && !a.options.allMatched {
		return usage("非交互部署需要 --all-matched 明确选择站点")
	}
	var scan scanResult
	if err := a.api(ctx, "POST", "/admin/api/nginx/scan-servers", map[string]string{"fileName": name}, &scan); err != nil {
		return err
	}
	baota := scan.BaotaDetected && scan.BaotaMappingSafe && len(scan.Matched) > 0
	for _, s := range scan.Matched {
		if s.BaotaSiteName == "" {
			baota = false
		}
	}
	selected := append([]service.NginxServerBlock{}, scan.Matched...)
	all := append(append([]service.NginxServerBlock{}, scan.Matched...), scan.Partial...)
	for i, s := range all {
		kind := "完全匹配（默认选中）"
		if i >= len(scan.Matched) {
			kind = "部分匹配"
		}
		fmt.Fprintf(a.out, "%d. %s [%s] %s:%d 可写=%v\n", i+1, strings.Join(s.ServerNames, ","), kind, s.ConfigFile, s.StartLine, s.Writable)
	}
	for _, s := range scan.Unmatched {
		fmt.Fprintf(a.out, "   %s [不匹配，不可选择]\n", strings.Join(s.ServerNames, ","))
	}
	if !a.options.allMatched {
		input, err := a.prompt("选择站点编号（逗号分隔，回车采用默认）: ")
		if err != nil {
			return err
		}
		if input != "" {
			selected = nil
			seen := map[int]bool{}
			for _, v := range strings.Split(input, ",") {
				n, err := strconv.Atoi(strings.TrimSpace(v))
				if err != nil || n < 1 || n > len(all) {
					return usage("无效的站点编号")
				}
				if !seen[n] {
					selected = append(selected, all[n-1])
					seen[n] = true
				}
			}
		}
	}
	if len(selected) == 0 {
		return fmt.Errorf("没有选中可部署站点")
	}
	if scan.BaotaMappingMessage != "" {
		a.log("WARNING", "%s", scan.BaotaMappingMessage)
	}
	switch a.options.baota {
	case "on":
		baota = true
	case "off":
		baota = false
	case "auto":
		if a.interactive && !a.options.allMatched {
			v, err := a.prompt(fmt.Sprintf("同步到宝塔证书目录 [%v]（true/false，回车保留）: ", baota))
			if err != nil {
				return err
			}
			if v != "" {
				baota, err = strconv.ParseBool(v)
				if err != nil {
					return usage("请输入 true 或 false")
				}
			}
		}
	}
	for _, s := range selected {
		if !s.Writable {
			return fmt.Errorf("配置文件无写入权限: %s", s.ConfigFile)
		}
	}
	if err := a.confirm(fmt.Sprintf("部署证书 %s 到 %d 个站点；备份原配置；宝塔同步=%v", name, len(selected), baota)); err != nil {
		return err
	}
	stop := a.streamLogs(ctx)
	defer stop()
	return a.api(ctx, "POST", "/admin/api/nginx/deploy-ssl", map[string]interface{}{"fileName": name, "servers": selected, "baotaMapping": baota}, nil)
}

func (a *app) menu(ctx context.Context) error {
	if !a.interactive {
		a.help()
		return usage("数字菜单需要交互终端；请指定子命令")
	}
	for ctx.Err() == nil {
		fmt.Fprintln(a.out, "\n════════════════ VK SSL 终端管理 ════════════════\n1. 运行状态          2. 配置 API Key\n3. 设置 Nginx 目录   4. 证书列表\n5. 更新证书          6. 导出证书ZIP\n7. Nginx管理         8. 查看运行日志\n9. 程序升级         10. 服务管理\n0. 退出")
		choice, err := a.prompt("请选择: ")
		if err != nil {
			return err
		}
		var cmd []string
		switch choice {
		case "0":
			return nil
		case "1":
			cmd = []string{"status"}
		case "2":
			cmd = []string{"config", "key"}
		case "3":
			cmd = []string{"nginx", "setup"}
		case "4":
			cmd = []string{"cert", "list"}
		case "5":
			cmd = []string{"cert", "update"}
		case "6":
			name, e := a.prompt("证书名（可从证书列表获取）: ")
			if e != nil {
				return e
			}
			out, e := a.prompt("ZIP保存路径: ")
			if e != nil {
				return e
			}
			a.options.out = out
			cmd = []string{"cert", "export", name}
		case "7":
			fmt.Fprintln(a.out, "1. 自动检测  2. 测试  3. 部署证书  4. 部署记录  5. 还原记录  6. 删除记录  0. 返回")
			v, e := a.prompt("请选择: ")
			if e != nil {
				return e
			}
			op := map[string]string{"1": "detect", "2": "test", "3": "deploy", "4": "records", "5": "restore", "6": "delete"}[v]
			if op == "" {
				continue
			}
			cmd = []string{"nginx", op}
			if op == "deploy" || op == "restore" || op == "delete" {
				label := "记录ID: "
				if op == "deploy" {
					label = "证书名: "
				}
				v, e := a.prompt(label)
				if e != nil {
					return e
				}
				cmd = append(cmd, v)
			}
		case "8":
			cmd = []string{"logs"}
		case "9":
			cmd = []string{"upgrade"}
		case "10":
			fmt.Fprintln(a.out, "1. 状态  2. 启动  3. 停止  4. 重启  0. 返回")
			v, e := a.prompt("请选择: ")
			if e != nil {
				return e
			}
			op := map[string]string{"1": "status", "2": "start", "3": "stop", "4": "restart"}[v]
			if op == "" {
				continue
			}
			cmd = []string{"service", op}
		default:
			a.log("WARNING", "无效选择")
			continue
		}
		if err := a.dispatch(ctx, cmd); err != nil {
			a.log("ERROR", "%v", err)
		}
	}
	return ctx.Err()
}

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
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

var configFields = []struct {
	key, label string
	secret     bool
}{
	{"key", "API Key", true}, {"certSaveDir", "证书保存目录", false}, {"nginxDir", "Nginx路径（输入 auto 自动检测）", false},
	{"password", "管理后台口令", true}, {"domains", "域名过滤（JSON数组）", false}, {"callbackCommand", "回调命令（JSON数组，每项一条命令）", false},
	{"enableAPI", "开启证书接收API（true/false）", false}, {"callbackIpWhitelist", "IP白名单（JSON数组）", false},
}

func validateConfig(m map[string]interface{}) error {
	for _, f := range configFields {
		v, exists := m[f.key]
		if !exists {
			return usage("完整配置缺少字段: " + f.key)
		}
		switch f.key {
		case "domains", "callbackCommand", "callbackIpWhitelist":
			list, ok := v.([]interface{})
			if !ok {
				return usage(f.key + " 必须是字符串数组")
			}
			for _, item := range list {
				if _, ok := item.(string); !ok {
					return usage(f.key + " 必须是字符串数组")
				}
			}
		case "enableAPI":
			if _, ok := v.(bool); !ok {
				return usage("enableAPI 必须是布尔值")
			}
		default:
			if _, ok := v.(string); !ok {
				return usage(f.key + " 必须是字符串")
			}
		}
	}
	if strings.TrimSpace(m["certSaveDir"].(string)) == "" {
		return usage("证书保存目录不能为空")
	}
	if m["password"].(string) == "" {
		return usage("管理后台口令不能为空")
	}
	return nil
}

func (a *app) configCommand(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return usage("用法: config show|edit|apply [--file 文件]")
	}
	var cfg map[string]interface{}
	switch args[0] {
	case "apply":
		if a.options.file == "" {
			return usage("config apply 需要 --file 完整配置JSON文件")
		}
		b, err := os.ReadFile(a.options.file)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, &cfg); err != nil {
			return usage("配置JSON无效: " + err.Error())
		}
	case "show", "edit":
		if err := a.api(ctx, "GET", "/admin/api/config", nil, &cfg); err != nil {
			return err
		}
		if args[0] == "show" {
			for _, f := range configFields {
				if f.secret && cfg[f.key] != "" {
					cfg[f.key] = "********"
				}
			}
			b, err := json.MarshalIndent(cfg, "", "  ")
			if err != nil {
				return err
			}
			fmt.Fprintln(a.out, string(b))
			return nil
		}
		if !a.interactive {
			return usage("config edit 需要交互终端；脚本请使用 config apply --file")
		}
		fmt.Fprintln(a.out, "基本配置 / 高级配置：回车保留当前值，单独输入 - 清空；数组使用 JSON，例如 [\"example.com\"]。")
		for i, f := range configFields {
			if i == 3 {
				fmt.Fprintln(a.out, "──────────────── 高级配置 ────────────────")
			}
			value, _ := json.Marshal(cfg[f.key])
			current := string(value)
			if f.secret {
				current = "********"
			}
			input, err := a.prompt(fmt.Sprintf("%s [%s]: ", f.label, current), f.secret)
			if err != nil {
				return err
			}
			if input == "" {
				continue
			}
			switch f.key {
			case "domains", "callbackCommand", "callbackIpWhitelist":
				if input == "-" {
					input = "[]"
				}
				var v interface{}
				if err := json.Unmarshal([]byte(input), &v); err != nil {
					return usage("数组JSON格式错误")
				}
				cfg[f.key] = v
			case "enableAPI":
				v, err := strconv.ParseBool(input)
				if err != nil {
					return usage("请输入 true 或 false")
				}
				cfg[f.key] = v
			default:
				if input == "-" {
					input = ""
				}
				if f.key == "nginxDir" && input == "auto" {
					var result struct {
						NginxPath string `json:"nginxPath"`
					}
					if err := a.api(ctx, "GET", "/admin/api/detect-nginx", nil, &result); err != nil {
						return err
					}
					input = result.NginxPath
				}
				cfg[f.key] = input
			}
		}
	default:
		return usage("未知配置操作")
	}
	if err := validateConfig(cfg); err != nil {
		return err
	}
	if err := a.api(ctx, "POST", "/admin/api/config", cfg, nil); err != nil {
		return err
	}
	a.password = cfg["password"].(string)
	a.loaded = true
	return nil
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
		return usage("用法: nginx detect|test|deploy|records|restore|delete")
	}
	switch args[0] {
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
		input, err := a.prompt("选择站点编号（逗号分隔，回车采用默认）: ", false)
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
			v, err := a.prompt(fmt.Sprintf("同步到宝塔证书目录 [%v]（true/false，回车保留）: ", baota), false)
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
		fmt.Fprintln(a.out, "\n════════════════ VK SSL 终端管理 ════════════════\n1. 运行状态          2. 配置管理\n3. 证书列表          4. 更新证书\n5. 导出证书ZIP       6. Nginx管理\n7. 查看运行日志      8. 程序升级\n9. 服务管理          0. 退出")
		choice, err := a.prompt("请选择: ", false)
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
			cmd = []string{"config", "edit"}
		case "3":
			cmd = []string{"cert", "list"}
		case "4":
			cmd = []string{"cert", "update"}
		case "5":
			name, e := a.prompt("证书名（可从证书列表获取）: ", false)
			if e != nil {
				return e
			}
			out, e := a.prompt("ZIP保存路径: ", false)
			if e != nil {
				return e
			}
			a.options.out = out
			cmd = []string{"cert", "export", name}
		case "6":
			fmt.Fprintln(a.out, "1. 自动检测  2. 测试  3. 部署证书  4. 部署记录  5. 还原记录  6. 删除记录  0. 返回")
			v, e := a.prompt("请选择: ", false)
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
				v, e := a.prompt(label, false)
				if e != nil {
					return e
				}
				cmd = append(cmd, v)
			}
		case "7":
			cmd = []string{"logs"}
		case "8":
			cmd = []string{"upgrade"}
		case "9":
			fmt.Fprintln(a.out, "1. 状态  2. 启动  3. 停止  4. 重启  0. 返回")
			v, e := a.prompt("请选择: ", false)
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

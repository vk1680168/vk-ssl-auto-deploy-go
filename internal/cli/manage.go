package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/text/width"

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
		snapshot, err := a.configSnapshot(ctx)
		if err != nil {
			return err
		}
		firstSetup := strings.TrimSpace(snapshot["key"].(string)) == "" && input != ""
		snapshot["key"] = input
		if err := a.api(ctx, "POST", "/admin/api/config", snapshot, nil); err != nil {
			return err
		}
		if firstSetup {
			a.log("INFO", "API Key 首次设置成功，正在获取最新证书...")
			return a.certCommand(ctx, []string{"update"})
		}
		return nil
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
	cfg, err := a.configSnapshot(ctx)
	if err != nil {
		return err
	}
	cfg[key] = value
	return a.api(ctx, "POST", "/admin/api/config", cfg, nil)
}

func (a *app) configSnapshot(ctx context.Context) (map[string]interface{}, error) {
	var cfg map[string]interface{}
	if err := a.api(ctx, "GET", "/admin/api/config", nil, &cfg); err != nil {
		return nil, err
	}
	if err := validateConfigSnapshot(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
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
		input, err = a.detectNginxPath(ctx)
		if err != nil {
			return err
		}
	}
	return a.saveConfigValue(ctx, "nginxDir", input)
}

func (a *app) detectNginxPath(ctx context.Context) (string, error) {
	var result struct {
		NginxPath string `json:"nginxPath"`
	}
	if err := a.api(ctx, "GET", "/admin/api/detect-nginx", nil, &result); err != nil {
		return "", fmt.Errorf("自动检测失败，请重新设置并手动输入 Nginx 路径: %w", err)
	}
	path := strings.TrimSpace(result.NginxPath)
	if path == "" {
		return "", fmt.Errorf("未检测到 Nginx 路径，请重新设置并手动输入")
	}
	a.log("INFO", "检测到 Nginx 路径: %s", path)
	return path, nil
}

// Installation must not prompt or overwrite an existing custom Nginx path.
func (a *app) autoSetupNginx(ctx context.Context) error {
	cfg, err := a.configSnapshot(ctx)
	if err != nil {
		return err
	}
	if path := strings.TrimSpace(cfg["nginxDir"].(string)); path != "" {
		a.log("INFO", "已配置 Nginx 路径，保留现有设置: %s", path)
		return nil
	}
	path, err := a.detectNginxPath(ctx)
	if err != nil {
		return err
	}
	var result service.NginxResult
	if err := a.api(ctx, "POST", "/admin/api/test-nginx", map[string]string{"nginxPath": path}, &result); err != nil {
		return fmt.Errorf("Nginx 配置测试失败，未保存路径: %w", err)
	}
	if !result.Success || result.Code != service.NginxCodeSuccess {
		return fmt.Errorf("Nginx 配置测试未通过，未保存路径")
	}
	// Testing can take time. Read the latest settings before saving.
	cfg, err = a.configSnapshot(ctx)
	if err != nil {
		return err
	}
	if current := strings.TrimSpace(cfg["nginxDir"].(string)); current != "" {
		a.log("INFO", "Nginx 路径已由其他操作设置，保留现有设置: %s", current)
		return nil
	}
	cfg["nginxDir"] = path
	if err := a.api(ctx, "POST", "/admin/api/config", cfg, nil); err != nil {
		return err
	}
	a.log("SUCCESS", "Nginx 配置测试通过，已自动设置路径: %s", path)
	return nil
}

func (a *app) certCommand(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usage("用法: cert list|update")
	}
	switch args[0] {
	case "list":
		if len(args) != 1 {
			return usage("用法: cert list [--filter 域名]")
		}
		certs, err := a.localCertificates(ctx)
		if err != nil {
			return err
		}
		return a.printLocalCertificates(certs, a.options.filter)
	case "update":
		if len(args) != 1 {
			return usage("用法: cert update")
		}
		if err := a.updateCerts(ctx); err != nil {
			return err
		}
		certs, err := a.localCertificates(ctx)
		if err != nil {
			return fmt.Errorf("获取最新证书已完成，但读取本机证书列表失败: %w", err)
		}
		return a.printLocalCertificates(certs, "")
	default:
		return usage("未知证书操作")
	}
}

type localCertificateList struct {
	certs                          []service.LocalCertInfo
	autoRenewalExpireTimeAvailable bool
}

func (a *app) localCertificates(ctx context.Context) (localCertificateList, error) {
	var list localCertificateList
	response, err := a.callAPI(ctx, "GET", "/admin/api/certs/local", nil)
	if err != nil {
		return list, err
	}
	if err := json.Unmarshal(response.Data, &list.certs); err != nil {
		return list, err
	}
	list.autoRenewalExpireTimeAvailable = response.AutoRenewalExpireTimeAvailable == nil || *response.AutoRenewalExpireTimeAvailable
	// Certificate names, unlike remaining days, do not change on renewal.
	// Every view numbers the complete list before applying any filter.
	sort.Slice(list.certs, func(i, j int) bool { return list.certs[i].FileName < list.certs[j].FileName })
	return list, nil
}

func (a *app) printLocalCertificates(list localCertificateList, filter string) error {
	fmt.Fprintln(a.out, "本机证书列表")
	if len(list.certs) == 0 {
		fmt.Fprintln(a.out, "本机暂无证书，请先获取最新证书")
		return nil
	}
	rows := [][]string{{"序号", "证书名", "域名", "过期时间", "剩余天数", "自动续期截止时间", "状态"}}
	for i, c := range list.certs {
		if filter != "" && !strings.Contains(strings.ToLower(c.FileName+","+strings.Join(c.Domains, ",")), strings.ToLower(filter)) {
			continue
		}
		rows = append(rows, []string{
			strconv.Itoa(i + 1), c.FileName, strings.Join(c.Domains, ","),
			c.NotAfter.Format("2006-01-02"), strconv.Itoa(c.RemainingDays),
			formatAutoRenewalExpireTime(c.AutoRenewalExpireTime, list.autoRenewalExpireTimeAvailable), certificateStatusText(c.Status),
		})
	}
	// 中文和全角字符占两列，按显示宽度计算每列所需的空格。
	columnWidths := make([]int, len(rows[0]))
	for _, row := range rows {
		for i, cell := range row {
			columnWidths[i] = max(columnWidths[i], terminalTextWidth(cell))
		}
	}
	for _, row := range rows {
		var line strings.Builder
		for i, cell := range row {
			line.WriteString(cell)
			if i < len(row)-1 {
				line.WriteString(strings.Repeat(" ", columnWidths[i]-terminalTextWidth(cell)+2))
			}
		}
		if _, err := fmt.Fprintln(a.out, line.String()); err != nil {
			return err
		}
	}
	return nil
}

func terminalTextWidth(text string) int {
	columns := 0
	for _, r := range text {
		if unicode.IsControl(r) || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		switch width.LookupRune(r).Kind() {
		case width.EastAsianWide, width.EastAsianFullwidth:
			columns += 2
		default:
			columns++
		}
	}
	return columns
}

func formatAutoRenewalExpireTime(timestamp int64, available bool) string {
	if !available {
		return "获取失败"
	}
	if timestamp == 0 {
		return "无限制"
	}
	if timestamp < 0 {
		return "--"
	}
	// 与管理后台一致，兼容秒级和毫秒级 Unix 时间戳。
	if timestamp < 1e12 {
		return time.Unix(timestamp, 0).Format("2006-01-02")
	}
	return time.UnixMilli(timestamp).Format("2006-01-02")
}

func certificateStatusText(status string) string {
	switch status {
	case "valid":
		return "正常"
	case "warning":
		return "即将过期"
	case "expired":
		return "已过期"
	default:
		return "未知"
	}
}

func (a *app) chooseDeploymentCertificate(ctx context.Context, reference string) (string, error) {
	list, err := a.localCertificates(ctx)
	if err != nil {
		return "", err
	}
	if err := a.printLocalCertificates(list, ""); err != nil {
		return "", err
	}
	certs := list.certs
	if len(certs) == 0 {
		return "", fmt.Errorf("没有可部署的本机证书，请先获取最新证书")
	}
	if reference == "" {
		reference, err = a.prompt("请输入证书名或序号: ")
		if err != nil {
			return "", err
		}
	}
	reference = strings.TrimSpace(reference)
	// Resolve against the displayed snapshot, never a second list request.
	if number, err := strconv.Atoi(reference); err == nil {
		if number < 1 || number > len(certs) {
			return "", usage("无效的证书序号")
		}
		return certs[number-1].FileName, nil
	}
	for _, cert := range certs {
		if cert.FileName == reference {
			return cert.FileName, nil
		}
	}
	return "", usage("无效的证书名或序号，请使用本机证书列表中的名称或序号")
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
			return usage("用法: nginx setup [--auto]")
		}
		if a.options.auto {
			return a.autoSetupNginx(ctx)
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
		if err := a.confirm(fmt.Sprintf("%s 部署记录 %s", args[0], args[1]), false); err != nil {
			return err
		}
		path := "/admin/api/nginx/deploy-restore"
		if args[0] == "delete" {
			path = "/admin/api/nginx/deploy-record/delete"
		}
		return a.api(ctx, "POST", path, map[string]string{"id": args[1]}, nil)
	case "deploy":
		if len(args) > 2 || (len(args) == 1 && !a.interactive) {
			return usage("用法: nginx deploy [证书名或序号] [--all-matched] [--baota auto|on|off] [--yes]")
		}
		if !a.interactive && !a.options.allMatched {
			return usage("非交互部署需要 --all-matched 明确选择站点")
		}
		reference := ""
		if len(args) == 2 {
			reference = args[1]
		}
		name, err := a.chooseDeploymentCertificate(ctx, reference)
		if err != nil {
			return err
		}
		return a.deployNginx(ctx, name)
	default:
		return usage("未知 Nginx 操作")
	}
}

func (a *app) printDeploymentSite(label string, site service.NginxServerBlock) {
	fmt.Fprintf(a.out, "  %s %s\n", label, strings.Join(site.ServerNames, ", "))
	fmt.Fprintf(a.out, "      配置：%s:%d\n", site.ConfigFile, site.StartLine)
	if !site.Writable {
		fmt.Fprintln(a.out, "      权限：不可写，无法部署")
	}
}

func (a *app) printDeploymentScan(scan scanResult) {
	fmt.Fprintf(a.out, "扫描结果：完全匹配 %d 个 / 部分匹配 %d 个 / 不匹配 %d 个\n", len(scan.Matched), len(scan.Partial), len(scan.Unmatched))
	if len(scan.Matched) > 0 {
		fmt.Fprintf(a.out, "\n完全匹配（%d 个，默认部署）\n", len(scan.Matched))
		for i, site := range scan.Matched {
			a.printDeploymentSite(fmt.Sprintf("[%d]", i+1), site)
		}
	}
	if len(scan.Partial) > 0 {
		fmt.Fprintf(a.out, "\n部分匹配（%d 个，需手动选择）\n", len(scan.Partial))
		for i, site := range scan.Partial {
			a.printDeploymentSite(fmt.Sprintf("[%d]", len(scan.Matched)+i+1), site)
			if len(site.UnmatchedServerNames) > 0 {
				fmt.Fprintf(a.out, "      证书未覆盖：%s\n", strings.Join(site.UnmatchedServerNames, ", "))
			}
		}
	}
	if len(scan.Unmatched) > 0 {
		fmt.Fprintf(a.out, "\n不匹配（%d 个，不可选择）\n", len(scan.Unmatched))
		for _, site := range scan.Unmatched {
			fmt.Fprintf(a.out, "  - %s\n", strings.Join(site.ServerNames, ", "))
		}
	}
	fmt.Fprintln(a.out)
}

func (a *app) deployNginx(ctx context.Context, name string) error {
	if !a.interactive && !a.options.allMatched {
		return usage("非交互部署需要 --all-matched 明确选择站点")
	}
	fmt.Fprintf(a.out, "\n部署证书到 Nginx\n证书：%s\n", name)
	var scan scanResult
	if err := a.api(ctx, "POST", "/admin/api/nginx/scan-servers", map[string]string{"fileName": name}, &scan); err != nil {
		return err
	}
	selected := append([]service.NginxServerBlock{}, scan.Matched...)
	all := append(append([]service.NginxServerBlock{}, scan.Matched...), scan.Partial...)
	a.printDeploymentScan(scan)
	if len(all) == 0 {
		return fmt.Errorf("没有匹配的可部署站点")
	}
	if !a.options.allMatched {
		fmt.Fprintf(a.out, "部署范围\n  1. 仅完全匹配（%d 个，默认，直接回车）\n  2. 完全匹配 + 部分匹配（%d 个）\n  3. 按上方 [编号] 自定义选择\n\n", len(scan.Matched), len(all))
		choice, err := a.prompt("请选择部署范围 [1]: ")
		if err != nil {
			return err
		}
		switch choice {
		case "", "1":
		case "2":
			selected = all
		case "3":
			input, err := a.prompt("请输入站点编号（只填数字，多个用逗号分隔，例如 1,3）: ")
			if err != nil {
				return err
			}
			selected = nil
			seen := map[int]bool{}
			for _, v := range strings.Split(strings.ReplaceAll(input, "，", ","), ",") {
				n, err := strconv.Atoi(strings.TrimSpace(v))
				if err != nil || n < 1 || n > len(all) {
					return usage("无效的站点编号")
				}
				if !seen[n] {
					selected = append(selected, all[n-1])
					seen[n] = true
				}
			}
		default:
			return usage("无效的部署范围，请选择 1、2 或 3")
		}
	}
	if len(selected) == 0 {
		return fmt.Errorf("没有选中可部署站点；如需部署部分匹配站点，请选择范围 2 或 3")
	}
	baota := scan.BaotaDetected && scan.BaotaMappingSafe
	fmt.Fprintf(a.out, "\n已选站点（%d 个）\n", len(selected))
	for _, s := range selected {
		a.printDeploymentSite("-", s)
		if s.BaotaSiteName == "" {
			baota = false
		}
	}
	fmt.Fprintln(a.out)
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
	if err := a.confirm(fmt.Sprintf("部署证书 %s 到 %d 个站点；备份原配置；宝塔同步=%v", name, len(selected), baota), true); err != nil {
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
		fmt.Fprintf(a.out, "\n════════════════ VK SSL 终端管理 v%s ════════════════\n", strings.TrimPrefix(a.version, "v"))
		fmt.Fprintln(a.out, "1. 运行状态          2. 配置 API Key\n3. 获取最新证书      4. 本机证书列表\n5. 部署证书到 Nginx  6. Nginx管理\n7. 查看运行日志      8. 程序升级\n9. 服务管理          10. 进入 Web 端控制台\n0. 退出")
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
			cmd = []string{"cert", "update"}
		case "4":
			cmd = []string{"cert", "list"}
		case "5":
			cmd = []string{"nginx", "deploy"}
		case "6":
			fmt.Fprintln(a.out, "1. 设置 Nginx 目录  2. 测试  3. 部署证书  4. 部署记录  5. 还原记录  6. 删除记录  0. 返回")
			v, e := a.prompt("请选择: ")
			if e != nil {
				return e
			}
			op := map[string]string{"1": "setup", "2": "test", "3": "deploy", "4": "records", "5": "restore", "6": "delete"}[v]
			if op == "" {
				continue
			}
			cmd = []string{"nginx", op}
			if op == "restore" || op == "delete" {
				v, e := a.prompt("记录ID: ")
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
			v, e := a.prompt("请选择: ")
			if e != nil {
				return e
			}
			op := map[string]string{"1": "status", "2": "start", "3": "stop", "4": "restart"}[v]
			if op == "" {
				continue
			}
			cmd = []string{"service", op}
		case "10":
			cmd = []string{"web"}
		default:
			a.log("WARNING", "无效选择")
			continue
		}
		if err := a.dispatch(ctx, cmd); err != nil {
			a.log("ERROR", "%v", err)
		} else if a.upgradedVersion != "" {
			return a.restartMenu(ctx, a.upgradedVersion)
		}
	}
	return ctx.Err()
}

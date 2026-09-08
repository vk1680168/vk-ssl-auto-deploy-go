package cli

import (
	"fmt"
	"strconv"
	"strings"

	"vk-ssl-auto-deploy-go/internal/service"
)

type scanResult struct {
	CertDomains         []string                   `json:"certDomains"`
	Matched             []service.NginxServerBlock `json:"matched"`
	PartialMatched      []service.NginxServerBlock `json:"partialMatched"`
	Unmatched           []service.NginxServerBlock `json:"unmatched"`
	BaotaDetected       bool                       `json:"baotaDetected"`
	BaotaMappingSafe    bool                       `json:"baotaMappingSafe"`
	BaotaDetectMessage  string                     `json:"baotaDetectMessage"`
	BaotaMappingMessage string                     `json:"baotaMappingMessage"`
}

func baotaDefault(scan scanResult) bool {
	if !scan.BaotaDetected || !scan.BaotaMappingSafe || len(scan.Matched) == 0 {
		return false
	}
	for _, s := range scan.Matched {
		if s.BaotaSiteName == "" {
			return false
		}
	}
	return true
}
func eligible(s service.NginxServerBlock) bool {
	return !s.RedirectOnly && s.Writable && s.MatchLevel != "none"
}
func parseSelection(text string, candidates []service.NginxServerBlock) ([]service.NginxServerBlock, error) {
	selected := []service.NginxServerBlock{}
	seen := map[int]bool{}
	for _, token := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == '，' || r == ' ' }) {
		i, err := strconv.Atoi(token)
		if err != nil || i < 1 || i > len(candidates) {
			return nil, fmt.Errorf("无效站点序号: %s", token)
		}
		if seen[i] {
			continue
		}
		if !eligible(candidates[i-1]) {
			return nil, fmt.Errorf("站点 %d 不可部署（不匹配、仅跳转或不可写）", i)
		}
		seen[i] = true
		selected = append(selected, candidates[i-1])
	}
	if len(selected) == 0 {
		return nil, fmt.Errorf("请至少选择一个可部署站点")
	}
	return selected, nil
}

func (a *App) nginx() error {
	if err := a.ensureService(); err != nil {
		return err
	}
	for {
		fmt.Fprintln(a.out, "\nNginx 管理\n1 自动检测路径\n2 测试当前配置\n3 选择证书并部署\n0 返回")
		s, err := a.read("请选择: ")
		if err != nil {
			return err
		}
		switch s {
		case "0":
			return nil
		case "1":
			res, err := a.call("GET", "/admin/api/detect-nginx", nil, nil)
			if err != nil {
				a.result(err)
				continue
			}
			fmt.Fprintln(a.out, "检测到:", res.NginxPath)
			ok, err := a.confirm("保存为 Nginx 路径？")
			if err != nil {
				return err
			}
			if ok {
				a.result(a.saveField("nginxDir", res.NginxPath))
			}
		case "2":
			a.result(a.showCall("POST", "/admin/api/test-nginx", map[string]string{}))
		case "3":
			cert, _, err := a.selectCert()
			if err != nil {
				return err
			}
			if cert != nil {
				if err := a.result(a.deployCert(cert.FileName)); err != nil {
					return err
				}
			}
		default:
			fmt.Fprintln(a.out, "无效选项")
		}
	}
}

func (a *App) deployCert(fileName string) error {
	if err := a.ensureService(); err != nil {
		return err
	}
	var scan scanResult
	if _, err := a.call("POST", "/admin/api/nginx/scan-servers", map[string]string{"fileName": fileName}, &scan); err != nil {
		return err
	}
	fmt.Fprintln(a.out, "证书域名:", strings.Join(scan.CertDomains, ", "))
	candidates := []service.NginxServerBlock{}
	defaults := []string{}
	groups := []struct {
		name  string
		items []service.NginxServerBlock
	}{{"完全匹配", scan.Matched}, {"部分匹配", scan.PartialMatched}, {"不匹配（只读）", scan.Unmatched}}
	for _, group := range groups {
		fmt.Fprintln(a.out, "---", group.name, "---")
		for _, site := range group.items {
			candidates = append(candidates, site)
			index := len(candidates)
			if group.name == "完全匹配" && eligible(site) {
				defaults = append(defaults, strconv.Itoa(index))
			}
			fmt.Fprintf(a.out, "%d. %s\n   配置: %s:%d  SSL: %t  自动续期: %t  可写: %t\n", index, strings.Join(site.ServerNames, ", "), site.ConfigFile, site.StartLine, site.HasSSL, site.AutoRenew, site.Writable)
			if len(site.UnmatchedServerNames) > 0 {
				fmt.Fprintln(a.out, "   未覆盖域名:", strings.Join(site.UnmatchedServerNames, ", "))
			}
		}
	}
	if len(candidates) == 0 {
		fmt.Fprintln(a.out, "未扫描到站点")
		return nil
	}
	fmt.Fprintln(a.out, "宝塔检测:", scan.BaotaDetectMessage)
	if scan.BaotaMappingMessage != "" {
		fmt.Fprintln(a.out, "宝塔映射检查:", scan.BaotaMappingMessage)
	}
	defaultText := strings.Join(defaults, ",")
	var selected []service.NginxServerBlock
	for {
		s, err := a.read("选择站点序号（逗号分隔，回车默认 [" + defaultText + "]，0 返回）: ")
		if err != nil {
			return err
		}
		if s == "0" {
			return nil
		}
		if s == "" {
			s = defaultText
		}
		selected, err = parseSelection(s, candidates)
		if err == nil {
			break
		}
		fmt.Fprintln(a.out, err)
	}
	baota := baotaDefault(scan)
	for {
		s, err := a.read(fmt.Sprintf("同步到宝塔证书目录？true/false（回车保留 %t）: ", baota))
		if err != nil {
			return err
		}
		if s == "" {
			break
		}
		value, err := strconv.ParseBool(s)
		if err != nil {
			fmt.Fprintln(a.out, "请输入 true 或 false")
			continue
		}
		baota = value
		break
	}
	fmt.Fprintln(a.out, "即将部署到:")
	for _, s := range selected {
		fmt.Fprintf(a.out, "  %s — %s:%d\n", strings.Join(s.ServerNames, ", "), s.ConfigFile, s.StartLine)
	}
	fmt.Fprintf(a.out, "宝塔同步: %t；原 Nginx 配置将自动备份。\n", baota)
	ok, err := a.confirm("确认部署并自动续期？")
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	return a.showCall("POST", "/admin/api/nginx/deploy-ssl", map[string]any{"fileName": fileName, "servers": selected, "baotaMapping": baota})
}

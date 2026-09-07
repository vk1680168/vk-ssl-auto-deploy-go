package service

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"
)

type BaotaDetection struct {
	Detected          bool   `json:"baotaDetected"`
	SiteCount         int    `json:"baotaSiteCount"`
	NonBaotaSiteCount int    `json:"nonBaotaSiteCount"`
	Message           string `json:"baotaDetectMessage"`
}

type baotaPaths struct {
	nginxDir    string
	panelDir    string
	serviceFile string
}

func (s *NginxService) DetectBaota(serverGroups ...[]NginxServerBlock) BaotaDetection {
	return detectBaota(s.config.GetNginxDir(), runtime.GOOS, baotaPaths{
		nginxDir:    "/www/server/nginx",
		panelDir:    "/www/server/panel",
		serviceFile: "/etc/init.d/bt",
	}, serverGroups...)
}

func detectBaota(nginxPath, operatingSystem string, paths baotaPaths, serverGroups ...[]NginxServerBlock) BaotaDetection {
	result := BaotaDetection{}
	for _, servers := range serverGroups {
		for _, server := range servers {
			if baotaSiteNameFromRoot(server.RootPath) != "" {
				result.SiteCount++
			} else {
				result.NonBaotaSiteCount++
			}
		}
	}

	if operatingSystem != "linux" {
		result.Message = "未确认宝塔环境：仅支持 Linux 标准安装目录的自动识别"
		return result
	}
	nginxPath = strings.TrimSpace(nginxPath)
	if nginxPath == "" {
		result.Message = "未确认宝塔环境：未配置 Nginx 路径"
		return result
	}
	nginxPath, err := filepath.Abs(nginxPath)
	if err != nil {
		result.Message = "未确认宝塔环境：无法解析 Nginx 路径"
		return result
	}
	nginxPath, err = filepath.EvalSymlinks(nginxPath)
	if err != nil || !isPathUnderDir(nginxPath, paths.nginxDir) || !baotaRegularFileExists(nginxPath) {
		result.Message = "未确认宝塔环境：Nginx 真实路径不在标准宝塔目录内或文件不可访问"
		return result
	}

	panelFile := filepath.Join(paths.panelDir, "BT-Panel")
	if !baotaRegularFileExists(panelFile) {
		result.Message = "未确认宝塔环境：缺少有效的 BT-Panel 文件"
		return result
	}
	panel, err := os.Open(panelFile)
	if err != nil {
		result.Message = "未确认宝塔环境：BT-Panel 文件不可读取"
		return result
	}
	panel.Close()
	if !baotaRegularFileExists(filepath.Join(paths.panelDir, "data", "port.pl")) && !baotaRegularFileExists(paths.serviceFile) {
		result.Message = "未确认宝塔环境：缺少面板端口文件或 bt 服务文件"
		return result
	}
	vhostDir, err := os.Stat(filepath.Join(paths.panelDir, "vhost", "nginx"))
	if err != nil || !vhostDir.IsDir() {
		result.Message = "未确认宝塔环境：缺少宝塔 Nginx 站点配置目录"
		return result
	}

	result.Detected = true
	result.Message = "已检测到宝塔环境"
	return result
}

func baotaRegularFileExists(filePath string) bool {
	info, err := os.Stat(filePath)
	return err == nil && info.Mode().IsRegular()
}

func baotaSiteNameFromRoot(rootPath string) string {
	rootPath = strings.TrimSpace(trimOptionalQuotes(rootPath))
	if !strings.HasPrefix(rootPath, baotaWWWRootPrefix) || strings.ContainsAny(rootPath, `\$`) || strings.IndexFunc(rootPath, unicode.IsControl) >= 0 {
		return ""
	}
	parts := strings.Split(strings.TrimPrefix(rootPath, baotaWWWRootPrefix), "/")
	for _, part := range parts {
		if part == "." || part == ".." {
			return ""
		}
	}
	siteName := parts[0]
	if siteName == "" || !filepath.IsLocal(siteName) || strings.ContainsAny(siteName, `:*?"<>|`) {
		return ""
	}
	return siteName
}

// ValidateBaotaMappings checks all scanned blocks, including blocks omitted from
// the deployment UI. Call it again with a fresh scan before modifying any files.
func ValidateBaotaMappings(blocks, selected []NginxServerBlock) error {
	return validateBaotaMappingsToBase(blocks, selected, baotaCertBaseDir)
}

func validateBaotaMappingsToBase(blocks, selected []NginxServerBlock, baseDir string) error {
	selectedKeys := make(map[string]bool, len(selected))
	sites := make(map[string]bool)
	for _, block := range selected {
		selectedKeys[serverBlockKey(block)] = true
		site := baotaSiteNameFromRoot(block.RootPath)
		if site == "" || sites[site] {
			continue
		}
		sites[site] = true
	}
	if len(sites) == 0 {
		return nil
	}

	checkedScans := make(map[*nginxCertificateScan]bool)
	for _, block := range blocks {
		if scan := block.certificateScan; scan != nil {
			if !checkedScans[scan] {
				checkedScans[scan] = true
				if err := validateBaotaScannedReferences(scan, selectedKeys, sites, baseDir); err != nil {
					return err
				}
			}
			continue
		}
		if selectedKeys[serverBlockKey(block)] {
			continue
		}
		conflict := func(reason string) error {
			return fmt.Errorf("宝塔证书映射冲突：未选中站点 %s（%s #%d）%s；请关闭“同步到宝塔证书目录”，或重新选择站点后再部署", strings.Join(block.ServerNames, ", "), block.ConfigFile, block.ServerIndex, reason)
		}
		paths := append([]string{block.SSLCertPath, block.SSLKeyPath}, block.sslPaths...)
		if sites[baotaSiteNameFromRoot(block.RootPath)] && !referencesBaotaSiteMapping(block.RootPath, paths, baseDir) {
			return conflict("共用同一宝塔根目录，但未配置为共享该目录的证书")
		}
		if block.HasSSL && (block.SSLCertPath == "" || block.SSLKeyPath == "") {
			return conflict("使用未能完整解析的 SSL 证书配置，无法确认映射关系")
		}
		// sslPaths includes every certificate/key directive, including dual RSA/ECC
		// configurations; the public fields retain their existing display behavior.
		for _, certPath := range paths {
			certPath = trimOptionalQuotes(certPath)
			if certPath == "" {
				continue
			}
			if !filepath.IsAbs(certPath) || strings.Contains(certPath, "$") {
				return conflict("使用无法确认映射关系的证书路径 " + certPath)
			}
		}
	}
	return nil
}

func validateBaotaScannedReferences(scan *nginxCertificateScan, selectedKeys, sites map[string]bool, baseDir string) error {
	if scan.err != nil {
		return fmt.Errorf("宝塔证书映射冲突：无法完整解析 Nginx 配置（%v）；请关闭“同步到宝塔证书目录”后再部署", scan.err)
	}
	// A site that already references a mapping intentionally follows updates to
	// that shared certificate. Selection only controls nginx config writeback.
	ownerPaths := make(map[string][]string)
	for _, ref := range scan.references {
		if ref.ownerKey != "" && ref.directive != "root" {
			ownerPaths[ref.ownerKey] = append(ownerPaths[ref.ownerKey], ref.value)
		}
	}
	for _, ref := range scan.references {
		if ref.ownerKey != "" && selectedKeys[ref.ownerKey] {
			continue
		}
		conflict := func(reason string) error {
			return fmt.Errorf("宝塔证书映射冲突：%s%s；请关闭“同步到宝塔证书目录”，或重新选择站点后再部署", ref.description, reason)
		}
		if ref.directive == "root" {
			if sites[baotaSiteNameFromRoot(ref.value)] && !referencesBaotaSiteMapping(ref.value, ownerPaths[ref.ownerKey], baseDir) {
				return conflict("共用同一宝塔根目录，但未配置为共享该目录的证书")
			}
			continue
		}
		if !filepath.IsAbs(ref.value) || strings.Contains(ref.value, "$") {
			return conflict("使用无法确认映射关系的证书路径 " + ref.value)
		}
	}
	return nil
}

func referencesBaotaSiteMapping(rootPath string, paths []string, baseDir string) bool {
	site := baotaSiteNameFromRoot(rootPath)
	if site == "" {
		return false
	}
	for _, certPath := range paths {
		certPath = trimOptionalQuotes(certPath)
		if certPath == "" {
			continue
		}
		for _, name := range []string{"fullchain.pem", "privkey.pem"} {
			if sameBaotaMappingPath(certPath, filepath.Join(baseDir, site, name)) {
				return true
			}
		}
	}
	return false
}

func sameBaotaMappingPath(a, b string) bool {
	// Compare both lexical paths and resolved paths so aliases cannot hide a
	// reference to a mapping. Lexical comparison also works for missing files.
	equal := func(a, b string) bool {
		if runtime.GOOS == "windows" {
			return strings.EqualFold(a, b)
		}
		return a == b
	}
	a, b = filepath.Clean(a), filepath.Clean(b)
	if equal(a, b) {
		return true
	}
	resolvedA, errA := filepath.EvalSymlinks(a)
	resolvedB, errB := filepath.EvalSymlinks(b)
	return errA == nil && errB == nil && equal(resolvedA, resolvedB)
}

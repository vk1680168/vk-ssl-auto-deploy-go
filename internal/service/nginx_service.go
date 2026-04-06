package service

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"vk-ssl-auto-deploy-go/internal/config"
	"vk-ssl-auto-deploy-go/internal/util"
)

// NginxService Nginx服务
type NginxService struct {
	config *config.Config
}

// NewNginxService 创建Nginx服务
func NewNginxService(cfg *config.Config) *NginxService {
	return &NginxService{
		config: cfg,
	}
}

const (
	NginxCodeSuccess = 0 // 操作成功
	NginxCodeSkipped = 1 // 跳过（未配置nginxDir）
	NginxCodeError   = 2 // 操作失败
)

// NginxResult Nginx操作结果
type NginxResult struct {
	Code    int    `json:"code"`
	Success bool   `json:"success"`
	Message string `json:"message"`
	Output  string `json:"output,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Reload 重载Nginx配置
func (s *NginxService) Reload() *NginxResult {
	nginxDir := s.config.GetNginxDir()
	if nginxDir == "" || strings.TrimSpace(nginxDir) == "" {
		util.LogDim("[Nginx重载] 未配置nginxDir，跳过重载")
		return &NginxResult{
			Code:    NginxCodeSkipped,
			Success: true,
			Message: "未配置nginxDir",
		}
	}

	// 构建命令
	nginxCommand := fmt.Sprintf("%s -s reload", nginxDir)

	util.LogInfo("[Nginx重载] 执行命令: %s", nginxCommand)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, nginxDir, "-s", "reload")
	cmd.Dir = filepath.Dir(nginxDir)

	output, err := cmd.CombinedOutput()
	if err != nil {
		util.LogError("[Nginx重载] 失败: %v", err)
		return &NginxResult{
			Code:    NginxCodeError,
			Success: false,
			Message: "Nginx重载失败",
			Error:   err.Error(),
			Output:  string(output),
		}
	}

	util.LogSuccess("[Nginx重载] 成功")
	if len(output) > 0 {
		util.LogDim("[输出] %s", strings.TrimSpace(string(output)))
	}

	return &NginxResult{
		Code:    NginxCodeSuccess,
		Success: true,
		Message: "Nginx重载成功",
		Output:  string(output),
	}
}

// TestWithPath 使用指定路径测试Nginx配置
func (s *NginxService) TestWithPath(nginxPath string) *NginxResult {
	nginxDir := strings.TrimSpace(nginxPath)
	if nginxDir == "" {
		return &NginxResult{
			Code:    NginxCodeError,
			Success: false,
			Message: "未指定Nginx路径",
		}
	}

	return s.testNginx(nginxDir)
}

// Test 测试Nginx配置（使用配置文件中的路径）
func (s *NginxService) Test() *NginxResult {
	nginxDir := s.config.GetNginxDir()
	if nginxDir == "" || strings.TrimSpace(nginxDir) == "" {
		return &NginxResult{
			Code:    NginxCodeSkipped,
			Success: false,
			Message: "未配置nginxDir",
		}
	}

	return s.testNginx(nginxDir)
}

func (s *NginxService) testNginx(nginxDir string) *NginxResult {
	if _, err := os.Stat(nginxDir); os.IsNotExist(err) {
		return &NginxResult{
			Code:    NginxCodeError,
			Success: false,
			Message: fmt.Sprintf("Nginx可执行文件不存在: %s", nginxDir),
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, nginxDir, "-t")
	cmd.Dir = filepath.Dir(nginxDir)

	output, err := cmd.CombinedOutput()
	outputStr := string(output)

	if err != nil {
		return &NginxResult{
			Code:    NginxCodeError,
			Success: false,
			Message: "Nginx配置测试失败",
			Error:   err.Error(),
			Output:  outputStr,
		}
	}

	if strings.Contains(outputStr, "syntax is ok") && strings.Contains(outputStr, "successful") {
		return &NginxResult{
			Code:    NginxCodeSuccess,
			Success: true,
			Message: "Nginx配置测试通过",
			Output:  outputStr,
		}
	}

	return &NginxResult{
		Code:    NginxCodeSuccess,
		Success: true,
		Message: "Nginx配置测试完成",
		Output:  outputStr,
	}
}

// DetectNginxPath 自动检测Nginx可执行文件路径
func (s *NginxService) DetectNginxPath() *NginxResult {
	candidates := []string{}

	// 优先通过系统命令查找
	if isWindows() {
		if out, err := exec.Command("where", "nginx").Output(); err == nil {
			for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
				line = strings.TrimSpace(line)
				if line != "" {
					candidates = append(candidates, line)
				}
			}
		}
	} else {
		// 尝试 which
		if out, err := exec.Command("which", "nginx").Output(); err == nil {
			p := strings.TrimSpace(string(out))
			if p != "" {
				candidates = append(candidates, p)
			}
		}
		// 兜底: 通过 shell 执行 command -v（比 which 更通用）
		if out, err := exec.Command("sh", "-c", "command -v nginx").Output(); err == nil {
			p := strings.TrimSpace(string(out))
			if p != "" {
				candidates = append(candidates, p)
			}
		}
	}

	commonPaths := []string{
		"/usr/sbin/nginx",
		"/usr/local/sbin/nginx",
		"/usr/local/nginx/sbin/nginx",
		"/usr/local/openresty/nginx/sbin/nginx",
		"/opt/nginx/sbin/nginx",
		"/usr/bin/nginx",
		"/www/server/nginx/sbin/nginx",
	}
	candidates = append(candidates, commonPaths...)

	seen := make(map[string]bool)
	for _, p := range candidates {
		if seen[p] {
			continue
		}
		seen[p] = true

		if _, err := os.Stat(p); os.IsNotExist(err) {
			continue
		}

		// 用 -v 验证是否为有效的nginx可执行文件（不需要root权限，不依赖配置文件）
		if s.verifyNginxBinary(p) {
			return &NginxResult{
				Code:    NginxCodeSuccess,
				Success: true,
				Message: fmt.Sprintf("自动检测成功，Nginx路径: %s", p),
				Output:  p,
			}
		}
	}

	return &NginxResult{
		Code:    NginxCodeError,
		Success: false,
		Message: "未能自动检测到Nginx可执行文件，请手动输入路径",
	}
}

// verifyNginxBinary 通过 nginx -v 验证是否为有效的nginx二进制文件
func (s *NginxService) verifyNginxBinary(path string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, path, "-v")
	output, err := cmd.CombinedOutput()
	outputStr := string(output)

	// nginx -v 将版本信息输出到 stderr，CombinedOutput 可以捕获
	return err == nil && strings.Contains(strings.ToLower(outputStr), "nginx")
}

// ExecuteCallbackCommands 执行回调命令
func (s *NginxService) ExecuteCallbackCommands() []NginxResult {
	commands := s.config.GetCallbackCommand()
	if len(commands) == 0 {
		return nil
	}

	results := make([]NginxResult, 0, len(commands))

	for _, cmd := range commands {
		if cmd == "" || strings.TrimSpace(cmd) == "" {
			continue
		}

		util.LogInfo("[回调命令] 执行: %s", cmd)

		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)

		// 使用shell执行命令
		var execCmd *exec.Cmd
		if isWindows() {
			execCmd = exec.CommandContext(ctx, "cmd", "/C", cmd)
		} else {
			execCmd = exec.CommandContext(ctx, "sh", "-c", cmd)
		}

		output, err := execCmd.CombinedOutput()
		cancel()

		if err != nil {
			util.LogError("[回调命令] 执行失败: %v", err)
			results = append(results, NginxResult{
				Code:    NginxCodeError,
				Success: false,
				Message: fmt.Sprintf("命令执行失败: %s", cmd),
				Error:   err.Error(),
				Output:  string(output),
			})
		} else {
			util.LogSuccess("[回调命令] 执行成功")
			results = append(results, NginxResult{
				Code:    NginxCodeSuccess,
				Success: true,
				Message: fmt.Sprintf("命令执行成功: %s", cmd),
				Output:  string(output),
			})
		}
	}

	return results
}

func isWindows() bool {
	return os.PathSeparator == '\\' && os.PathListSeparator == ';'
}

// NginxServerBlock 表示一个nginx server块的信息
type NginxServerBlock struct {
	ServerNames []string `json:"serverNames"`
	ConfigFile  string   `json:"configFile"`
	Listen      []string `json:"listen"`
	HasSSL      bool     `json:"hasSSL"`
	SSLCertPath string   `json:"sslCertPath,omitempty"`
	SSLKeyPath  string   `json:"sslKeyPath,omitempty"`
	AutoRenew   bool     `json:"autoRenew"`
	Writable    bool     `json:"writable"`
}

// MarkAutoRenew 标记使用了指定证书目录下证书的server块，同时检测配置文件可写性
func MarkAutoRenew(blocks []NginxServerBlock, certDir string) {
	if certDir == "" {
		return
	}
	certDir = filepath.Clean(certDir)
	if !strings.HasSuffix(certDir, string(filepath.Separator)) {
		certDir += string(filepath.Separator)
	}
	checkedFiles := make(map[string]bool)
	for i := range blocks {
		// 检查配置文件可写性（缓存结果避免重复检查）
		if _, ok := checkedFiles[blocks[i].ConfigFile]; !ok {
			checkedFiles[blocks[i].ConfigFile] = CheckFileWritable(blocks[i].ConfigFile)
		}
		blocks[i].Writable = checkedFiles[blocks[i].ConfigFile]

		if blocks[i].SSLCertPath != "" {
			cleanPath := filepath.Clean(blocks[i].SSLCertPath)
			if strings.HasPrefix(cleanPath, certDir) {
				blocks[i].AutoRenew = true
			}
		}
	}
}

// NginxScanResult nginx扫描结果
type NginxScanResult struct {
	Matched   []NginxServerBlock `json:"matched"`
	Unmatched []NginxServerBlock `json:"unmatched"`
}

// DumpConfig 通过 nginx -T 获取完整的nginx配置
func (s *NginxService) DumpConfig() (string, error) {
	nginxDir := s.config.GetNginxDir()
	if nginxDir == "" || strings.TrimSpace(nginxDir) == "" {
		return "", fmt.Errorf("未配置Nginx路径")
	}

	if _, err := os.Stat(nginxDir); os.IsNotExist(err) {
		return "", fmt.Errorf("Nginx可执行文件不存在: %s", nginxDir)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, nginxDir, "-T")
	cmd.Dir = filepath.Dir(nginxDir)

	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("执行 nginx -T 失败: %v, 输出: %s", err, string(output))
	}

	return string(output), nil
}

// ParseServerBlocks 从 nginx -T 的输出中解析所有 server 块
func (s *NginxService) ParseServerBlocks(nginxTOutput string) []NginxServerBlock {
	var blocks []NginxServerBlock
	currentFile := ""

	// nginx -T 输出格式: "# configuration file /path/to/file:"
	configFilePattern := regexp.MustCompile(`^#\s*configuration\s+file\s+(.+?):\s*$`)

	scanner := bufio.NewScanner(strings.NewReader(nginxTOutput))
	var fullLines []struct {
		line string
		file string
	}

	for scanner.Scan() {
		line := scanner.Text()
		if matches := configFilePattern.FindStringSubmatch(line); len(matches) > 1 {
			currentFile = strings.TrimSpace(matches[1])
			continue
		}
		fullLines = append(fullLines, struct {
			line string
			file string
		}{line, currentFile})
	}

	for i := 0; i < len(fullLines); i++ {
		trimmed := strings.TrimSpace(fullLines[i].line)

		// 检测 server 块起始：支持 "server {" 同行、"server\n{" 分行（宝塔风格）
		serverStart := -1

		if isServerBlockStartSameLine(trimmed) {
			serverStart = i
		} else if trimmed == "server" {
			// 宝塔风格: server 和 { 分两行
			for k := i + 1; k < len(fullLines); k++ {
				nextTrimmed := strings.TrimSpace(fullLines[k].line)
				if nextTrimmed == "" {
					continue
				}
				if strings.HasPrefix(nextTrimmed, "{") {
					serverStart = i
				}
				break
			}
		}

		if serverStart < 0 {
			continue
		}

		braceDepth := 0
		serverFile := fullLines[serverStart].file
		foundEnd := false

		for j := serverStart; j < len(fullLines); j++ {
			ln := fullLines[j].line
			braceDepth += strings.Count(ln, "{") - strings.Count(ln, "}")
			if braceDepth <= 0 && j > serverStart {
				block := extractServerBlock(fullLines[serverStart:j+1], serverFile)
				if block != nil && len(block.ServerNames) > 0 {
					blocks = append(blocks, *block)
				}
				i = j
				foundEnd = true
				break
			}
		}
		if !foundEnd {
			break
		}
	}

	return blocks
}

// isServerBlockStartSameLine 检查同一行内的 server { 格式
func isServerBlockStartSameLine(trimmed string) bool {
	if !strings.HasPrefix(trimmed, "server") {
		return false
	}
	rest := strings.TrimSpace(trimmed[6:])
	return strings.HasPrefix(rest, "{")
}

func extractServerBlock(lines []struct {
	line string
	file string
}, configFile string) *NginxServerBlock {
	block := &NginxServerBlock{
		ConfigFile: configFile,
	}

	depth := 0
	for _, entry := range lines {
		trimmed := strings.TrimSpace(entry.line)

		depth += strings.Count(entry.line, "{") - strings.Count(entry.line, "}")

		// Only parse directives at server block level (depth 1), not inside nested blocks
		prevDepth := depth - strings.Count(entry.line, "{") + strings.Count(entry.line, "}")
		if prevDepth > 1 {
			continue
		}

		if strings.HasPrefix(trimmed, "server_name ") {
			names := strings.TrimSuffix(strings.TrimPrefix(trimmed, "server_name "), ";")
			names = strings.TrimSpace(names)
			for _, n := range strings.Fields(names) {
				n = strings.TrimSpace(n)
				if n != "" {
					block.ServerNames = append(block.ServerNames, n)
				}
			}
		}

		if strings.HasPrefix(trimmed, "listen ") {
			listenVal := strings.TrimSuffix(strings.TrimPrefix(trimmed, "listen "), ";")
			listenVal = strings.TrimSpace(listenVal)
			block.Listen = append(block.Listen, listenVal)
			if strings.Contains(listenVal, "ssl") {
				block.HasSSL = true
			}
		}

		if strings.HasPrefix(trimmed, "ssl_certificate ") && !strings.HasPrefix(trimmed, "ssl_certificate_key") {
			val := strings.TrimSuffix(strings.TrimPrefix(trimmed, "ssl_certificate "), ";")
			block.SSLCertPath = strings.TrimSpace(val)
			block.HasSSL = true
		}

		if strings.HasPrefix(trimmed, "ssl_certificate_key ") {
			val := strings.TrimSuffix(strings.TrimPrefix(trimmed, "ssl_certificate_key "), ";")
			block.SSLKeyPath = strings.TrimSpace(val)
		}

		if trimmed == "ssl on;" {
			block.HasSSL = true
		}
	}

	return block
}

// MatchCertDomains 将证书域名与nginx server块进行匹配
func (s *NginxService) MatchCertDomains(blocks []NginxServerBlock, certDomains []string) NginxScanResult {
	result := NginxScanResult{
		Matched:   []NginxServerBlock{},
		Unmatched: []NginxServerBlock{},
	}

	for _, block := range blocks {
		if shouldSkipServerBlock(block) {
			continue
		}

		if blockMatchesCert(block, certDomains) {
			result.Matched = append(result.Matched, block)
		} else {
			result.Unmatched = append(result.Unmatched, block)
		}
	}

	return result
}

func shouldSkipServerBlock(block NginxServerBlock) bool {
	if len(block.ServerNames) == 0 {
		return true
	}
	skipNames := map[string]bool{"_": true, "localhost": true, "": true}
	allSkip := true
	for _, name := range block.ServerNames {
		if !skipNames[name] {
			allSkip = false
			break
		}
	}
	return allSkip
}

func blockMatchesCert(block NginxServerBlock, certDomains []string) bool {
	for _, serverName := range block.ServerNames {
		for _, certDomain := range certDomains {
			if domainMatches(certDomain, serverName) {
				return true
			}
		}
	}
	return false
}

// domainMatches 检查证书域名是否匹配server_name（支持通配符）
func domainMatches(certDomain, serverName string) bool {
	certDomain = strings.ToLower(certDomain)
	serverName = strings.ToLower(serverName)

	if certDomain == serverName {
		return true
	}

	// 通配符匹配: *.example.com 匹配 www.example.com
	if strings.HasPrefix(certDomain, "*.") {
		suffix := certDomain[1:] // ".example.com"
		if strings.HasSuffix(serverName, suffix) {
			// 确保只匹配一级子域名
			prefix := strings.TrimSuffix(serverName, suffix)
			if !strings.Contains(prefix, ".") && prefix != "" {
				return true
			}
		}
	}

	return false
}

// CheckFileWritable 检查文件是否可写
func CheckFileWritable(filePath string) bool {
	f, err := os.OpenFile(filePath, os.O_WRONLY, 0)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

// CheckDeployPermissions 预检查部署所需的文件权限
func (s *NginxService) CheckDeployPermissions(servers []NginxServerBlock) (notReadable []string, notWritable []string) {
	seen := make(map[string]bool)
	for _, srv := range servers {
		if seen[srv.ConfigFile] {
			continue
		}
		seen[srv.ConfigFile] = true

		if _, err := os.ReadFile(srv.ConfigFile); err != nil {
			notReadable = append(notReadable, srv.ConfigFile)
			continue
		}

		if !CheckFileWritable(srv.ConfigFile) {
			notWritable = append(notWritable, srv.ConfigFile)
		}
	}
	return
}

// formatPermissionError 格式化权限错误信息，提供用户可操作的指引
func formatPermissionError(err error, filePath string) string {
	if os.IsPermission(err) {
		return fmt.Sprintf("权限不足，无法操作文件: %s。请确保程序以 root/管理员权限运行（如使用 sudo 启动服务）", filePath)
	}
	return err.Error()
}

// DeploySSLToServers 将SSL证书部署到指定的nginx server块
func (s *NginxService) DeploySSLToServers(certFilePath, keyFilePath string, servers []NginxServerBlock, certDir string) *NginxResult {
	nginxDir := s.config.GetNginxDir()
	if nginxDir == "" || strings.TrimSpace(nginxDir) == "" {
		return &NginxResult{
			Code:    NginxCodeError,
			Success: false,
			Message: "未配置Nginx路径",
		}
	}

	// 预检查文件权限
	notReadable, notWritable := s.CheckDeployPermissions(servers)
	if len(notReadable) > 0 {
		util.LogError("[SSL部署] 以下配置文件无法读取: %s", strings.Join(notReadable, ", "))
		return &NginxResult{
			Code:    NginxCodeError,
			Success: false,
			Message: fmt.Sprintf("配置文件无法读取（权限不足），请确保程序以 root/管理员权限运行"),
			Error:   "不可读文件: " + strings.Join(notReadable, ", "),
		}
	}
	if len(notWritable) > 0 {
		util.LogError("[SSL部署] 以下配置文件无写入权限: %s", strings.Join(notWritable, ", "))
		return &NginxResult{
			Code:    NginxCodeError,
			Success: false,
			Message: fmt.Sprintf("配置文件无写入权限，请确保程序以 root/管理员权限运行（如使用 sudo 启动服务）"),
			Error:   "不可写文件: " + strings.Join(notWritable, ", "),
		}
	}

	// 按配置文件分组，避免同一文件多次读写
	fileGroups := make(map[string][]NginxServerBlock)
	for _, srv := range servers {
		fileGroups[srv.ConfigFile] = append(fileGroups[srv.ConfigFile], srv)
	}

	modifiedFiles := []string{}
	backups := make(map[string]string) // original path -> backup path
	origPerms := make(map[string]os.FileMode) // 保存原始文件权限

	for configFile, srvBlocks := range fileGroups {
		util.LogInfo("[SSL部署] 处理配置文件: %s", configFile)

		// 获取原始文件信息以保留权限
		fileInfo, err := os.Stat(configFile)
		if err != nil {
			s.restoreBackups(backups, origPerms)
			return &NginxResult{
				Code:    NginxCodeError,
				Success: false,
				Message: fmt.Sprintf("获取文件信息失败: %s", configFile),
				Error:   formatPermissionError(err, configFile),
			}
		}
		origPerm := fileInfo.Mode().Perm()
		origPerms[configFile] = origPerm

		content, err := os.ReadFile(configFile)
		if err != nil {
			s.restoreBackups(backups, origPerms)
			return &NginxResult{
				Code:    NginxCodeError,
				Success: false,
				Message: fmt.Sprintf("读取配置文件失败: %s", configFile),
				Error:   formatPermissionError(err, configFile),
			}
		}

		// 创建备份，保留原始文件权限
		backupPath := configFile + ".bak"
		if err := os.WriteFile(backupPath, content, origPerm); err != nil {
			s.restoreBackups(backups, origPerms)
			return &NginxResult{
				Code:    NginxCodeError,
				Success: false,
				Message: fmt.Sprintf("创建备份失败: %s", backupPath),
				Error:   formatPermissionError(err, backupPath),
			}
		}
		backups[configFile] = backupPath
		util.LogInfo("[SSL部署] 已备份: %s -> %s", configFile, backupPath)

		newContent := string(content)
		for _, srv := range srvBlocks {
			newContent = updateServerBlockSSL(newContent, srv.ServerNames, certFilePath, keyFilePath, certDir)
		}

		// 写入修改后的配置，保留原始文件权限
		if err := os.WriteFile(configFile, []byte(newContent), origPerm); err != nil {
			s.restoreBackups(backups, origPerms)
			return &NginxResult{
				Code:    NginxCodeError,
				Success: false,
				Message: fmt.Sprintf("写入配置文件失败: %s", configFile),
				Error:   formatPermissionError(err, configFile),
			}
		}

		modifiedFiles = append(modifiedFiles, configFile)
	}

	// 测试nginx配置
	util.LogInfo("[SSL部署] 测试Nginx配置...")
	testResult := s.testNginx(nginxDir)
	if !testResult.Success {
		util.LogError("[SSL部署] 配置测试失败，正在恢复备份...")
		s.restoreBackups(backups, origPerms)
		return &NginxResult{
			Code:    NginxCodeError,
			Success: false,
			Message: "Nginx配置测试失败，已恢复原配置",
			Error:   testResult.Error,
			Output:  testResult.Output,
		}
	}

	// 重载nginx
	util.LogInfo("[SSL部署] 重载Nginx...")
	reloadResult := s.Reload()
	if !reloadResult.Success {
		util.LogError("[SSL部署] Nginx重载失败，正在恢复备份...")
		s.restoreBackups(backups, origPerms)
		// 恢复后重载一次
		s.Reload()

		errMsg := "Nginx重载失败，已恢复原配置"
		if reloadResult.Error != "" && (strings.Contains(reloadResult.Error, "permission") || strings.Contains(reloadResult.Error, "Operation not permitted")) {
			errMsg = "Nginx重载失败（权限不足），请确保程序以 root/管理员权限运行"
		}
		return &NginxResult{
			Code:    NginxCodeError,
			Success: false,
			Message: errMsg,
			Error:   reloadResult.Error,
			Output:  reloadResult.Output,
		}
	}

	util.LogSuccess("[SSL部署] 部署成功，已修改 %d 个配置文件", len(modifiedFiles))
	return &NginxResult{
		Code:    NginxCodeSuccess,
		Success: true,
		Message: fmt.Sprintf("SSL证书部署成功，已更新 %d 个配置文件", len(modifiedFiles)),
		Output:  strings.Join(modifiedFiles, "\n"),
	}
}

func (s *NginxService) restoreBackups(backups map[string]string, origPerms map[string]os.FileMode) {
	for original, backup := range backups {
		data, err := os.ReadFile(backup)
		if err != nil {
			util.LogError("[SSL部署] 恢复备份失败: %s -> %s: %v", backup, original, err)
			continue
		}
		perm := os.FileMode(0644)
		if p, ok := origPerms[original]; ok {
			perm = p
		}
		if err := os.WriteFile(original, data, perm); err != nil {
			util.LogError("[SSL部署] 恢复备份写入失败: %s: %v", original, err)
		} else {
			util.LogInfo("[SSL部署] 已恢复: %s", original)
		}
	}
}

// updateServerBlockSSL 在配置文件内容中找到匹配的server块并更新SSL指令
func updateServerBlockSSL(content string, serverNames []string, certPath, keyPath, certDir string) string {
	lines := strings.Split(content, "\n")
	result := make([]string, 0, len(lines))

	i := 0
	for i < len(lines) {
		trimmed := strings.TrimSpace(lines[i])

		// 检测 server 块起始（同行或分行格式）
		serverStart := -1
		if isServerBlockStartSameLine(trimmed) {
			serverStart = i
		} else if trimmed == "server" {
			for k := i + 1; k < len(lines); k++ {
				nextTrimmed := strings.TrimSpace(lines[k])
				if nextTrimmed == "" {
					continue
				}
				if strings.HasPrefix(nextTrimmed, "{") {
					serverStart = i
				}
				break
			}
		}

		if serverStart < 0 {
			result = append(result, lines[i])
			i++
			continue
		}

		braceDepth := 0
		serverEnd := serverStart

		for j := serverStart; j < len(lines); j++ {
			braceDepth += strings.Count(lines[j], "{") - strings.Count(lines[j], "}")
			if braceDepth <= 0 && j > serverStart {
				serverEnd = j
				break
			}
		}

		serverLines := lines[serverStart : serverEnd+1]

		if serverBlockContainsNames(serverLines, serverNames) {
			serverLines = applySSLToServerBlock(serverLines, certPath, keyPath, certDir)
		}

		result = append(result, serverLines...)
		i = serverEnd + 1
	}

	return strings.Join(result, "\n")
}

func serverBlockContainsNames(lines []string, targetNames []string) bool {
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "server_name ") {
			nameStr := strings.TrimSuffix(strings.TrimPrefix(trimmed, "server_name "), ";")
			names := strings.Fields(strings.TrimSpace(nameStr))
			for _, name := range names {
				for _, target := range targetNames {
					if strings.EqualFold(name, target) {
						return true
					}
				}
			}
		}
	}
	return false
}

func applySSLToServerBlock(lines []string, certPath, keyPath, certDir string) []string {
	// Detect indent from server block content
	indent := "    "
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "server_name ") || strings.HasPrefix(trimmed, "listen ") {
			idx := strings.Index(line, trimmed)
			if idx > 0 {
				indent = line[:idx]
			}
			break
		}
	}

	// First pass: scan existing directives
	has := detectExistingDirectives(lines)

	// Second pass: remove old ssl_certificate / ssl_certificate_key, collect comments for non-managed paths
	sslCertLine := fmt.Sprintf("%sssl_certificate    %s;", indent, certPath)
	sslKeyLine := fmt.Sprintf("%sssl_certificate_key    %s;", indent, keyPath)

	var oldComments []string
	firstCertLineIdx := -1

	result := make([]string, 0, len(lines)+20)
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)

		if strings.HasPrefix(trimmed, "ssl_certificate ") && !strings.HasPrefix(trimmed, "ssl_certificate_key") {
			oldPath := extractDirectiveValue(trimmed, "ssl_certificate")
			if oldPath != "" && !isPathUnderDir(oldPath, certDir) {
				oldComments = append(oldComments, indent+"#ssl_certificate    "+oldPath+";  #replaced_by_vk_ssl")
			}
			if firstCertLineIdx < 0 {
				firstCertLineIdx = len(result)
				result = append(result, "") // placeholder
			}
			continue
		}
		if strings.HasPrefix(trimmed, "ssl_certificate_key ") {
			oldPath := extractDirectiveValue(trimmed, "ssl_certificate_key")
			if oldPath != "" && !isPathUnderDir(oldPath, certDir) {
				oldComments = append(oldComments, indent+"#ssl_certificate_key    "+oldPath+";  #replaced_by_vk_ssl")
			}
			if firstCertLineIdx < 0 {
				firstCertLineIdx = len(result)
				result = append(result, "") // placeholder
			}
			continue
		}

		result = append(result, line)
	}

	// Insert grouped block at the position of the first removed directive
	if firstCertLineIdx >= 0 {
		var block []string
		block = append(block, oldComments...)
		block = append(block, sslCertLine)
		block = append(block, sslKeyLine)

		final := make([]string, 0, len(result)+len(block))
		final = append(final, result[:firstCertLineIdx]...)
		final = append(final, block...)
		final = append(final, result[firstCertLineIdx+1:]...) // skip placeholder
		result = final
	}

	// Third pass: insert missing directives after server_name
	if !has.sslCert || !has.sslKey || !has.listenSSL {
		newLines := buildMissingDirectives(indent, certPath, keyPath, has)
		result = insertAfterServerName(result, newLines)
	}

	// Fourth pass: insert #SSL-END block before closing brace if there are extra directives to add
	sslBlockLines := buildSSLBlock(indent, has)
	if len(sslBlockLines) > 0 {
		result = insertBeforeClosingBrace(result, sslBlockLines)
	}

	return result
}

type existingDirectives struct {
	listenSSL          bool // listen 443 ssl
	listenQUIC         bool // listen 443 quic
	http2              bool // http2 on
	http3              bool // http3 on
	sslCert            bool // ssl_certificate
	sslKey             bool // ssl_certificate_key
	sslProtocols       bool // ssl_protocols
	sslCiphers         bool // ssl_ciphers
	sslPreferCiphers   bool // ssl_prefer_server_ciphers
	sslSessionTickets  bool // ssl_session_tickets
	sslSessionCache    bool // ssl_session_cache
	sslSessionTimeout  bool // ssl_session_timeout
	hstsHeader         bool // add_header Strict-Transport-Security
	altSvcHeader       bool // add_header Alt-Svc
	errorPage497       bool // error_page 497
	httpToHttpsBlock   bool // #HTTP_TO_HTTPS_START
}

func detectExistingDirectives(lines []string) existingDirectives {
	var has existingDirectives
	for _, line := range lines {
		t := strings.TrimSpace(line)
		tLower := strings.ToLower(t)

		if strings.HasPrefix(t, "listen ") && strings.Contains(t, "443") && strings.Contains(t, "ssl") {
			has.listenSSL = true
		}
		if strings.HasPrefix(t, "listen ") && strings.Contains(t, "443") && strings.Contains(tLower, "quic") {
			has.listenQUIC = true
		}
		if strings.HasPrefix(t, "http2 ") {
			has.http2 = true
		}
		if strings.HasPrefix(t, "http3 ") {
			has.http3 = true
		}
		if strings.HasPrefix(t, "ssl_certificate ") && !strings.HasPrefix(t, "ssl_certificate_key") {
			has.sslCert = true
		}
		if strings.HasPrefix(t, "ssl_certificate_key ") {
			has.sslKey = true
		}
		if strings.HasPrefix(t, "ssl_protocols ") {
			has.sslProtocols = true
		}
		if strings.HasPrefix(t, "ssl_ciphers ") {
			has.sslCiphers = true
		}
		if strings.HasPrefix(t, "ssl_prefer_server_ciphers ") {
			has.sslPreferCiphers = true
		}
		if strings.HasPrefix(t, "ssl_session_tickets ") {
			has.sslSessionTickets = true
		}
		if strings.HasPrefix(t, "ssl_session_cache ") {
			has.sslSessionCache = true
		}
		if strings.HasPrefix(t, "ssl_session_timeout ") {
			has.sslSessionTimeout = true
		}
		if strings.HasPrefix(t, "add_header") && strings.Contains(t, "Strict-Transport-Security") {
			has.hstsHeader = true
		}
		if strings.HasPrefix(t, "add_header") && strings.Contains(t, "Alt-Svc") {
			has.altSvcHeader = true
		}
		if strings.HasPrefix(t, "error_page") && strings.Contains(t, "497") {
			has.errorPage497 = true
		}
		if t == "#HTTP_TO_HTTPS_START" {
			has.httpToHttpsBlock = true
		}
	}
	return has
}

// buildMissingDirectives 构建需要插入到 server_name 之后的指令（listen 相关）
func buildMissingDirectives(indent, certPath, keyPath string, has existingDirectives) []string {
	var newLines []string
	if !has.listenSSL {
		newLines = append(newLines, indent+"listen 443 ssl;")
	}
	if !has.listenQUIC {
		newLines = append(newLines, indent+"listen 443 quic;")
	}
	if !has.http2 {
		newLines = append(newLines, indent+"http2 on;")
	}
	if !has.http3 {
		newLines = append(newLines, indent+"http3 on;")
	}
	if !has.sslCert {
		newLines = append(newLines, fmt.Sprintf("%sssl_certificate    %s;", indent, certPath))
	}
	if !has.sslKey {
		newLines = append(newLines, fmt.Sprintf("%sssl_certificate_key    %s;", indent, keyPath))
	}
	return newLines
}

// buildSSLBlock 构建需要插入到 server 块末尾的 SSL 配置
func buildSSLBlock(indent string, has existingDirectives) []string {
	var lines []string

	if !has.httpToHttpsBlock {
		lines = append(lines, "")
		lines = append(lines, indent+"#HTTP_TO_HTTPS_START")
		lines = append(lines, indent+"set $isRedcert 1;")
		lines = append(lines, indent+"if ($server_port != 443) {")
		lines = append(lines, indent+indent+"set $isRedcert 2;")
		lines = append(lines, indent+"}")
		lines = append(lines, indent+"if ( $uri ~ /\\.well-known/ ) {")
		lines = append(lines, indent+indent+"set $isRedcert 1;")
		lines = append(lines, indent+"}")
		lines = append(lines, indent+"if ($isRedcert != 1) {")
		lines = append(lines, indent+indent+"rewrite ^(/.*)$ https://$host$1 permanent;")
		lines = append(lines, indent+"}")
		lines = append(lines, indent+"#HTTP_TO_HTTPS_END")
	}

	if !has.sslProtocols {
		lines = append(lines, indent+"ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;")
	}
	if !has.sslCiphers {
		lines = append(lines, indent+"ssl_ciphers EECDH+CHACHA20:EECDH+CHACHA20-draft:EECDH+AES128:RSA+AES128:EECDH+AES256:RSA+AES256:EECDH+3DES:RSA+3DES:!MD5;")
	}
	if !has.sslPreferCiphers {
		lines = append(lines, indent+"ssl_prefer_server_ciphers on;")
	}
	if !has.sslSessionTickets {
		lines = append(lines, indent+"ssl_session_tickets on;")
	}
	if !has.sslSessionCache {
		lines = append(lines, indent+"ssl_session_cache shared:SSL:10m;")
	}
	if !has.sslSessionTimeout {
		lines = append(lines, indent+"ssl_session_timeout 10m;")
	}
	if !has.hstsHeader {
		lines = append(lines, indent+`add_header Strict-Transport-Security "max-age=31536000";`)
	}
	if !has.altSvcHeader {
		lines = append(lines, indent+`add_header Alt-Svc 'h3=":443"; ma=2592000; persist=1';`)
	}
	if !has.errorPage497 {
		lines = append(lines, indent+"error_page 497  https://$host$request_uri;")
	}

	if len(lines) > 0 {
		lines = append(lines, "")
		lines = append(lines, indent+"#SSL-END")
	}

	return lines
}

func insertAfterServerName(lines []string, newLines []string) []string {
	if len(newLines) == 0 {
		return lines
	}
	result := make([]string, 0, len(lines)+len(newLines))
	inserted := false
	for _, line := range lines {
		result = append(result, line)
		if !inserted && strings.HasPrefix(strings.TrimSpace(line), "server_name ") {
			result = append(result, newLines...)
			inserted = true
		}
	}
	if !inserted {
		// Fallback: insert after first line (server {)
		result = append(lines[:1], append(newLines, lines[1:]...)...)
	}
	return result
}

func insertBeforeClosingBrace(lines []string, newLines []string) []string {
	if len(newLines) == 0 {
		return lines
	}
	// Find the last closing brace (end of server block)
	lastBrace := -1
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.TrimSpace(lines[i]) == "}" {
			lastBrace = i
			break
		}
	}
	if lastBrace < 0 {
		return append(lines, newLines...)
	}

	result := make([]string, 0, len(lines)+len(newLines))
	result = append(result, lines[:lastBrace]...)
	result = append(result, newLines...)
	result = append(result, lines[lastBrace:]...)
	return result
}

// extractDirectiveValue 提取 nginx 指令的值，如 "ssl_certificate /path/to/cert;" -> "/path/to/cert"
func extractDirectiveValue(line, directive string) string {
	val := strings.TrimPrefix(line, directive)
	val = strings.TrimSpace(val)
	val = strings.TrimSuffix(val, ";")
	val = strings.TrimSpace(val)
	return val
}

// isPathUnderDir 检查路径是否在指定目录下
func isPathUnderDir(filePath, dir string) bool {
	if dir == "" || filePath == "" {
		return false
	}
	cleanDir := filepath.Clean(dir)
	cleanPath := filepath.Clean(filePath)
	if !strings.HasSuffix(cleanDir, string(filepath.Separator)) {
		cleanDir += string(filepath.Separator)
	}
	return strings.HasPrefix(cleanPath, cleanDir)
}

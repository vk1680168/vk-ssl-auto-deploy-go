package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"vk-ssl-auto-deploy-go/internal/config"
	"vk-ssl-auto-deploy-go/internal/util"
)

// NginxService Nginx服务
type NginxService struct {
	config *config.Config
}

// All services share one Nginx configuration. Keep the complete deployment,
// including validation and rollback, exclusive across service instances.
var nginxDeploymentMu sync.Mutex

// NewNginxService 创建Nginx服务
func NewNginxService(cfg *config.Config) *NginxService {
	return &NginxService{
		config: cfg,
	}
}

const (
	NginxCodeSuccess   = 0 // 操作成功
	NginxCodeSkipped   = 1 // 跳过（未配置nginxDir）
	NginxCodeError     = 2 // 操作失败
	baotaWWWRootPrefix = "/www/wwwroot/"
	baotaCertBaseDir   = "/www/server/panel/vhost/cert"
)

// DeployRecord 部署记录
type DeployRecord struct {
	ID            string            `json:"id"`            // 时间戳ID
	Time          string            `json:"time"`          // 部署时间
	CertFileName  string            `json:"certFileName"`  // 证书文件名
	ModifiedFiles []string          `json:"modifiedFiles"` // 修改的配置文件
	BackupFiles   map[string]string `json:"backupFiles"`   // 原始路径 -> 备份路径
	Success       bool              `json:"success"`       // 是否成功
	Message       string            `json:"message"`       // 部署结果消息
}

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
	nginxDeploymentMu.Lock()
	defer nginxDeploymentMu.Unlock()
	return s.reload()
}

func (s *NginxService) reload() *NginxResult {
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

func (s *NginxService) getRuntimeBaseDir() string {
	if s != nil && s.config != nil {
		if cfgPath := strings.TrimSpace(s.config.GetFilePath()); cfgPath != "" {
			baseDir := filepath.Dir(cfgPath)
			if absDir, err := filepath.Abs(baseDir); err == nil {
				return absDir
			}
			return baseDir
		}
	}

	if exePath, err := os.Executable(); err == nil {
		return filepath.Dir(exePath)
	}

	if wd, err := os.Getwd(); err == nil {
		return wd
	}

	return "."
}

func (s *NginxService) getBackupBaseDir() string {
	return filepath.Join(s.getRuntimeBaseDir(), "nginx-config-backup")
}

func sanitizeBackupFileName(filePath string) string {
	cleanPath := filepath.Clean(strings.TrimSpace(filePath))
	if cleanPath == "" || cleanPath == "." {
		return "unknown.bak"
	}

	replacer := strings.NewReplacer(
		":", "_",
		"\\", "_",
		"/", "_",
	)
	safeName := replacer.Replace(filepath.Base(cleanPath))
	safeName = strings.Trim(safeName, " ._")
	if runes := []rune(safeName); len(runes) > 32 {
		safeName = string(runes[:32])
	}
	if safeName == "" {
		safeName = "unknown"
	}

	// Separators and literal underscores can otherwise produce the same name.
	sum := sha256.Sum256([]byte(cleanPath))
	return safeName + "-" + hex.EncodeToString(sum[:]) + ".bak"
}

func isPathWithinDir(targetPath, baseDir string) bool {
	if targetPath == "" || baseDir == "" {
		return false
	}

	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		absTarget = filepath.Clean(targetPath)
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		absBase = filepath.Clean(baseDir)
	}

	rel, err := filepath.Rel(absBase, absTarget)
	if err != nil {
		return false
	}

	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func trimOptionalQuotes(value string) string {
	value = strings.TrimSpace(value)
	value = strings.Trim(value, `"`)
	return strings.TrimSpace(value)
}

func formatNginxPath(filePath string) string {
	cleanPath := trimOptionalQuotes(filePath)
	if cleanPath == "" {
		return ""
	}

	cleanPath = filepath.ToSlash(filepath.Clean(cleanPath))
	if isSafeNginxUnquotedPath(cleanPath) {
		return cleanPath
	}

	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(cleanPath) + `"`
}

func isSafeNginxUnquotedPath(filePath string) bool {
	if filePath == "" {
		return false
	}
	for _, char := range filePath {
		if (char >= 'a' && char <= 'z') ||
			(char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') ||
			char == '/' || char == '.' || char == '_' || char == '-' {
			continue
		}
		return false
	}
	return true
}

// NginxServerBlock 表示一个nginx server块的信息
type NginxServerBlock struct {
	ServerNames          []string `json:"serverNames"`
	MatchCount           int      `json:"matchCount"`
	MatchTotal           int      `json:"matchTotal"`
	MatchLevel           string   `json:"matchLevel"`
	MatchedServerNames   []string `json:"matchedServerNames,omitempty"`
	UnmatchedServerNames []string `json:"unmatchedServerNames,omitempty"`
	ConfigFile           string   `json:"configFile"`
	Listen               []string `json:"listen"`
	RootPath             string   `json:"rootPath,omitempty"`
	BaotaSiteName        string   `json:"baotaSiteName,omitempty"`
	HasSSL               bool     `json:"hasSSL"`
	SSLCertPath          string   `json:"sslCertPath,omitempty"`
	SSLKeyPath           string   `json:"sslKeyPath,omitempty"`
	AutoRenew            bool     `json:"autoRenew"`
	Writable             bool     `json:"writable"`
	ServerIndex          int      `json:"serverIndex"`
	StartLine            int      `json:"startLine"`
	EndLine              int      `json:"endLine"`
	BlockHash            string   `json:"blockHash"`
	RedirectOnly         bool     `json:"redirectOnly"`
	RecommendedDeploy    bool     `json:"recommendedDeploy"`
	sslPaths             []string
	certificateScan      *nginxCertificateScan
	sourceStart          int
	sourceEnd            int
}

type parsedServerBlock struct {
	block NginxServerBlock
	lines []string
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
	Matched        []NginxServerBlock `json:"matched"`
	PartialMatched []NginxServerBlock `json:"partialMatched"`
	Unmatched      []NginxServerBlock `json:"unmatched"`
}

// DumpConfig 通过 nginx -T 获取完整的nginx配置
func (s *NginxService) DumpConfig() (string, error) {
	nginxDeploymentMu.Lock()
	defer nginxDeploymentMu.Unlock()
	return s.dumpConfig()
}

func (s *NginxService) dumpConfig() (string, error) {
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

	output, err := cmd.Output()
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			output = append(output, exit.Stderr...)
		}
		return "", fmt.Errorf("执行 nginx -T 失败: %v, 输出: %s", err, string(output))
	}

	return string(output), nil
}

// ParseServerBlocks 从 nginx -T 的输出中解析所有 server 块
func (s *NginxService) ParseServerBlocks(nginxTOutput string) []NginxServerBlock {
	var blocks []NginxServerBlock
	currentFile := ""
	backupBaseDir := s.getBackupBaseDir()

	// nginx -T 输出格式: "# configuration file /path/to/file:"
	configFilePattern := regexp.MustCompile(`^#\s*configuration\s+file\s+(.+?):\s*$`)

	var sources []nginxConfigSource
	var fullLines []struct {
		line   string
		file   string
		lineNo int
	}
	fileLineNos := make(map[string]int)

	for _, line := range strings.Split(nginxTOutput, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if matches := configFilePattern.FindStringSubmatch(line); len(matches) > 1 {
			currentFile = strings.TrimSpace(matches[1])
			sources = append(sources, nginxConfigSource{file: currentFile})
			continue
		}
		if len(sources) > 0 {
			sources[len(sources)-1].lines = append(sources[len(sources)-1].lines, line)
		}
		// 忽略备份目录下的配置文件，避免把历史备份也扫描进来
		if isPathWithinDir(currentFile, backupBaseDir) {
			continue
		}
		fileLineNos[currentFile]++
		fullLines = append(fullLines, struct {
			line   string
			file   string
			lineNo int
		}{line: line, file: currentFile, lineNo: fileLineNos[currentFile]})
	}

	fileIndexes := make(map[string]int)
	for _, parsed := range parseServerBlocksFromEntries(fullLines, fileIndexes) {
		// Keep unnamed/default blocks for certificate mapping conflict checks.
		// MatchCertDomains filters them out of the deployment UI.
		blocks = append(blocks, parsed.block)
	}
	scan := scanNginxCertificateReferences(sources, blocks)
	for i := range blocks {
		blocks[i].certificateScan = scan
		if ds, err := effectiveBlockDirectives(blocks[i]); err == nil {
			blocks[i].ServerNames = nginxServerNames(ds)
		}
	}

	return blocks
}

func parseServerBlocksFromContent(content, configFile string) []parsedServerBlock {
	lines := strings.Split(content, "\n")
	entries := make([]struct {
		line   string
		file   string
		lineNo int
	}, 0, len(lines))
	for i, line := range lines {
		entries = append(entries, struct {
			line   string
			file   string
			lineNo int
		}{line: line, file: configFile, lineNo: i + 1})
	}
	return parseServerBlocksFromEntries(entries, map[string]int{configFile: 0})
}

func parseServerBlocksFromEntries(entries []struct {
	line   string
	file   string
	lineNo int
}, fileIndexes map[string]int) []parsedServerBlock {
	var blocks []parsedServerBlock
	for first := 0; first < len(entries); {
		last := first + 1
		for last < len(entries) && entries[last].file == entries[first].file {
			last++
		}
		var lines []string
		for _, entry := range entries[first:last] {
			lines = append(lines, entry.line)
		}
		content := strings.Join(lines, "\n")
		directives, err := parseNginxMappingDirectives(content)
		if err == nil {
			for _, d := range directives {
				if d.terminator != '{' || len(d.args) != 1 || d.args[0] != "server" {
					continue
				}
				start, end := first+d.line-1, first+d.endLine-1
				configFile := entries[start].file
				blockLines := strings.Split(content[d.start:d.blockEnd], "\n")
				blockEntries := append([]struct {
					line   string
					file   string
					lineNo int
				}(nil), entries[start:end+1]...)
				for i := range blockEntries {
					blockEntries[i].line = blockLines[i]
				}
				block := extractServerBlock(blockEntries, configFile)
				if block == nil {
					continue
				}
				block.ServerIndex = fileIndexes[configFile]
				fileIndexes[configFile]++
				block.StartLine, block.EndLine = entries[start].lineNo, entries[end].lineNo
				block.sourceStart, block.sourceEnd = d.start, d.blockEnd
				block.BlockHash = hashServerBlockLines(blockLines)
				block.RedirectOnly = isRedirectOnlyServerBlock(blockLines)
				block.RecommendedDeploy = !block.RedirectOnly
				blocks = append(blocks, parsedServerBlock{block: *block, lines: blockLines})
			}
		}
		first = last
	}
	return blocks
}

func hashServerBlockLines(lines []string) string {
	normalized := make([]string, len(lines))
	for i, line := range lines {
		normalized[i] = strings.TrimSuffix(line, "\r")
	}
	sum := sha256.Sum256([]byte(strings.Join(normalized, "\n")))
	return hex.EncodeToString(sum[:])
}

func extractServerBlock(lines []struct {
	line   string
	file   string
	lineNo int
}, configFile string) *NginxServerBlock {
	var text []string
	for _, line := range lines {
		text = append(text, line.line)
	}
	content := strings.Join(text, "\n")
	start, end, err := nginxServerBody(content)
	if err != nil {
		return nil
	}
	directives, err := nginxScopeDirectives(content[start:end])
	if err != nil {
		return nil
	}
	block := &NginxServerBlock{ConfigFile: configFile}
	for _, d := range directives {
		if d.terminator != ';' || len(d.args) < 2 {
			continue
		}
		switch d.args[0] {
		case "server_name":
			block.ServerNames = append(block.ServerNames, d.args[1:]...)
		case "listen":
			block.Listen = append(block.Listen, strings.Join(d.args[1:], " "))
			block.HasSSL = block.HasSSL || hasNginxArgument(d.args[2:], "ssl")
		case "root":
			block.RootPath = d.args[1]
		case "ssl_certificate":
			block.SSLCertPath = d.args[1]
			block.sslPaths = append(block.sslPaths, d.args[1])
			block.HasSSL = true
		case "ssl_certificate_key":
			block.SSLKeyPath = d.args[1]
			block.sslPaths = append(block.sslPaths, d.args[1])
		case "ssl":
			block.HasSSL = block.HasSSL || d.args[1] == "on"
		}
	}
	block.BaotaSiteName = baotaSiteNameFromRoot(block.RootPath)
	return block
}

func isRedirectOnlyServerBlock(lines []string) bool {
	content := strings.Join(lines, "\n")
	start, end, err := nginxServerBody(content)
	if err != nil {
		return false
	}
	directives, err := nginxScopeDirectives(content[start:end])
	if err != nil {
		return false
	}
	hasHTTPSRedirect, hasContentHandler := false, false
	for _, d := range directives {
		name := d.args[0]
		switch {
		case name == "return":
			if len(d.args) == 3 && (d.args[1] == "301" || d.args[1] == "302" || d.args[1] == "308") && strings.HasPrefix(strings.ToLower(d.args[2]), "https://") {
				hasHTTPSRedirect = true
			} else {
				hasContentHandler = true
			}
		case name == "rewrite":
			if len(d.args) == 4 && strings.HasPrefix(strings.ToLower(d.args[2]), "https://") && d.args[3] == "permanent" {
				hasHTTPSRedirect = true
			} else {
				hasContentHandler = true
			}
		case name == "listen", name == "server_name", strings.HasPrefix(name, "ssl_"), name == "http2", name == "http3", name == "add_header", name == "error_log", name == "access_log":
		default:
			hasContentHandler = true
		}
	}
	return hasHTTPSRedirect && !hasContentHandler
}

// MatchCertDomains 将证书域名与nginx server块进行匹配
func (s *NginxService) MatchCertDomains(blocks []NginxServerBlock, certDomains []string) NginxScanResult {
	result := NginxScanResult{
		Matched:        []NginxServerBlock{},
		PartialMatched: []NginxServerBlock{},
		Unmatched:      []NginxServerBlock{},
	}

	for _, block := range blocks {
		if shouldSkipServerBlock(block) {
			continue
		}

		classifyServerBlock(&block, certDomains)
		switch block.MatchLevel {
		case "full":
			result.Matched = append(result.Matched, block)
		case "partial":
			result.PartialMatched = append(result.PartialMatched, block)
		default:
			result.Unmatched = append(result.Unmatched, block)
		}
	}

	return result
}

func shouldSkipServerBlock(block NginxServerBlock) bool {
	if block.RedirectOnly {
		return true
	}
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

func classifyServerBlock(block *NginxServerBlock, certDomains []string) {
	matched := []string{}
	unmatched := []string{}
	seen := make(map[string]bool)

	for _, serverName := range block.ServerNames {
		serverName = strings.TrimSpace(serverName)
		if serverName == "" {
			continue
		}
		key := strings.ToLower(serverName)
		if seen[key] {
			continue
		}
		seen[key] = true

		isMatched := false
		for _, certDomain := range certDomains {
			if domainMatches(certDomain, serverName) {
				isMatched = true
				break
			}
		}
		if isMatched {
			matched = append(matched, serverName)
		} else {
			unmatched = append(unmatched, serverName)
		}
	}

	block.MatchCount = len(matched)
	block.MatchTotal = len(matched) + len(unmatched)
	block.MatchedServerNames = matched
	block.UnmatchedServerNames = unmatched
	switch {
	case block.MatchTotal > 0 && block.MatchCount == block.MatchTotal:
		block.MatchLevel = "full"
	case block.MatchCount > 0:
		block.MatchLevel = "partial"
	default:
		block.MatchLevel = "none"
	}
}

func serverBlockKey(block NginxServerBlock) string {
	return fmt.Sprintf("%s#%d", block.ConfigFile, block.ServerIndex)
}

// ValidateDeployableServers verifies that selected blocks are still present and
// have at least one domain covered by the certificate.
func (s *NginxService) ValidateDeployableServers(servers []NginxServerBlock, certDomains []string) error {
	return s.validateDeployableServers(servers, certDomains, false)
}

func (s *NginxService) validateDeployableServers(servers []NginxServerBlock, certDomains []string, baotaMapping bool) error {
	nginxDeploymentMu.Lock()
	defer nginxDeploymentMu.Unlock()
	_, err := s.deploymentServers(servers, certDomains, baotaMapping)
	return err
}

func (s *NginxService) deploymentServers(servers []NginxServerBlock, certDomains []string, baotaMapping bool) ([]NginxServerBlock, error) {
	output, err := s.dumpConfig()
	if err != nil {
		return nil, err
	}

	blocks := s.ParseServerBlocks(output)
	if err := validateServerSelection(blocks, servers, certDomains); err != nil {
		return nil, err
	}
	if baotaMapping {
		if err := ValidateBaotaMappings(blocks, servers); err != nil {
			return nil, err
		}
	}
	return selectSSLDeploymentServers(blocks, servers)
}

func validateServerSelection(blocks, servers []NginxServerBlock, certDomains []string) error {
	currentByKey := make(map[string]NginxServerBlock, len(blocks))
	for _, block := range blocks {
		currentByKey[serverBlockKey(block)] = block
	}

	for _, selected := range servers {
		current, exists := currentByKey[serverBlockKey(selected)]
		if !exists || !serverBlockIdentityMatches(current, selected) {
			return fmt.Errorf("Nginx配置已变化，请重新扫描后再部署: %s", strings.Join(selected.ServerNames, ", "))
		}
		if selected.RedirectOnly || current.RedirectOnly {
			return fmt.Errorf("仅HTTP到HTTPS跳转的server块不允许部署: %s", strings.Join(current.ServerNames, ", "))
		}

		classifyServerBlock(&current, certDomains)
		if current.MatchLevel == "none" {
			return fmt.Errorf("选中的站点与证书没有匹配域名（%d/%d）: %s", current.MatchCount, current.MatchTotal, strings.Join(current.ServerNames, ", "))
		}
	}

	return nil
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
func (s *NginxService) DeploySSLToServers(certFilePath, keyFilePath string, servers []NginxServerBlock, certDir string, certDomains []string, baotaMapping bool) (result *NginxResult) {
	nginxDeploymentMu.Lock()
	defer nginxDeploymentMu.Unlock()
	nginxDir := s.config.GetNginxDir()
	if nginxDir == "" || strings.TrimSpace(nginxDir) == "" {
		return &NginxResult{
			Code:    NginxCodeError,
			Success: false,
			Message: "未配置Nginx路径",
		}
	}

	cert, err := loadDeploymentCertificate(certFilePath, keyFilePath)
	if err != nil {
		return &NginxResult{Code: NginxCodeError, Message: "证书校验失败", Error: err.Error()}
	}
	// Renewal shares this lock, so SAN validation and live verification use
	// the same certificate pair throughout the deployment transaction.
	certDomains = cert.DNSNames
	servers, err = s.deploymentServers(servers, certDomains, baotaMapping)
	if err != nil {
		return &NginxResult{
			Code:    NginxCodeError,
			Success: false,
			Message: "站点匹配校验失败",
			Error:   err.Error(),
		}
	}

	probes, err := deploymentProbes(servers, cert)
	if err != nil {
		return &NginxResult{Code: NginxCodeError, Message: "无法验证部署目标", Error: err.Error()}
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

	// 检测nginx能力
	baota := s.DetectBaota(servers)
	util.LogInfo("[SSL部署] 宝塔检测: %s，可映射站点=%d，不可映射站点=%d，同步开关=%v", baota.Message, baota.SiteCount, baota.NonBaotaSiteCount, baotaMapping)
	if baotaMapping && !baota.Detected {
		util.LogWarning("[SSL部署] 未确认宝塔环境，按用户选择尝试同步到 %s", baotaCertBaseDir)
	}
	caps := s.detectCapabilities(baota.Detected)

	// 按配置文件分组，避免同一文件多次读写
	fileGroups := make(map[string][]NginxServerBlock)
	for _, srv := range servers {
		fileGroups[srv.ConfigFile] = append(fileGroups[srv.ConfigFile], srv)
	}

	modifiedFiles := []string{}
	backups := make(map[string]string)        // original path -> backup path
	origPerms := make(map[string]os.FileMode) // 保存原始文件权限
	var rollbackBaotaMappings func() error
	needReload := false
	defer func() {
		if result == nil || result.Success || len(backups) == 0 {
			return
		}
		err := s.restoreBackups(backups, origPerms)
		if rollbackBaotaMappings != nil {
			err = errors.Join(err, rollbackBaotaMappings())
		}
		if needReload && err == nil {
			reload := s.reload()
			if !reload.Success {
				err = errors.Join(err, fmt.Errorf("恢复重载失败: %s %s", reload.Message, reload.Error))
			}
		}
		if err != nil {
			result.Message += "；回滚未完成，请检查备份目录"
			result.Error += "; " + err.Error()
		} else {
			result.Message += "；已恢复原配置文件"
		}
	}()
	backupBaseDir := s.getBackupBaseDir()
	if err := os.MkdirAll(backupBaseDir, 0755); err != nil {
		return &NginxResult{Code: NginxCodeError, Message: "创建备份目录失败", Error: err.Error()}
	}
	backupDir, err := os.MkdirTemp(backupBaseDir, time.Now().Format("20060102_150405")+"-")
	if err != nil {
		return &NginxResult{Code: NginxCodeError, Message: "创建备份目录失败", Error: err.Error()}
	}

	for configFile, srvBlocks := range fileGroups {
		util.LogInfo("[SSL部署] 处理配置文件: %s", configFile)

		// 获取原始文件信息以保留权限
		fileInfo, err := os.Stat(configFile)
		if err != nil {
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
			return &NginxResult{
				Code:    NginxCodeError,
				Success: false,
				Message: fmt.Sprintf("读取配置文件失败: %s", configFile),
				Error:   formatPermissionError(err, configFile),
			}
		}

		// 创建备份，保留原始文件权限，备份到程序运行目录下的 nginx-config-backup/ 目录（带时间戳）
		// 用跨平台安全文件名，避免 Windows 盘符和分隔符进入文件名
		safeFileName := sanitizeBackupFileName(configFile)
		backupPath := filepath.Join(backupDir, safeFileName)
		if err := os.WriteFile(backupPath, content, origPerm); err != nil {
			return &NginxResult{
				Code:    NginxCodeError,
				Success: false,
				Message: fmt.Sprintf("创建备份失败: %s", backupPath),
				Error:   formatPermissionError(err, backupPath),
			}
		}
		backups[configFile] = backupPath
		util.LogInfo("[SSL部署] 已备份: %s -> %s", configFile, backupPath)

		newContent, err := updateSelectedServerBlocksSSL(string(content), configFile, srvBlocks, certFilePath, keyFilePath, certDir, caps)
		if err != nil {
			return &NginxResult{
				Code:    NginxCodeError,
				Success: false,
				Message: err.Error(),
			}
		}

		// 写入修改后的配置，保留原始文件权限
		if err := os.WriteFile(configFile, []byte(newContent), origPerm); err != nil {
			return &NginxResult{
				Code:    NginxCodeError,
				Success: false,
				Message: fmt.Sprintf("写入配置文件失败: %s", configFile),
				Error:   formatPermissionError(err, configFile),
			}
		}

		modifiedFiles = append(modifiedFiles, configFile)
	}

	if baotaMapping {
		var err error
		rollbackBaotaMappings, err = syncBaotaCertMappings(servers, certFilePath, keyFilePath)
		if err != nil {
			return &NginxResult{
				Code:    NginxCodeError,
				Success: false,
				Message: "同步宝塔证书目录失败",
				Error:   err.Error(),
			}
		}
	}

	// Nginx validates syntax separately from activating a worker generation.
	testResult := s.testNginx(nginxDir)
	if !testResult.Success {
		return &NginxResult{Code: NginxCodeError, Message: "Nginx配置测试失败", Error: testResult.Error, Output: testResult.Output}
	}
	needReload = true
	reloadResult := s.reload()
	if !reloadResult.Success {
		return reloadResult
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := verifySSLDeployment(ctx, probes, cert); err != nil {
		return &NginxResult{Code: NginxCodeError, Message: "Nginx重载后证书未生效", Error: err.Error()}
	}

	util.LogSuccess("[SSL部署] 部署成功，已修改 %d 个配置文件", len(modifiedFiles))
	message := fmt.Sprintf("SSL证书部署成功，已更新 %d 个配置文件并验证证书生效", len(modifiedFiles))
	if err := s.saveDeployRecord(certFilePath, modifiedFiles, backups, true, "部署成功"); err != nil {
		message += "；部署记录保存失败: " + err.Error()
	}
	return &NginxResult{Code: NginxCodeSuccess, Success: true, Message: message, Output: strings.Join(modifiedFiles, "\n")}
}

func syncBaotaCertMappings(servers []NginxServerBlock, certFilePath, keyFilePath string) (func() error, error) {
	return syncBaotaCertMappingsToBase(servers, certFilePath, keyFilePath, baotaCertBaseDir)
}

func syncBaotaCertMappingsToBase(servers []NginxServerBlock, certFilePath, keyFilePath, baseDir string) (func() error, error) {
	if baseDir == "" {
		return nil, fmt.Errorf("宝塔证书目录为空")
	}

	seenSites := make(map[string]bool)
	var rollbackSteps []func() error
	for _, srv := range servers {
		siteName := baotaSiteNameFromRoot(srv.RootPath)
		if siteName == "" || seenSites[siteName] {
			continue
		}
		seenSites[siteName] = true

		certDir := filepath.Join(baseDir, siteName)
		if err := os.MkdirAll(certDir, 0755); err != nil {
			return nil, errors.Join(fmt.Errorf("创建宝塔证书目录失败 %s: %w", certDir, err), rollbackBaotaMappingChanges(rollbackSteps))
		}

		rollback, err := ensureSymlink(filepath.Join(certDir, "fullchain.pem"), certFilePath)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("同步宝塔证书文件失败 %s: %w", siteName, err), rollbackBaotaMappingChanges(rollbackSteps))
		}
		if rollback != nil {
			rollbackSteps = append(rollbackSteps, rollback)
		}

		rollback, err = ensureSymlink(filepath.Join(certDir, "privkey.pem"), keyFilePath)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("同步宝塔密钥文件失败 %s: %w", siteName, err), rollbackBaotaMappingChanges(rollbackSteps))
		}
		if rollback != nil {
			rollbackSteps = append(rollbackSteps, rollback)
		}

		util.LogInfo("[SSL部署] 已同步宝塔证书映射: %s", certDir)
	}

	return func() error {
		return rollbackBaotaMappingChanges(rollbackSteps)
	}, nil
}

func rollbackBaotaMappingChanges(rollbackSteps []func() error) error {
	var errs []string
	for i := len(rollbackSteps) - 1; i >= 0; i-- {
		if rollbackSteps[i] == nil {
			continue
		}
		if err := rollbackSteps[i](); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf(strings.Join(errs, "; "))
	}
	return nil
}

func ensureSymlink(linkPath, targetPath string) (func() error, error) {
	targetPath = filepath.Clean(targetPath)

	info, err := os.Lstat(linkPath)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, fmt.Errorf("检查已存在路径失败 %s: %w", linkPath, err)
		}
		if err := os.Symlink(targetPath, linkPath); err != nil {
			return nil, err
		}
		return func() error {
			return removeSymlinkIfTarget(linkPath, targetPath)
		}, nil
	}

	if info.Mode()&os.ModeSymlink != 0 {
		existingTarget, err := os.Readlink(linkPath)
		if err != nil {
			return nil, fmt.Errorf("读取现有符号链接失败 %s: %w", linkPath, err)
		}
		if filepath.Clean(existingTarget) == targetPath {
			return nil, nil
		}
		if err := os.Remove(linkPath); err != nil {
			return nil, fmt.Errorf("无法移除现有符号链接 %s: %w", linkPath, err)
		}
		if err := os.Symlink(targetPath, linkPath); err != nil {
			return nil, errors.Join(err, os.Symlink(existingTarget, linkPath))
		}
		return func() error {
			if err := removeSymlinkIfTarget(linkPath, targetPath); err != nil {
				return err
			}
			return os.Symlink(existingTarget, linkPath)
		}, nil
	}

	if info.IsDir() {
		return nil, fmt.Errorf("已存在目录，无法替换为符号链接: %s", linkPath)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("已存在非普通文件，无法替换为符号链接: %s", linkPath)
	}

	previousData, err := os.ReadFile(linkPath)
	if err != nil {
		return nil, fmt.Errorf("读取已存在普通文件用于回滚失败 %s: %w", linkPath, err)
	}
	previousMode := info.Mode().Perm()
	if err := os.Remove(linkPath); err != nil {
		return nil, fmt.Errorf("无法移除已存在的非符号链接 %s: %w", linkPath, err)
	}
	if err := os.Symlink(targetPath, linkPath); err != nil {
		return nil, errors.Join(err, os.WriteFile(linkPath, previousData, previousMode))
	}
	return func() error {
		if err := removeSymlinkIfTarget(linkPath, targetPath); err != nil {
			return err
		}
		return os.WriteFile(linkPath, previousData, previousMode)
	}, nil
}

func removeSymlinkIfTarget(linkPath, targetPath string) error {
	existingTarget, err := os.Readlink(linkPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("无法读取待回滚的符号链接 %s: %w", linkPath, err)
	}
	if filepath.Clean(existingTarget) != filepath.Clean(targetPath) {
		return fmt.Errorf("待回滚的符号链接目标已变化 %s: %s", linkPath, existingTarget)
	}
	return os.Remove(linkPath)
}

func (s *NginxService) restoreBackups(backups map[string]string, origPerms map[string]os.FileMode) error {
	var failures []error
	for original, backup := range backups {
		data, err := os.ReadFile(backup)
		if err != nil {
			failures = append(failures, fmt.Errorf("读取备份 %s: %w", backup, err))
			continue
		}
		perm := os.FileMode(0644)
		if p, ok := origPerms[original]; ok {
			perm = p
		}
		if err := os.WriteFile(original, data, perm); err != nil {
			failures = append(failures, fmt.Errorf("恢复 %s: %w", original, err))
		} else {
			util.LogInfo("[SSL部署] 已恢复: %s", original)
		}
	}
	return errors.Join(failures...)
}

// saveDeployRecord 保存部署记录到JSON文件
func (s *NginxService) saveDeployRecord(certFilePath string, modifiedFiles []string, backups map[string]string, success bool, message string) error {
	timestamp := time.Now().Format("20060102_150405.000000000")
	for _, backup := range backups {
		timestamp = filepath.Base(filepath.Dir(backup))
		break
	}
	backupBaseDir := s.getBackupBaseDir()
	record := DeployRecord{
		ID:            timestamp,
		Time:          time.Now().Format("2006-01-02 15:04:05"),
		CertFileName:  filepath.Base(certFilePath),
		ModifiedFiles: modifiedFiles,
		BackupFiles:   backups,
		Success:       success,
		Message:       message,
	}

	recordPath := filepath.Join(backupBaseDir, "records.json")

	// 读取已有记录
	var records []DeployRecord
	if data, err := os.ReadFile(recordPath); err == nil {
		if err := json.Unmarshal(data, &records); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	// 添加新记录
	records = append(records, record)

	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(backupBaseDir, 0755); err != nil {
		return err
	}
	return writeDeploymentRecords(recordPath, data)
}

func writeDeploymentRecords(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".records-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// ListDeployRecords 获取所有部署记录
func (s *NginxService) ListDeployRecords() []DeployRecord {
	backupBaseDir := s.getBackupBaseDir()
	recordPath := filepath.Join(backupBaseDir, "records.json")
	data, err := os.ReadFile(recordPath)
	if err != nil {
		return []DeployRecord{}
	}

	var records []DeployRecord
	if err := json.Unmarshal(data, &records); err != nil {
		return []DeployRecord{}
	}

	// 按时间倒序
	sort.Slice(records, func(i, j int) bool {
		return records[i].ID > records[j].ID
	})

	return records
}

// RestoreDeployRecord 还原指定部署记录
func (s *NginxService) RestoreDeployRecord(recordID string) *NginxResult {
	nginxDeploymentMu.Lock()
	defer nginxDeploymentMu.Unlock()
	records := s.ListDeployRecords()

	var target *DeployRecord
	for i := range records {
		if records[i].ID == recordID {
			target = &records[i]
			break
		}
	}

	if target == nil {
		return &NginxResult{
			Code:    NginxCodeError,
			Success: false,
			Message: "未找到该部署记录",
		}
	}

	// 还原所有备份文件
	restoredFiles := []string{}
	for originalPath, backupPath := range target.BackupFiles {
		backupData, err := os.ReadFile(backupPath)
		if err != nil {
			return &NginxResult{
				Code:    NginxCodeError,
				Success: false,
				Message: fmt.Sprintf("读取备份文件失败: %s", backupPath),
				Error:   err.Error(),
			}
		}

		// 获取原始文件权限
		perm := os.FileMode(0644)
		if info, err := os.Stat(originalPath); err == nil {
			perm = info.Mode().Perm()
		}

		if err := os.WriteFile(originalPath, backupData, perm); err != nil {
			return &NginxResult{
				Code:    NginxCodeError,
				Success: false,
				Message: fmt.Sprintf("还原文件失败: %s", originalPath),
				Error:   err.Error(),
			}
		}
		restoredFiles = append(restoredFiles, originalPath)
		util.LogInfo("[SSL还原] 已还原: %s", originalPath)
	}

	// 测试nginx配置
	nginxDir := s.config.GetNginxDir()
	if nginxDir != "" {
		testResult := s.testNginx(nginxDir)
		if !testResult.Success {
			return &NginxResult{
				Code:    NginxCodeError,
				Success: false,
				Message: "还原后Nginx配置测试失败",
				Error:   testResult.Error,
				Output:  testResult.Output,
			}
		}

		// 重载nginx
		reloadResult := s.reload()
		if !reloadResult.Success {
			return &NginxResult{
				Code:    NginxCodeError,
				Success: false,
				Message: "还原后Nginx重载失败",
				Error:   reloadResult.Error,
				Output:  reloadResult.Output,
			}
		}
	}

	util.LogSuccess("[SSL还原] 还原成功，已恢复 %d 个配置文件", len(restoredFiles))

	return &NginxResult{
		Code:    NginxCodeSuccess,
		Success: true,
		Message: fmt.Sprintf("还原成功，已恢复 %d 个配置文件", len(restoredFiles)),
		Output:  strings.Join(restoredFiles, "\n"),
	}
}

// DeleteDeployRecord 删除指定部署记录及其备份文件
func (s *NginxService) DeleteDeployRecord(recordID string) *NginxResult {
	nginxDeploymentMu.Lock()
	defer nginxDeploymentMu.Unlock()
	backupBaseDir := s.getBackupBaseDir()
	recordPath := filepath.Join(backupBaseDir, "records.json")
	data, err := os.ReadFile(recordPath)
	if err != nil {
		return &NginxResult{
			Code:    NginxCodeError,
			Success: false,
			Message: "读取部署记录失败",
			Error:   err.Error(),
		}
	}

	var records []DeployRecord
	if err := json.Unmarshal(data, &records); err != nil {
		return &NginxResult{
			Code:    NginxCodeError,
			Success: false,
			Message: "解析部署记录失败",
			Error:   err.Error(),
		}
	}

	var target *DeployRecord
	newRecords := make([]DeployRecord, 0, len(records))
	for i := range records {
		if records[i].ID == recordID {
			target = &records[i]
		} else {
			newRecords = append(newRecords, records[i])
		}
	}

	if target == nil {
		return &NginxResult{
			Code:    NginxCodeError,
			Success: false,
			Message: "未找到该部署记录",
		}
	}

	// 删除备份文件
	for _, backupPath := range target.BackupFiles {
		os.Remove(backupPath)
	}

	// 尝试删除该记录对应的备份目录（如果为空）
	backupDir := filepath.Join(backupBaseDir, target.ID)
	os.Remove(backupDir) // 只有空目录才会被删除

	// 保存更新后的记录
	newData, _ := json.MarshalIndent(newRecords, "", "  ")
	os.WriteFile(recordPath, newData, 0644)

	return &NginxResult{
		Code:    NginxCodeSuccess,
		Success: true,
		Message: "已删除部署记录",
	}
}

func updateSelectedServerBlocksSSL(content, configFile string, servers []NginxServerBlock, certPath, keyPath, certDir string, caps nginxCapabilities) (string, error) {
	parsedBlocks := parseServerBlocksFromContent(content, configFile)
	selected := make(map[int]NginxServerBlock, len(servers))

	for _, srv := range servers {
		if srv.ConfigFile != configFile {
			continue
		}
		if srv.BlockHash == "" || srv.StartLine <= 0 || srv.EndLine <= 0 {
			return "", fmt.Errorf("Nginx配置块定位信息缺失，请重新扫描后再部署: %s", strings.Join(srv.ServerNames, ", "))
		}
		if _, exists := selected[srv.ServerIndex]; exists {
			return "", fmt.Errorf("重复选择了同一个Nginx server块: %s #%d", configFile, srv.ServerIndex)
		}
		selected[srv.ServerIndex] = srv
	}

	for _, srv := range selected {
		found := false
		for _, parsed := range parsedBlocks {
			if parsed.block.ServerIndex != srv.ServerIndex {
				continue
			}
			found = true
			if srv.certificateScan != nil {
				ds, err := effectiveServerDirectives(strings.Join(parsed.lines, "\n"), srv.certificateScan)
				if err != nil {
					return "", err
				}
				parsed.block.ServerNames = nginxServerNames(ds)
			}
			if !serverBlockIdentityMatches(parsed.block, srv) {
				return "", fmt.Errorf("Nginx配置已变化，请重新扫描后再部署: %s", strings.Join(srv.ServerNames, ", "))
			}
			break
		}
		if !found {
			return "", fmt.Errorf("未找到选中的Nginx server块，请重新扫描后再部署: %s", strings.Join(srv.ServerNames, ", "))
		}
	}

	var edits []nginxTextEdit
	for _, parsed := range parsedBlocks {
		start, end := parsed.block.sourceStart, parsed.block.sourceEnd
		if srv, ok := selected[parsed.block.ServerIndex]; ok {
			blockCaps := caps
			if srv.certificateScan != nil {
				blockCaps.inheritedSSL = sslDirectivesState(srv.certificateScan.httpDefaults)
			}
			expanded, err := expandedSSLServer(content[start:end], srv.certificateScan)
			if err != nil {
				return "", err
			}
			updated, err := rewriteSSLServer(expanded, certPath, keyPath, certDir, blockCaps)
			if err != nil {
				return "", err
			}
			edits = append(edits, nginxTextEdit{start, end, updated})
		}
	}
	return editNginxText(content, edits), nil
}

func serverBlockIdentityMatches(current, selected NginxServerBlock) bool {
	if current.RootPath != selected.RootPath {
		return false
	}
	if current.BlockHash != selected.BlockHash {
		return false
	}
	if current.StartLine != selected.StartLine || current.EndLine != selected.EndLine {
		return false
	}
	if !stringSlicesEqualFold(current.ServerNames, selected.ServerNames) {
		return false
	}
	return stringSlicesEqual(current.Listen, selected.Listen)
}

func stringSlicesEqualFold(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !strings.EqualFold(a[i], b[i]) {
			return false
		}
	}
	return true
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// nginxCapabilities describes what features the nginx binary supports
type nginxCapabilities struct {
	supportsHTTP2Directive bool // nginx >= 1.25.1 supports "http2 on;" directive
	supportsHTTP3          bool // compiled with --with-http_v3_module
	supportsTLS13          bool // built with OpenSSL >= 1.1.1 (supports TLSv1.3)
	isBaota                bool // 是否为宝塔环境
	inheritedSSL           existingDirectives
}

// DetectCapabilities checks nginx -V output to determine supported features
func (s *NginxService) DetectCapabilities() nginxCapabilities {
	return s.detectCapabilities(s.DetectBaota().Detected)
}

func (s *NginxService) detectCapabilities(baotaDetected bool) nginxCapabilities {
	caps := nginxCapabilities{isBaota: baotaDetected}
	nginxDir := s.config.GetNginxDir()
	if nginxDir == "" {
		return caps
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, nginxDir, "-V")
	output, err := cmd.CombinedOutput()
	if err != nil {
		util.LogDim("[Nginx] 无法检测nginx能力: %v", err)
		return caps
	}

	return parseNginxCapabilities(string(output), baotaDetected)
}

func parseNginxCapabilities(outputStr string, baotaDetected bool) nginxCapabilities {
	caps := nginxCapabilities{isBaota: baotaDetected}

	// Check for HTTP/3 module
	if strings.Contains(outputStr, "--with-http_v3_module") {
		caps.supportsHTTP3 = true
	}

	// Check OpenSSL version for TLS 1.3 support (OpenSSL >= 1.1.1)
	sslRe := regexp.MustCompile(`built with OpenSSL (\d+)\.(\d+)\.(\d+)`)
	if matches := sslRe.FindStringSubmatch(outputStr); len(matches) == 4 {
		sslMajor, _ := strconv.Atoi(matches[1])
		sslMinor, _ := strconv.Atoi(matches[2])
		sslPatch, _ := strconv.Atoi(matches[3])
		if sslMajor > 1 || (sslMajor == 1 && sslMinor > 1) || (sslMajor == 1 && sslMinor == 1 && sslPatch >= 1) {
			caps.supportsTLS13 = true
		}
	} else if strings.Contains(outputStr, "BoringSSL") || strings.Contains(outputStr, "LibreSSL") {
		// BoringSSL and recent LibreSSL support TLS 1.3
		caps.supportsTLS13 = true
	}

	// Check nginx version for http2 directive support (>= 1.25.1)
	versionRe := regexp.MustCompile(`nginx/(\d+)\.(\d+)\.(\d+)`)
	if matches := versionRe.FindStringSubmatch(outputStr); len(matches) == 4 && strings.Contains(outputStr, "--with-http_v2_module") {
		major, _ := strconv.Atoi(matches[1])
		minor, _ := strconv.Atoi(matches[2])
		patch, _ := strconv.Atoi(matches[3])
		if major > 1 || (major == 1 && minor > 25) || (major == 1 && minor == 25 && patch >= 1) {
			caps.supportsHTTP2Directive = true
		}
	}

	util.LogInfo("[Nginx] 能力检测: HTTP/2指令=%v, HTTP/3=%v, TLS1.3=%v, 宝塔=%v", caps.supportsHTTP2Directive, caps.supportsHTTP3, caps.supportsTLS13, caps.isBaota)
	return caps
}

type existingDirectives struct {
	listenSSL         bool // listen 443 ssl
	listenQUIC        bool // listen 443 quic
	http2             bool // http2 on
	http3             bool // http3 on
	sslCert           bool // ssl_certificate
	sslKey            bool // ssl_certificate_key
	sslProtocols      bool // ssl_protocols
	sslCiphers        bool // ssl_ciphers
	sslPreferCiphers  bool // ssl_prefer_server_ciphers
	sslSessionTickets bool // ssl_session_tickets
	sslSessionCache   bool // ssl_session_cache
	sslSessionTimeout bool // ssl_session_timeout
	hstsHeader        bool // add_header Strict-Transport-Security
	altSvcHeader      bool // add_header Alt-Svc
	errorPage497      bool // error_page 497
	httpToHttpsBlock  bool // #HTTP_TO_HTTPS_START
}

// buildMissingDirectives 构建需要插入到 server_name 之后的指令（listen、ssl_certificate等）
func buildMissingDirectives(indent, certPath, keyPath string, has existingDirectives, caps nginxCapabilities) []string {
	var newLines []string
	if !has.listenSSL {
		newLines = append(newLines, indent+"listen 443 ssl;")
	}
	if caps.supportsHTTP3 && !has.listenQUIC {
		newLines = append(newLines, indent+"listen 443 quic;")
	}
	if caps.supportsHTTP2Directive && !has.http2 {
		newLines = append(newLines, indent+"http2 on;")
	}
	if caps.supportsHTTP3 && !has.http3 {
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
func buildSSLBlock(indent string, has existingDirectives, caps nginxCapabilities) []string {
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
		if caps.supportsTLS13 {
			lines = append(lines, indent+"ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;")
		} else {
			lines = append(lines, indent+"ssl_protocols TLSv1.1 TLSv1.2;")
		}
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
	if caps.supportsHTTP3 && !has.altSvcHeader {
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

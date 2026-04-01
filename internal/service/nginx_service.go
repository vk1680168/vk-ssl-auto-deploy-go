package service

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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

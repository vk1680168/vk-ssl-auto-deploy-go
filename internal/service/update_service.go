package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"vk-ssl-auto-deploy-go/internal/util"
)

const (
	DefaultPackageJSONURL = "https://gitee.com/vk168/vk-ssl-auto-deploy-go/raw/master/package.json"
	DefaultUpdateCommand  = "curl -fsSL https://gitee.com/vk168/vk-ssl-auto-deploy-go/raw/master/update.sh | bash"
)

type UpdateCheckResult struct {
	CurrentVersion string    `json:"currentVersion"`
	LatestVersion  string    `json:"latestVersion"`
	HasUpdate      bool      `json:"hasUpdate"`
	CheckedAt      time.Time `json:"checkedAt"`
	SourceURL      string    `json:"sourceUrl"`
}

type UpdateService struct {
	currentVersion string
	packageJSONURL  string

	mu           sync.Mutex
	lastChecked  time.Time
	lastResult   *UpdateCheckResult
	lastErr      error
	isUpdating   bool
	updateStart  time.Time
	updateCmdStr string
}

func NewUpdateService(currentVersion string) *UpdateService {
	return &UpdateService{
		currentVersion: strings.TrimSpace(currentVersion),
		packageJSONURL: DefaultPackageJSONURL,
		updateCmdStr:   DefaultUpdateCommand,
	}
}

func (s *UpdateService) Check(ctx context.Context) (*UpdateCheckResult, error) {
	s.mu.Lock()
	if s.lastResult != nil && time.Since(s.lastChecked) < 30*time.Second {
		res := *s.lastResult
		s.mu.Unlock()
		return &res, s.lastErr
	}
	s.mu.Unlock()

	latest, err := fetchLatestVersionFromPackageJSON(ctx, s.packageJSONURL)
	res := &UpdateCheckResult{
		CurrentVersion: s.currentVersion,
		LatestVersion:  latest,
		HasUpdate:      compareVersion(s.currentVersion, latest) < 0,
		CheckedAt:      time.Now(),
		SourceURL:      s.packageJSONURL,
	}

	s.mu.Lock()
	s.lastChecked = time.Now()
	s.lastResult = res
	s.lastErr = err
	s.mu.Unlock()

	if err != nil {
		return res, err
	}
	return res, nil
}

func (s *UpdateService) IsUpdating() (bool, time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.isUpdating, s.updateStart
}

func (s *UpdateService) StartUpdate(ctx context.Context) error {
	s.mu.Lock()
	if s.isUpdating {
		s.mu.Unlock()
		return errors.New("更新任务正在执行中")
	}
	s.isUpdating = true
	s.updateStart = time.Now()
	s.mu.Unlock()

	go func() {
		defer func() {
			s.mu.Lock()
			s.isUpdating = false
			s.mu.Unlock()
		}()

		if runtime.GOOS == "windows" {
			util.LogError("[系统更新] Windows 环境暂不支持自动更新")
			return
		}

		// 先写入一个初始 state，确保前端能立刻轮询到（即便脚本未写 state 或接口短暂不可用）
		_ = os.WriteFile("/tmp/vk-ssl-auto-deploy-update.state.json", []byte(fmt.Sprintf(
			`{"phase":"starting","percent":0,"bytesDownloaded":0,"totalBytes":0,"message":"%s","updatedAt":"%s"}`+"\n",
			"更新任务已启动",
			time.Now().Format(time.RFC3339),
		)), 0644)

		logPath := "/tmp/vk-ssl-auto-deploy-update.log"
		cmd := exec.CommandContext(ctx, "sh", "-c",
			fmt.Sprintf("nohup sh -c %q >>%s 2>&1 &", s.updateCmdStr, logPath),
		)
		cmd.Env = os.Environ()

		util.LogInfo("[系统更新] 已开始执行更新脚本（后台运行）")
		util.LogDim("[系统更新] 命令: %s", s.updateCmdStr)
		util.LogDim("[系统更新] 日志: %s", logPath)

		out, err := cmd.CombinedOutput()
		if len(out) > 0 {
			util.LogDim("[系统更新] 输出: %s", strings.TrimSpace(string(out)))
		}
		if err != nil {
			util.LogError("[系统更新] 启动更新脚本失败: %v", err)
			return
		}

		util.LogSuccess("[系统更新] 更新脚本已启动，服务可能会自动重启")
	}()

	return nil
}

func fetchLatestVersionFromPackageJSON(ctx context.Context, url string) (string, error) {
	client := &http.Client{Timeout: 8 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "vk-ssl-auto-deploy-go update-check")

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("拉取 package.json 失败: HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return "", err
	}

	// 直接从 JSON 文本里提取 "version": "x.y.z"
	re := regexp.MustCompile(`(?m)"version"\s*:\s*"([^"]+)"`)
	m := re.FindStringSubmatch(string(body))
	if len(m) < 2 {
		return "", errors.New("package.json 中未找到 version 字段")
	}
	return strings.TrimSpace(m[1]), nil
}

// compareVersion returns:
// -1 if a < b
//  0 if a == b
// +1 if a > b
func compareVersion(a, b string) int {
	a = strings.TrimSpace(strings.TrimPrefix(a, "v"))
	b = strings.TrimSpace(strings.TrimPrefix(b, "v"))
	if a == b {
		return 0
	}

	as := splitVersionParts(a)
	bs := splitVersionParts(b)

	n := len(as)
	if len(bs) > n {
		n = len(bs)
	}

	for i := 0; i < n; i++ {
		ai := 0
		bi := 0
		if i < len(as) {
			ai = as[i]
		}
		if i < len(bs) {
			bi = bs[i]
		}
		if ai < bi {
			return -1
		}
		if ai > bi {
			return 1
		}
	}

	// numeric parts equal; fallback to string compare (covers qualifiers)
	if a < b {
		return -1
	}
	return 1
}

func splitVersionParts(v string) []int {
	v = strings.TrimSpace(v)
	if v == "" {
		return []int{0}
	}
	// keep only digits/dots; stop at first non [0-9.] char
	cut := 0
	for cut < len(v) {
		ch := v[cut]
		if (ch >= '0' && ch <= '9') || ch == '.' {
			cut++
			continue
		}
		break
	}
	base := v[:cut]
	if base == "" {
		return []int{0}
	}
	parts := strings.Split(base, ".")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			out = append(out, 0)
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			out = append(out, 0)
			continue
		}
		out = append(out, n)
	}
	return out
}


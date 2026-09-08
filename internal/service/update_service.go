package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"vk-ssl-auto-deploy-go/internal/config"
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
	packageJSONURL string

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

// StartUpdate launches a separate systemd unit. It survives restarting the main
// service and also works when initiated by the terminal while that service is stopped.
func (s *UpdateService) StartUpdate(ctx context.Context) error {
	if runtime.GOOS != "linux" {
		return errors.New("自动更新需要 Linux systemd 环境")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.isUpdating {
		return errors.New("更新任务正在启动中")
	}
	s.isUpdating = true
	defer func() { s.isUpdating = false }()
	s.updateStart = time.Now()
	active, _ := exec.CommandContext(ctx, "systemctl", "is-active", "vk-ssl-auto-deploy-update").Output()
	if state := strings.TrimSpace(string(active)); state == "active" || state == "activating" || state == "deactivating" {
		return errors.New("更新任务正在执行中")
	}
	// Failed transient units must be cleared before reusing their name.
	_ = exec.CommandContext(ctx, "systemctl", "reset-failed", "vk-ssl-auto-deploy-update").Run()
	state := fmt.Sprintf(`{"phase":"starting","percent":0,"bytesDownloaded":0,"totalBytes":0,"message":"更新任务已启动","updatedAt":"%s"}`+"\n", time.Now().Format(time.RFC3339))
	if err := config.AtomicWrite("/tmp/vk-ssl-auto-deploy-update.state.json", []byte(state), 0644); err != nil {
		return err
	}
	// pipefail reports a failed script download instead of treating an empty bash
	// invocation as a successful update. The unit has its own process group/cgroup.
	command := "set -o pipefail\n" + s.updateCmdStr + `
rc=$?
if [ "$rc" -ne 0 ]; then
  if ! grep -q '"phase":"error"' /tmp/vk-ssl-auto-deploy-update.state.json 2>/dev/null; then
    tmp=$(mktemp /tmp/vk-ssl-auto-deploy-update.state.XXXXXX)
    printf '%s\n' '{"phase":"error","percent":0,"message":"升级脚本下载或执行失败，请查看 journalctl -u vk-ssl-auto-deploy-update"}' > "$tmp"
    mv -f -- "$tmp" /tmp/vk-ssl-auto-deploy-update.state.json
  fi
fi
exit "$rc"
`
	// The default simple service returns after startup, not after the update.
	// Omitting --no-block also supports systemd 219, which lacks that option.
	cmd := exec.CommandContext(ctx, "systemd-run", "--unit=vk-ssl-auto-deploy-update",
		"bash", "-c", command)
	out, err := cmd.CombinedOutput()
	if err != nil {
		// Do not replace the progress of a concurrent launch that won the unit name.
		if exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", "vk-ssl-auto-deploy-update").Run() != nil {
			failed, _ := json.Marshal(map[string]any{"phase": "error", "message": "启动升级服务失败，请检查 systemd-run", "updatedAt": time.Now().Format(time.RFC3339)})
			_ = config.AtomicWrite("/tmp/vk-ssl-auto-deploy-update.state.json", failed, 0644)
		}
		return fmt.Errorf("启动升级服务失败: %w: %s", err, strings.TrimSpace(string(out)))
	}
	util.LogInfo("[系统更新] 独立升级服务已启动，日志: journalctl -u vk-ssl-auto-deploy-update")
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
//
//	0 if a == b
//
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

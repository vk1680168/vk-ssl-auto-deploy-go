package service

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"vk-ssl-auto-deploy-go/internal/util"
)

// build:download embeds the same base URL in the server and both scripts.
var defaultDownloadBase = "https://gitee.vk168.top"

const MinimumAutoUpdateVersion = "3.0.0"

type UpdateCheckResult struct {
	CurrentVersion    string    `json:"currentVersion"`
	LatestVersion     string    `json:"latestVersion"`
	HasUpdate         bool      `json:"hasUpdate"`
	CheckedAt         time.Time `json:"checkedAt"`
	SourceURL         string    `json:"sourceUrl"`
	RequiresReinstall bool      `json:"requiresReinstall"`
	ReinstallMessage  string    `json:"reinstallMessage"`
}

// Keep this version gate in sync with both standalone shell entrypoints.
var upgradeVersionPattern = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)

func autoUpdateVersion(version string) (supported, recognized bool) {
	parts := upgradeVersionPattern.FindStringSubmatch(strings.TrimSpace(version))
	if parts == nil {
		return false, false
	}
	// Comparing decimal strings avoids overflow on malformed or very large majors.
	major := parts[1]
	if len(major) == 1 && major < "3" {
		return false, true
	}
	if major == "3" && parts[2] == "0" && parts[3] == "0" && parts[4] != "" {
		return false, true
	}
	return true, true
}

func (s *UpdateService) ReinstallMessage() string {
	supported, recognized := autoUpdateVersion(s.currentVersion)
	if !recognized {
		return "无法识别当前版本，不支持自动升级。请备份配置和证书，手动卸载旧程序后重新安装。"
	}
	if !supported {
		return fmt.Sprintf("当前版本为 %s，低于 %s，不支持自动升级。请备份配置和证书，手动卸载旧程序后重新安装。", s.currentVersion, MinimumAutoUpdateVersion)
	}
	return ""
}

type UpdateService struct {
	currentVersion string
	downloadBase   string
	packageJSONURL string

	mu          sync.Mutex
	lastChecked time.Time
	lastResult  *UpdateCheckResult
	lastErr     error
	isUpdating  bool
	updateStart time.Time
}

func NewUpdateService(currentVersion string) *UpdateService {
	base := strings.TrimRight(strings.TrimSpace(os.Getenv("VK_SSL_DOWNLOAD_BASE")), "/")
	if base == "" {
		base = defaultDownloadBase
	}
	return &UpdateService{
		currentVersion: strings.TrimSpace(currentVersion),
		downloadBase:   base,
		packageJSONURL: base + "/package.json",
	}
}

func (s *UpdateService) UpdateCommand() string {
	if s.downloadBase == defaultDownloadBase {
		return "curl -fsSL " + defaultDownloadBase + "/update.sh | bash"
	}
	base := "'" + strings.ReplaceAll(s.downloadBase, "'", "'\\''") + "'"
	return "curl -fsSL " + base + "/update.sh | VK_SSL_DOWNLOAD_BASE=" + base + " bash"
}

func (s *UpdateService) CurrentVersion() string { return s.currentVersion }

func (s *UpdateService) Check(ctx context.Context) (*UpdateCheckResult, error) {
	if message := s.ReinstallMessage(); message != "" {
		return &UpdateCheckResult{CurrentVersion: s.currentVersion, CheckedAt: time.Now(), SourceURL: s.packageJSONURL,
			RequiresReinstall: true, ReinstallMessage: message}, nil
	}
	s.mu.Lock()
	if s.lastErr == nil && s.lastResult != nil && time.Since(s.lastChecked) < 30*time.Second {
		res := *s.lastResult
		err := s.lastErr
		s.mu.Unlock()
		return &res, err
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

const UpdateStatePath = "/tmp/vk-ssl-auto-deploy-update.state.json"
const UpdateLockPath = "/run/lock/vk-ssl-auto-deploy-update.lock"

type UpdateState struct {
	TaskID          string `json:"taskId"`
	Phase           string `json:"phase"`
	Percent         int    `json:"percent"`
	BytesDownloaded int64  `json:"bytesDownloaded"`
	TotalBytes      int64  `json:"totalBytes"`
	Message         string `json:"message"`
	UpdatedAt       string `json:"updatedAt"`
	TargetVersion   string `json:"targetVersion,omitempty"`
}

func ReadUpdateState() (*UpdateState, error) {
	b, err := os.ReadFile(UpdateStatePath)
	if err != nil {
		return nil, err
	}
	var state UpdateState
	if err := json.Unmarshal(b, &state); err != nil {
		return nil, err
	}
	return &state, nil
}

func (s *UpdateService) IsUpdating() (bool, time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.isUpdating {
		return true, s.updateStart
	}
	if st, err := ReadUpdateState(); err == nil && st.Phase != "done" && st.Phase != "error" {
		if updated, err := time.Parse(time.RFC3339, st.UpdatedAt); err == nil && time.Since(updated) < 2*time.Minute {
			return true, updated
		}
	}
	return false, time.Time{}
}

func (s *UpdateService) StartUpdate(ctx context.Context) error {
	_, err := s.StartUpdateJob(ctx, "", "http://127.0.0.1:16001", "/vk-ssl/config.json")
	return err
}

// The transient systemd service owns its own cgroup and the same flock used by
// both shell entrypoints. Restarting the application cannot terminate it.
func (s *UpdateService) StartUpdateJob(ctx context.Context, targetVersion, healthAddr, configPath string) (string, error) {
	if message := s.ReinstallMessage(); message != "" {
		return "", fmt.Errorf("%s", message)
	}
	id := NewTaskID()
	environment, err := s.updateEnvironment(id, targetVersion, healthAddr, configPath)
	if err != nil {
		return "", err
	}
	if runtime.GOOS != "linux" {
		return "", fmt.Errorf("%s 环境暂不支持自动更新", runtime.GOOS)
	}
	if targetVersion != "" {
		if supported, _ := autoUpdateVersion(targetVersion); !supported {
			return "", fmt.Errorf("目标版本必须为 %s 或以上，请检查发布版本", MinimumAutoUpdateVersion)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.isUpdating {
		return "", fmt.Errorf("更新任务正在执行中")
	}
	if err := exec.CommandContext(ctx, "flock", "-n", UpdateLockPath, "true").Run(); err != nil {
		return "", fmt.Errorf("更新锁不可用，其他安装/更新可能正在执行: %w", err)
	}
	s.isUpdating = true
	s.updateStart = time.Now()
	defer func() { s.isUpdating = false }()
	// Store the bootstrap in a private directory; systemd executes it independently.
	dir, err := os.MkdirTemp("", "vk-ssl-update-"+id+"-")
	if err != nil {
		return "", err
	}
	launcher := filepath.Join(dir, "run.sh")
	script := `#!/bin/bash
set -Eeuo pipefail
exec 9> /run/lock/vk-ssl-auto-deploy-update.lock
flock -n 9 || exit 75
export VK_SSL_LOCK_HELD=1
state() {
  local temporary
  temporary=$(mktemp /tmp/vk-ssl-state.XXXXXX)
  printf '{"taskId":"%s","phase":"%s","percent":0,"bytesDownloaded":0,"totalBytes":0,"message":"%s","updatedAt":"%s"}\n' "$VK_SSL_UPDATE_TASK_ID" "$1" "$2" "$(date -Iseconds)" > "$temporary"
  chmod 644 "$temporary"
  mv -f "$temporary" /tmp/vk-ssl-auto-deploy-update.state.json
}
cleanup() {
  local result=$?
  if [ "$result" -ne 0 ]; then
    # The installer writes the more precise rollback result. Preserve it.
    if ! grep -q '"phase":"error"' /tmp/vk-ssl-auto-deploy-update.state.json; then state error "更新脚本失败，请查看系统更新日志"; fi
  fi
  rm -f -- "$0" "${0%/*}/update.sh"
  rmdir -- "${0%/*}" 2>/dev/null || true
}
trap cleanup EXIT
state starting "更新任务已启动"
exec >> /tmp/vk-ssl-auto-deploy-update.log 2>&1
update_url="${VK_SSL_DOWNLOAD_BASE}/update.sh"
if command -v curl >/dev/null; then
  curl -fsSL --connect-timeout 15 --max-time 60 "$update_url" -o "${0%/*}/update.sh"
else
  wget -q --timeout=60 -O "${0%/*}/update.sh" "$update_url"
fi
bash "${0%/*}/update.sh"
`
	if err := os.WriteFile(launcher, []byte(script), 0700); err != nil {
		os.Remove(dir)
		return "", err
	}
	_ = exec.CommandContext(ctx, "systemctl", "reset-failed", "vk-ssl-auto-deploy-update").Run()
	args := append([]string{"--unit=vk-ssl-auto-deploy-update"}, environment...)
	args = append(args, "/bin/bash", launcher)
	out, err := exec.CommandContext(ctx, "systemd-run", args...).CombinedOutput()
	if err != nil {
		os.Remove(launcher)
		os.Remove(dir)
		return "", fmt.Errorf("启动独立更新服务失败: %w: %s", err, strings.TrimSpace(string(out)))
	}
	// Wait only for ownership acknowledgement, not for the download/restart.
	for i := 0; i < 50; i++ {
		if st, err := ReadUpdateState(); err == nil && st.TaskID == id {
			if st.Phase == "error" {
				return "", fmt.Errorf("%s", st.Message)
			}
			util.LogInfo("[系统更新] 更新任务 %s 已启动", id)
			return id, nil
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("更新服务已提交，启动状态无法确认: %w", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
	return "", fmt.Errorf("更新服务已提交，但未确认获取更新锁，请查看 journalctl -u vk-ssl-auto-deploy-update")
}

func (s *UpdateService) updateEnvironment(id, targetVersion, healthAddr, configPath string) ([]string, error) {
	if configPath == "" {
		return nil, fmt.Errorf("更新配置路径不能为空")
	}
	absolutePath, err := filepath.Abs(configPath)
	if err != nil {
		return nil, fmt.Errorf("无法确定更新配置的绝对路径: %w", err)
	}
	return []string{"--setenv=VK_SSL_UPDATE_TASK_ID=" + id, "--setenv=VK_SSL_TARGET_VERSION=" + targetVersion,
		"--setenv=VK_SSL_DOWNLOAD_BASE=" + s.downloadBase,
		"--setenv=VK_SSL_HEALTH_ADDR=" + healthAddr, "--setenv=VK_SSL_CONFIG_PATH=" + absolutePath}, nil
}

func fetchLatestVersionFromPackageJSON(ctx context.Context, url string) (string, error) {
	client := &http.Client{
		Timeout: 8 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("检查更新重定向次数过多")
			}
			// 与 curl 保持一致，重定向时不向下载站点发送来源地址。
			req.Header.Del("Referer")
			return nil
		},
	}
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
		return "", fmt.Errorf("package.json 中未找到 version 字段")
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

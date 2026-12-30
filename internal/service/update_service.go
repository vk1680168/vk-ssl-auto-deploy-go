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

const (
	primaryDownloadBase = "https://gitee.vk168.top"
	cdnDownloadBase     = "https://gitee.cdn.vk168.top"
)

// build:download embeds the same base URL in the server and both scripts.
var defaultDownloadBase = primaryDownloadBase

// Never fall back from a private download site to a public one.
func downloadSites(base string) []string {
	switch base {
	case primaryDownloadBase:
		return []string{base, cdnDownloadBase}
	case cdnDownloadBase:
		return []string{base, primaryDownloadBase}
	default:
		return []string{base}
	}
}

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
	sites          []string // preferred first, protected by mu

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
		sites:          downloadSites(base),
	}
}

func (s *UpdateService) UpdateCommand() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sites[0] == defaultDownloadBase {
		return "curl -fsSL " + defaultDownloadBase + "/update.sh | bash"
	}
	base := "'" + strings.ReplaceAll(s.sites[0], "'", "'\\''") + "'"
	return "curl -fsSL " + base + "/update.sh | VK_SSL_DOWNLOAD_BASE=" + base + " bash"
}

func (s *UpdateService) CurrentVersion() string { return s.currentVersion }

func (s *UpdateService) Check(ctx context.Context) (*UpdateCheckResult, error) {
	s.mu.Lock()
	sites := s.sites // immutable snapshot, replaced on successful failover
	if message := s.ReinstallMessage(); message != "" {
		s.mu.Unlock()
		return &UpdateCheckResult{CurrentVersion: s.currentVersion, CheckedAt: time.Now(), SourceURL: sites[0] + "/package.json",
			RequiresReinstall: true, ReinstallMessage: message}, nil
	}
	if s.lastErr == nil && s.lastResult != nil && time.Since(s.lastChecked) < 30*time.Second {
		res := *s.lastResult
		s.mu.Unlock()
		return &res, nil
	}
	s.mu.Unlock()

	// Reserve time for the alternate site within the API's 10 second deadline.
	first := ctx
	if len(sites) == 2 {
		var cancel context.CancelFunc
		first, cancel = context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
	}
	source := sites[0] + "/package.json"
	latest, err := fetchLatestVersionFromPackageJSON(first, source)
	retry := err != nil && len(sites) == 2 && ctx.Err() == nil
	if retry {
		util.LogWarning("[系统更新] 获取 %s 失败，切换到 %s: %v", source, sites[1], err)
		source = sites[1] + "/package.json"
		latest, err = fetchLatestVersionFromPackageJSON(ctx, source)
	}
	res := &UpdateCheckResult{
		CurrentVersion: s.currentVersion,
		LatestVersion:  latest,
		HasUpdate:      err == nil && compareVersion(s.currentVersion, latest) < 0,
		CheckedAt:      time.Now(),
		SourceURL:      source,
	}

	s.mu.Lock()
	if retry && err == nil {
		s.sites = []string{sites[1], sites[0]}
	}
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
script="${0%/*}/update.sh"
fetch_update() {
  if command -v curl >/dev/null; then
    curl -fsSL --connect-timeout 5 --max-time 20 "$1" -o "$script" || return 1
  else
    wget -q --timeout=20 --tries=1 -O "$script" "$1" || return 1
  fi
  [ "$(head -n 1 "$script")" = '#!/bin/bash' ] && bash -n "$script"
}
for base in "$VK_SSL_DOWNLOAD_BASE" "$VK_SSL_DOWNLOAD_FALLBACK"; do
  [ -n "$base" ] || break
  if fetch_update "$base/update.sh"; then
    VK_SSL_DOWNLOAD_BASE="$base" bash "$script"
    exit 0
  fi
  echo "[WARN] 获取更新脚本失败: $base/update.sh" >&2
done
state error "无法从下载站获取有效的更新脚本"
exit 1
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
	s.mu.Lock()
	sites := s.sites
	s.mu.Unlock()
	fallback := ""
	if len(sites) == 2 {
		fallback = sites[1]
	}
	return []string{"--setenv=VK_SSL_UPDATE_TASK_ID=" + id, "--setenv=VK_SSL_TARGET_VERSION=" + targetVersion,
		"--setenv=VK_SSL_DOWNLOAD_BASE=" + sites[0],
		"--setenv=VK_SSL_DOWNLOAD_FALLBACK=" + fallback,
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

	var metadata struct{ Version string }
	if err := json.Unmarshal(body, &metadata); err != nil {
		return "", fmt.Errorf("无效的 package.json: %w", err)
	}
	version := strings.TrimSpace(metadata.Version)
	if supported, _ := autoUpdateVersion(version); !supported {
		return "", fmt.Errorf("package.json 中未找到有效的版本号")
	}
	return version, nil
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

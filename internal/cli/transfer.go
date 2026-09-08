package cli

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/term"
	"vk-ssl-auto-deploy-go/internal/service"
)

type progress struct {
	out            io.Writer
	tty            bool
	last           time.Time
	bucket         int
	total, current int64
	active         bool
}

func (a *app) newProgress(total int64) *progress {
	tty := false
	if f, ok := a.errOut.(*os.File); ok {
		tty = term.IsTerminal(int(f.Fd()))
	}
	return &progress{out: a.errOut, tty: tty, bucket: -1, total: total}
}

func (p *progress) show(done bool) {
	percent := 0
	if p.total > 0 {
		percent = int(float64(p.current) * 100 / float64(p.total))
		if percent >= 100 {
			percent = 99
		}
	}
	if done {
		percent = 100
	}
	if !done {
		if p.tty && !p.last.IsZero() && time.Since(p.last) < time.Second {
			return
		}
		if !p.tty && p.total > 0 && percent/10 <= p.bucket {
			return
		}
		if !p.tty && p.total <= 0 && !p.last.IsZero() && time.Since(p.last) < 5*time.Second {
			return
		}
	}
	message := fmt.Sprintf("[INFO] [下载] %3d%%  %.1f MiB / %.1f MiB", percent, float64(p.current)/(1<<20), float64(p.total)/(1<<20))
	if p.total <= 0 {
		message = fmt.Sprintf("[INFO] [下载] 大小未知，已下载 %.1f MiB", float64(p.current)/(1<<20))
		if done {
			message = fmt.Sprintf("[INFO] [下载] 100%%  已下载 %.1f MiB", float64(p.current)/(1<<20))
		}
	}
	if p.tty {
		fmt.Fprintf(p.out, "\r%-90s", message)
		p.active = true
		if done {
			fmt.Fprintln(p.out)
			p.active = false
		}
	} else {
		fmt.Fprintln(p.out, message)
	}
	p.last = time.Now()
	p.bucket = percent / 10
}
func (p *progress) Write(b []byte) (int, error) {
	p.current += int64(len(b))
	p.show(false)
	return len(b), nil
}
func (p *progress) end() {
	if p.active {
		fmt.Fprintln(p.out)
		p.active = false
	}
}

func (a *app) exportCert(ctx context.Context, name string) error {
	if strings.Contains(name, "..") || strings.ContainsAny(name, "/\\") {
		return usage("非法证书名")
	}
	if !a.options.overwrite {
		if _, err := os.Lstat(a.options.out); err == nil {
			return fmt.Errorf("输出文件已存在；使用 --overwrite 明确覆盖")
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	resp, err := a.request(ctx, "GET", "/admin/api/cert/download/"+url.PathEscape(name), nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/zip") {
		return fmt.Errorf("证书下载失败 (HTTP %d)，请检查证书名和访问口令", resp.StatusCode)
	}
	f, err := os.CreateTemp(filepath.Dir(a.options.out), ".vk-ssl-zip-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	p := a.newProgress(resp.ContentLength)
	defer p.end()
	p.show(false)
	if _, err := io.Copy(io.MultiWriter(f, p), resp.Body); err != nil {
		return fmt.Errorf("下载未完成: %w", err)
	}
	if p.total >= 0 && p.current != p.total {
		return fmt.Errorf("下载长度不匹配")
	}
	if err := f.Sync(); err != nil {
		return err
	}
	z, err := zip.NewReader(f, p.current)
	if err != nil {
		return fmt.Errorf("ZIP文件无效: %w", err)
	}
	if len(z.File) != 3 {
		return fmt.Errorf("证书ZIP不完整，需要crt、key、pem三个文件")
	}
	for _, entry := range z.File {
		r, err := entry.Open()
		if err != nil {
			return err
		}
		_, err = io.Copy(io.Discard, r)
		r.Close()
		if err != nil {
			return err
		}
	}
	if err := f.Close(); err != nil {
		return err
	}
	if a.options.overwrite {
		err = os.Rename(f.Name(), a.options.out)
	} else {
		err = os.Link(f.Name(), a.options.out)
	}
	if err != nil {
		return fmt.Errorf("保存ZIP失败: %w", err)
	}
	p.show(true)
	a.log("SUCCESS", "证书ZIP已保存: %s", a.options.out)
	return nil
}

// The authenticated stream is connected and acknowledged before starting a
// task. Logs describe the whole service; task completion comes only from its ID.
func (a *app) streamLogs(ctx context.Context) func() {
	if err := a.credentials(); err != nil {
		a.log("WARNING", "实时日志不可用: %v", err)
		return func() {}
	}
	u, _ := url.Parse(a.options.addr)
	if u.Scheme == "https" {
		u.Scheme = "wss"
	} else {
		u.Scheme = "ws"
	}
	u.Path = "/admin/api/logs/ws"
	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	conn, resp, err := dialer.DialContext(ctx, u.String(), http.Header{"X-Password": []string{a.password}})
	if resp != nil && err != nil {
		resp.Body.Close()
	}
	if err != nil {
		a.log("WARNING", "实时日志连接失败，将继续查询任务结果: %v", err)
		return func() {}
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, _, err = conn.ReadMessage(); err != nil {
		conn.Close()
		a.log("WARNING", "实时日志未就绪，将继续查询任务结果")
		return func() {}
	}
	conn.SetReadDeadline(time.Time{})
	done := make(chan struct{})
	var once sync.Once
	go func() {
		defer close(done)
		for {
			var msg struct{ Type, Message, Timestamp string }
			if err := conn.ReadJSON(&msg); err != nil {
				return
			}
			if msg.Timestamp == "" {
				continue
			}
			stamp := msg.Timestamp
			if t, err := time.Parse("2006-01-02 15:04:05", stamp); err == nil {
				stamp = t.Format("2006/01/02 15:04:05")
			}
			a.mu.Lock()
			fmt.Fprintf(a.errOut, "%s [%s] %s\n", stamp, strings.ToUpper(msg.Type), msg.Message)
			a.mu.Unlock()
		}
	}()
	return func() { once.Do(func() { conn.Close(); <-done }) }
}

func (a *app) updateCerts(ctx context.Context) error {
	stop := a.streamLogs(ctx)
	defer stop()
	var started struct {
		TaskID string `json:"taskId"`
	}
	if err := a.api(ctx, "POST", "/admin/api/cert/tasks", nil, &started); err != nil {
		return err
	}
	if started.TaskID == "" {
		return fmt.Errorf("后台未返回任务编号，结果无法确认")
	}
	a.log("INFO", "证书任务 %s 已提交；Ctrl+C 只停止等待", started.TaskID)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	lastOK := time.Now()
	lastPhase := ""
	lastPercent := -1
	for {
		if ctx.Err() != nil {
			return fmt.Errorf("已停止等待任务 %s，后台任务继续执行", started.TaskID)
		}
		var task service.CertTask
		pollCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := a.api(pollCtx, "GET", "/admin/api/cert/tasks/"+url.PathEscape(started.TaskID), nil, &task)
		cancel()
		if err == nil {
			lastOK = time.Now()
			if task.Phase != lastPhase || task.Percent/10 != lastPercent/10 {
				a.log("INFO", "[任务 %s] 阶段=%s，证书处理 %d%%（成功 %d，失败 %d）", task.TaskID, task.Phase, task.Percent, task.Stats.DownloadedCerts, task.Stats.FailedCerts)
				lastPhase, lastPercent = task.Phase, task.Percent
			}
			if task.Result != nil {
				if !task.Result.Success {
					return fmt.Errorf("%s", task.Result.Message)
				}
				a.log("SUCCESS", "%s", task.Result.Message)
				return nil
			}
		} else if strings.Contains(err.Error(), "HTTP 404") || time.Since(lastOK) > 30*time.Second {
			return fmt.Errorf("任务 %s 结果无法确认: %w", started.TaskID, err)
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}

func (a *app) upgrade(ctx context.Context) error {
	var check service.UpdateCheckResult
	if err := a.api(ctx, "GET", "/admin/api/system/update/check", nil, &check); err != nil {
		return err
	}
	a.log("INFO", "当前版本: %s，最新版本: %s", check.CurrentVersion, check.LatestVersion)
	if check.RequiresReinstall {
		if a.options.check {
			a.log("WARNING", "%s", check.ReinstallMessage)
			return nil
		}
		return fmt.Errorf("%s", check.ReinstallMessage)
	}
	if a.options.check || !check.HasUpdate {
		return nil
	}
	if runtime.GOOS != "linux" {
		return fmt.Errorf("%s 环境暂不支持自动更新", runtime.GOOS)
	}
	if err := a.confirm("升级到 " + check.LatestVersion + "，完成下载后将重启后台服务"); err != nil {
		return err
	}
	var started struct {
		TaskID        string `json:"taskId"`
		TargetVersion string `json:"targetVersion"`
	}
	if err := a.api(ctx, "POST", "/admin/api/system/update/execute", nil, &started); err != nil {
		return err
	}
	if started.TargetVersion != "" {
		check.LatestVersion = started.TargetVersion
	}
	if started.TaskID == "" {
		return fmt.Errorf("更新任务编号缺失，结果无法确认")
	}
	a.log("INFO", "更新任务 %s 已提交；Ctrl+C 只停止等待", started.TaskID)
	p := a.newProgress(0)
	defer p.end()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	deadline := time.Now().Add(30 * time.Minute)
	lastPhase := ""
	lastState := time.Now()
	u, _ := url.Parse(a.options.addr)
	host := u.Hostname()
	ip := net.ParseIP(host)
	local := host == "localhost" || (ip != nil && ip.IsLoopback())
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return fmt.Errorf("已停止等待更新任务 %s，更新继续执行", started.TaskID)
		}
		var envelope struct {
			HasState bool                `json:"hasState"`
			State    service.UpdateState `json:"state"`
		}
		pollCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := a.api(pollCtx, "GET", "/admin/api/system/update/state", nil, &envelope)
		cancel()
		if err != nil && local {
			if b, e := os.ReadFile(service.UpdateStatePath); e == nil {
				if json.Unmarshal(b, &envelope.State) == nil {
					envelope.HasState = true
				}
			}
		}
		st := envelope.State
		if envelope.HasState && st.TaskID == started.TaskID {
			lastState = time.Now()
			if st.Phase != lastPhase {
				p.end()
				a.log("INFO", "[系统更新] %s", st.Message)
				lastPhase = st.Phase
			}
			if st.Phase == "downloading" || st.Phase == "downloaded" {
				p.total, p.current = st.TotalBytes, st.BytesDownloaded
				p.show(st.Phase == "downloaded")
			}
			if st.Phase == "error" {
				return fmt.Errorf("更新失败: %s", st.Message)
			}
			if st.Phase == "done" {
				var status struct {
					Version string `json:"version"`
				}
				if err := a.api(ctx, "GET", "/api/cert/status", nil, &status); err == nil && strings.TrimPrefix(status.Version, "v") == strings.TrimPrefix(check.LatestVersion, "v") {
					a.log("SUCCESS", "更新完成，后台版本: %s", status.Version)
					return nil
				}
			}
		} else if time.Since(lastState) > time.Minute {
			return fmt.Errorf("更新任务 %s 无可用状态，结果无法确认，请查看系统日志", started.TaskID)
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
	return fmt.Errorf("更新等待超时，任务 %s 结果无法确认", started.TaskID)
}

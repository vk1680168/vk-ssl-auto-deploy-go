package cli

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"vk-ssl-auto-deploy-go/internal/config"
	"vk-ssl-auto-deploy-go/internal/service"
)

type certList struct {
	items            []service.LocalCertInfo
	renewalAvailable bool
}

func (a *App) loadCerts() (certList, error) {
	var list certList
	res, err := a.call("GET", "/admin/api/certs/local", nil, &list.items)
	if err != nil {
		return list, err
	}
	list.renewalAvailable = res.AutoRenewalAvailable
	sort.SliceStable(list.items, func(i, j int) bool { return list.items[i].RemainingDays < list.items[j].RemainingDays })
	return list, nil
}
func renewalDeadline(c service.LocalCertInfo, available bool) string {
	if !available {
		return "暂不可用"
	}
	if c.AutoRenewalExpireTime == 0 {
		return "无限制"
	}
	return time.UnixMilli(c.AutoRenewalExpireTime).Local().Format("2006-01-02 15:04")
}
func (a *App) showCerts(list certList, filter string) []service.LocalCertInfo {
	selected := []service.LocalCertInfo{}
	w := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "序号\t域名\t到期时间\t剩余天数\t状态\t续期截止")
	for _, cert := range list.items {
		if filter != "" && !strings.Contains(strings.ToLower(strings.Join(cert.Domains, " ")), strings.ToLower(filter)) && !strings.Contains(strings.ToLower(cert.Domain), strings.ToLower(filter)) {
			continue
		}
		selected = append(selected, cert)
		status := map[string]string{"valid": "正常", "warning": "即将过期", "expired": "已过期"}[cert.Status]
		if status == "" {
			status = cert.Status
		}
		fmt.Fprintf(w, "%d\t%s\t%s\t%d\t%s\t%s\n", len(selected), cert.Domain, cert.NotAfter.Local().Format("2006-01-02"), cert.RemainingDays, status, renewalDeadline(cert, list.renewalAvailable))
	}
	w.Flush()
	if len(selected) == 0 {
		fmt.Fprintln(a.out, "暂无符合条件的证书")
	}
	return selected
}
func (a *App) selectCert() (*service.LocalCertInfo, bool, error) {
	list, err := a.loadCerts()
	if err != nil {
		return nil, false, err
	}
	filter, err := a.read("搜索域名（回车显示全部）: ")
	if err != nil {
		return nil, false, err
	}
	selected := a.showCerts(list, filter)
	if len(selected) == 0 {
		return nil, false, nil
	}
	for {
		s, err := a.read("选择证书序号（0 返回）: ")
		if err != nil {
			return nil, false, err
		}
		if s == "0" {
			return nil, false, nil
		}
		i, err := strconv.Atoi(s)
		if err != nil || i < 1 || i > len(selected) {
			fmt.Fprintln(a.out, "无效序号")
			continue
		}
		cert := selected[i-1]
		return &cert, list.renewalAvailable, nil
	}
}
func (a *App) certificates() error {
	if err := a.ensureService(); err != nil {
		return err
	}
	for {
		fmt.Fprintln(a.out, "\n证书管理\n1 列表 / 搜索 / 详情 / 导出\n2 手动更新证书\n3 任务状态\n0 返回")
		s, err := a.read("请选择: ")
		if err != nil {
			return err
		}
		switch s {
		case "0":
			return nil
		case "1":
			cert, available, err := a.selectCert()
			if err != nil {
				return err
			}
			if cert == nil {
				continue
			}
			fmt.Fprintf(a.out, "\n域名: %s\n文件名: %s\n颁发者: %s\n有效期: %s 至 %s\n续期截止: %s\n",
				strings.Join(cert.Domains, ", "), cert.FileName, cert.Issuer, cert.NotBefore.Local().Format(time.DateTime), cert.NotAfter.Local().Format(time.DateTime), renewalDeadline(*cert, available))
			choice, err := a.read("1 导出 ZIP，2 部署到 Nginx，0 返回: ")
			if err != nil {
				return err
			}
			switch choice {
			case "1":
				err = a.exportCert(cert.FileName)
			case "2":
				err = a.deployCert(cert.FileName)
			case "0":
			default:
				fmt.Fprintln(a.out, "无效选项")
			}
			if err = a.result(err); err != nil {
				return err
			}
		case "2":
			if err := a.ensureService(); err != nil {
				return err
			}
			ok, err := a.confirm("立即执行一次证书更新（沿用不足 14 天更新的现有规则）")
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			err = a.showCall("POST", "/api/cert/execute", nil)
			if err == nil {
				fmt.Fprintln(a.out, "任务已提交。执行成功或失败请查看运行日志；返回菜单不会取消后台任务。")
			}
			a.result(err)
		case "3":
			a.result(a.showSchedule())
		default:
			fmt.Fprintln(a.out, "无效选项")
		}
	}
}
func (a *App) exportCert(name string) error {
	s, err := a.read("ZIP 保存路径（回车使用当前目录/" + name + ".zip）: ")
	if err != nil {
		return err
	}
	if s == "" {
		s = name + ".zip"
	}
	if st, err := os.Stat(s); err == nil && st.IsDir() {
		s = filepath.Join(s, name+".zip")
	}
	path, err := filepath.Abs(s)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(path); err == nil {
		ok, err := a.confirm("文件已存在，将覆盖 " + path)
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	interrupt, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(interrupt, 90*time.Second)
	defer cancel()
	resp, err := a.request(ctx, "GET", "/admin/api/cert/download/"+url.PathEscape(name), nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("导出失败: HTTP %d", resp.StatusCode)
	}
	const max = 32 * 1024 * 1024
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return err
	}
	if len(b) > max {
		return fmt.Errorf("ZIP 超过 32 MiB")
	}
	archive, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil || len(archive.File) == 0 {
		return fmt.Errorf("后台未返回有效的证书 ZIP")
	}
	if err := config.AtomicWrite(path, b, 0600); err != nil {
		return err
	}
	fmt.Fprintln(a.out, "已导出:", path)
	return nil
}

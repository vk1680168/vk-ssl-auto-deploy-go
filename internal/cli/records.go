package cli

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"vk-ssl-auto-deploy-go/internal/service"
)

func (a *App) showSchedule() error {
	var info service.ScheduleInfo
	if _, err := a.call("GET", "/api/cert/schedule-info", nil, &info); err != nil {
		return err
	}
	state := "空闲"
	if info.IsTaskRunning {
		state = "执行中"
	}
	fmt.Fprintf(a.out, "任务状态: %s\n每日执行: %02d:%02d\n下次执行: %s\n上次定时触发日期: %s\n",
		state, info.ScheduledExecutionTime.Hour, info.ScheduledExecutionTime.Minute, info.NextExecutionTime.Local().Format(time.DateTime), info.LastExecutionDate)
	return nil
}
func (a *App) records() error {
	if err := a.ensureService(); err != nil {
		return err
	}
	for {
		fmt.Fprintln(a.out, "\n续期与部署记录\n1 定时任务状态\n2 证书续期截止时间与站点状态\n3 部署记录（还原 / 删除）\n0 返回")
		s, err := a.read("请选择: ")
		if err != nil {
			return err
		}
		switch s {
		case "0":
			return nil
		case "1":
			a.result(a.showSchedule())
		case "2":
			cert, available, err := a.selectCert()
			if err != nil {
				return err
			}
			if cert == nil {
				continue
			}
			fmt.Fprintln(a.out, "续期截止:", renewalDeadline(*cert, available))
			var scan scanResult
			if _, err := a.call("POST", "/admin/api/nginx/scan-servers", map[string]string{"fileName": cert.FileName}, &scan); err != nil {
				a.result(err)
				continue
			}
			for _, sites := range [][]service.NginxServerBlock{scan.Matched, scan.PartialMatched, scan.Unmatched} {
				for _, site := range sites {
					fmt.Fprintf(a.out, "%s | %s:%d | 自动续期: %t\n", strings.Join(site.ServerNames, ", "), site.ConfigFile, site.StartLine, site.AutoRenew)
				}
			}
		case "3":
			if err := a.result(a.deployRecords()); err != nil {
				return err
			}
		default:
			fmt.Fprintln(a.out, "无效选项")
		}
	}
}
func (a *App) deployRecords() error {
	var records []service.DeployRecord
	if _, err := a.call("GET", "/admin/api/nginx/deploy-records", nil, &records); err != nil {
		return err
	}
	if len(records) == 0 {
		fmt.Fprintln(a.out, "暂无部署记录")
		return nil
	}
	for i, r := range records {
		fmt.Fprintf(a.out, "%d. %s | %s | 成功: %t | %s\n", i+1, r.Time, r.CertFileName, r.Success, r.Message)
	}
	s, err := a.read("选择记录序号（0 返回）: ")
	if err != nil {
		return err
	}
	if s == "0" {
		return nil
	}
	i, err := strconv.Atoi(s)
	if err != nil || i < 1 || i > len(records) {
		return fmt.Errorf("无效记录序号")
	}
	record := records[i-1]
	fmt.Fprintln(a.out, "修改文件:", strings.Join(record.ModifiedFiles, ", "))
	for original, backup := range record.BackupFiles {
		fmt.Fprintf(a.out, "备份: %s -> %s\n", original, backup)
	}
	s, err = a.read("1 还原，2 删除记录及备份，0 返回: ")
	if err != nil {
		return err
	}
	path, message := "", ""
	switch s {
	case "0":
		return nil
	case "1":
		path = "/admin/api/nginx/deploy-restore"
		message = "将使用备份覆盖当前 Nginx 配置并重载，确认还原？"
	case "2":
		path = "/admin/api/nginx/deploy-record/delete"
		message = "将删除此记录及其备份文件，删除后无法通过该记录还原，确认删除？"
	default:
		return fmt.Errorf("无效选项")
	}
	ok, err := a.confirm(message)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	return a.showCall("POST", path, map[string]string{"id": record.ID})
}

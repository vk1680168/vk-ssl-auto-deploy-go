package api

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"runtime"
	"time"
	"vk-ssl-auto-deploy-go/internal/service"

	"github.com/gin-gonic/gin"
)

type updateState = service.UpdateState

// GetSystemUpdateState 获取更新进度（由 update.sh 写入 /tmp state 文件）
func (s *Server) GetSystemUpdateState(c *gin.Context) {
	if runtime.GOOS == "windows" {
		c.JSON(http.StatusOK, gin.H{
			"code": 4000,
			"msg":  "Windows 环境暂不支持自动更新",
		})
		return
	}

	statePath := "/tmp/vk-ssl-auto-deploy-update.state.json"
	b, err := os.ReadFile(statePath)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"code": 0,
			"msg":  "success",
			"data": gin.H{
				"hasState": false,
			},
		})
		return
	}

	var st updateState
	if err := json.Unmarshal(b, &st); err != nil {
		c.JSON(http.StatusOK, gin.H{
			"code": 0,
			"msg":  "success",
			"data": gin.H{
				"hasState": false,
			},
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"code": 0,
		"msg":  "success",
		"data": gin.H{
			"hasState": true,
			"state":    st,
		},
	})
}

// CheckSystemUpdate 检查是否有新版本可更新
func (s *Server) CheckSystemUpdate(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()

	result, err := s.updateSvc.Check(ctx)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"code": 500,
			"msg":  "检查更新失败: " + err.Error(),
			"data": gin.H{
				"currentVersion":    result.CurrentVersion,
				"latestVersion":     result.LatestVersion,
				"hasUpdate":         result.HasUpdate,
				"checkedAt":         result.CheckedAt,
				"sourceUrl":         result.SourceURL,
				"platform":          runtime.GOOS,
				"requiresReinstall": result.RequiresReinstall,
				"reinstallMessage":  result.ReinstallMessage,
			},
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"code": 0,
		"msg":  "success",
		"data": gin.H{
			"currentVersion":    result.CurrentVersion,
			"latestVersion":     result.LatestVersion,
			"hasUpdate":         result.HasUpdate,
			"checkedAt":         result.CheckedAt,
			"sourceUrl":         result.SourceURL,
			"platform":          runtime.GOOS,
			"requiresReinstall": result.RequiresReinstall,
			"reinstallMessage":  result.ReinstallMessage,
		},
	})
}

// ExecuteSystemUpdate 执行系统更新（后台执行更新脚本）
func (s *Server) ExecuteSystemUpdate(c *gin.Context) {
	if message := s.updateSvc.ReinstallMessage(); message != "" {
		c.JSON(http.StatusOK, gin.H{"code": 4003, "msg": message,
			"data": gin.H{"requiresReinstall": true, "reinstallMessage": message}})
		return
	}
	// 先检查一次更新状态，用于控制“没更新也点了”的情况
	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()

	check, checkErr := s.updateSvc.Check(ctx)
	if checkErr != nil {
		c.JSON(200, gin.H{"code": 500, "msg": "检查更新失败: " + checkErr.Error()})
		return
	}
	if check != nil && !check.HasUpdate {
		c.JSON(http.StatusOK, gin.H{
			"code": 4002,
			"msg":  "当前已是最新版本，无需更新",
			"data": gin.H{
				"currentVersion": check.CurrentVersion,
				"latestVersion":  check.LatestVersion,
				"hasUpdate":      false,
			},
		})
		return
	}

	// The service launcher returns after the independent worker owns its lock.
	launchCtx, launchCancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer launchCancel()
	id, err := s.updateSvc.StartUpdateJob(launchCtx, check.LatestVersion, s.healthAddr, s.config.GetFilePath())
	if err != nil {
		c.JSON(200, gin.H{"code": 4001, "msg": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"code": 0,
		"msg":  "更新已开始执行（后台运行），服务可能会重启，请稍后刷新页面",
		"data": gin.H{
			"taskId":        id,
			"targetVersion": check.LatestVersion,
			"command":       "curl -fsSL https://gitee.com/vk168/vk-ssl-auto-deploy-go/raw/master/update.sh | bash",
		},
	})
}

package api

import (
	"context"
	"net/http"
	"runtime"
	"time"

	"github.com/gin-gonic/gin"
)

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
				"currentVersion": result.CurrentVersion,
				"latestVersion":  result.LatestVersion,
				"hasUpdate":      result.HasUpdate,
				"checkedAt":      result.CheckedAt,
				"sourceUrl":      result.SourceURL,
				"platform":       runtime.GOOS,
			},
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"code": 0,
		"msg":  "success",
		"data": gin.H{
			"currentVersion": result.CurrentVersion,
			"latestVersion":  result.LatestVersion,
			"hasUpdate":      result.HasUpdate,
			"checkedAt":      result.CheckedAt,
			"sourceUrl":      result.SourceURL,
			"platform":       runtime.GOOS,
		},
	})
}

// ExecuteSystemUpdate 执行系统更新（后台执行更新脚本）
func (s *Server) ExecuteSystemUpdate(c *gin.Context) {
	// 先检查一次更新状态，用于控制“没更新也点了”的情况
	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()

	check, _ := s.updateSvc.Check(ctx)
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

	rctx, rcancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer rcancel()

	if err := s.updateSvc.StartUpdate(rctx); err != nil {
		c.JSON(http.StatusOK, gin.H{
			"code": 4001,
			"msg":  err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"code": 0,
		"msg":  "更新已开始执行（后台运行），服务可能会重启，请稍后刷新页面",
		"data": gin.H{
			"command": "curl -fsSL https://gitee.com/vk168/vk-ssl-auto-deploy-go/raw/master/install.sh | bash",
		},
	})
}


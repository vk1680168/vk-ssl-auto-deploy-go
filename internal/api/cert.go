package api

import (
	"net/http"

	"vk-ssl-auto-deploy-go/internal/util"

	"github.com/gin-gonic/gin"
)

// GetStatus 获取任务运行状态
func (s *Server) GetStatus(c *gin.Context) {
	isRunning := s.certService.IsRunning()

	c.JSON(http.StatusOK, gin.H{
		"code": 0,
		"msg":  "success",
		"data": gin.H{
			"isRunning": isRunning,
		},
	})
}

// GetScheduleInfo 获取定时任务信息
func (s *Server) GetScheduleInfo(c *gin.Context) {
	info := s.scheduler.GetScheduleInfo()

	c.JSON(http.StatusOK, gin.H{
		"code": 0,
		"msg":  "success",
		"data": info,
	})
}

// ExecuteDeployTask 手动执行部署任务
func (s *Server) ExecuteDeployTask(c *gin.Context) {
	// 检查是否已在运行
	if s.certService.IsRunning() {
		c.JSON(http.StatusOK, gin.H{
			"code": 4001,
			"msg":  "任务正在执行中，请稍后再试",
			"data": nil,
		})
		return
	}

	// 异步执行任务
	go func() {
		result := s.certService.ExecuteDeployTask()
		if result.Success {
			util.LogSuccess("[手动任务] 执行完成: %s", result.Message)
		} else {
			util.LogError("[手动任务] 执行失败: %s", result.Message)
		}
	}()

	c.JSON(http.StatusOK, gin.H{
		"code": 0,
		"msg":  "任务已开始执行",
		"data": nil,
	})
}

// TestCallback 测试回调功能
func (s *Server) TestCallback(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"code": 0,
		"msg":  "回调接口正常",
		"data": gin.H{
			"method": "POST",
			"path":   "/api/cert/callback",
			"params": gin.H{
				"domain": "域名（必填）",
				"file":   "证书文件（.crt/.key/.pem）",
			},
		},
	})
}

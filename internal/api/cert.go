package api

import (
	"net/http"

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
			"version":   s.updateSvc.CurrentVersion(),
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
	id, err := s.certService.StartDeployTask()
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"code": 4001, "msg": err.Error(), "data": nil})
		return
	}
	c.JSON(http.StatusOK, gin.H{"code": 0, "msg": "任务已开始执行", "data": gin.H{"taskId": id}})
}

func (s *Server) GetCertTask(c *gin.Context) {
	task, ok := s.certService.GetTask(c.Param("id"))
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"code": 404, "msg": "任务不存在或后台已重启，结果无法确认"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"code": 0, "msg": "success", "data": task})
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

package api

import (
	"encoding/json"
	"net/http"

	"github.com/gin-gonic/gin"
	"vk-ssl-auto-deploy-go/internal/config"
)

// AuthMiddleware 密码验证中间件
func (s *Server) AuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		password := s.config.GetPassword()

		// 如果配置中没有设置密码，直接通过
		if password == "" {
			c.Next()
			return
		}

		// 从请求头获取密码
		requestPassword := c.GetHeader("X-Password")
		if requestPassword == password {
			c.Next()
			return
		}

		// 密码错误
		c.JSON(http.StatusUnauthorized, gin.H{
			"code": 401,
			"msg":  "口令错误",
			"data": nil,
		})
		c.Abort()
	}
}

// VerifyPassword 验证密码接口
func (s *Server) VerifyPassword(c *gin.Context) {
	var req struct {
		Password string `json:"password"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"code": 400,
			"msg":  "请求参数错误",
			"data": nil,
		})
		return
	}

	password := s.config.GetPassword()

	if password == "" || req.Password == password {
		c.JSON(http.StatusOK, gin.H{
			"code": 0,
			"msg":  "验证成功",
			"data": true,
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"code": 4010,
		"msg":  "口令错误",
		"data": false,
	})
}

// GetConfig returns one consistent snapshot, including the configured port.
func (s *Server) GetConfig(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"code": 0, "msg": "success", "data": s.config.Snapshot()})
}

// SaveConfig accepts both the existing full Web form and partial CLI changes.
// The listener port is deliberately preserved; changing it requires a restart.
func (s *Server) SaveConfig(c *gin.Context) {
	var req map[string]json.RawMessage
	if err := c.ShouldBindJSON(&req); err != nil || req == nil {
		c.JSON(http.StatusBadRequest, gin.H{"code": 400, "msg": "请求参数错误"})
		return
	}
	if err := s.config.Patch(req); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"code": 500, "msg": "保存配置失败: " + err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"code": 0, "msg": "配置保存成功", "data": nil})
}

// ReloadConfig 重新加载配置（供内部使用）
func ReloadConfig(cfg *config.Config) error {
	return cfg.Reload()
}

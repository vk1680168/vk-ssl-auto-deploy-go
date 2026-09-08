package api

import (
	"context"
	"net/http"
	"time"

	"vk-ssl-auto-deploy-go/internal/service"

	"github.com/gin-gonic/gin"
)

type webConsolePreparer interface {
	Prepare(context.Context, string) (*service.WebConsoleInfo, error)
}

// PrepareWebConsole 在后台所在服务器上查询地址并放行实际监听端口。
func (s *Server) PrepareWebConsole(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 90*time.Second)
	defer cancel()
	info, err := s.webConsole.Prepare(ctx, s.listenAddr)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"code": 500, "msg": err.Error()})
		return
	}
	// 读取实际配置中的口令；仅通过经过认证的响应返回，不写入服务日志。
	info.Password = s.config.GetPassword()
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"code": 0, "msg": "success", "data": info})
}

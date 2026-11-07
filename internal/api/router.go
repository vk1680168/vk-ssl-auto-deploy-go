package api

import (
	"embed"
	"html/template"
	"io/fs"
	"net/http"

	"vk-ssl-auto-deploy-go/internal/config"
	"vk-ssl-auto-deploy-go/internal/service"
	"vk-ssl-auto-deploy-go/internal/util"

	"github.com/gin-gonic/gin"
)

// Server HTTP服务器
type Server struct {
	config      *config.Config
	certService *service.CertService
	scheduler   *service.Scheduler
	wsHub       *WebSocketHub
	webFS       embed.FS
	updateSvc   *service.UpdateService
	healthAddr  string
	listenAddr  string
	webConsole  webConsolePreparer
}

// NewServer 创建新的HTTP服务器
func NewServer(cfg *config.Config, certSvc *service.CertService, sched *service.Scheduler, webFS embed.FS, currentVersion string) *Server {
	return &Server{
		config:      cfg,
		certService: certSvc,
		scheduler:   sched,
		wsHub:       NewWebSocketHub(),
		webFS:       webFS,
		updateSvc:   service.NewUpdateService(currentVersion),
		healthAddr:  "http://127.0.0.1:16001",
		listenAddr:  "0.0.0.0:16001",
		webConsole:  service.NewWebConsoleService(),
	}
}

// SetupRouter 设置路由
func (s *Server) SetupRouter() *gin.Engine {
	// 启动 WebSocket Hub
	go s.wsHub.Run()

	// 设置日志广播器
	util.SetBroadcaster(s.wsHub)

	// 设置Gin模式
	gin.SetMode(gin.ReleaseMode)

	r := gin.New()
	r.Use(gin.Recovery())
	r.Use(gin.Logger())

	// 加载嵌入的模板
	templ := template.Must(template.New("").ParseFS(s.webFS, "templates/*.html"))
	r.SetHTMLTemplate(templ)

	// 静态文件
	staticFS, _ := fs.Sub(s.webFS, "static")
	r.StaticFS("/static", http.FS(staticFS))

	// 首页
	r.GET("/", func(c *gin.Context) {
		c.HTML(http.StatusOK, "index.html", gin.H{
			"title": "success",
		})
	})

	// 管理后台页面
	r.GET("/admin", s.AdminPage)

	// WebSocket
	r.GET("/ws", func(c *gin.Context) {
		s.HandleWebSocket(c.Writer, c.Request)
	})

	// 证书 API 路由组
	certAPI := r.Group("/api/cert")
	{
		certAPI.GET("/status", s.AuthMiddleware(), s.GetStatus)
		certAPI.GET("/schedule-info", s.AuthMiddleware(), s.GetScheduleInfo)
		certAPI.GET("/execute", s.AuthMiddleware(), s.ExecuteDeployTask)
		certAPI.POST("/callback", s.HandleCertCallback)
		certAPI.GET("/callback/test", s.TestCallback)
	}

	// 管理 API 路由组
	adminAPI := r.Group("/admin/api")
	{
		adminAPI.POST("/cert/tasks", s.AuthMiddleware(), s.ExecuteDeployTask)
		adminAPI.GET("/cert/tasks/:id", s.AuthMiddleware(), s.GetCertTask)
		adminAPI.GET("/logs/ws", s.AuthMiddleware(), func(c *gin.Context) { s.HandleWebSocket(c.Writer, c.Request) })
		adminAPI.POST("/verify-password", s.VerifyPassword)
		adminAPI.GET("/config", s.AuthMiddleware(), s.GetConfig)
		adminAPI.POST("/config", s.AuthMiddleware(), s.SaveConfig)
		adminAPI.GET("/certs/local", s.AuthMiddleware(), s.GetLocalCerts)
		adminAPI.POST("/test-nginx", s.AuthMiddleware(), s.TestNginx)
		adminAPI.GET("/detect-nginx", s.AuthMiddleware(), s.DetectNginx)
		adminAPI.GET("/cert/download/:fileName", s.AuthMiddleware(), s.DownloadCert)
		adminAPI.POST("/cert/download/:fileName", s.AuthMiddleware(), s.DownloadCert)
		adminAPI.POST("/cert/delete", s.AuthMiddleware(), s.DeleteLocalCert)
		adminAPI.POST("/cert/delete-expired", s.AuthMiddleware(), s.DeleteExpiredCerts)
		adminAPI.GET("/cert/operations", s.AuthMiddleware(), s.GetCertOperations)
		adminAPI.POST("/cert/restore", s.AuthMiddleware(), s.RestoreLocalCert)
		adminAPI.POST("/nginx/scan-servers", s.AuthMiddleware(), s.ScanNginxServers)
		adminAPI.POST("/nginx/deploy-ssl", s.AuthMiddleware(), s.DeploySSLToNginx)
		adminAPI.GET("/nginx/deploy-records", s.AuthMiddleware(), s.GetDeployRecords)
		adminAPI.POST("/nginx/deploy-restore", s.AuthMiddleware(), s.RestoreDeployRecord)
		adminAPI.POST("/nginx/deploy-record/delete", s.AuthMiddleware(), s.DeleteDeployRecord)
		adminAPI.GET("/system/update/check", s.AuthMiddleware(), s.CheckSystemUpdate)
		adminAPI.POST("/system/update/execute", s.AuthMiddleware(), s.ExecuteSystemUpdate)
		adminAPI.GET("/system/update/state", s.AuthMiddleware(), s.GetSystemUpdateState)
		adminAPI.POST("/system/web-console", s.AuthMiddleware(), s.PrepareWebConsole)
	}

	return r
}

func (s *Server) SetHealthAddr(addr string) { s.healthAddr = addr }

func (s *Server) SetListenAddr(addr string) { s.listenAddr = addr }

package api

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"vk-ssl-auto-deploy-go/internal/service"
	"vk-ssl-auto-deploy-go/internal/util"
)

// GetLocalCerts 获取本地证书列表
func (s *Server) GetLocalCerts(c *gin.Context) {
	certs, err := s.certService.GetLocalCerts()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"code": 500,
			"msg":  "获取证书列表失败: " + err.Error(),
			"data": nil,
		})
		return
	}

	autoRenewalExpireTimeAvailable := true
	if len(certs) > 0 {
		// 远端证书记录包含自动续期截止时间；获取失败时仍返回本地证书列表，
		// 并通过可用状态通知页面不要将失败误报为“无限制”。
		expireTimes, remoteErr := s.certService.GetAutoRenewalExpireTimes()
		autoRenewalExpireTimeAvailable = enrichLocalCertsWithAutoRenewalExpireTimes(certs, expireTimes, remoteErr)
		if remoteErr != nil {
			util.LogWarning("[证书列表] 获取自动续期截止时间失败: %v", remoteErr)
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"code":                           0,
		"msg":                            "success",
		"data":                           certs,
		"autoRenewalExpireTimeAvailable": autoRenewalExpireTimeAvailable,
	})
}

func enrichLocalCertsWithAutoRenewalExpireTimes(certs []service.LocalCertInfo, expireTimes map[string]int64, err error) bool {
	if err != nil {
		return false
	}
	for i := range certs {
		certs[i].AutoRenewalExpireTime = expireTimes[certs[i].FileName]
	}
	return true
}

// TestNginx 测试Nginx配置
func (s *Server) TestNginx(c *gin.Context) {
	var req struct {
		NginxPath string `json:"nginxPath"`
	}
	c.ShouldBindJSON(&req)

	nginxService := s.certService.GetNginxService()

	var result *service.NginxResult
	if req.NginxPath != "" {
		result = nginxService.TestWithPath(req.NginxPath)
	} else {
		result = nginxService.Test()
	}

	if result.Success {
		c.JSON(http.StatusOK, gin.H{
			"code":   0,
			"msg":    result.Message,
			"output": result.Output,
			"data":   result,
		})
	} else {
		c.JSON(http.StatusOK, gin.H{
			"code":   500,
			"msg":    result.Message,
			"output": result.Output,
			"error":  result.Error,
		})
	}
}

// DetectNginx 自动检测Nginx路径
func (s *Server) DetectNginx(c *gin.Context) {
	nginxService := s.certService.GetNginxService()
	result := nginxService.DetectNginxPath()

	if result.Success {
		c.JSON(http.StatusOK, gin.H{
			"code":      0,
			"msg":       result.Message,
			"nginxPath": result.Output,
			"data":      gin.H{"nginxPath": result.Output},
		})
	} else {
		c.JSON(http.StatusOK, gin.H{
			"code": 500,
			"msg":  result.Message,
		})
	}
}

// DownloadCert 下载证书文件（ZIP格式）；POST 允许先修复无法读取的本地文件组。
func (s *Server) DownloadCert(c *gin.Context) {
	fileName := c.Param("fileName")
	if fileName == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"code": 400,
			"msg":  "文件名不能为空",
		})
		return
	}

	// 安全性检查：防止路径遍历
	if strings.Contains(fileName, "..") || strings.Contains(fileName, "/") || strings.Contains(fileName, "\\") {
		c.JSON(http.StatusBadRequest, gin.H{
			"code": 400,
			"msg":  "非法文件名",
		})
		return
	}

	// 与保存操作同步读取，后续压缩只使用这份已校验的内存快照。
	var files []service.CertFile
	var err error
	var repairToken string
	repair := c.Request.Method == http.MethodPost
	if repair {
		files, err = s.certService.RepairCertFiles(fileName, c.GetHeader("X-Cert-Repair-Token"))
	} else {
		files, repairToken, err = s.certService.PrepareCertDownload(fileName)
	}
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, service.ErrCertNotFound) {
			status = http.StatusNotFound
		}
		if errors.Is(err, service.ErrCertRepairConflict) {
			status = http.StatusConflict
		}
		c.JSON(status, gin.H{"code": status, "msg": err.Error(), "repairable": repairToken != "", "repairToken": repairToken})
		return
	}

	// 创建ZIP文件
	var buf bytes.Buffer
	zipWriter := zip.NewWriter(&buf)

	for _, file := range files {
		w, err := zipWriter.Create(file.Name)
		if err != nil {
			c.JSON(500, gin.H{"code": 500, "msg": "创建ZIP失败"})
			return
		}
		if _, err := w.Write(file.Data); err != nil {
			c.JSON(500, gin.H{"code": 500, "msg": "写入ZIP失败"})
			return
		}
	}
	if err := zipWriter.Close(); err != nil {
		c.JSON(500, gin.H{"code": 500, "msg": "完成ZIP失败"})
		return
	}
	c.Header("Content-Length", strconv.Itoa(buf.Len()))
	// 设置响应头
	c.Header("Content-Type", "application/zip")
	c.Header("Content-Disposition", "attachment; filename=\""+fileName+".zip\"")
	c.Data(http.StatusOK, "application/zip", buf.Bytes())
}

// AdminPage 渲染管理后台页面
func (s *Server) AdminPage(c *gin.Context) {
	c.HTML(http.StatusOK, "admin.html", gin.H{
		"title": "SSL证书管理后台",
	})
}

// HandleCertCallback 处理证书回调
func (s *Server) HandleCertCallback(c *gin.Context) {
	if !s.config.GetEnableAPI() {
		c.JSON(http.StatusForbidden, gin.H{
			"code": 4031,
			"msg":  "证书接收API未开启",
		})
		return
	}

	// 获取客户端IP
	clientIP := util.GetClientIP(c.Request)

	// 验证IP白名单
	whitelist := s.config.GetCallbackIPWhitelist()
	if !util.IsIPInWhitelist(clientIP, whitelist) {
		util.LogWarning("[IP白名单拦截] IP: %s 尝试访问但不在白名单中", clientIP)
		c.JSON(http.StatusForbidden, gin.H{
			"code": 4030,
			"msg":  "IP地址不在白名单中，访问被拒绝",
			"ip":   clientIP,
		})
		return
	}

	// 获取表单数据
	form, err := c.MultipartForm()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"code": 400,
			"msg":  "无法解析表单数据: " + err.Error(),
		})
		return
	}

	// 获取域名
	domains := form.Value["domain"]
	if len(domains) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{
			"code": 400,
			"msg":  "缺少domain参数",
		})
		return
	}

	domain := domains[0]
	util.LogInfo("[证书回调] 收到证书推送 - 域名: %s, IP: %s", domain, clientIP)

	// 获取证书文件
	files := form.File["file"]
	if len(files) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{
			"code": 400,
			"msg":  "缺少证书文件",
		})
		return
	}

	var certContent, keyContent string

	for _, fileHeader := range files {
		// 验证文件扩展名
		if !util.IsAllowedExtension(fileHeader.Filename) {
			util.LogWarning("[证书回调] 不允许的文件类型: %s", fileHeader.Filename)
			continue
		}

		// 验证文件大小
		if fileHeader.Size > util.MaxFileSize {
			util.LogWarning("[证书回调] 文件过大: %s (%d bytes)", fileHeader.Filename, fileHeader.Size)
			continue
		}

		// 读取文件内容
		file, err := fileHeader.Open()
		if err != nil {
			continue
		}

		data, err := io.ReadAll(file)
		file.Close()
		if err != nil {
			continue
		}

		// 验证文件内容
		if !util.ValidateFileContent(fileHeader.Filename, data) {
			util.LogWarning("[证书回调] 文件内容验证失败: %s", fileHeader.Filename)
			continue
		}

		// 根据扩展名分类
		ext := strings.ToLower(filepath.Ext(fileHeader.Filename))
		content := string(data)

		if ext == ".key" {
			keyContent = content
		} else if ext == ".crt" || ext == ".pem" {
			if certContent == "" {
				certContent = content
			}
		}
	}

	if certContent == "" || keyContent == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"code": 400,
			"msg":  "证书文件不完整，需要.crt/.pem和.key文件",
		})
		return
	}

	// 生成文件名
	fileName := service.GenerateFileName([]string{domain})

	// 保存证书文件
	if err := s.certService.SaveCertFiles(fileName, []string{domain}, certContent, keyContent, service.CertSaveOptions{}); err != nil {
		util.LogError("[证书回调] 保存证书失败: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"code": 500,
			"msg":  "保存证书失败: " + err.Error(),
		})
		return
	}

	// 重载Nginx
	nginxService := s.certService.GetNginxService()
	nginxResult := nginxService.Reload()

	// 执行回调命令
	nginxService.ExecuteCallbackCommands()

	util.LogSuccess("[证书回调] 证书保存成功 - 域名: %s", domain)

	c.JSON(http.StatusOK, gin.H{
		"code":        0,
		"msg":         "证书保存成功",
		"domain":      domain,
		"fileName":    fileName,
		"nginxReload": nginxResult.Success,
	})
}

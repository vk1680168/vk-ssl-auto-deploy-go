package api

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"vk-ssl-auto-deploy-go/internal/service"
	"vk-ssl-auto-deploy-go/internal/util"

	"github.com/gin-gonic/gin"
)

// ScanNginxServers 扫描nginx配置中的server块并与证书域名匹配
func (s *Server) ScanNginxServers(c *gin.Context) {
	var req struct {
		FileName string `json:"fileName"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.FileName == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"code": 400,
			"msg":  "缺少fileName参数",
		})
		return
	}

	if strings.Contains(req.FileName, "..") || strings.Contains(req.FileName, "/") || strings.Contains(req.FileName, "\\") {
		c.JSON(http.StatusBadRequest, gin.H{
			"code": 400,
			"msg":  "非法文件名",
		})
		return
	}

	certDir := s.certService.GetCertDir()
	certPath := filepath.Join(certDir, req.FileName+".crt")

	data, err := os.ReadFile(certPath)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"code": 500,
			"msg":  "读取证书文件失败: " + err.Error(),
		})
		return
	}

	certInfo, err := util.ParseCertificateInfo(string(data), req.FileName)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"code": 500,
			"msg":  "解析证书失败: " + err.Error(),
		})
		return
	}

	nginxService := s.certService.GetNginxService()

	nginxOutput, err := nginxService.DumpConfig()
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"code": 500,
			"msg":  "扫描Nginx配置失败: " + err.Error(),
		})
		return
	}

	blocks := nginxService.ParseServerBlocks(nginxOutput)
	service.MarkAutoRenew(blocks, certDir)

	scanResult := nginxService.MatchCertDomains(blocks, certInfo.Domains)
	baota := nginxService.DetectBaota(scanResult.Matched, scanResult.PartialMatched, scanResult.Unmatched)
	baotaMappingErr := service.ValidateBaotaMappings(blocks, scanResult.Matched)
	baotaMappingMessage := ""
	if baotaMappingErr != nil {
		baotaMappingMessage = baotaMappingErr.Error()
	}

	// 检查所有可部署站点配置文件是否可写
	allWritable := true
	for _, sites := range [][]service.NginxServerBlock{scanResult.Matched, scanResult.PartialMatched} {
		for _, m := range sites {
			if !m.Writable {
				allWritable = false
				break
			}
		}
		if !allWritable {
			break
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"code": 0,
		"msg":  "success",
		"data": gin.H{
			"certDomains":         certInfo.Domains,
			"matched":             scanResult.Matched,
			"partialMatched":      scanResult.PartialMatched,
			"unmatched":           scanResult.Unmatched,
			"allWritable":         allWritable,
			"baotaDetected":       baota.Detected,
			"baotaSiteCount":      baota.SiteCount,
			"nonBaotaSiteCount":   baota.NonBaotaSiteCount,
			"baotaDetectMessage":  baota.Message,
			"baotaMappingSafe":    baotaMappingErr == nil,
			"baotaMappingMessage": baotaMappingMessage,
		},
	})
}

// DeploySSLToNginx 将SSL证书部署到选定的nginx server块
func (s *Server) DeploySSLToNginx(c *gin.Context) {
	var req struct {
		FileName     string                     `json:"fileName"`
		Servers      []service.NginxServerBlock `json:"servers"`
		BaotaMapping bool                       `json:"baotaMapping"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"code": 400,
			"msg":  "请求参数错误: " + err.Error(),
		})
		return
	}

	if req.FileName == "" || len(req.Servers) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{
			"code": 400,
			"msg":  "缺少fileName或servers参数",
		})
		return
	}

	if strings.Contains(req.FileName, "..") || strings.Contains(req.FileName, "/") || strings.Contains(req.FileName, "\\") {
		c.JSON(http.StatusBadRequest, gin.H{
			"code": 400,
			"msg":  "非法文件名",
		})
		return
	}

	certDir := s.certService.GetCertDir()
	certPath := filepath.Join(certDir, req.FileName+".crt")
	certFilePath := filepath.Join(certDir, req.FileName+".pem")
	keyFilePath := filepath.Join(certDir, req.FileName+".key")

	if _, err := os.Stat(certFilePath); os.IsNotExist(err) {
		c.JSON(http.StatusOK, gin.H{
			"code": 500,
			"msg":  "证书文件不存在: " + certFilePath,
		})
		return
	}
	if _, err := os.Stat(keyFilePath); os.IsNotExist(err) {
		c.JSON(http.StatusOK, gin.H{
			"code": 500,
			"msg":  "密钥文件不存在: " + keyFilePath,
		})
		return
	}

	certData, err := os.ReadFile(certPath)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"code": 500,
			"msg":  "读取证书域名失败: " + err.Error(),
		})
		return
	}
	certInfo, err := util.ParseCertificateInfo(string(certData), req.FileName)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"code": 500,
			"msg":  "解析证书失败: " + err.Error(),
		})
		return
	}

	util.LogInfo("[SSL部署] 开始部署证书 %s 到 %d 个站点", req.FileName, len(req.Servers))

	nginxService := s.certService.GetNginxService()
	result := nginxService.DeploySSLToServers(certFilePath, keyFilePath, req.Servers, certDir, certInfo.Domains, req.BaotaMapping)

	if result.Success {
		c.JSON(http.StatusOK, gin.H{
			"code": 0,
			"msg":  result.Message,
			"data": gin.H{
				"modifiedFiles": strings.Split(result.Output, "\n"),
			},
		})
	} else {
		c.JSON(http.StatusOK, gin.H{
			"code":   500,
			"msg":    result.Message,
			"error":  result.Error,
			"output": result.Output,
		})
	}
}

// GetDeployRecords 获取部署记录列表
func (s *Server) GetDeployRecords(c *gin.Context) {
	nginxService := s.certService.GetNginxService()
	records := nginxService.ListDeployRecords()

	c.JSON(http.StatusOK, gin.H{
		"code": 0,
		"msg":  "success",
		"data": records,
	})
}

// RestoreDeployRecord 还原指定部署记录
func (s *Server) RestoreDeployRecord(c *gin.Context) {
	var req struct {
		ID string `json:"id"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.ID == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"code": 400,
			"msg":  "缺少id参数",
		})
		return
	}

	// 验证ID格式，防止路径遍历
	if strings.Contains(req.ID, "..") || strings.Contains(req.ID, "/") || strings.Contains(req.ID, "\\") {
		c.JSON(http.StatusBadRequest, gin.H{
			"code": 400,
			"msg":  "非法ID",
		})
		return
	}

	nginxService := s.certService.GetNginxService()
	result := nginxService.RestoreDeployRecord(req.ID)

	if result.Success {
		c.JSON(http.StatusOK, gin.H{
			"code": 0,
			"msg":  result.Message,
		})
	} else {
		c.JSON(http.StatusOK, gin.H{
			"code":   500,
			"msg":    result.Message,
			"error":  result.Error,
			"output": result.Output,
		})
	}
}

// DeleteDeployRecord 删除指定部署记录
func (s *Server) DeleteDeployRecord(c *gin.Context) {
	var req struct {
		ID string `json:"id"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.ID == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"code": 400,
			"msg":  "缺少id参数",
		})
		return
	}

	if strings.Contains(req.ID, "..") || strings.Contains(req.ID, "/") || strings.Contains(req.ID, "\\") {
		c.JSON(http.StatusBadRequest, gin.H{
			"code": 400,
			"msg":  "非法ID",
		})
		return
	}

	nginxService := s.certService.GetNginxService()
	result := nginxService.DeleteDeployRecord(req.ID)

	if result.Success {
		c.JSON(http.StatusOK, gin.H{
			"code": 0,
			"msg":  result.Message,
		})
	} else {
		c.JSON(http.StatusOK, gin.H{
			"code":  500,
			"msg":   result.Message,
			"error": result.Error,
		})
	}
}

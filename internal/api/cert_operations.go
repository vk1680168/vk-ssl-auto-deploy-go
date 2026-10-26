package api

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"vk-ssl-auto-deploy-go/internal/service"
)

func respondCertOperation(c *gin.Context, result *service.CertOperation) {
	code := 0
	if !result.Success {
		code = 5001
	}
	c.JSON(http.StatusOK, gin.H{"code": code, "msg": result.Message, "data": result})
}

func (s *Server) DeleteLocalCert(c *gin.Context) {
	var req struct {
		FileName string `json:"fileName" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"code": 400, "msg": "请求参数错误", "data": nil})
		return
	}
	respondCertOperation(c, s.certService.CertOperations().Delete(req.FileName, false, c.ClientIP()))
}

func (s *Server) DeleteExpiredCerts(c *gin.Context) {
	respondCertOperation(c, s.certService.CertOperations().Delete("", true, c.ClientIP()))
}

func (s *Server) GetCertOperations(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	size, _ := strconv.Atoi(c.DefaultQuery("pageSize", "20"))
	data, err := s.certService.CertOperations().ListDeletionRecords(page, size)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"code": 500, "msg": err.Error(), "data": nil})
		return
	}
	c.JSON(http.StatusOK, gin.H{"code": 0, "msg": "success", "data": data})
}

func (s *Server) RestoreLocalCert(c *gin.Context) {
	var req struct {
		BackupID string `json:"backupId" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"code": 400, "msg": "请求参数错误", "data": nil})
		return
	}
	respondCertOperation(c, s.certService.CertOperations().Restore(req.BackupID, c.ClientIP()))
}

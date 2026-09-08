package client

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"vk-ssl-auto-deploy-go/internal/config"
	"vk-ssl-auto-deploy-go/internal/util"
)

// BaseURL 无忧SSL API基础URL
const BaseURL = "https://openapi-ssl.openai-vip.com/http"

// WuyouAPIClient 无忧SSL API客户端
type WuyouAPIClient struct {
	config     *config.Config
	httpClient *http.Client
	baseURL    string
}

// NewWuyouAPIClient 创建新的API客户端
func NewWuyouAPIClient(cfg *config.Config) *WuyouAPIClient {
	return &WuyouAPIClient{
		config: cfg,
		httpClient: &http.Client{
			Timeout: 60 * time.Second,
		},
		baseURL: BaseURL,
	}
}

// CertListRequest 获取证书列表请求
type CertListRequest struct {
	PageIndex int    `json:"pageIndex"`
	PageSize  int    `json:"pageSize"`
	Status    int    `json:"status"`
	Key       string `json:"key"`
	Domains   string `json:"domains,omitempty"`
}

// CertListResponse 获取证书列表响应
type CertListResponse struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data struct {
		Total int        `json:"total"`
		Rows  []CertItem `json:"rows"`
	} `json:"data"`
}

// CertItem 证书列表项
type CertItem struct {
	ID                    string   `json:"_id"`
	Domains               []string `json:"domains"`
	ExpireTime            int64    `json:"exp_time"`
	AutoRenewalExpireTime int64    `json:"auto_renewal_expire_time"`
}

// CertDownloadRequest 批量下载证书请求
type CertDownloadRequest struct {
	CertIDs []string `json:"certIds"`
	Type    string   `json:"type"`
	Key     string   `json:"key"`
}

// CertDownloadResponse 批量下载证书响应
type CertDownloadResponse struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data struct {
		Total int            `json:"total"`
		Certs []DownloadCert `json:"certs"`
	} `json:"data"`
}

// DownloadCert 下载的证书数据
type DownloadCert struct {
	ID       string   `json:"_id"`
	Domains  []string `json:"domains"`
	CertData struct {
		Pem string `json:"pem"`
		Key string `json:"key"`
	} `json:"cert_data"`
}

// GetCertList 获取证书列表
func (c *WuyouAPIClient) GetCertList(pageIndex, pageSize int) (*CertListResponse, error) {
	return c.getCertList(pageIndex, pageSize, true)
}

// GetAllCertList 获取未按配置域名过滤的证书列表
func (c *WuyouAPIClient) GetAllCertList(pageIndex, pageSize int) (*CertListResponse, error) {
	return c.getCertList(pageIndex, pageSize, false)
}

func (c *WuyouAPIClient) getCertList(pageIndex, pageSize int, filterConfiguredDomains bool) (*CertListResponse, error) {
	util.LogInfo("[API调用] 获取证书列表 - 页码: %d, 每页: %d", pageIndex, pageSize)

	req := CertListRequest{
		PageIndex: pageIndex,
		PageSize:  pageSize,
		Status:    3, // 已签发
		Key:       c.config.GetKey(),
	}

	if filterConfiguredDomains {
		// 证书更新任务只处理配置中指定的域名。
		domains := c.config.GetDomains()
		if len(domains) > 0 {
			req.Domains = strings.Join(domains, ",")
		}
	}

	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Post(c.baseURL+"/api/listCert", "application/json", bytes.NewReader(body))
	if err != nil {
		util.LogError("[API错误] 获取证书列表失败: %v", err)
		return nil, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	var result CertListResponse
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, err
	}

	if result.Code == 0 {
		util.LogSuccess("[API响应] 获取证书列表成功 - 共 %d 条记录", result.Data.Total)
	} else {
		util.LogError("[API错误] 获取证书列表失败: %s", result.Msg)
	}

	return &result, nil
}

// DownloadCerts 批量下载证书
func (c *WuyouAPIClient) DownloadCerts(certIDs []string) (*CertDownloadResponse, error) {
	if len(certIDs) == 0 {
		return nil, errors.New("证书ID列表为空")
	}

	if len(certIDs) > 100 {
		return nil, fmt.Errorf("单次下载证书数量不能超过100个，当前: %d", len(certIDs))
	}

	util.LogInfo("[API调用] 批量下载证书 - 数量: %d", len(certIDs))

	req := CertDownloadRequest{
		CertIDs: certIDs,
		Type:    "nginx",
		Key:     c.config.GetKey(),
	}

	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Post(c.baseURL+"/api/certDownload", "application/json", bytes.NewReader(body))
	if err != nil {
		util.LogError("[API错误] 批量下载证书失败: %v", err)
		return nil, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	var result CertDownloadResponse
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, err
	}

	if result.Code == 0 {
		util.LogSuccess("[API响应] 批量下载证书成功 - %d 个证书", result.Data.Total)
	} else {
		util.LogError("[API错误] 批量下载证书失败: %s", result.Msg)
	}

	return &result, nil
}

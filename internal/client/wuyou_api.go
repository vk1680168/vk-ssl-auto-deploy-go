package client

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"vk-ssl-auto-deploy-go/internal/config"
	"vk-ssl-auto-deploy-go/internal/util"
)

// WuyouAPIClient 无忧SSL API客户端
type WuyouAPIClient struct {
	config        *config.Config
	httpClient    *http.Client
	baseURLs      []string
	preferredHost atomic.Int32
}

// NewWuyouAPIClient 创建新的API客户端
func NewWuyouAPIClient(cfg *config.Config) *WuyouAPIClient {
	return &WuyouAPIClient{
		config: cfg,
		httpClient: &http.Client{
			Timeout: 60 * time.Second,
		},
		// 按优先级排列，新增备用地址时追加到末尾。
		baseURLs: []string{
			"https://openapi-ssl.openai-vip.com/http",
			"https://6.api.vk168.top/http",
		},
	}
}

type apiResponse interface {
	successful() bool
}

func (r *CertListResponse) successful() bool     { return r.Code == 0 }
func (r *CertDownloadResponse) successful() bool { return r.Code == 0 }

// postJSON 从上次成功的地址开始，网络异常、超时或 HTTP 5xx 时最多轮询一圈。
func (c *WuyouAPIClient) postJSON(path string, req any, result apiResponse) error {
	if len(c.baseURLs) == 0 {
		return errors.New("无可用的 SSL API 地址")
	}
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}

	var lastErr error
	start := int(c.preferredHost.Load())
	for offset := range c.baseURLs {
		index := (start + offset) % len(c.baseURLs)
		baseURL := c.baseURLs[index]
		resp, err := c.httpClient.Post(baseURL+path, "application/json", bytes.NewReader(body))
		if err != nil {
			if resp != nil { // 重定向被拒绝
				return err
			}
			lastErr = err
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			resp.Body.Close()
			lastErr = fmt.Errorf("%s%s 返回 HTTP %s", baseURL, path, resp.Status)
			if resp.StatusCode < 500 || resp.StatusCode >= 600 {
				return lastErr
			}
			continue
		}

		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		// 区分显式的 code: 0 与缺失或为 null 的业务码。
		var status struct {
			Code *int `json:"code"`
		}
		if err := json.Unmarshal(data, &status); err != nil {
			return err
		}
		if status.Code == nil {
			return errors.New("SSL API 响应缺少有效的 code 字段")
		}
		if err := json.Unmarshal(data, result); err != nil {
			return err
		}
		if result.successful() {
			c.preferredHost.Store(int32(index))
		}
		return nil
	}
	return lastErr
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

	var result CertListResponse
	if err := c.postJSON("/api/listCert", req, &result); err != nil {
		util.LogError("[API错误] 获取证书列表失败: %v", err)
		return nil, err
	}

	if result.successful() {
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

	var result CertDownloadResponse
	if err := c.postJSON("/api/certDownload", req, &result); err != nil {
		util.LogError("[API错误] 批量下载证书失败: %v", err)
		return nil, err
	}

	if result.successful() {
		util.LogSuccess("[API响应] 批量下载证书成功 - %d 个证书", result.Data.Total)
	} else {
		util.LogError("[API错误] 批量下载证书失败: %s", result.Msg)
	}

	return &result, nil
}

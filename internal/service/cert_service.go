package service

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"vk-ssl-auto-deploy-go/internal/client"
	"vk-ssl-auto-deploy-go/internal/config"
	"vk-ssl-auto-deploy-go/internal/util"
)

const remoteCertListPageSize = 10000

type certAPIClient interface {
	GetCertList(pageIndex, pageSize int) (*client.CertListResponse, error)
	GetAllCertList(pageIndex, pageSize int) (*client.CertListResponse, error)
	DownloadCerts(certIDs []string) (*client.CertDownloadResponse, error)
}

// CertService 证书服务
type CertService struct {
	config       *config.Config
	apiClient    certAPIClient
	nginxService *NginxService

	isRunning bool
	mu        sync.Mutex
	lockFile  string
	tasks     map[string]*CertTask
	taskOrder []string
}

// NewCertService 创建证书服务
func NewCertService(cfg *config.Config) *CertService {
	return &CertService{
		config:       cfg,
		apiClient:    client.NewWuyouAPIClient(cfg),
		nginxService: NewNginxService(cfg),
		lockFile:     ".cert-deploy.lock",
	}
}

// GetNginxService 获取Nginx服务
func (s *CertService) GetNginxService() *NginxService {
	return s.nginxService
}

// DeployResult 部署任务结果
type DeployResult struct {
	Success   bool             `json:"success"`
	Message   string           `json:"message"`
	StartTime time.Time        `json:"startTime"`
	EndTime   time.Time        `json:"endTime"`
	Duration  int              `json:"duration"`
	Stats     DeployStats      `json:"stats"`
	Details   []CertDeployInfo `json:"details"`
	Nginx     *NginxResult     `json:"nginx,omitempty"`
	Error     string           `json:"error,omitempty"`
	Callbacks []NginxResult    `json:"callbacks,omitempty"`
}

// DeployStats 部署统计
type DeployStats struct {
	TotalCerts      int `json:"totalCerts"`
	CheckedCerts    int `json:"checkedCerts"`
	NeedUpdateCerts int `json:"needUpdateCerts"`
	DownloadedCerts int `json:"downloadedCerts"`
	FailedCerts     int `json:"failedCerts"`
}

// CertDeployInfo 证书部署信息
type CertDeployInfo struct {
	CertID        string   `json:"certId"`
	Domains       []string `json:"domains"`
	FileName      string   `json:"fileName"`
	Reason        string   `json:"reason"`
	RemainingDays int      `json:"remainingDays"`
	Success       bool     `json:"success"`
	SavedFiles    []string `json:"savedFiles,omitempty"`
	Error         string   `json:"error,omitempty"`
}

// LocalCertInfo 本地证书信息
type LocalCertInfo struct {
	FileName              string    `json:"fileName"`
	Domain                string    `json:"domain"`
	Domains               []string  `json:"domains"`
	Issuer                string    `json:"issuer"`
	NotBefore             time.Time `json:"notBefore"`
	NotAfter              time.Time `json:"notAfter"`
	RemainingDays         int       `json:"remainingDays"`
	Status                string    `json:"status"`
	AutoRenewalExpireTime int64     `json:"auto_renewal_expire_time,omitempty"`
}

// GetAutoRenewalExpireTimes 获取远端证书对应的自动续期截止时间。
// 返回值以本地证书文件名为键，便于与本地证书列表关联。
func (s *CertService) GetAutoRenewalExpireTimes() (map[string]int64, error) {
	selected := make(map[string]client.CertItem)
	received := 0

	for pageIndex := 1; ; pageIndex++ {
		resp, err := s.apiClient.GetAllCertList(pageIndex, remoteCertListPageSize)
		if err != nil {
			return nil, err
		}
		if resp.Code != 0 {
			return nil, fmt.Errorf("获取证书列表失败: %s", resp.Msg)
		}

		selectLatestRemoteCerts(selected, resp.Data.Rows)
		received += len(resp.Data.Rows)
		if len(resp.Data.Rows) == 0 || received >= resp.Data.Total {
			break
		}
	}

	expireTimes := make(map[string]int64, len(selected))
	for fileName, cert := range selected {
		expireTimes[fileName] = cert.AutoRenewalExpireTime
	}
	return expireTimes, nil
}

// selectLatestRemoteCerts 为同一本地文件名保留远端过期时间最晚的证书记录。
func selectLatestRemoteCerts(selected map[string]client.CertItem, certs []client.CertItem) {
	for _, cert := range certs {
		fileName := GenerateFileName(cert.Domains)
		current, exists := selected[fileName]
		if !exists || cert.ExpireTime > current.ExpireTime {
			selected[fileName] = cert
		}
	}
}

// IsRunning 检查任务是否正在运行
func (s *CertService) IsRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.isRunning
}

// acquireLock 尝试获取文件锁
func (s *CertService) acquireLock() bool {
	lockPath := filepath.Join(filepath.Dir(s.config.GetFilePath()), s.lockFile)
	lockTimeout := 10 * time.Minute

	// 检查锁文件是否存在
	info, err := os.Stat(lockPath)
	if err == nil {
		// 检查锁文件是否超时
		lockAge := time.Since(info.ModTime())
		if lockAge > lockTimeout {
			// 锁已超时，删除旧锁
			util.LogWarning("[文件锁] 检测到超时的锁文件，已清理")
			os.Remove(lockPath)
		} else {
			// 锁仍然有效
			util.LogDim("[文件锁] 其他实例正在执行任务，跳过")
			return false
		}
	}

	// 创建锁文件
	lockData := map[string]interface{}{
		"pid":       os.Getpid(),
		"startTime": time.Now().Format(time.RFC3339),
		"hostname":  getHostname(),
	}
	data, _ := json.MarshalIndent(lockData, "", "  ")
	f, err := os.OpenFile(lockPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		util.LogError("[文件锁] 获取锁失败: %v", err)
		return false
	}
	_, err = f.Write(data)
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		os.Remove(lockPath)
		return false
	}

	util.LogDim("[文件锁] 成功获取锁")
	return true
}

// releaseLock 释放文件锁
func (s *CertService) releaseLock() {
	lockPath := filepath.Join(filepath.Dir(s.config.GetFilePath()), s.lockFile)
	if err := os.Remove(lockPath); err != nil && !os.IsNotExist(err) {
		util.LogError("[文件锁] 释放锁失败: %v", err)
	} else {
		util.LogDim("[文件锁] 锁已释放")
	}
}

func getHostname() string {
	hostname, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	return hostname
}

// GenerateFileName 根据域名列表生成文件名
func GenerateFileName(domains []string) string {
	if len(domains) == 0 {
		return "unknown"
	}

	// 移除通配符并排序
	cleanDomains := make([]string, 0, len(domains))
	for _, d := range domains {
		clean := strings.TrimPrefix(d, "*.")
		cleanDomains = append(cleanDomains, clean)
	}
	sort.Strings(cleanDomains)
	mainDomain := cleanDomains[0]

	// 统计不同的主域名
	uniqueDomains := make(map[string]bool)
	for _, d := range cleanDomains {
		uniqueDomains[d] = true
	}

	if len(uniqueDomains) == 1 {
		return mainDomain
	}
	return fmt.Sprintf("%s-%d", mainDomain, len(uniqueDomains))
}

// GetCertDir 获取证书保存目录
func (s *CertService) GetCertDir() string {
	certDir := s.config.GetCertSaveDir()
	if !filepath.IsAbs(certDir) {
		certDir = filepath.Join(filepath.Dir(s.config.GetFilePath()), certDir)
	}
	return certDir
}

// SaveCertFiles 保存证书文件
func (s *CertService) SaveCertFiles(fileName, certContent, keyContent string) error {
	nginxDeploymentMu.Lock()
	defer nginxDeploymentMu.Unlock()
	if fileName == "" || strings.Contains(fileName, "..") || strings.ContainsAny(fileName, "/\\") {
		return fmt.Errorf("非法证书文件名")
	}
	if strings.TrimSpace(certContent) == "" || strings.TrimSpace(keyContent) == "" {
		return fmt.Errorf("证书或私钥内容为空")
	}
	certDir := s.GetCertDir()

	// 确保目录存在
	if err := os.MkdirAll(certDir, 0755); err != nil {
		return err
	}

	// 保存三个文件
	crtFile := filepath.Join(certDir, fileName+".crt")
	keyFile := filepath.Join(certDir, fileName+".key")
	pemFile := filepath.Join(certDir, fileName+".pem")

	if err := os.WriteFile(crtFile, []byte(certContent), 0644); err != nil {
		return err
	}
	if err := os.WriteFile(keyFile, []byte(keyContent), 0600); err != nil {
		return err
	}
	if err := os.WriteFile(pemFile, []byte(certContent), 0644); err != nil {
		return err
	}

	util.LogSuccess("[证书保存] %s.crt, %s.key, %s.pem", fileName, fileName, fileName)
	return nil
}

// GetLocalCertRemainingDays 获取本地证书剩余天数
func (s *CertService) GetLocalCertRemainingDays(fileName string) int {
	certDir := s.GetCertDir()
	certPath := filepath.Join(certDir, fileName+".crt")

	data, err := os.ReadFile(certPath)
	if err != nil {
		return -1
	}

	info, err := util.ParseCertificateInfo(string(data), fileName)
	if err != nil {
		return -1
	}

	return info.RemainingDays
}

// GetLocalCerts 获取本地证书列表
func (s *CertService) GetLocalCerts() ([]LocalCertInfo, error) {
	certDir := s.GetCertDir()

	entries, err := os.ReadDir(certDir)
	if os.IsNotExist(err) {
		return []LocalCertInfo{}, nil
	}
	if err != nil {
		return nil, err
	}

	var certs []LocalCertInfo

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".crt") {
			continue
		}

		fileName := strings.TrimSuffix(entry.Name(), ".crt")
		certPath := filepath.Join(certDir, entry.Name())

		data, err := os.ReadFile(certPath)
		if err != nil {
			continue
		}

		info, err := util.ParseCertificateInfo(string(data), fileName)
		if err != nil {
			continue
		}

		certs = append(certs, LocalCertInfo{
			FileName:      fileName,
			Domain:        info.Domain,
			Domains:       info.Domains,
			Issuer:        info.Issuer,
			NotBefore:     info.NotBefore,
			NotAfter:      info.NotAfter,
			RemainingDays: info.RemainingDays,
			Status:        info.Status,
		})
	}

	// 按剩余天数排序
	sort.Slice(certs, func(i, j int) bool {
		return certs[i].RemainingDays < certs[j].RemainingDays
	})

	return certs, nil
}

// ExecuteDeployTask 执行证书自动部署任务
func (s *CertService) ExecuteDeployTask() *DeployResult {
	id, err := s.beginTask()
	if err != nil {
		return &DeployResult{Message: err.Error()}
	}
	return s.runDeployTask(id)
}

func (s *CertService) runDeployTask(id string) (result *DeployResult) {
	startTime := time.Now()
	util.LogInfo("────────────────────────────────────────────────────────────")
	util.LogInfo("\n[任务开始] %s\n", startTime.Format("2006-01-02 15:04:05"))
	util.LogInfo("────────────────────────────────────────────────────────────")

	result = &DeployResult{
		StartTime: startTime,
		Stats:     DeployStats{},
		Details:   []CertDeployInfo{},
	}

	defer func() {
		if recovered := recover(); recovered != nil {
			result.Success = false
			result.Message = fmt.Sprintf("任务异常: %v", recovered)
		}
		result.EndTime = time.Now()
		result.Duration = int(result.EndTime.Sub(result.StartTime).Seconds())

		util.LogInfo("────────────────────────────────────────────────────────────")
		util.LogInfo("\n[任务结束] %s", result.EndTime.Format("2006-01-02 15:04:05"))
		util.LogInfo("[任务耗时] %d 秒\n", result.Duration)
		util.LogInfo("────────────────────────────────────────────────────────────")
		s.finishTask(id, result)
	}()

	// 步骤1：获取证书列表
	util.LogInfo("\n[步骤1] 获取证书列表...")
	certListResp, err := s.apiClient.GetCertList(1, 10000)
	if err != nil {
		result.Message = fmt.Sprintf("获取证书列表失败: %v", err)
		result.Error = err.Error()
		return result
	}

	if certListResp.Code != 0 {
		result.Message = fmt.Sprintf("获取证书列表失败: %s", certListResp.Msg)
		return result
	}

	certList := certListResp.Data.Rows
	result.Stats.TotalCerts = len(certList)
	util.LogSuccess("[步骤1] 共获取 %d 个证书\n", len(certList))

	if len(certList) == 0 {
		result.Success = true
		result.Message = "没有需要处理的证书"
		return result
	}

	// 步骤2：检查本地证书，筛选需要更新的证书
	s.updateTask(id, "checking", result.Stats)
	util.LogInfo("[步骤2] 检查本地证书有效期...")
	type certStatus struct {
		cert          client.CertItem
		fileName      string
		remainingDays int
	}

	certStatusList := make([]certStatus, 0, len(certList))

	for _, cert := range certList {
		result.Stats.CheckedCerts++
		fileName := GenerateFileName(cert.Domains)
		remainingDays := s.GetLocalCertRemainingDays(fileName)

		certStatusList = append(certStatusList, certStatus{
			cert:          cert,
			fileName:      fileName,
			remainingDays: remainingDays,
		})
	}

	// 按有效期排序
	sort.Slice(certStatusList, func(i, j int) bool {
		if certStatusList[i].remainingDays == -1 && certStatusList[j].remainingDays == -1 {
			return false
		}
		if certStatusList[i].remainingDays == -1 {
			return false
		}
		if certStatusList[j].remainingDays == -1 {
			return true
		}
		return certStatusList[i].remainingDays > certStatusList[j].remainingDays
	})

	// 筛选需要更新的证书
	var certsToUpdate []client.CertItem

	for _, cs := range certStatusList {
		if cs.remainingDays == -1 {
			util.LogWarning("[需要下载] %s - 本地证书不存在", cs.fileName)
			certsToUpdate = append(certsToUpdate, cs.cert)
			result.Details = append(result.Details, CertDeployInfo{
				CertID:        cs.cert.ID,
				Domains:       cs.cert.Domains,
				FileName:      cs.fileName,
				Reason:        "本地证书不存在",
				RemainingDays: -1,
			})
		} else if cs.remainingDays < 14 {
			util.LogWarning("[需要更新] %s - 剩余有效期: %d 天", cs.fileName, cs.remainingDays)
			certsToUpdate = append(certsToUpdate, cs.cert)
			result.Details = append(result.Details, CertDeployInfo{
				CertID:        cs.cert.ID,
				Domains:       cs.cert.Domains,
				FileName:      cs.fileName,
				Reason:        fmt.Sprintf("有效期不足14天（剩余%d天）", cs.remainingDays),
				RemainingDays: cs.remainingDays,
			})
		} else {
			util.LogDim("[无需更新] %s - 剩余有效期: %d 天", cs.fileName, cs.remainingDays)
		}
	}

	result.Stats.NeedUpdateCerts = len(certsToUpdate)
	util.LogSuccess("[步骤2] 需要更新 %d 个证书\n", len(certsToUpdate))

	if len(certsToUpdate) == 0 {
		result.Success = true
		result.Message = "所有证书均在有效期内，无需更新"
		return result
	}

	// 步骤3：分批下载证书
	util.LogInfo("[步骤3] 开始下载证书...")
	batchSize := 100
	var batches [][]client.CertItem

	for i := 0; i < len(certsToUpdate); i += batchSize {
		end := i + batchSize
		if end > len(certsToUpdate) {
			end = len(certsToUpdate)
		}
		batches = append(batches, certsToUpdate[i:end])
	}

	util.LogInfo("[步骤3] 共分 %d 批下载", len(batches))
	s.updateTask(id, "downloading", result.Stats)

	for batchIndex, batch := range batches {
		batchSuccessBefore, batchFailedBefore := result.Stats.DownloadedCerts, result.Stats.FailedCerts
		util.LogInfo("\n[批次 %d/%d] 下载 %d 个证书...", batchIndex+1, len(batches), len(batch))

		certIDs := make([]string, len(batch))
		for i, cert := range batch {
			certIDs[i] = cert.ID
		}

		downloadResp, downloadErr := s.apiClient.DownloadCerts(certIDs)
		returned := make(map[string]client.DownloadCert)
		duplicates := make(map[string]bool)
		if downloadErr == nil {
			if downloadResp == nil {
				downloadErr = fmt.Errorf("下载响应为空")
			} else if downloadResp.Code != 0 {
				downloadErr = fmt.Errorf("%s", downloadResp.Msg)
			} else {
				for _, cert := range downloadResp.Data.Certs {
					if _, exists := returned[cert.ID]; exists {
						duplicates[cert.ID] = true
					}
					returned[cert.ID] = cert
				}
			}
		}
		for _, requested := range batch {
			err := downloadErr
			cert, exists := returned[requested.ID]
			if err == nil && (!exists || duplicates[requested.ID]) {
				err = fmt.Errorf("响应缺少证书或重复返回证书ID: %s", requested.ID)
			}
			fileName := GenerateFileName(requested.Domains)
			if err == nil {
				err = s.SaveCertFiles(fileName, cert.CertData.Pem, cert.CertData.Key)
			}
			if err != nil {
				result.Stats.FailedCerts++
				util.LogError("[下载/保存失败] %s - %v", fileName, err)
			} else {
				result.Stats.DownloadedCerts++
			}
			for i := range result.Details {
				if result.Details[i].CertID != requested.ID {
					continue
				}
				result.Details[i].Success = err == nil
				if err != nil {
					result.Details[i].Error = err.Error()
				} else {
					result.Details[i].SavedFiles = []string{fileName + ".crt", fileName + ".key", fileName + ".pem"}
				}
				break
			}
			s.updateTask(id, "downloading", result.Stats)
		}
		if failed := result.Stats.FailedCerts - batchFailedBefore; failed > 0 {
			util.LogWarning("[批次 %d/%d] 成功下载 %d 个证书，失败 %d 个", batchIndex+1, len(batches), result.Stats.DownloadedCerts-batchSuccessBefore, failed)
		} else {
			util.LogSuccess("[批次 %d/%d] 成功下载 %d 个证书", batchIndex+1, len(batches), result.Stats.DownloadedCerts-batchSuccessBefore)
		}
		processed := result.Stats.DownloadedCerts + result.Stats.FailedCerts
		util.LogInfo("[证书处理] %d%%（已处理 %d/%d，成功 %d，失败 %d）", processed*100/result.Stats.NeedUpdateCerts, processed, result.Stats.NeedUpdateCerts, result.Stats.DownloadedCerts, result.Stats.FailedCerts)
	}

	util.LogSuccess("\n[步骤3] 证书下载完成 - 成功: %d, 失败: %d\n",
		result.Stats.DownloadedCerts, result.Stats.FailedCerts)

	// 步骤4：重载Nginx
	s.updateTask(id, "deploying", result.Stats)
	if result.Stats.DownloadedCerts > 0 {
		util.LogInfo("[步骤4] 重载Nginx配置...")
		nginxResult := s.nginxService.Reload()
		result.Nginx = nginxResult

		switch nginxResult.Code {
		case NginxCodeSkipped:
			util.LogDim("[步骤4] Nginx跳过重载\n")
		case NginxCodeSuccess:
			util.LogSuccess("[步骤4] Nginx重载成功\n")
		default:
			util.LogError("[步骤4] Nginx重载失败\n")
		}

		// 执行回调命令
		result.Callbacks = s.nginxService.ExecuteCallbackCommands()
	}

	result.Success = result.Stats.FailedCerts == 0
	if result.Nginx != nil && result.Nginx.Code != NginxCodeSkipped && !result.Nginx.Success {
		result.Success = false
	}
	for _, callback := range result.Callbacks {
		if !callback.Success {
			result.Success = false
		}
	}
	result.Message = fmt.Sprintf("任务完成 - 成功更新 %d 个证书，失败 %d 个", result.Stats.DownloadedCerts, result.Stats.FailedCerts)
	if !result.Success {
		result.Message += "；存在失败，请检查下载、Nginx或回调日志"
	}

	return result
}

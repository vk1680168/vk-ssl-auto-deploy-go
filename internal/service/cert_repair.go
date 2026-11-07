package service

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"vk-ssl-auto-deploy-go/internal/client"
	"vk-ssl-auto-deploy-go/internal/util"
)

var ErrCertRepairConflict = errors.New("证书文件或保存目录已变更，请重新点击下载")

// PrepareCertDownload 在读取失败时返回与本次目录、文件内容和权限绑定的修复凭据。
// GET 与自动修复 POST 之间发生删除、修改或配置切换时，旧凭据不能用于替换。
func (s *CertService) PrepareCertDownload(fileName string) ([]CertFile, string, error) {
	nginxDeploymentMu.Lock()
	defer nginxDeploymentMu.Unlock()
	certDir := s.GetCertDir()
	files, readErr := readCertFilesLocked(certDir, fileName)
	if readErr == nil {
		return files, "", nil
	}
	// 自动替换采用更严格的文件名约束，但保留已有完整文件组的下载兼容性。
	if !validCertGroupName(fileName) {
		return nil, "", readErr
	}
	state, err := readCertRepairState(certDir, fileName)
	if err != nil {
		return nil, "", fmt.Errorf("%v；无法安全读取待修复文件: %w", readErr, err)
	}
	return nil, state.token(certDir, fileName), readErr
}

// RepairCertFiles 在本地文件无法下载时，重新拉取这一组证书并返回可打包的快照。
// 不受剩余 14 天更新门槛限制；相同版本也重新保存，但仍拒绝无效或更旧的证书。
func (s *CertService) RepairCertFiles(fileName, repairToken string) (files []CertFile, err error) {
	if !validCertGroupName(fileName) {
		return nil, fmt.Errorf("非法证书文件名")
	}
	s.repairMu.Lock()
	defer s.repairMu.Unlock()

	// 固定本次操作的目录和文件状态，网络等待期间不占用部署锁。
	nginxDeploymentMu.Lock()
	certDir := s.GetCertDir()
	files, readErr := readCertFilesLocked(certDir, fileName)
	var original certRepairState
	var stateErr error
	if readErr != nil {
		original, stateErr = readCertRepairState(certDir, fileName)
	}
	nginxDeploymentMu.Unlock()
	if readErr == nil {
		return files, nil
	}
	util.LogWarning("[下载修复] %s - %v，尝试重新拉取", fileName, readErr)
	defer func() {
		if err != nil {
			err = fmt.Errorf("%v；自动重新拉取失败: %w", readErr, err)
			util.LogError("[下载修复] %s - %v", fileName, err)
		}
	}()
	if stateErr != nil {
		return nil, fmt.Errorf("无法安全读取待修复文件: %w", stateErr)
	}
	if repairToken == "" || repairToken != original.token(certDir, fileName) {
		return nil, ErrCertRepairConflict
	}
	if strings.TrimSpace(s.config.GetKey()) == "" {
		return nil, fmt.Errorf("未配置 API Key，请先在配置管理中填写")
	}

	domains := original.domains()
	requested, err := s.findRepairCert(fileName, domains)
	if err != nil {
		return nil, err
	}
	resp, err := s.apiClient.DownloadCerts([]string{requested.ID})
	if err != nil {
		return nil, fmt.Errorf("拉取证书失败: %w", err)
	}
	if resp == nil {
		return nil, fmt.Errorf("拉取证书响应为空")
	}
	if resp.Code != 0 {
		return nil, fmt.Errorf("拉取证书失败: %s", resp.Msg)
	}
	if len(resp.Data.Certs) != 1 || resp.Data.Certs[0].ID != requested.ID {
		return nil, fmt.Errorf("拉取响应未唯一返回指定证书: %s", requested.ID)
	}
	cert := resp.Data.Certs[0]

	// 网络请求不占用部署锁。保存前复查，避免覆盖等待期间已完成的更新或修复。
	nginxDeploymentMu.Lock()
	defer nginxDeploymentMu.Unlock()
	if s.GetCertDir() != certDir {
		return nil, fmt.Errorf("证书保存目录已变更，请重新点击下载")
	}
	if files, readErr := readCertFilesLocked(certDir, fileName); readErr == nil {
		return files, nil
	}
	current, err := readCertRepairState(certDir, fileName)
	if err != nil {
		return nil, fmt.Errorf("无法安全读取待修复文件: %w", err)
	}
	if !original.matches(current) {
		return nil, fmt.Errorf("修复期间证书文件已变更或被删除，已停止自动替换，请重新点击下载")
	}
	// 文件名会合并通配符，且多域名可能同名，替换后必须继续覆盖原有域名。
	domains = append(append([]string{}, requested.Domains...), domains...)
	if err = saveCertFilesLocked(certDir, fileName, domains, cert.CertData.Pem, cert.CertData.Key, CertSaveOptions{
		RejectOlder: true, ExpectedNotAfter: remoteTimestamp(requested.ExpireTime),
	}); err != nil {
		return nil, fmt.Errorf("校验或替换证书失败: %w", err)
	}
	files, err = readCertFilesLocked(certDir, fileName)
	if err == nil {
		util.LogSuccess("[下载修复] %s - 已重新拉取并替换 .crt/.key/.pem，继续下载", fileName)
	}
	return files, err
}

type certRepairFileState struct {
	data []byte
	mode os.FileMode
}

// 缺失文件不存入 map，以区别于现有但为空的文件。
type certRepairState map[string]certRepairFileState

// readCertRepairState 的调用方必须持有 nginxDeploymentMu。
func readCertRepairState(dir, fileName string) (certRepairState, error) {
	state := make(certRepairState)
	for _, ext := range certGroupExtensions {
		data, mode, err := readRegularCertFile(filepath.Join(dir, fileName+ext))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		state[ext] = certRepairFileState{data: data, mode: mode}
	}
	return state, nil
}

func (state certRepairState) matches(other certRepairState) bool {
	if len(state) != len(other) {
		return false
	}
	for ext, file := range state {
		current, exists := other[ext]
		if !exists || file.mode != current.mode || !bytes.Equal(file.data, current.data) {
			return false
		}
	}
	return true
}

func (state certRepairState) token(certDir, fileName string) string {
	hash := sha256.New()
	fmt.Fprintf(hash, "%q\n%q\n", filepath.Clean(certDir), fileName)
	for _, ext := range certGroupExtensions {
		file, exists := state[ext]
		fmt.Fprintf(hash, "%s:%t:%o:%s\n", ext, exists, file.mode, certHash(file.data))
	}
	return hex.EncodeToString(hash.Sum(nil))
}

// 优先保护与现有私钥配对的证书域名；复用私钥的不同证书都必须继续受到覆盖。
// 无可配对证书（例如私钥缺失）时，保留所有可解析证书的域名，避免任意舍弃覆盖范围。
func (state certRepairState) domains() []string {
	var fallback, pairedDomains []string
	fallbackSeen := make(map[string]bool)
	seen := make(map[string]bool)
	for _, ext := range []string{".crt", ".pem"} {
		if file, exists := state[ext]; exists {
			if cert, err := util.ParseCertificate(string(file.data)); err == nil && len(cert.DNSNames) > 0 {
				for _, domain := range cert.DNSNames {
					name := normalizeCertDomain(domain)
					if !fallbackSeen[name] {
						fallbackSeen[name] = true
						fallback = append(fallback, domain)
					}
				}
				if _, err := tls.X509KeyPair(file.data, state[".key"].data); err != nil {
					continue
				}
				for _, domain := range cert.DNSNames {
					name := normalizeCertDomain(domain)
					if !seen[name] {
						seen[name] = true
						pairedDomains = append(pairedDomains, domain)
					}
				}
			}
		}
	}
	if len(pairedDomains) > 0 {
		return pairedDomains
	}
	return fallback
}

func (s *CertService) findRepairCert(fileName string, domains []string) (client.CertItem, error) {
	var matches []client.CertItem
	received := 0
	for page := 1; ; page++ {
		// 用户下载的是本地列表中的证书，不应被自动更新任务的域名过滤排除。
		resp, err := s.apiClient.GetAllCertList(page, remoteCertListPageSize)
		if err != nil {
			return client.CertItem{}, fmt.Errorf("获取远端证书列表失败: %w", err)
		}
		if resp == nil {
			return client.CertItem{}, fmt.Errorf("远端证书列表响应为空")
		}
		if resp.Code != 0 {
			return client.CertItem{}, fmt.Errorf("获取远端证书列表失败: %s", resp.Msg)
		}
		for _, cert := range resp.Data.Rows {
			if cert.ID != "" && len(cert.Domains) > 0 && GenerateFileName(cert.Domains) == fileName {
				matches = append(matches, cert)
			}
		}
		received += len(resp.Data.Rows)
		if len(resp.Data.Rows) == 0 || received >= resp.Data.Total {
			break
		}
	}
	matches = dedupeRemoteCerts(matches)
	for _, cert := range matches {
		if certDomainKey(cert.Domains) == certDomainKey(domains) {
			return cert, nil
		}
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) == 0 {
		return client.CertItem{}, fmt.Errorf("远端未找到对应证书: %s", fileName)
	}
	return client.CertItem{}, fmt.Errorf("远端存在多组同名证书，无法确认原有域名，已停止自动替换: %s", fileName)
}

package service

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var ErrCertNotFound = errors.New("证书文件不存在")

// CertFile 保存一次读取到的证书文件内容，供下载打包使用。
type CertFile struct {
	Name string
	Data []byte
}

// ReadCertFiles 与保存操作共用锁，读取并校验完整文件组后返回内存快照。
// 下载允许导出过期证书，因此这里只校验配对及证书链一致性。
func (s *CertService) ReadCertFiles(fileName string) ([]CertFile, error) {
	nginxDeploymentMu.Lock()
	defer nginxDeploymentMu.Unlock()
	return readCertFilesLocked(s.GetCertDir(), fileName)
}

// readCertFilesLocked 的调用方必须持有 nginxDeploymentMu。
func readCertFilesLocked(certDir, fileName string) ([]CertFile, error) {
	if fileName == "" || strings.Contains(fileName, "..") || strings.ContainsAny(fileName, "/\\") {
		return nil, fmt.Errorf("非法证书文件名")
	}

	files := make([]CertFile, 0, 3)
	for _, ext := range []string{".crt", ".key", ".pem"} {
		name := fileName + ext
		data, err := os.ReadFile(filepath.Join(certDir, name))
		if ext == ".crt" && os.IsNotExist(err) {
			return nil, ErrCertNotFound
		}
		if err != nil || len(data) == 0 {
			return nil, fmt.Errorf("证书文件不完整或无法读取: %s", name)
		}
		files = append(files, CertFile{Name: name, Data: data})
	}

	crt, err := tls.X509KeyPair(files[0].Data, files[1].Data)
	if err != nil {
		return nil, fmt.Errorf("CRT证书与私钥校验失败: %w", err)
	}
	pem, err := tls.X509KeyPair(files[2].Data, files[1].Data)
	if err != nil {
		return nil, fmt.Errorf("PEM证书与私钥校验失败: %w", err)
	}
	if len(crt.Certificate) != len(pem.Certificate) {
		return nil, fmt.Errorf("CRT与PEM证书内容不一致")
	}
	for i := range crt.Certificate {
		if !bytes.Equal(crt.Certificate[i], pem.Certificate[i]) {
			return nil, fmt.Errorf("CRT与PEM证书内容不一致")
		}
	}
	return files, nil
}

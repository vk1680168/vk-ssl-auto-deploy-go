package util

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// 允许的证书文件扩展名白名单
var AllowedExtensions = []string{".pem", ".crt", ".key", ".der", ".jks", ".p7b", ".pfx", ".txt"}

// MaxFileSize 单个证书文件的最大大小限制（1MB）
const MaxFileSize = 1 * 1024 * 1024

// CertInfo 证书信息结构
type CertInfo struct {
	FileName      string    `json:"fileName"`
	Domain        string    `json:"domain"`
	Domains       []string  `json:"domains"`
	Issuer        string    `json:"issuer"`
	NotBefore     time.Time `json:"notBefore"`
	NotAfter      time.Time `json:"notAfter"`
	RemainingDays int       `json:"remainingDays"`
	Status        string    `json:"status"` // valid, warning, expired
}

// IsAllowedExtension 检查文件扩展名是否在白名单中
func IsAllowedExtension(filename string) bool {
	ext := strings.ToLower(filepath.Ext(filename))
	for _, allowed := range AllowedExtensions {
		if ext == allowed {
			return true
		}
	}
	return false
}

// ValidatePEM 验证PEM格式文件内容
func ValidatePEM(data []byte) bool {
	content := string(data)

	// 检查是否包含PEM格式的标记
	pemPattern := regexp.MustCompile(`-----BEGIN [A-Z0-9 ]+-----[\s\S]+-----END [A-Z0-9 ]+-----`)
	if !pemPattern.MatchString(content) {
		return false
	}

	// 检查常见的PEM类型标识符
	validPEMTypes := []string{
		"CERTIFICATE",
		"PRIVATE KEY",
		"RSA PRIVATE KEY",
		"EC PRIVATE KEY",
		"DSA PRIVATE KEY",
		"ENCRYPTED PRIVATE KEY",
		"CERTIFICATE REQUEST",
		"X509 CRL",
		"PUBLIC KEY",
		"RSA PUBLIC KEY",
		"DH PARAMETERS",
		"EC PARAMETERS",
	}

	hasValidType := false
	for _, pemType := range validPEMTypes {
		if strings.Contains(content, "-----BEGIN "+pemType+"-----") &&
			strings.Contains(content, "-----END "+pemType+"-----") {
			hasValidType = true
			break
		}
	}

	return hasValidType
}

// ValidateDER 验证DER格式文件内容
func ValidateDER(data []byte) bool {
	if len(data) < 4 {
		return false
	}

	// DER格式的ASN.1结构通常以30开头（SEQUENCE标记）
	if data[0] != 0x30 {
		return false
	}

	// 检查长度编码的合法性
	secondByte := data[1]
	if secondByte&0x80 != 0 {
		lengthOfLength := secondByte & 0x7f
		if lengthOfLength < 1 || lengthOfLength > 4 || len(data) < int(2+lengthOfLength) {
			return false
		}
	}

	return true
}

// ValidateFileContent 验证证书文件的内容合法性
func ValidateFileContent(filename string, data []byte) bool {
	ext := strings.ToLower(filepath.Ext(filename))

	switch ext {
	case ".pem", ".crt", ".key":
		return ValidatePEM(data)
	case ".der":
		return ValidateDER(data)
	case ".jks":
		return validateJKS(data)
	case ".p7b":
		return validateP7B(data)
	case ".pfx":
		return validatePFX(data)
	case ".txt":
		return validateTXT(data)
	default:
		return false
	}
}

func validateJKS(data []byte) bool {
	if len(data) < 32 {
		return false
	}

	// 检查标准 JKS 魔数：0xFEEDFEED
	isStandardJKS := data[0] == 0xfe && data[1] == 0xed && data[2] == 0xfe && data[3] == 0xed

	// 检查 JCEKS 魔数：0xCECECECE
	isJCEKS := data[0] == 0xce && data[1] == 0xce && data[2] == 0xce && data[3] == 0xce

	// 检查是否为 PKCS12 格式
	isPKCS12 := data[0] == 0x30 && (data[1] == 0x82 || data[1] == 0x80 || data[1] == 0x83 || data[1] == 0x84)

	return isStandardJKS || isJCEKS || isPKCS12
}

func validateP7B(data []byte) bool {
	if len(data) < 10 {
		return false
	}

	// 尝试检测 PEM 格式
	content := string(data)
	if strings.Contains(content, "-----BEGIN") || strings.Contains(content, "-----END") {
		return true
	}

	// 排除明显不是证书的文件类型
	if len(data) >= 4 {
		// JPEG
		if data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff {
			return false
		}
		// PNG
		if data[0] == 0x89 && data[1] == 0x50 && data[2] == 0x4e && data[3] == 0x47 {
			return false
		}
		// GIF
		if data[0] == 0x47 && data[1] == 0x49 && data[2] == 0x46 && data[3] == 0x38 {
			return false
		}
		// PDF
		if data[0] == 0x25 && data[1] == 0x50 && data[2] == 0x44 && data[3] == 0x46 {
			return false
		}
		// ZIP
		if data[0] == 0x50 && data[1] == 0x4b {
			return false
		}
	}

	return true
}

func validatePFX(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	return data[0] == 0x30 && (data[1] == 0x82 || data[1] == 0x80 || data[1] == 0x83 || data[1] == 0x84)
}

func validateTXT(data []byte) bool {
	if len(data) == 0 {
		return false
	}

	// 检查不可打印字符比例
	invalidCharCount := 0
	sampleSize := len(data)
	if sampleSize > 1000 {
		sampleSize = 1000
	}

	for i := 0; i < sampleSize; i++ {
		c := data[i]
		if c < 32 && c != 10 && c != 13 && c != 9 {
			invalidCharCount++
		}
	}

	// 如果不可打印字符超过10%，认为是二进制文件
	return float64(invalidCharCount)/float64(sampleSize) < 0.1
}

// ValidateFilePath 验证文件路径，防止路径遍历攻击
func ValidateFilePath(entryName string) bool {
	// 禁止包含父目录引用
	if strings.Contains(entryName, "..") {
		return false
	}

	// 禁止绝对路径
	if filepath.IsAbs(entryName) {
		return false
	}

	// 禁止以斜杠或反斜杠开头
	if strings.HasPrefix(entryName, "/") || strings.HasPrefix(entryName, "\\") {
		return false
	}

	return true
}

// ValidateFileSize 验证文件大小是否在允许范围内
func ValidateFileSize(data []byte) bool {
	return len(data) > 0 && len(data) <= MaxFileSize
}

// ParseCertificate 解析PEM格式的证书
func ParseCertificate(certPEM string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return nil, errors.New("无法解析 PEM 数据")
	}

	// 尝试解析证书
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}

	return cert, nil
}

// ExtractDomains 提取可用于 TLS 主机名校验的 SAN 域名，CN 仅用于展示。
func ExtractDomains(cert *x509.Certificate) []string {
	domains := make(map[string]bool)

	// SAN
	for _, name := range cert.DNSNames {
		domains[name] = true
	}

	result := make([]string, 0, len(domains))
	for domain := range domains {
		result = append(result, domain)
	}
	return result
}

// GetCertRemainingDays 计算证书剩余有效期天数
func GetCertRemainingDays(cert *x509.Certificate) int {
	remaining := cert.NotAfter.Sub(time.Now())
	return int(remaining.Hours() / 24)
}

// GetCertStatus 根据剩余天数获取证书状态
func GetCertStatus(remainingDays int) string {
	if remainingDays < 0 {
		return "expired"
	} else if remainingDays < 14 {
		return "warning"
	}
	return "valid"
}

// ParseCertificateInfo 解析证书并返回证书信息
func ParseCertificateInfo(certPEM string, fileName string) (*CertInfo, error) {
	return parseCertificateInfoAt(certPEM, fileName, time.Now())
}

func parseCertificateInfoAt(certPEM string, fileName string, now time.Time) (*CertInfo, error) {
	cert, err := ParseCertificate(certPEM)
	if err != nil {
		return nil, err
	}

	remainingDays := int(cert.NotAfter.Sub(now).Hours() / 24)
	status := GetCertStatus(remainingDays)
	if !cert.NotAfter.After(now) {
		status = "expired"
	}
	domains := ExtractDomains(cert)

	info := &CertInfo{
		FileName:      fileName,
		Domain:        cert.Subject.CommonName,
		Domains:       domains,
		Issuer:        cert.Issuer.CommonName,
		NotBefore:     cert.NotBefore,
		NotAfter:      cert.NotAfter,
		RemainingDays: remainingDays,
		Status:        status,
	}

	return info, nil
}

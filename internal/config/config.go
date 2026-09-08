package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

// Config 配置结构
type Config struct {
	Key                 string   `json:"key"`
	CertSaveDir         string   `json:"certSaveDir"`
	NginxDir            string   `json:"nginxDir"`
	Domains             []string `json:"domains"`
	CallbackCommand     []string `json:"callbackCommand"`
	Password            string   `json:"password"`
	EnableAPI           bool     `json:"enableAPI"`
	CallbackIPWhitelist []string `json:"callbackIpWhitelist"`

	mu       sync.RWMutex
	filePath string
}

// Load 从文件加载配置
func Load(filePath string) (*Config, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		// 如果文件不存在，创建默认配置
		if os.IsNotExist(err) {
			cfg := &Config{
				Key:                 "",
				CertSaveDir:         "/vk-cert",
				NginxDir:            "",
				Domains:             []string{},
				CallbackCommand:     []string{},
				Password:            "admin@123456",
				EnableAPI:           false,
				CallbackIPWhitelist: []string{},
				filePath:            filePath,
			}
			if err := cfg.Save(); err != nil {
				return nil, err
			}
			return cfg, nil
		}
		return nil, err
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	cfg.filePath = filePath

	// 设置默认值
	if cfg.CertSaveDir == "" {
		cfg.CertSaveDir = "/vk-cert"
	}
	if cfg.Password == "" {
		cfg.Password = "admin@123456"
	}

	return &cfg, nil
}

// Save 保存配置到文件
func (c *Config) Save() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	data, err := json.MarshalIndent(c.toJSON(), "", "\t")
	if err != nil {
		return err
	}
	return writeAtomic(c.filePath, data)
}

// toJSON 返回可序列化的配置（排除私有字段）
func (c *Config) toJSON() map[string]interface{} {
	return map[string]interface{}{
		"key":                 c.Key,
		"certSaveDir":         c.CertSaveDir,
		"nginxDir":            c.NginxDir,
		"domains":             c.Domains,
		"callbackCommand":     c.CallbackCommand,
		"password":            c.Password,
		"enableAPI":           c.EnableAPI,
		"callbackIpWhitelist": c.CallbackIPWhitelist,
	}
}

// Reload 重新加载配置
func (c *Config) Reload() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	data, err := os.ReadFile(c.filePath)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, c)
}

// GetKey 获取API密钥
func (c *Config) GetKey() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Key
}

// GetCertSaveDir 获取证书保存目录
func (c *Config) GetCertSaveDir() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.CertSaveDir
}

// GetNginxDir 获取Nginx路径
func (c *Config) GetNginxDir() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.NginxDir
}

// GetDomains 获取域名列表
func (c *Config) GetDomains() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	result := make([]string, len(c.Domains))
	copy(result, c.Domains)
	return result
}

// GetCallbackCommand 获取回调命令
func (c *Config) GetCallbackCommand() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	result := make([]string, len(c.CallbackCommand))
	copy(result, c.CallbackCommand)
	return result
}

// GetPassword 获取密码
func (c *Config) GetPassword() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Password
}

// GetEnableAPI 获取是否开启API
func (c *Config) GetEnableAPI() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.EnableAPI
}

// GetCallbackIPWhitelist 获取IP白名单
func (c *Config) GetCallbackIPWhitelist() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	result := make([]string, len(c.CallbackIPWhitelist))
	copy(result, c.CallbackIPWhitelist)
	return result
}

// Update 更新配置
func (c *Config) Update(key, certSaveDir, nginxDir, password string, enableAPI bool, domains, callbackCommand, callbackIPWhitelist []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	next := &Config{Key: key, CertSaveDir: certSaveDir, NginxDir: nginxDir, Password: password, EnableAPI: enableAPI,
		Domains: append([]string{}, domains...), CallbackCommand: append([]string{}, callbackCommand...), CallbackIPWhitelist: append([]string{}, callbackIPWhitelist...)}
	data, err := json.MarshalIndent(next.toJSON(), "", "\t")
	if err != nil {
		return err
	}
	if err := writeAtomic(c.filePath, data); err != nil {
		return err
	}
	c.Key, c.CertSaveDir, c.NginxDir, c.Password, c.EnableAPI = next.Key, next.CertSaveDir, next.NginxDir, next.Password, next.EnableAPI
	c.Domains, c.CallbackCommand, c.CallbackIPWhitelist = next.Domains, next.CallbackCommand, next.CallbackIPWhitelist
	return nil
}

// Snapshot serializes one consistent configuration, without exposing its mutex.
func (c *Config) Snapshot() map[string]interface{} {
	c.mu.RLock()
	defer c.mu.RUnlock()
	m := c.toJSON()
	m["domains"] = append([]string{}, c.Domains...)
	m["callbackCommand"] = append([]string{}, c.CallbackCommand...)
	m["callbackIpWhitelist"] = append([]string{}, c.CallbackIPWhitelist...)
	return m
}

func writeAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".config-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// GetFilePath 获取配置文件路径
func (c *Config) GetFilePath() string {
	return c.filePath
}

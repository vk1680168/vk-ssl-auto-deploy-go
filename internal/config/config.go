package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// Values is a detached configuration snapshot, safe to edit before saving.
type Values struct {
	Key                 string   `json:"key"`
	CertSaveDir         string   `json:"certSaveDir"`
	NginxDir            string   `json:"nginxDir"`
	Domains             []string `json:"domains"`
	CallbackCommand     []string `json:"callbackCommand"`
	Password            string   `json:"password"`
	EnableAPI           bool     `json:"enableAPI"`
	CallbackIPWhitelist []string `json:"callbackIpWhitelist"`
	Port                int      `json:"port"`
}

// Config retains its public fields for existing callers.
type Config struct {
	Key                 string   `json:"key"`
	CertSaveDir         string   `json:"certSaveDir"`
	NginxDir            string   `json:"nginxDir"`
	Domains             []string `json:"domains"`
	CallbackCommand     []string `json:"callbackCommand"`
	Password            string   `json:"password"`
	EnableAPI           bool     `json:"enableAPI"`
	CallbackIPWhitelist []string `json:"callbackIpWhitelist"`
	Port                int      `json:"port"`
	mu                  sync.RWMutex
	filePath            string
}

func Defaults() Values {
	return Values{CertSaveDir: "/vk-cert", Password: "admin@123456", Port: 16869,
		Domains: []string{}, CallbackCommand: []string{}, CallbackIPWhitelist: []string{}}
}

func (v *Values) normalize() error {
	if v.Port == 0 {
		v.Port = 16869
	}
	if v.Port < 1 || v.Port > 65535 {
		return fmt.Errorf("端口必须在 1–65535 之间")
	}
	if v.CertSaveDir == "" {
		v.CertSaveDir = "/vk-cert"
	}
	if v.Password == "" {
		v.Password = "admin@123456"
	}
	if v.Domains == nil {
		v.Domains = []string{}
	}
	if v.CallbackCommand == nil {
		v.CallbackCommand = []string{}
	}
	if v.CallbackIPWhitelist == nil {
		v.CallbackIPWhitelist = []string{}
	}
	return nil
}

// Read never creates a file. Menu inspection must not create configuration.
func Read(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	v := Defaults()
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	if err := v.normalize(); err != nil {
		return nil, err
	}
	c := &Config{filePath: path}
	c.assign(v)
	return c, nil
}

func Load(path string) (*Config, error) {
	c, err := Read(path)
	if !os.IsNotExist(err) {
		return c, err
	}
	c = &Config{filePath: path}
	c.assign(Defaults())
	return c, c.Save()
}

func (c *Config) snapshot() Values {
	p := c.Port
	if p == 0 {
		p = 16869
	}
	return Values{Key: c.Key, CertSaveDir: c.CertSaveDir, NginxDir: c.NginxDir,
		Domains: append([]string{}, c.Domains...), CallbackCommand: append([]string{}, c.CallbackCommand...),
		Password: c.Password, EnableAPI: c.EnableAPI,
		CallbackIPWhitelist: append([]string{}, c.CallbackIPWhitelist...), Port: p}
}

func (c *Config) Snapshot() Values {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.snapshot()
}

func (c *Config) assign(v Values) {
	c.Key, c.CertSaveDir, c.NginxDir, c.Password = v.Key, v.CertSaveDir, v.NginxDir, v.Password
	c.EnableAPI, c.Port = v.EnableAPI, v.Port
	c.Domains = append([]string{}, v.Domains...)
	c.CallbackCommand = append([]string{}, v.CallbackCommand...)
	c.CallbackIPWhitelist = append([]string{}, v.CallbackIPWhitelist...)
}

// AtomicWrite only replaces the destination after the whole file is synced.
func AtomicWrite(path string, data []byte, mode os.FileMode) error {
	return atomicWrite(path, data, mode, nil)
}

func atomicWrite(path string, data []byte, mode os.FileMode, original os.FileInfo) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".vk-ssl-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	// Chown precedes chmod because changing ownership can clear mode bits.
	if err = preserveOwnership(f, original); err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(name, path)
}

func (c *Config) persist(v Values) error {
	b, err := json.MarshalIndent(v, "", "\t")
	if err != nil {
		return err
	}
	mode := os.FileMode(0644)
	st, err := os.Stat(c.filePath)
	if err == nil {
		mode = st.Mode().Perm()
	} else if !os.IsNotExist(err) {
		return err
	}
	return atomicWrite(c.filePath, append(b, '\n'), mode, st)
}

// Edit commits disk first; a failed save leaves the live configuration unchanged.
func (c *Config) Edit(edit func(*Values) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	v := c.snapshot()
	if err := edit(&v); err != nil {
		return err
	}
	if err := v.normalize(); err != nil {
		return err
	}
	if err := c.persist(v); err != nil {
		return err
	}
	c.assign(v)
	return nil
}

func (c *Config) Save() error { return c.Edit(func(*Values) error { return nil }) }

func (c *Config) Reload() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	next, err := Read(c.filePath)
	if err != nil {
		return err
	}
	c.assign(next.snapshot())
	return nil
}

func (c *Config) Update(key, certSaveDir, nginxDir, password string, enableAPI bool, domains, commands, whitelist []string) error {
	return c.Edit(func(v *Values) error {
		v.Key, v.CertSaveDir, v.NginxDir, v.Password = key, certSaveDir, nginxDir, password
		v.EnableAPI, v.Domains, v.CallbackCommand, v.CallbackIPWhitelist = enableAPI, domains, commands, whitelist
		return nil
	})
}

// Patch permits partial submissions; port changes require local maintenance.
func (c *Config) Patch(patch map[string]json.RawMessage) error {
	return c.Edit(func(v *Values) error {
		filtered := make(map[string]json.RawMessage, len(patch))
		for k, value := range patch {
			if k != "port" {
				filtered[k] = value
			}
		}
		b, err := json.Marshal(filtered)
		if err != nil {
			return err
		}
		return json.Unmarshal(b, v)
	})
}

func (c *Config) GetKey() string                   { return c.Snapshot().Key }
func (c *Config) GetCertSaveDir() string           { return c.Snapshot().CertSaveDir }
func (c *Config) GetNginxDir() string              { return c.Snapshot().NginxDir }
func (c *Config) GetPassword() string              { return c.Snapshot().Password }
func (c *Config) GetDomains() []string             { return c.Snapshot().Domains }
func (c *Config) GetCallbackCommand() []string     { return c.Snapshot().CallbackCommand }
func (c *Config) GetEnableAPI() bool               { return c.Snapshot().EnableAPI }
func (c *Config) GetCallbackIPWhitelist() []string { return c.Snapshot().CallbackIPWhitelist }
func (c *Config) GetPort() int                     { return c.Snapshot().Port }
func (c *Config) GetFilePath() string              { return c.filePath }

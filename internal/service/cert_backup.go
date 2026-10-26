package service

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

var certGroupExtensions = []string{".crt", ".key", ".pem"}

var errUnsafeCertFile = errors.New("拒绝非普通文件或符号链接")

type certBackupFile struct {
	Name   string `json:"name"`
	Mode   uint32 `json:"mode"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type certBackupManifest struct {
	Version     int              `json:"version"`
	BackupID    string           `json:"backupId"`
	OperationID string           `json:"operationId"`
	FileName    string           `json:"fileName"`
	OriginalDir string           `json:"originalDir"`
	Files       []certBackupFile `json:"files"`
	Missing     []string         `json:"missing"`
}

func validCertGroupName(name string) bool {
	return name != "" && strings.TrimSpace(name) == name && !strings.Contains(name, "..") &&
		!strings.ContainsAny(name, "/\\<>:\"|?*\x00\r\n\t") && !strings.HasSuffix(name, ".") &&
		filepath.Base(name) == name && !filepath.IsAbs(name)
}

func validCertStoreID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func certHash(data []byte) string {
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

// Reject links and special files before opening, and check the opened identity.
func readRegularCertFile(path string) ([]byte, os.FileMode, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, 0, err
	}
	if !info.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("%w: %s", errUnsafeCertFile, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	if !os.SameFile(info, opened) {
		return nil, 0, fmt.Errorf("文件已变化: %s", path)
	}
	data, err := io.ReadAll(f)
	return data, info.Mode().Perm(), err
}

func privateCertDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("备份目录不是普通目录: %s", path)
	}
	if err := os.Chmod(path, 0700); err != nil {
		return err
	}
	return protectPrivateCertPath(path, true)
}

func syncCertDir(path string) error {
	// Windows does not support File.Sync on directory handles.
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// publishCertFile uses a same-directory temporary file. Linking publishes it
// atomically without replacing an existing destination, including dangling links.
func publishCertFile(path string, data []byte, mode os.FileMode, replace bool) (published bool, err error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".cert-tmp-*")
	if err != nil {
		return false, err
	}
	temp := f.Name()
	defer os.Remove(temp)
	defer f.Close()
	if err = f.Chmod(mode); err != nil {
		return false, err
	}
	if mode.Perm()&0077 == 0 {
		if err = protectPrivateCertPath(temp, false); err != nil {
			return false, err
		}
	}
	if _, err = f.Write(data); err != nil {
		return false, err
	}
	if err = f.Sync(); err != nil {
		return false, err
	}
	if err = f.Close(); err != nil {
		return false, err
	}
	if replace {
		err = os.Rename(temp, path)
	} else {
		err = os.Link(temp, path)
	}
	if err != nil {
		return false, err
	}
	if !replace {
		if err = os.Remove(temp); err != nil {
			return true, err
		}
	}
	return true, syncCertDir(dir)
}

func (s *CertOperationService) ensureStore() error {
	for _, dir := range []string{s.root, filepath.Join(s.root, "operations"), filepath.Join(s.root, "backups")} {
		if err := privateCertDir(dir); err != nil {
			return err
		}
		if err := syncCertDir(filepath.Dir(dir)); err != nil {
			return err
		}
	}
	return nil
}

func (s *CertOperationService) inspectGroup(dir, name string) (*certBackupManifest, map[string][]byte, error) {
	if !validCertGroupName(name) {
		return nil, nil, fmt.Errorf("非法证书文件名")
	}
	m := &certBackupManifest{Version: 1, FileName: name, OriginalDir: dir}
	contents := make(map[string][]byte)
	for _, ext := range certGroupExtensions {
		file := name + ext
		if err := s.checkFault("backup_read", filepath.Join(dir, file)); err != nil {
			return nil, nil, err
		}
		data, mode, err := readRegularCertFile(filepath.Join(dir, file))
		if os.IsNotExist(err) {
			m.Missing = append(m.Missing, file)
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		m.Files = append(m.Files, certBackupFile{Name: file, Mode: uint32(mode), Size: int64(len(data)), SHA256: certHash(data)})
		contents[file] = data
	}
	if len(m.Files) == 0 {
		return nil, nil, ErrCertNotFound
	}
	return m, contents, nil
}

func (s *CertOperationService) saveBackup(m *certBackupManifest, contents map[string][]byte) error {
	dir := filepath.Join(s.root, "backups", m.BackupID)
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	if err := syncCertDir(filepath.Dir(dir)); err != nil {
		return err
	}
	for _, file := range m.Files {
		path := filepath.Join(dir, file.Name)
		if err := s.checkFault("backup", path); err != nil {
			return err
		}
		if _, err := publishCertFile(path, contents[file.Name], 0600, false); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if _, err = publishCertFile(filepath.Join(dir, "manifest.json"), data, 0600, false); err != nil {
		return err
	}
	_, _, err = s.loadBackup(m.BackupID)
	return err
}

func (s *CertOperationService) loadBackup(id string) (*certBackupManifest, map[string][]byte, error) {
	if !validCertStoreID(id) {
		return nil, nil, fmt.Errorf("非法备份 ID")
	}
	dir := filepath.Join(s.root, "backups", id)
	for _, p := range []string{s.root, filepath.Join(s.root, "backups"), dir} {
		info, err := os.Lstat(p)
		if err != nil {
			return nil, nil, err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, nil, fmt.Errorf("备份目录异常")
		}
	}
	data, _, err := readRegularCertFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, nil, err
	}
	var m certBackupManifest
	if err = json.Unmarshal(data, &m); err != nil {
		return nil, nil, err
	}
	if m.Version != 1 || m.BackupID != id || !validCertStoreID(m.OperationID) || !validCertGroupName(m.FileName) || len(m.Files) == 0 {
		return nil, nil, fmt.Errorf("备份清单无效")
	}
	allowed := make(map[string]bool)
	for _, ext := range certGroupExtensions {
		allowed[m.FileName+ext] = true
	}
	contents := make(map[string][]byte)
	for _, file := range m.Files {
		if !allowed[file.Name] {
			return nil, nil, fmt.Errorf("备份清单包含非法或重复文件")
		}
		delete(allowed, file.Name)
		data, _, err := readRegularCertFile(filepath.Join(dir, file.Name))
		if err != nil {
			return nil, nil, err
		}
		if int64(len(data)) != file.Size || certHash(data) != file.SHA256 {
			return nil, nil, fmt.Errorf("备份校验失败: %s", file.Name)
		}
		contents[file.Name] = data
	}
	for _, name := range m.Missing {
		if !allowed[name] {
			return nil, nil, fmt.Errorf("备份缺失文件清单无效")
		}
		delete(allowed, name)
	}
	if len(allowed) != 0 {
		return nil, nil, fmt.Errorf("备份文件清单不完整")
	}
	return &m, contents, nil
}

// Plan the entire restore before creating anything. In repair mode existing
// files are allowed only when byte-identical to this backup.
func certRestoreFiles(dir string, m *certBackupManifest, repair bool) ([]certBackupFile, error) {
	files := make(map[string]certBackupFile)
	for _, file := range m.Files {
		files[file.Name] = file
	}
	var missing []certBackupFile
	for _, ext := range certGroupExtensions {
		name := m.FileName + ext
		data, _, err := readRegularCertFile(filepath.Join(dir, name))
		file, expected := files[name]
		if os.IsNotExist(err) {
			if expected {
				missing = append(missing, file)
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		if !repair || !expected || certHash(data) != file.SHA256 {
			return nil, fmt.Errorf("同名文件冲突，拒绝覆盖: %s", name)
		}
	}
	return missing, nil
}

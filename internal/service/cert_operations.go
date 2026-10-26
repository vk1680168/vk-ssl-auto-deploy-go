package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"vk-ssl-auto-deploy-go/internal/config"
	"vk-ssl-auto-deploy-go/internal/util"
)

type CertOperationItem struct {
	FileName      string   `json:"fileName"`
	BackupID      string   `json:"backupId,omitempty"`
	Result        string   `json:"result"`
	Reason        string   `json:"reason,omitempty"`
	Missing       []string `json:"missing,omitempty"`
	Attempted     bool     `json:"attempted,omitempty"`
	Rollback      string   `json:"rollback,omitempty"`
	RollbackError string   `json:"rollbackError,omitempty"`
	Recoverable   bool     `json:"recoverable"`
	Restored      bool     `json:"restored,omitempty"`
	RestoreReason string   `json:"restoreReason,omitempty"`
}

type CertOperationStats struct {
	Success int `json:"success"`
	Skipped int `json:"skipped"`
	Failed  int `json:"failed"`
}

type CertOperation struct {
	OperationID string               `json:"operationId"`
	BatchID     string               `json:"batchId"`
	Type        string               `json:"type"`
	Time        time.Time            `json:"time"`
	SourceIP    string               `json:"sourceIp"`
	CertDir     string               `json:"certDir"`
	Phase       string               `json:"phase"`
	Success     bool                 `json:"success"`
	Message     string               `json:"message"`
	NginxCheck  string               `json:"nginxCheck"`
	NginxOutput string               `json:"nginxOutput,omitempty"`
	Stats       CertOperationStats   `json:"stats"`
	Items       []*CertOperationItem `json:"items"`
}

type CertOperationsPage struct {
	Items           []*CertOperation `json:"items"`
	Total           int              `json:"total"`
	Page            int              `json:"page"`
	PageSize        int              `json:"pageSize"`
	CertDir         string           `json:"certDir"`
	CertDirError    string           `json:"certDirError,omitempty"`
	NginxConfigured bool             `json:"nginxConfigured"`
}

// CertOperationService owns the durable certificate journal, separate from
// Nginx deployment backups. All public methods share the deployment mutex.
type CertOperationService struct {
	config    *config.Config
	root      string
	now       func() time.Time
	testNginx func(string) *NginxResult
	// Per-instance fault injection keeps transaction tests independent of OS permissions.
	fault func(stage, path string) error
}

func newCertOperationService(cfg *config.Config, nginx *NginxService) *CertOperationService {
	root, _ := filepath.Abs(filepath.Join(filepath.Dir(cfg.GetFilePath()), "cert-backup"))
	return &CertOperationService{config: cfg, root: root, now: time.Now, testNginx: nginx.testNginx}
}

func (s *CertService) CertOperations() *CertOperationService { return s.certOperations }

func (s *CertOperationService) checkFault(stage, path string) error {
	if s.fault != nil {
		return s.fault(stage, path)
	}
	return nil
}

func (s *CertOperationService) settings() (string, string, error) {
	snapshot := s.config.Snapshot()
	dir := snapshot["certSaveDir"].(string)
	nginx := strings.TrimSpace(snapshot["nginxDir"].(string))
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(filepath.Dir(s.root), dir)
	}
	dir = filepath.Clean(dir)
	resolved, _, err := resolveCertDirectory(dir)
	if err != nil {
		// Keep the configured absolute path for the independent operation journal,
		// even when it contains invalid characters or cannot be resolved.
		return dir, nginx, err
	}
	return resolved, nginx, nil
}

func (s *CertOperationService) newOperation(kind, ip, dir string) *CertOperation {
	id := NewTaskID()
	return &CertOperation{OperationID: id, BatchID: id, Type: kind, Time: s.now(), SourceIP: ip,
		CertDir: dir, Phase: "preparing", NginxCheck: "not_run", Items: []*CertOperationItem{}}
}

func (op *CertOperation) count() {
	op.Stats = CertOperationStats{}
	for _, item := range op.Items {
		switch item.Result {
		case "success":
			op.Stats.Success++
		case "skipped":
			op.Stats.Skipped++
		case "failed":
			op.Stats.Failed++
		}
	}
}

func (s *CertOperationService) persist(op *CertOperation) error {
	s.sanitize(op)
	op.count()
	if err := s.checkFault("record", op.Phase); err != nil {
		return err
	}
	data, err := json.MarshalIndent(op, "", "  ")
	if err != nil {
		return err
	}
	_, err = publishCertFile(filepath.Join(s.root, "operations", op.OperationID+".json"), data, 0600, true)
	return err
}

// Failed operations must remain auditable even if the certificate directory is
// unusable. The journal is rooted at the configuration file, independently of it.
func (s *CertOperationService) finishFailure(op *CertOperation, reason string) *CertOperation {
	op.Success, op.Phase, op.Message = false, "completed", reason
	for _, item := range op.Items {
		if item.Rollback == "failed" {
			op.Phase = "abnormal"
			op.Message += "；回滚不完整，请在证书操作记录中恢复"
			break
		}
	}
	if err := s.ensureStore(); err != nil {
		op.Phase = "abnormal"
		op.Message += "；记录目录不可用: " + err.Error()
		return op
	}
	if err := s.persist(op); err != nil {
		op.Phase = "abnormal"
		op.Message += "；记录持久化失败: " + err.Error()
	}
	return op
}

var certPrivateKeyPattern = regexp.MustCompile(`(?s)-----BEGIN [^-]*PRIVATE KEY-----.*?(?:-----END [^-]*PRIVATE KEY-----|$)`)

func (s *CertOperationService) sanitize(op *CertOperation) {
	cfg := s.config.Snapshot()
	clean := func(value string) string {
		value = certPrivateKeyPattern.ReplaceAllString(value, "[私钥内容已隐藏]")
		for _, field := range []string{"key", "password"} {
			if secret, ok := cfg[field].(string); ok && secret != "" {
				value = strings.ReplaceAll(value, secret, "[已隐藏]")
			}
		}
		if len(value) > 16384 {
			value = value[:16384] + "…（输出已截断）"
		}
		return value
	}
	op.Message, op.NginxOutput = clean(op.Message), clean(op.NginxOutput)
	for _, item := range op.Items {
		item.Reason, item.RollbackError = clean(item.Reason), clean(item.RollbackError)
	}
}

func logCertOperation(op *CertOperation) {
	util.LogInfo("[证书操作] ID=%s 类型=%s IP=%s 阶段=%s 成功=%d 跳过=%d 失败=%d %s", op.OperationID, op.Type, op.SourceIP, op.Phase, op.Stats.Success, op.Stats.Skipped, op.Stats.Failed, op.Message)
	for _, item := range op.Items {
		util.LogInfo("[证书操作] ID=%s 证书=%s 备份=%s 结果=%s 原因=%s 回滚=%s %s", op.OperationID, item.FileName, item.BackupID, item.Result, item.Reason, item.Rollback, item.RollbackError)
	}
	if op.NginxOutput != "" {
		util.LogInfo("[证书操作] ID=%s Nginx检测=%s 输出=%s", op.OperationID, op.NginxCheck, op.NginxOutput)
	}
}

func (s *CertOperationService) scanCertDirectory(dir string) ([]os.DirEntry, error) {
	resolved, exists, err := resolveCertDirectory(dir)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, nil
	}
	if err := s.checkFault("scan", dir); err != nil {
		return nil, err
	}
	return os.ReadDir(resolved)
}

func (s *CertOperationService) Delete(fileName string, expiredOnly bool, ip string) *CertOperation {
	nginxDeploymentMu.Lock()
	defer nginxDeploymentMu.Unlock()
	dir, nginx, err := s.settings()
	kind := "delete"
	if expiredOnly {
		kind = "delete_expired"
	}
	op := s.newOperation(kind, ip, dir)
	defer func() { s.sanitize(op); op.count(); logCertOperation(op) }()
	if err != nil {
		reason := "扫描证书目录失败: " + err.Error()
		if !expiredOnly {
			reason = "证书目录解析失败: " + err.Error()
			op.Items = append(op.Items, &CertOperationItem{FileName: fileName, Result: "failed", Reason: reason})
		}
		return s.finishFailure(op, reason)
	}
	if err = s.ensureStore(); err != nil {
		op.Message = "备份目录不可用: " + err.Error()
		return op
	}
	names := []string{fileName}
	if expiredOnly {
		names = nil
		entries, readErr := s.scanCertDirectory(dir)
		if readErr != nil {
			return s.finishFailure(op, "扫描证书目录失败: "+readErr.Error())
		}
		groups := make(map[string]bool)
		for _, entry := range entries {
			for _, ext := range certGroupExtensions {
				if strings.HasSuffix(entry.Name(), ext) {
					groups[strings.TrimSuffix(entry.Name(), ext)] = true
				}
			}
		}
		for name := range groups {
			names = append(names, name)
		}
		sort.Strings(names)
	}
	manifests := make(map[string]*certBackupManifest)
	contents := make(map[string]map[string][]byte)
	preparationError := ""
	for _, name := range names {
		item := &CertOperationItem{FileName: name, Result: "pending"}
		op.Items = append(op.Items, item)
		if !validCertGroupName(name) {
			item.Result, item.Reason = "skipped", "非法证书文件名"
			if !expiredOnly {
				item.Result = "failed"
			}
			continue
		}
		if expiredOnly {
			crt, _, readErr := readRegularCertFile(filepath.Join(dir, name+".crt"))
			if readErr != nil {
				item.Result, item.Reason = "skipped", "无法读取 CRT，不参与过期清理: "+readErr.Error()
				continue
			}
			cert, parseErr := util.ParseCertificate(string(crt))
			if parseErr != nil {
				item.Result, item.Reason = "skipped", "无法解析 CRT，不参与过期清理: "+parseErr.Error()
				continue
			}
			if cert.NotAfter.After(s.now()) {
				item.Result, item.Reason = "skipped", "证书尚未过期"
				continue
			}
		}
		m, files, inspectErr := s.inspectGroup(dir, name)
		if inspectErr != nil {
			item.Result, item.Reason = "skipped", inspectErr.Error()
			if !expiredOnly || !errors.Is(inspectErr, errUnsafeCertFile) && !errors.Is(inspectErr, ErrCertNotFound) {
				item.Result = "failed"
				preparationError = "读取备份源文件失败: " + inspectErr.Error()
			}
			continue
		}
		m.BackupID, m.OperationID = NewTaskID(), op.OperationID
		item.BackupID, item.Missing = m.BackupID, m.Missing
		manifests[name], contents[name] = m, files
	}
	if err = s.persist(op); err != nil {
		return s.abortDelete(op, "操作记录写入失败: "+err.Error())
	}
	if preparationError != "" {
		return s.abortDelete(op, preparationError)
	}
	for _, item := range op.Items {
		if item.Result != "pending" {
			continue
		}
		if err = s.saveBackup(manifests[item.FileName], contents[item.FileName]); err != nil {
			item.Result, item.Reason = "failed", "备份失败: "+err.Error()
			return s.abortDelete(op, item.Reason)
		}
	}
	op.Phase = "backed_up"
	if err = s.persist(op); err != nil {
		return s.abortDelete(op, "备份阶段记录写入失败: "+err.Error())
	}
	deleted := false
	for _, item := range op.Items {
		if item.Result != "pending" {
			continue
		}
		op.Phase, item.Attempted = "deleting", true
		if err = s.persist(op); err != nil {
			return s.abortDelete(op, "删除阶段记录写入失败: "+err.Error())
		}
		m := manifests[item.FileName]
		// Verify the entire group still matches the durable backup.
		missing, checkErr := certRestoreFiles(dir, m, true)
		if checkErr != nil || len(missing) != 0 {
			return s.abortDelete(op, fmt.Sprintf("删除前文件已变化: %s (%v)", item.FileName, checkErr))
		}
		for _, file := range m.Files {
			path := filepath.Join(dir, file.Name)
			err = s.checkFault("delete", path)
			if err == nil {
				err = os.Remove(path)
			}
			if err != nil {
				return s.abortDelete(op, "删除失败: "+err.Error())
			}
			deleted = true
		}
		if err = syncCertDir(dir); err != nil {
			return s.abortDelete(op, "删除落盘失败: "+err.Error())
		}
	}
	if deleted && nginx != "" {
		op.Phase = "testing"
		if err = s.persist(op); err != nil {
			return s.abortDelete(op, "检测阶段记录写入失败: "+err.Error())
		}
		result := s.testNginx(nginx)
		op.NginxOutput = result.Output
		if !result.Success {
			op.NginxCheck = "failed"
			return s.abortDelete(op, strings.TrimSpace(result.Message+" "+result.Error))
		}
		op.NginxCheck = "passed"
	} else if nginx == "" {
		op.NginxCheck = "skipped"
	}
	for _, item := range op.Items {
		if item.Result == "pending" {
			item.Result = "success"
		}
	}
	op.count()
	op.Phase, op.Success, op.Message = "completed", op.Stats.Failed == 0, "证书删除处理完成"
	if !op.Success {
		op.Message = "证书删除失败"
	}
	if err = s.persist(op); err != nil {
		return s.abortDelete(op, "最终记录写入失败: "+err.Error())
	}
	return op
}

// Roll back every attempted group, even if another group's rollback fails.
func (s *CertOperationService) abortDelete(op *CertOperation, reason string) *CertOperation {
	op.Success, op.Phase, op.Message = false, "rolling_back", reason
	_ = s.persist(op) // A journal failure must never prevent file rollback.
	for _, item := range op.Items {
		if !item.Attempted {
			if item.Result == "pending" {
				item.Result, item.Reason = "skipped", "批次中止: "+reason
			}
			continue
		}
		item.Result, item.Reason = "failed", reason
		m, data, err := s.loadBackup(item.BackupID)
		if err == nil {
			var missing []certBackupFile
			missing, err = certRestoreFiles(op.CertDir, m, true)
			if err == nil {
				var failures []string
				for _, file := range missing {
					path := filepath.Join(op.CertDir, file.Name)
					e := s.checkFault("rollback", path)
					if e == nil {
						_, e = publishCertFile(path, data[file.Name], certRestoreMode(file), false)
					}
					if e != nil {
						failures = append(failures, e.Error())
					}
				}
				if len(failures) > 0 {
					err = fmt.Errorf("%s", strings.Join(failures, "; "))
				}
			}
		}
		item.Rollback = "restored"
		if err != nil {
			item.Rollback, item.RollbackError = "failed", err.Error()
		}
	}
	op.Phase = "completed"
	for _, item := range op.Items {
		if item.Rollback == "failed" {
			op.Phase = "abnormal"
			op.Message += "；回滚不完整，请在证书操作记录中恢复"
			break
		}
	}
	if err := s.persist(op); err != nil {
		op.Phase = "abnormal"
		op.Message += "；记录持久化失败: " + err.Error()
	}
	return op
}

func certRestoreMode(file certBackupFile) os.FileMode {
	if strings.HasSuffix(file.Name, ".key") {
		return 0600
	}
	return os.FileMode(file.Mode).Perm() & 0666
}

func (s *CertOperationService) readOperations() ([]*CertOperation, error) {
	for _, p := range []string{s.root, filepath.Join(s.root, "operations")} {
		info, err := os.Lstat(p)
		if os.IsNotExist(err) {
			return []*CertOperation{}, nil
		}
		if err != nil {
			return nil, err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("操作记录目录异常")
		}
	}
	entries, err := os.ReadDir(filepath.Join(s.root, "operations"))
	if err != nil {
		return nil, err
	}
	ops := []*CertOperation{}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		data, _, err := readRegularCertFile(filepath.Join(s.root, "operations", entry.Name()))
		if err != nil {
			return nil, err
		}
		var op CertOperation
		if err = json.Unmarshal(data, &op); err != nil {
			return nil, fmt.Errorf("操作记录损坏 %s: %w", entry.Name(), err)
		}
		if !validCertStoreID(op.OperationID) || entry.Name() != op.OperationID+".json" || !filepath.IsAbs(op.CertDir) {
			return nil, fmt.Errorf("操作记录无效: %s", entry.Name())
		}
		for _, item := range op.Items {
			if item == nil {
				return nil, fmt.Errorf("操作记录包含空项")
			}
		}
		ops = append(ops, &op)
	}
	sort.Slice(ops, func(i, j int) bool {
		if ops[i].Time.Equal(ops[j].Time) {
			return ops[i].OperationID > ops[j].OperationID
		}
		return ops[i].Time.After(ops[j].Time)
	})
	return ops, nil
}

func backupRepairAllowed(ops []*CertOperation, id, dir string) bool {
	repair, _ := backupRecoveryState(ops, id, dir)
	return repair
}

func backupRecoveryState(ops []*CertOperation, id, dir string) (repair, restored bool) {
	// readOperations returns newest first. The latest successful or unfinished
	// operation in this directory determines eligibility. Other destinations and
	// rejected attempts do not change it.
	for _, op := range ops {
		if !sameCertDirectory(op.CertDir, dir) {
			continue
		}
		for _, item := range op.Items {
			if item.BackupID != id {
				continue
			}
			if op.Type == "restore" && op.Success {
				return false, true
			}
			if op.Phase == "interrupted" || item.Rollback == "failed" {
				return true, false
			}
		}
	}
	return false, false
}

func (s *CertOperationService) List(page, pageSize int) (*CertOperationsPage, error) {
	return s.list(page, pageSize, false)
}

// ListDeletionRecords is the Web history view. Restore events stay in the
// journal and participate in recovery decisions, but not in rows or pagination.
func (s *CertOperationService) ListDeletionRecords(page, pageSize int) (*CertOperationsPage, error) {
	return s.list(page, pageSize, true)
}

func (s *CertOperationService) list(page, pageSize int, deletionsOnly bool) (*CertOperationsPage, error) {
	nginxDeploymentMu.Lock()
	defer nginxDeploymentMu.Unlock()
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	dir, nginx, dirErr := s.settings()
	ops, err := s.readOperations()
	if err != nil {
		return nil, err
	}
	visible := ops
	if deletionsOnly {
		visible = make([]*CertOperation, 0, len(ops))
		for _, op := range ops {
			if op.Type == "delete" || op.Type == "delete_expired" {
				visible = append(visible, op)
			}
		}
	}
	result := &CertOperationsPage{Items: []*CertOperation{}, Total: len(visible), Page: page, PageSize: pageSize, CertDir: dir, NginxConfigured: nginx != ""}
	if dirErr != nil {
		result.CertDirError = "证书目录不可用: " + dirErr.Error()
	}
	// Bound before multiplying to avoid overflow for arbitrary query parameters.
	if page-1 > len(visible)/pageSize {
		return result, nil
	}
	start, end := (page-1)*pageSize, page*pageSize
	if end > len(visible) {
		end = len(visible)
	}
	for _, op := range visible[start:end] {
		for _, item := range op.Items {
			item.Recoverable, item.Restored, item.RestoreReason = false, false, ""
			if item.BackupID == "" {
				continue
			}
			if dirErr != nil {
				item.Recoverable, item.RestoreReason = false, result.CertDirError
				continue
			}
			m, _, err := s.loadBackup(item.BackupID)
			if err == nil {
				repair, restored := backupRecoveryState(ops, item.BackupID, dir)
				if restored {
					// Display a completed restore only while the entire target group
					// still matches its verified backup. This does not allow overwrites.
					missing, checkErr := certRestoreFiles(dir, m, true)
					if checkErr == nil && len(missing) == 0 {
						item.Restored, item.RestoreReason = true, "已恢复"
						continue
					}
				}
				var missing []certBackupFile
				missing, err = certRestoreFiles(dir, m, repair)
				if err == nil && len(missing) == 0 {
					err = fmt.Errorf("文件已完整存在")
				}
			}
			item.Recoverable = err == nil
			if err != nil {
				item.RestoreReason = err.Error()
			}
		}
		result.Items = append(result.Items, op)
	}
	return result, nil
}

func (s *CertOperationService) Restore(id, ip string) *CertOperation {
	nginxDeploymentMu.Lock()
	defer nginxDeploymentMu.Unlock()
	dir, _, err := s.settings()
	op := s.newOperation("restore", ip, dir)
	op.NginxCheck = "not_applicable"
	item := &CertOperationItem{BackupID: id, Result: "failed"}
	op.Items = append(op.Items, item)
	defer func() { s.sanitize(op); op.count(); logCertOperation(op) }()
	fail := func(err error) *CertOperation {
		item.Result, item.Reason = "failed", err.Error()
		return s.finishFailure(op, err.Error())
	}
	if err != nil {
		return fail(fmt.Errorf("证书目录解析失败: %w", err))
	}
	if err = s.ensureStore(); err != nil {
		op.Message = err.Error()
		return op
	}
	m, data, err := s.loadBackup(id)
	if err != nil {
		return fail(err)
	}
	item.FileName = m.FileName
	ops, err := s.readOperations()
	if err != nil {
		return fail(err)
	}
	// Require the backup to belong to a durable delete record.
	found := false
	for _, original := range ops {
		if original.OperationID != m.OperationID {
			continue
		}
		for _, entry := range original.Items {
			if entry.BackupID == id && entry.FileName == m.FileName {
				found = true
			}
		}
	}
	if !found {
		return fail(fmt.Errorf("备份缺少对应操作记录"))
	}
	missing, err := certRestoreFiles(dir, m, backupRepairAllowed(ops, id, dir))
	if err != nil {
		return fail(err)
	}
	if len(missing) == 0 {
		return fail(fmt.Errorf("文件已完整存在，无需恢复"))
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return fail(err)
	}
	op.Phase, item.Result = "restoring", "pending"
	if err = s.persist(op); err != nil {
		item.Result = "failed"
		return fail(err)
	}
	created := []certBackupFile{}
	for _, file := range missing {
		path := filepath.Join(dir, file.Name)
		err = s.checkFault("restore", path)
		if err == nil {
			var published bool
			published, err = publishCertFile(path, data[file.Name], certRestoreMode(file), false)
			if published {
				created = append(created, file)
			}
		}
		if err != nil {
			break
		}
	}
	if err == nil {
		op.Phase, op.Success, op.Message, item.Result = "completed", true, "证书恢复成功", "success"
		err = s.persist(op)
		if err == nil {
			return op
		}
	}
	// Preserve pre-existing repair files; remove only files published by this restore.
	op.Phase, op.Success, item.Result = "rolling_back", false, "failed"
	_ = s.persist(op)
	item.Rollback = "restored"
	for _, file := range created {
		path := filepath.Join(dir, file.Name)
		current, _, e := readRegularCertFile(path)
		if e == nil && certHash(current) != file.SHA256 {
			e = fmt.Errorf("恢复文件已变化，保留: %s", file.Name)
		}
		if e == nil {
			e = s.checkFault("restore_rollback", path)
		}
		if e == nil {
			e = os.Remove(path)
		}
		if e != nil {
			item.Rollback, item.RollbackError = "failed", item.RollbackError+e.Error()+"; "
		}
	}
	if e := syncCertDir(dir); e != nil {
		item.Rollback, item.RollbackError = "failed", item.RollbackError+e.Error()
	}
	return fail(err)
}

// Reconcile runs before the scheduler/API start. It only diagnoses unfinished
// transactions; recovery always requires an explicit restore request.
func (s *CertOperationService) Reconcile() error {
	nginxDeploymentMu.Lock()
	defer nginxDeploymentMu.Unlock()
	ops, err := s.readOperations()
	if err != nil {
		return err
	}
	for _, op := range ops {
		if op.Phase == "completed" || op.Phase == "interrupted" || op.Phase == "abnormal" {
			continue
		}
		op.Success, op.Message = false, "操作中断，已核对备份和原目录；请查看各项恢复状态"
		op.Phase = "interrupted"
		for _, item := range op.Items {
			if item.Result == "skipped" {
				continue
			}
			item.Result, item.Reason = "failed", "操作中断，结果未提交"
			if item.BackupID == "" {
				continue
			}
			m, _, e := s.loadBackup(item.BackupID)
			if e == nil {
				var missing []certBackupFile
				missing, e = certRestoreFiles(op.CertDir, m, true)
				if e == nil {
					item.Reason += fmt.Sprintf("；原目录缺失 %d 个文件", len(missing))
				}
			}
			if e != nil {
				item.Reason += "；核对异常: " + e.Error()
			}
		}
		if err = s.persist(op); err != nil {
			return err
		}
		logCertOperation(op)
	}
	return nil
}

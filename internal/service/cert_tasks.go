package service

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"vk-ssl-auto-deploy-go/internal/util"
)

// CertTask is a snapshot. Completed results are immutable and retained for the
// most recent 20 tasks in this server process, including scheduled/Web tasks.
type CertTask struct {
	TaskID    string        `json:"taskId"`
	Phase     string        `json:"phase"`
	Percent   int           `json:"percent"`
	Processed int           `json:"processed"`
	Stats     DeployStats   `json:"stats"`
	StartedAt time.Time     `json:"startedAt"`
	Result    *DeployResult `json:"result,omitempty"`
}

func NewTaskID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

func (s *CertService) beginTask() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.isRunning {
		return "", fmt.Errorf("任务正在执行中，请稍后再试")
	}
	if !s.acquireLock() {
		return "", fmt.Errorf("无法获取文件锁，其他实例正在执行")
	}
	s.isRunning = true
	if s.tasks == nil {
		s.tasks = make(map[string]*CertTask)
	}
	id := NewTaskID()
	s.tasks[id] = &CertTask{TaskID: id, Phase: "fetching", StartedAt: time.Now()}
	s.taskOrder = append(s.taskOrder, id)
	if len(s.taskOrder) > 20 {
		delete(s.tasks, s.taskOrder[0])
		s.taskOrder = s.taskOrder[1:]
	}
	return id, nil
}

func (s *CertService) StartDeployTask() (string, error) {
	id, err := s.beginTask()
	if err != nil {
		return "", err
	}
	go s.runDeployTask(id)
	return id, nil
}

func (s *CertService) GetTask(id string) (*CertTask, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	task, ok := s.tasks[id]
	if !ok {
		return nil, false
	}
	// Do not expose mutable slices or maps to API callers.
	b, _ := json.Marshal(task)
	var copy CertTask
	_ = json.Unmarshal(b, &copy)
	return &copy, true
}

func (s *CertService) updateTask(id, phase string, stats DeployStats) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if task := s.tasks[id]; task != nil {
		task.Phase, task.Stats = phase, stats
		task.Processed = stats.DownloadedCerts + stats.FailedCerts
		if stats.NeedUpdateCerts > 0 {
			task.Percent = task.Processed * 100 / stats.NeedUpdateCerts
		}
	}
}

func (s *CertService) finishTask(id string, result *DeployResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.releaseLock()
	task := s.tasks[id]
	task.Result, task.Stats = result, result.Stats
	task.Processed = result.Stats.DownloadedCerts + result.Stats.FailedCerts
	task.Phase = "error"
	if result.Success {
		task.Phase, task.Percent = "done", 100
	}
	s.isRunning = false
	if result.Success {
		util.LogSuccess("[任务完成] %s", result.Message)
	} else {
		util.LogError("[任务失败] %s", result.Message)
	}
}

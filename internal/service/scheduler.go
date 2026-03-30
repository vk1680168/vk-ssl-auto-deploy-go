package service

import (
	"math/rand"
	"sync"
	"time"

	"vk-ssl-auto-deploy-go/internal/util"
)

// Scheduler 定时任务调度器
type Scheduler struct {
	certService       *CertService
	executionTime     ScheduledTime
	lastExecutionDate string
	stopChan          chan struct{}
	mu                sync.RWMutex
	running           bool
}

// ScheduledTime 计划执行时间
type ScheduledTime struct {
	Hour   int `json:"hour"`
	Minute int `json:"minute"`
}

// ScheduleInfo 定时任务信息
type ScheduleInfo struct {
	ServerTime             time.Time     `json:"serverTime"`
	ScheduledExecutionTime ScheduledTime `json:"scheduledExecutionTime"`
	NextExecutionTime      time.Time     `json:"nextExecutionTime"`
	IsTaskRunning          bool          `json:"isTaskRunning"`
	LastExecutionDate      string        `json:"lastExecutionDate"`
}

// 设为 nil 使用随机时间，设为具体值则使用固定时间，例如 &ScheduledTime{Hour: 20, Minute: 8}
var FixedScheduleTime *ScheduledTime = nil
//var FixedScheduleTime *ScheduledTime = &ScheduledTime{Hour: 20, Minute: 9}

// NewScheduler 创建定时任务调度器
func NewScheduler(certSvc *CertService) *Scheduler {
	var hour, minute int

	if FixedScheduleTime != nil {
		hour = FixedScheduleTime.Hour
		minute = FixedScheduleTime.Minute
	} else {
		r := rand.New(rand.NewSource(time.Now().UnixNano()))
		randomMinute := r.Intn(780) // 780分钟 = 13小时（22:00 - 次日11:00）
		hour = (22 + randomMinute/60) % 24
		minute = randomMinute % 60
	}

	return &Scheduler{
		certService: certSvc,
		executionTime: ScheduledTime{
			Hour:   hour,
			Minute: minute,
		},
		stopChan: make(chan struct{}),
	}
}

// Start 启动定时任务
func (s *Scheduler) Start() {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return
	}
	s.running = true
	s.mu.Unlock()

	go s.run()

	util.LogInfo("[定时任务] 已设定执行时间为每天 %02d:%02d",
		s.executionTime.Hour, s.executionTime.Minute)
}

// Stop 停止定时任务
func (s *Scheduler) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.running {
		return
	}

	close(s.stopChan)
	s.running = false
	util.LogInfo("[定时任务] 已停止")
}

func (s *Scheduler) run() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-s.stopChan:
			return
		case now := <-ticker.C:
			s.checkAndExecute(now)
		}
	}
}

func (s *Scheduler) checkAndExecute(now time.Time) {
	// 只在整分钟时检查
	if now.Second() != 0 {
		return
	}

	currentDate := now.Format("2006-01-02")

	s.mu.RLock()
	lastDate := s.lastExecutionDate
	execTime := s.executionTime
	s.mu.RUnlock()

	// 检查是否到达执行时间
	if now.Hour() == execTime.Hour &&
		now.Minute() == execTime.Minute &&
		lastDate != currentDate {

		s.mu.Lock()
		s.lastExecutionDate = currentDate
		s.mu.Unlock()

		util.LogInfo("[定时任务] 触发执行")

		go func() {
			result := s.certService.ExecuteDeployTask()
			if result.Success {
				util.LogSuccess("[定时任务] 执行完成: %s", result.Message)
			} else {
				util.LogError("[定时任务] 执行失败: %s", result.Message)
			}
		}()
	}
}

// GetScheduleInfo 获取定时任务信息
func (s *Scheduler) GetScheduleInfo() *ScheduleInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := time.Now()

	// 计算下次执行时间
	nextExecution := time.Date(now.Year(), now.Month(), now.Day(),
		s.executionTime.Hour, s.executionTime.Minute, 0, 0, now.Location())

	// 如果今天的执行时间已过，则为明天
	if now.After(nextExecution) {
		nextExecution = nextExecution.Add(24 * time.Hour)
	}

	return &ScheduleInfo{
		ServerTime:             now,
		ScheduledExecutionTime: s.executionTime,
		NextExecutionTime:      nextExecution,
		IsTaskRunning:          s.certService.IsRunning(),
		LastExecutionDate:      s.lastExecutionDate,
	}
}

// GetExecutionTime 获取执行时间
func (s *Scheduler) GetExecutionTime() ScheduledTime {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.executionTime
}

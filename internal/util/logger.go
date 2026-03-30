package util

import (
	"fmt"
	"log"
	"regexp"
	"sync"
	"time"
)

// LogLevel 日志级别
type LogLevel string

const (
	LevelInfo    LogLevel = "info"
	LevelError   LogLevel = "error"
	LevelWarning LogLevel = "warning"
	LevelSuccess LogLevel = "success"
	LevelDim     LogLevel = "dim"
)

// LogMessage 日志消息结构
type LogMessage struct {
	Type      LogLevel  `json:"type"`
	Message   string    `json:"message"`
	Timestamp time.Time `json:"timestamp"`
}

// LogBroadcaster 日志广播器接口
type LogBroadcaster interface {
	Broadcast(msg LogMessage)
}

// Logger 日志记录器
type Logger struct {
	broadcaster LogBroadcaster
	mu          sync.RWMutex
}

// 全局日志记录器
var globalLogger = &Logger{}

// 用于清理ANSI颜色代码的正则表达式
var ansiRegex = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// SetBroadcaster 设置日志广播器
func SetBroadcaster(b LogBroadcaster) {
	globalLogger.mu.Lock()
	defer globalLogger.mu.Unlock()
	globalLogger.broadcaster = b
}

// broadcast 广播日志消息
func broadcast(level LogLevel, message string) {
	globalLogger.mu.RLock()
	broadcaster := globalLogger.broadcaster
	globalLogger.mu.RUnlock()

	// 清理ANSI颜色代码
	cleanMessage := ansiRegex.ReplaceAllString(message, "")

	if broadcaster != nil {
		broadcaster.Broadcast(LogMessage{
			Type:      level,
			Message:   cleanMessage,
			Timestamp: time.Now(),
		})
	}
}

// LogInfo 记录信息日志
func LogInfo(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	log.Printf("[INFO] %s", msg)
	broadcast(LevelInfo, msg)
}

// LogError 记录错误日志
func LogError(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	log.Printf("[ERROR] %s", msg)
	broadcast(LevelError, msg)
}

// LogWarning 记录警告日志
func LogWarning(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	log.Printf("[WARNING] %s", msg)
	broadcast(LevelWarning, msg)
}

// LogSuccess 记录成功日志
func LogSuccess(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	log.Printf("[SUCCESS] %s", msg)
	broadcast(LevelSuccess, msg)
}

// LogDim 记录次要日志
func LogDim(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	log.Printf("[DIM] %s", msg)
	broadcast(LevelDim, msg)
}

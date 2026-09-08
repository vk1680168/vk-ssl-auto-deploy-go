package api

import (
	"encoding/json"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"vk-ssl-auto-deploy-go/internal/util"
)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
	CheckOrigin: func(r *http.Request) bool {
		return true // 允许所有来源
	},
}

// WebSocketHub WebSocket连接管理器
type WebSocketHub struct {
	clients    map[*websocket.Conn]bool
	broadcast  chan []byte
	register   chan *websocket.Conn
	unregister chan *websocket.Conn
	mu         sync.RWMutex
}

// NewWebSocketHub 创建WebSocket Hub
func NewWebSocketHub() *WebSocketHub {
	return &WebSocketHub{
		clients:    make(map[*websocket.Conn]bool),
		broadcast:  make(chan []byte, 256),
		register:   make(chan *websocket.Conn),
		unregister: make(chan *websocket.Conn),
	}
}

// Run 运行WebSocket Hub
func (h *WebSocketHub) Run() {
	for {
		select {
		case client := <-h.register:
			h.mu.Lock()
			client.SetWriteDeadline(time.Now().Add(2 * time.Second))
			if err := client.WriteJSON(map[string]string{"type": "success", "message": "服务器 连接成功"}); err != nil {
				client.Close()
				h.mu.Unlock()
				continue
			}
			h.clients[client] = true
			h.mu.Unlock()
			log.Printf("[WebSocket] 新客户端连接，当前连接数: %d", len(h.clients))

		case client := <-h.unregister:
			h.mu.Lock()
			if _, ok := h.clients[client]; ok {
				delete(h.clients, client)
				client.Close()
			}
			h.mu.Unlock()
			log.Printf("[WebSocket] 客户端断开，当前连接数: %d", len(h.clients))

		case message := <-h.broadcast:
			h.mu.Lock()
			for client := range h.clients {
				client.SetWriteDeadline(time.Now().Add(2 * time.Second))
				err := client.WriteMessage(websocket.TextMessage, message)
				if err != nil {
					client.Close()
					delete(h.clients, client)
				}
			}
			h.mu.Unlock()
		}
	}
}

// Broadcast 实现 util.LogBroadcaster 接口
func (h *WebSocketHub) Broadcast(msg util.LogMessage) {
	data, err := json.Marshal(map[string]interface{}{
		"type":      string(msg.Type),
		"message":   msg.Message,
		"timestamp": msg.Timestamp.Format("2006-01-02 15:04:05"),
	})
	if err != nil {
		return
	}

	select {
	case h.broadcast <- data:
	default:
		// 如果通道满了，丢弃消息
	}
}

// HandleWebSocket 处理WebSocket连接
func (s *Server) HandleWebSocket(w http.ResponseWriter, r *http.Request) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("[WebSocket] 升级失败: %v", err)
		return
	}

	s.wsHub.register <- conn

	// 保持连接并处理消息
	go func() {
		defer func() {
			s.wsHub.unregister <- conn
		}()
		for {
			_, _, err := conn.ReadMessage()
			if err != nil {
				break
			}
		}
	}()
}

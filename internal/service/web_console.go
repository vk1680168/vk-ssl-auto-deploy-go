package service

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type WebConsoleInfo struct {
	URL               string   `json:"url"`
	Password          string   `json:"password"`
	Port              int      `json:"port"`
	FirewallMessages  []string `json:"firewallMessages"`
	SecurityGroupHint string   `json:"securityGroupHint"`
	Error             string   `json:"error,omitempty"`
}

type WebConsoleService struct {
	mu       sync.Mutex
	publicIP func(context.Context, bool) (string, error)
	firewall *webFirewall
}

func NewWebConsoleService() *WebConsoleService {
	// 查询本机公网地址时不使用 HTTP_PROXY，避免显示代理服务器的出口 IP。
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	client := &http.Client{Timeout: 4 * time.Second, Transport: transport}
	return &WebConsoleService{
		publicIP: func(ctx context.Context, ipv6 bool) (string, error) {
			sources := []string{"https://api.ipify.org", "https://ipv4.icanhazip.com"}
			if ipv6 {
				sources = []string{"https://api6.ipify.org", "https://ipv6.icanhazip.com"}
			}
			return publicIPFromSources(ctx, client, sources, ipv6)
		},
		firewall: newWebFirewall(),
	}
}

func publicIPFromSources(ctx context.Context, client *http.Client, sources []string, ipv6 bool) (string, error) {
	for _, source := range sources {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 128))
		resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		ip := net.ParseIP(strings.TrimSpace(string(body)))
		if isPublicIP(ip) && (ip.To4() == nil) == ipv6 {
			return ip.String(), nil
		}
	}
	return "", fmt.Errorf("无法获取服务器公网 IP，请检查服务器能否访问公网 IP 查询服务后重试")
}

func isPublicIP(ip net.IP) bool {
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	// 运营商共享地址不是可供外部访问的公网地址。
	if v4 := ip.To4(); v4 != nil && v4[0] == 100 && v4[1]&0xc0 == 64 {
		return false
	}
	return true
}

func (s *WebConsoleService) Prepare(ctx context.Context, listenAddr string) (*WebConsoleInfo, error) {
	host, portText, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return nil, fmt.Errorf("无法读取服务监听地址: %w", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("服务监听端口无效: %s", portText)
	}
	info := &WebConsoleInfo{Port: port}
	listenIP := net.ParseIP(host)
	wildcard := host == "" || (listenIP != nil && listenIP.IsUnspecified())
	// tcp 通配监听（包括 ::）可用双栈，优先 IPv4；具体 IPv6 绑定仍只能使用 IPv6。
	ipv6 := !wildcard && listenIP != nil && listenIP.To4() == nil
	info.SecurityGroupHint = webSecurityGroupHint(port, ipv6)
	if host == "localhost" || (listenIP != nil && listenIP.IsLoopback()) {
		info.Error = "当前服务仅监听本机回环地址，公网无法访问。请将服务启动参数 -host 改为 0.0.0.0 或 :: 并重启服务后重试。"
		return info, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	publicIP := host
	if !isPublicIP(listenIP) {
		publicIP, err = s.publicIP(ctx, ipv6)
		if err != nil && wildcard && ctx.Err() == nil {
			publicIP, err = s.publicIP(ctx, true)
		}
		if err != nil {
			info.Error = err.Error()
			return info, nil
		}
	}
	ipv6 = net.ParseIP(publicIP).To4() == nil
	info.SecurityGroupHint = webSecurityGroupHint(port, ipv6)
	info.URL = "http://" + net.JoinHostPort(publicIP, strconv.Itoa(port)) + "/admin"
	info.FirewallMessages, err = s.firewall.open(ctx, port, ipv6)
	if err != nil {
		info.Error = "本机防火墙自动放行未完成: " + err.Error()
	}
	return info, nil
}

func webSecurityGroupHint(port int, ipv6 bool) string {
	source := "0.0.0.0/0（任意 IPv4）"
	if ipv6 {
		source = "::/0（任意 IPv6）"
	}
	return fmt.Sprintf("请前往云服务器控制台的安全组，添加入站规则：协议 TCP，端口 %d，来源 %s。", port, source)
}

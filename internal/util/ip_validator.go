package util

import (
	"net"
	"net/http"
	"strings"
)

// IsValidIP 验证IP地址格式是否合法
func IsValidIP(ip string) bool {
	parsed := net.ParseIP(ip)
	return parsed != nil
}

// IsValidCIDR 验证CIDR格式是否合法
func IsValidCIDR(cidr string) bool {
	_, _, err := net.ParseCIDR(cidr)
	return err == nil
}

// IsIPInCIDR 检查IP是否在CIDR范围内
func IsIPInCIDR(ip string, cidr string) bool {
	parsedIP := net.ParseIP(ip)
	if parsedIP == nil {
		return false
	}

	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return false
	}

	return network.Contains(parsedIP)
}

// IsIPInWhitelist 检查IP是否在白名单中
func IsIPInWhitelist(ip string, whitelist []string) bool {
	// 如果白名单为空，允许所有IP
	if len(whitelist) == 0 {
		return true
	}

	// 验证要检查的IP格式
	if !IsValidIP(ip) {
		return false
	}

	// 遍历白名单
	for _, entry := range whitelist {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}

		// 检查是否为CIDR格式
		if strings.Contains(entry, "/") {
			if IsIPInCIDR(ip, entry) {
				return true
			}
		} else {
			// 单个IP地址精确匹配
			if ip == entry {
				return true
			}
		}
	}

	return false
}

// GetClientIP 从HTTP请求中获取客户端真实IP地址
// 支持代理服务器场景（如nginx、cloudflare等）
func GetClientIP(r *http.Request) string {
	// 1. 尝试从X-Forwarded-For头获取（常见于反向代理）
	forwardedFor := r.Header.Get("X-Forwarded-For")
	if forwardedFor != "" {
		// X-Forwarded-For可能包含多个IP，取第一个（客户端真实IP）
		ips := strings.Split(forwardedFor, ",")
		if len(ips) > 0 {
			ip := strings.TrimSpace(ips[0])
			if IsValidIP(ip) {
				return ip
			}
		}
	}

	// 2. 尝试从X-Real-IP头获取（nginx常用）
	realIP := r.Header.Get("X-Real-IP")
	if realIP != "" && IsValidIP(realIP) {
		return realIP
	}

	// 3. 尝试从CF-Connecting-IP获取（Cloudflare）
	cfIP := r.Header.Get("CF-Connecting-IP")
	if cfIP != "" && IsValidIP(cfIP) {
		return cfIP
	}

	// 4. 从RemoteAddr获取
	ip := r.RemoteAddr
	if colonIndex := strings.LastIndex(ip, ":"); colonIndex != -1 {
		// 处理带端口的地址
		host, _, err := net.SplitHostPort(ip)
		if err == nil {
			ip = host
		}
	}

	// 处理IPv6格式的IPv4地址（如 ::ffff:192.168.1.1）
	if strings.HasPrefix(ip, "::ffff:") {
		ip = ip[7:]
	}

	// 处理IPv6本地地址
	if ip == "::1" {
		ip = "127.0.0.1"
	}

	if ip == "" {
		return "0.0.0.0"
	}

	return ip
}

package service

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

type nginxTextEdit struct {
	start, end int
	text       string
}

func editNginxText(content string, edits []nginxTextEdit) string {
	sort.SliceStable(edits, func(i, j int) bool { return edits[i].start > edits[j].start })
	for _, edit := range edits {
		content = content[:edit.start] + edit.text + content[edit.end:]
	}
	return content
}

// Only return directives in this scope, not directives in location/if blocks.
func nginxScopeDirectives(content string) ([]nginxMappingDirective, error) {
	directives, err := parseNginxMappingDirectives(content)
	if err != nil {
		return nil, err
	}
	var result []nginxMappingDirective
	depth := 0
	for _, d := range directives {
		if d.terminator == '}' {
			depth--
			continue
		}
		if depth == 0 {
			result = append(result, d)
		}
		if d.terminator == '{' {
			depth++
		}
	}
	return result, nil
}

func nginxServerBody(content string) (int, int, error) {
	directives, err := nginxScopeDirectives(content)
	if err != nil {
		return 0, 0, err
	}
	if len(directives) != 1 || directives[0].args[0] != "server" || directives[0].terminator != '{' {
		return 0, 0, fmt.Errorf("无法定位完整的 Nginx server 块")
	}
	return directives[0].end, directives[0].blockEnd - 1, nil
}

func sslIncludeFiles(pattern string, scan *nginxCertificateScan) ([]string, error) {
	if scan == nil || scan.sources == nil || strings.ContainsAny(pattern, "$[?") {
		return nil, fmt.Errorf("无法安全解析 SSL 部署所需的 include: %s", pattern)
	}
	if !filepath.IsAbs(pattern) {
		pattern = filepath.Join(scan.configDir, pattern)
	}
	pattern = nginxConfigPathKey(pattern)
	if !strings.Contains(pattern, "*") {
		if _, ok := scan.sources[pattern]; !ok {
			return nil, fmt.Errorf("nginx -T 中缺少 include 文件: %s", pattern)
		}
		return []string{pattern}, nil
	}
	var files []string
	for name := range scan.sources {
		matched, err := filepath.Match(pattern, name)
		if err != nil {
			return nil, err
		}
		if matched {
			files = append(files, name)
		}
	}
	sort.Strings(files)
	return files, nil
}

// Materialize only includes containing server-level TLS/listen directives.
// Shared snippets remain untouched, and unrelated includes remain live.
func expandSSLIncludes(body string, scan *nginxCertificateScan, active map[string]bool) (string, bool, error) {
	directives, err := nginxScopeDirectives(body)
	if err != nil {
		return "", false, err
	}
	var edits []nginxTextEdit
	hasSSL := false
	for _, d := range directives {
		name := d.args[0]
		if name == "listen" || strings.HasPrefix(name, "ssl_") || name == "http2" || name == "http3" {
			hasSSL = true
		}
		if name != "include" {
			continue
		}
		if len(d.args) != 2 {
			return "", false, fmt.Errorf("include 参数无效")
		}
		files, err := sslIncludeFiles(d.args[1], scan)
		if err != nil {
			return "", false, err
		}
		var expanded []string
		containsSSL := false
		for _, file := range files {
			if active[file] || len(active) >= 64 {
				return "", false, fmt.Errorf("include 循环或嵌套过深: %s", file)
			}
			active[file] = true
			text, tls, err := expandSSLIncludes(scan.sources[file], scan, active)
			delete(active, file)
			if err != nil {
				return "", false, err
			}
			containsSSL = containsSSL || tls
			if tls {
				expanded = append(expanded, fmt.Sprintf("# SSL deployment: expanded include %q\n%s\n", file, strings.TrimSpace(text)))
			} else {
				expanded = append(expanded, "include "+formatNginxPath(file)+";\n")
			}
		}
		if containsSSL {
			hasSSL = true
			edits = append(edits, nginxTextEdit{d.start, d.end, strings.Join(expanded, "")})
		}
	}
	return editNginxText(body, edits), hasSSL, nil
}

func expandedSSLServer(content string, scan *nginxCertificateScan) (string, error) {
	start, end, err := nginxServerBody(content)
	if err != nil {
		return "", err
	}
	body, _, err := expandSSLIncludes(content[start:end], scan, make(map[string]bool))
	if err != nil {
		return "", err
	}
	return content[:start] + body + content[end:], nil
}

// Read all server-level includes for routing checks, without materializing
// non-TLS includes in the configuration we write back to disk.
func effectiveScopeDirectives(body string, scan *nginxCertificateScan, active map[string]bool) ([]nginxMappingDirective, error) {
	ds, err := nginxScopeDirectives(body)
	if err != nil {
		return nil, err
	}
	var result []nginxMappingDirective
	for _, d := range ds {
		if d.args[0] != "include" {
			result = append(result, d)
			continue
		}
		if len(d.args) != 2 {
			return nil, fmt.Errorf("include 参数无效")
		}
		files, err := sslIncludeFiles(d.args[1], scan)
		if err != nil {
			return nil, err
		}
		for _, file := range files {
			if active[file] || len(active) >= 64 {
				return nil, fmt.Errorf("include 循环或嵌套过深: %s", file)
			}
			active[file] = true
			included, err := effectiveScopeDirectives(scan.sources[file], scan, active)
			delete(active, file)
			if err != nil {
				return nil, err
			}
			result = append(result, included...)
		}
	}
	return result, nil
}

func effectiveServerDirectives(content string, scan *nginxCertificateScan) ([]nginxMappingDirective, error) {
	start, end, err := nginxServerBody(content)
	if err != nil {
		return nil, err
	}
	return effectiveScopeDirectives(content[start:end], scan, make(map[string]bool))
}

func effectiveBlockDirectives(b NginxServerBlock) ([]nginxMappingDirective, error) {
	if b.certificateScan == nil {
		return nil, fmt.Errorf("缺少站点配置快照: %s", b.ConfigFile)
	}
	content := b.certificateScan.sources[nginxConfigPathKey(b.ConfigFile)]
	if b.sourceStart < 0 || b.sourceEnd <= b.sourceStart || b.sourceEnd > len(content) {
		return nil, fmt.Errorf("站点配置块行号无效: %s", b.ConfigFile)
	}
	return effectiveServerDirectives(content[b.sourceStart:b.sourceEnd], b.certificateScan)
}

func nginxServerNames(ds []nginxMappingDirective) []string {
	var names []string
	for _, d := range ds {
		if d.args[0] == "server_name" && d.terminator == ';' {
			names = append(names, d.args[1:]...)
		}
	}
	return names
}

func hasNginxArgument(args []string, value string) bool {
	for _, arg := range args {
		if arg == value {
			return true
		}
	}
	return false
}

func sslDirectivesState(ds []nginxMappingDirective) existingDirectives {
	var has existingDirectives
	for _, d := range ds {
		switch d.args[0] {
		case "listen":
			if len(d.args) > 1 {
				has.listenSSL = has.listenSSL || hasNginxArgument(d.args[2:], "ssl")
				has.listenQUIC = has.listenQUIC || hasNginxArgument(d.args[2:], "quic")
			}
		case "ssl_certificate":
			has.sslCert = true
		case "ssl_certificate_key":
			has.sslKey = true
		case "http2":
			has.http2 = true
		case "http3":
			has.http3 = true
		case "ssl_protocols":
			has.sslProtocols = true
		case "ssl_ciphers":
			has.sslCiphers = true
		case "ssl_prefer_server_ciphers":
			has.sslPreferCiphers = true
		case "ssl_session_tickets":
			has.sslSessionTickets = true
		case "ssl_session_cache":
			has.sslSessionCache = true
		case "ssl_session_timeout":
			has.sslSessionTimeout = true
		case "add_header":
			if len(d.args) > 1 {
				has.hstsHeader = has.hstsHeader || strings.EqualFold(d.args[1], "Strict-Transport-Security")
				has.altSvcHeader = has.altSvcHeader || strings.EqualFold(d.args[1], "Alt-Svc")
			}
		case "error_page":
			has.errorPage497 = has.errorPage497 || hasNginxArgument(d.args[1:], "497")
		}
	}
	return has
}

func rewriteSSLServer(content, certPath, keyPath, certDir string, caps nginxCapabilities) (string, error) {
	start, end, err := nginxServerBody(content)
	if err != nil {
		return "", err
	}
	body := content[start:end]
	ds, err := nginxScopeDirectives(body)
	if err != nil {
		return "", err
	}
	has := sslDirectivesState(ds)
	hadPair := has.sslCert && has.sslKey
	has.httpToHttpsBlock = strings.Contains(body, "#HTTP_TO_HTTPS_START")
	indent := "    "
	var edits []nginxTextEdit
	pair := "ssl_certificate    " + formatNginxPath(certPath) + ";\n" + indent + "ssl_certificate_key    " + formatNginxPath(keyPath) + ";"
	insertedPair := false
	existingTLS, plannedTLS := sslListenerPlan(ds)
	upgraded := make(map[string]bool)
	for _, d := range ds {
		name := d.args[0]
		if name == "ssl_certificate" || name == "ssl_certificate_key" {
			replacement := ""
			if !insertedPair {
				replacement, insertedPair = pair, true
			}
			if len(d.args) == 2 && !isPathUnderDir(d.args[1], certDir) {
				replacement += "\n" + indent + "#" + name + " " + formatNginxPath(d.args[1]) + "; #replaced_by_vk_ssl\n"
			}
			edits = append(edits, nginxTextEdit{d.start, d.end, replacement})
		}
	}
	// Upgrade existing plain 443 listeners in place instead of duplicating them.
	if !has.listenSSL {
		for _, d := range ds {
			if d.args[0] == "listen" && len(d.args) > 1 && listenPort(d.args[1]) == "443" && !hasNginxArgument(d.args, "quic") {
				edits = append(edits, nginxTextEdit{d.end - 1, d.end - 1, " ssl"})
				upgraded[listenEndpoint(d.args[1])] = true
				has.listenSSL = true
			}
		}
	}
	var additions []string
	hasListen := false
	for _, d := range ds {
		hasListen = hasListen || d.args[0] == "listen"
	}
	if !hasListen {
		// An explicit HTTPS listener suppresses Nginx's implicit HTTP listener.
		port := "80"
		if runtime.GOOS != "windows" && os.Getuid() != 0 {
			port = "8000"
		}
		additions = append(additions, indent+"listen "+port+";")
	}
	if !insertedPair {
		additions = append(additions, indent+pair)
	}
	has.sslCert, has.sslKey = true, true
	if len(existingTLS) == 0 {
		endpoints := make([]string, 0, len(plannedTLS))
		for endpoint := range plannedTLS {
			endpoints = append(endpoints, endpoint)
		}
		sort.Strings(endpoints)
		for _, endpoint := range endpoints {
			if upgraded[endpoint] {
				continue
			}
			address := endpoint
			if endpoint == "0.0.0.0:443" {
				address = "443"
			}
			options := ""
			for _, d := range ds {
				if d.args[0] != "listen" || len(d.args) < 2 || httpsEndpoint(d.args[1]) != endpoint {
					continue
				}
				for _, arg := range d.args[2:] {
					if arg == "ipv6only=off" || arg == "proxy_protocol" {
						if !strings.Contains(options, arg) {
							options += " " + arg
						}
					}
				}
			}
			additions = append(additions, indent+"listen "+address+" ssl"+options+";")
		}
	}
	has.listenSSL = true
	if !hadPair {
		// Respect HTTP-level SSL policy and shared-cache sizes. Adding a
		// conflicting zone size would make an otherwise valid deployment fail.
		inherited := caps.inheritedSSL
		has.http2 = has.http2 || inherited.http2
		has.sslProtocols = has.sslProtocols || inherited.sslProtocols
		has.sslCiphers = has.sslCiphers || inherited.sslCiphers
		has.sslPreferCiphers = has.sslPreferCiphers || inherited.sslPreferCiphers
		has.sslSessionTickets = has.sslSessionTickets || inherited.sslSessionTickets
		has.sslSessionCache = has.sslSessionCache || inherited.sslSessionCache
		has.sslSessionTimeout = has.sslSessionTimeout || inherited.sslSessionTimeout
		has.errorPage497 = has.errorPage497 || inherited.errorPage497
		// Certificate deployment should not create a new UDP listener or
		// advertise QUIC automatically. Preserve any explicitly configured one.
		caps.supportsHTTP3 = false
		additions = append(additions, buildMissingDirectives(indent, certPath, keyPath, has, caps)...)
		if caps.isBaota {
			additions = append(additions, buildSSLBlock(indent, has, caps)...)
		}
	}
	if len(additions) > 0 {
		edits = append(edits, nginxTextEdit{0, 0, "\n" + strings.Join(additions, "\n") + "\n"})
	}
	return content[:start] + editNginxText(body, edits) + content[end:], nil
}

func listenPort(address string) string {
	if _, port, err := net.SplitHostPort(address); err == nil {
		return port
	}
	if strings.Contains(address, ":") || strings.Contains(address, ".") {
		return "80"
	}
	return address
}

func listenEndpoint(address string) string {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		if strings.HasPrefix(address, "unix:") {
			return address
		}
		if _, err := strconv.Atoi(address); err != nil {
			host, port = strings.Trim(address, "[]"), "80"
		} else {
			host, port = "0.0.0.0", address
		}
	}
	if host == "*" || host == "" {
		host = "0.0.0.0"
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	}
	return net.JoinHostPort(host, port)
}

func httpsEndpoint(address string) string {
	host, _, err := net.SplitHostPort(listenEndpoint(address))
	if err != nil {
		return address
	}
	return net.JoinHostPort(host, "443")
}

func sslListenerPlan(ds []nginxMappingDirective) (map[string]bool, map[string]bool) {
	existing, planned := make(map[string]bool), make(map[string]bool)
	for _, d := range ds {
		if d.args[0] != "listen" || len(d.args) < 2 {
			continue
		}
		endpoint := listenEndpoint(d.args[1])
		if hasNginxArgument(d.args[2:], "ssl") && !hasNginxArgument(d.args[2:], "quic") {
			existing[endpoint] = true
		}
		planned[httpsEndpoint(d.args[1])] = true
	}
	if len(existing) > 0 {
		return existing, existing
	}
	if len(planned) == 0 {
		planned["0.0.0.0:443"] = true
	}
	return existing, planned
}

// A selected HTTP block must not acquire an HTTPS name already served by a
// different block. When that HTTPS block is also selected, leave HTTP intact.
func selectSSLDeploymentServers(blocks, selected []NginxServerBlock) ([]NginxServerBlock, error) {
	type state struct {
		block   NginxServerBlock
		tls     map[string]bool
		planned map[string]bool
	}
	states := make(map[string]state)
	chosen := make(map[string]bool)
	for _, b := range selected {
		chosen[serverBlockKey(b)] = true
	}
	for _, b := range blocks {
		var tls, planned map[string]bool
		if b.certificateScan != nil {
			if b.certificateScan.parseErr != nil {
				return nil, fmt.Errorf("无法完整解析 Nginx 配置，无法排除 HTTPS 冲突: %w", b.certificateScan.parseErr)
			}
			ds, err := effectiveBlockDirectives(b)
			if err != nil {
				// Unselected sites also reserve HTTPS names. Never treat an
				// unreadable include as proof that those names are available.
				return nil, fmt.Errorf("无法确认站点的 HTTPS 冲突（%s #%d）: %w", b.ConfigFile, b.ServerIndex, err)
			}
			b.ServerNames = nginxServerNames(ds)
			tls, planned = sslListenerPlan(ds)
		}
		if tls == nil {
			var ds []nginxMappingDirective
			for _, l := range b.Listen {
				ds = append(ds, nginxMappingDirective{args: append([]string{"listen"}, strings.Fields(l)...)})
			}
			tls, planned = sslListenerPlan(ds)
		}
		states[serverBlockKey(b)] = state{b, tls, planned}
	}
	var result []NginxServerBlock
	newNames := make(map[string]string)
	for _, b := range selected {
		current := states[serverBlockKey(b)]
		b = current.block
		if len(current.tls) > 0 {
			result = append(result, current.block)
			continue
		}
		covered, conflict := 0, false
		for endpoint := range current.planned {
			for _, name := range b.ServerNames {
				coveredName := false
				for key, other := range states {
					if key == serverBlockKey(b) || !other.tls[endpoint] {
						continue
					}
					for _, otherName := range other.block.ServerNames {
						if strings.EqualFold(name, otherName) {
							conflict = true
							coveredName = coveredName || chosen[key]
						}
					}
				}
				if coveredName {
					covered++
				}
			}
		}
		if conflict {
			if covered == len(b.ServerNames)*len(current.planned) {
				continue
			}
			return nil, fmt.Errorf("站点 %s 已有同域名的 HTTPS 配置，请仅选择对应的 HTTPS 站点，避免重复监听 443", strings.Join(b.ServerNames, ", "))
		}
		for endpoint := range current.planned {
			for _, name := range b.ServerNames {
				key := endpoint + "/" + strings.ToLower(name)
				if owner := newNames[key]; owner != "" && owner != serverBlockKey(b) {
					return nil, fmt.Errorf("多个选中站点将重复使用 HTTPS 域名 %s，请只选择一个业务站点", name)
				}
				newNames[key] = serverBlockKey(b)
			}
		}
		result = append(result, current.block)
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("没有可部署的 HTTPS 站点")
	}
	return result, nil
}

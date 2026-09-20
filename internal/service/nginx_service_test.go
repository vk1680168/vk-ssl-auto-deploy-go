package service

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const duplicateServerConfig = `server {
    listen 80;
    server_name api.vip2003.cn;
    listen 443 ssl;
    ssl_certificate    "/vk-cert/dfexpress.cn-2.pem";
    ssl_certificate_key    "/vk-cert/dfexpress.cn-2.key";
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    server_name api.vip2003.cn;

    ssl_certificate    "/vk-cert/dfexpress.cn-2.pem";
    ssl_certificate_key    "/vk-cert/dfexpress.cn-2.key";

    root /www/wwwroot/api.vip2003.cn;

    location / {
        proxy_pass http://127.0.0.1:8000;
    }
}

server {
    listen 443 ssl;
    server_name dfexpress.cn;

    ssl_certificate    "/vk-cert/dfexpress.cn-2.pem";
    ssl_certificate_key    "/vk-cert/dfexpress.cn-2.key";

    location / {
        proxy_pass http://127.0.0.1:8000;
    }
}`

func TestUpdateSelectedServerBlocksSSLTargetsExactDuplicateServerName(t *testing.T) {
	blocks := parseServerBlocksFromContent(duplicateServerConfig, "/etc/nginx/conf.d/site.conf")
	if len(blocks) != 3 {
		t.Fatalf("expected 3 server blocks, got %d", len(blocks))
	}

	selected := blocks[1].block
	updated, err := updateSelectedServerBlocksSSL(
		duplicateServerConfig,
		"/etc/nginx/conf.d/site.conf",
		[]NginxServerBlock{selected},
		"/vk-cert/api.vip2003.cn.pem",
		"/vk-cert/api.vip2003.cn.key",
		"/vk-cert",
		nginxCapabilities{},
	)
	if err != nil {
		t.Fatalf("updateSelectedServerBlocksSSL returned error: %v", err)
	}

	updatedBlocks := parseServerBlocksFromContent(updated, "/etc/nginx/conf.d/site.conf")
	if got := updatedBlocks[0].block.SSLCertPath; got != "/vk-cert/dfexpress.cn-2.pem" {
		t.Fatalf("redirect block was modified, cert path = %q", got)
	}
	if got := updatedBlocks[1].block.SSLCertPath; got != "/vk-cert/api.vip2003.cn.pem" {
		t.Fatalf("selected api block was not modified, cert path = %q", got)
	}
	if got := updatedBlocks[2].block.SSLCertPath; got != "/vk-cert/dfexpress.cn-2.pem" {
		t.Fatalf("dfexpress block was modified, cert path = %q", got)
	}
}

func TestUpdateSelectedServerBlocksSSLDifferentDomainDoesNotModifyDuplicateAPIBlocks(t *testing.T) {
	blocks := parseServerBlocksFromContent(duplicateServerConfig, "/etc/nginx/conf.d/site.conf")
	selected := blocks[2].block

	updated, err := updateSelectedServerBlocksSSL(
		duplicateServerConfig,
		"/etc/nginx/conf.d/site.conf",
		[]NginxServerBlock{selected},
		"/vk-cert/dfexpress.cn.pem",
		"/vk-cert/dfexpress.cn.key",
		"/vk-cert",
		nginxCapabilities{},
	)
	if err != nil {
		t.Fatalf("updateSelectedServerBlocksSSL returned error: %v", err)
	}

	updatedBlocks := parseServerBlocksFromContent(updated, "/etc/nginx/conf.d/site.conf")
	if got := updatedBlocks[0].block.SSLCertPath; got != "/vk-cert/dfexpress.cn-2.pem" {
		t.Fatalf("first api block was modified, cert path = %q", got)
	}
	if got := updatedBlocks[1].block.SSLCertPath; got != "/vk-cert/dfexpress.cn-2.pem" {
		t.Fatalf("second api block was modified, cert path = %q", got)
	}
	if got := updatedBlocks[2].block.SSLCertPath; got != "/vk-cert/dfexpress.cn.pem" {
		t.Fatalf("dfexpress block was not modified, cert path = %q", got)
	}
}

func TestRedirectOnlyBlocksAreNotRecommendedByDefault(t *testing.T) {
	blocks := parseServerBlocksFromContent(duplicateServerConfig, "/etc/nginx/conf.d/site.conf")

	if !blocks[0].block.RedirectOnly {
		t.Fatal("expected first block to be marked redirectOnly")
	}
	if blocks[0].block.RecommendedDeploy {
		t.Fatal("expected redirectOnly block to not be recommended for deploy")
	}
	if blocks[1].block.RedirectOnly {
		t.Fatal("expected proxy block to not be marked redirectOnly")
	}
	if !blocks[1].block.RecommendedDeploy {
		t.Fatal("expected proxy block to be recommended for deploy")
	}
}

func TestFormatNginxPathOmitsQuotesForSimplePaths(t *testing.T) {
	windowsPathWant := `"C:\\certs\\aa.vk520.cc.pem"`
	if runtime.GOOS == "windows" {
		windowsPathWant = `"C:/certs/aa.vk520.cc.pem"`
	}
	tests := []struct {
		name string
		path string
		want string
	}{
		{
			name: "simple linux path",
			path: "/vk-cert/aa.vk520.cc.pem",
			want: "/vk-cert/aa.vk520.cc.pem",
		},
		{
			name: "already quoted simple linux path",
			path: `"/vk-cert/aa.vk520.cc.key"`,
			want: "/vk-cert/aa.vk520.cc.key",
		},
		{
			name: "space",
			path: "/vk-cert/aa vk520.cc.pem",
			want: `"/vk-cert/aa vk520.cc.pem"`,
		},
		{
			name: "nginx comment marker",
			path: "/vk-cert/aa#vk520.cc.pem",
			want: `"/vk-cert/aa#vk520.cc.pem"`,
		},
		{
			name: "nginx directive delimiter",
			path: "/vk-cert/aa;vk520.cc.pem",
			want: `"/vk-cert/aa;vk520.cc.pem"`,
		},
		{
			name: "windows drive path",
			path: `C:\certs\aa.vk520.cc.pem`,
			want: windowsPathWant,
		},
		{
			name: "embedded quote",
			path: `/vk-cert/aa"vk520.cc.pem`,
			want: `"/vk-cert/aa\"vk520.cc.pem"`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := formatNginxPath(test.path); got != test.want {
				t.Fatalf("formatNginxPath(%q) = %q, want %q", test.path, got, test.want)
			}
		})
	}
}

func TestApplySSLToServerBlockOmitsQuotesForBaotaPaths(t *testing.T) {
	lines := []string{
		"server {",
		"    listen 443 ssl;",
		"    server_name aa.vk520.cc;",
		"}",
	}
	content, err := rewriteSSLServer(strings.Join(lines, "\n"), "/vk-cert/aa.vk520.cc.pem", "/vk-cert/aa.vk520.cc.key", "/vk-cert", nginxCapabilities{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(content, "ssl_certificate    /vk-cert/aa.vk520.cc.pem;") {
		t.Fatalf("certificate path should be unquoted: %s", content)
	}
	if !strings.Contains(content, "ssl_certificate_key    /vk-cert/aa.vk520.cc.key;") {
		t.Fatalf("key path should be unquoted: %s", content)
	}
	if strings.Contains(content, `ssl_certificate    "/vk-cert/aa.vk520.cc.pem";`) || strings.Contains(content, `ssl_certificate_key    "/vk-cert/aa.vk520.cc.key";`) {
		t.Fatalf("simple certificate paths should not be quoted: %s", content)
	}
}

func TestParseServerBlockRootPathAndBaotaSiteName(t *testing.T) {
	blocks := parseServerBlocksFromContent(duplicateServerConfig, "/etc/nginx/conf.d/site.conf")
	if got := blocks[1].block.RootPath; got != "/www/wwwroot/api.vip2003.cn" {
		t.Fatalf("expected root path to be parsed, got %q", got)
	}
	if got := baotaSiteNameFromRoot(blocks[1].block.RootPath); got != "api.vip2003.cn" {
		t.Fatalf("expected baota site name api.vip2003.cn, got %q", got)
	}
}

func TestParseServerNameIgnoresInlineComment(t *testing.T) {
	config := `server {
    listen 80;
    server_name fsq.pub *.fsq.pub *.guangyingwangluo.cn dev.vk520.cc;  #域名空格多域名用空格分隔
    root /www/wwwroot/fsq.pub;
}`

	parsed := parseServerBlocksFromContent(config, "/etc/nginx/conf.d/fsq.pub.conf")
	if len(parsed) != 1 {
		t.Fatalf("expected 1 server block, got %d", len(parsed))
	}

	block := parsed[0].block
	want := []string{"fsq.pub", "*.fsq.pub", "*.guangyingwangluo.cn", "dev.vk520.cc"}
	if !stringSlicesEqual(block.ServerNames, want) {
		t.Fatalf("server names = %#v, want %#v", block.ServerNames, want)
	}

	service := &NginxService{}
	result := service.MatchCertDomains([]NginxServerBlock{block}, []string{"*.fsq.pub"})
	if len(result.PartialMatched) != 1 || result.PartialMatched[0].MatchCount != 1 || result.PartialMatched[0].MatchTotal != 4 {
		t.Fatalf("expected commented server_name block to be a 1/4 partial match, got %#v", result)
	}
}

func TestMatchCertDomainsClassifiesAndDeduplicatesServerNames(t *testing.T) {
	service := &NginxService{}
	result := service.MatchCertDomains([]NginxServerBlock{
		{ServerNames: []string{"a.example.com", "b.example.com"}},
		{ServerNames: []string{"a.example.com", "c.example.com"}},
		{ServerNames: []string{"unknown.other.net", "another.other.net"}},
		{ServerNames: []string{"A.Example.com", "a.example.com", "b.example.com"}},
		{ServerNames: []string{"foo.wild.example.com", "nested.foo.wild.example.com"}},
		{ServerNames: []string{"a.example.com"}, RedirectOnly: true},
	}, []string{"a.example.com", "b.example.com", "*.wild.example.com"})

	if len(result.Matched) != 2 {
		t.Fatalf("full matches = %d, want 2", len(result.Matched))
	}
	if result.Matched[1].MatchCount != 2 || result.Matched[1].MatchTotal != 2 {
		t.Fatalf("case-insensitive duplicate match = %d/%d, want 2/2", result.Matched[1].MatchCount, result.Matched[1].MatchTotal)
	}
	if len(result.PartialMatched) != 2 {
		t.Fatalf("partial matches = %d, want 2", len(result.PartialMatched))
	}
	if result.PartialMatched[0].MatchCount != 1 || result.PartialMatched[0].MatchTotal != 2 {
		t.Fatalf("partial match = %d/%d, want 1/2", result.PartialMatched[0].MatchCount, result.PartialMatched[0].MatchTotal)
	}
	if result.PartialMatched[1].MatchCount != 1 || result.PartialMatched[1].MatchTotal != 2 {
		t.Fatalf("wildcard partial match = %d/%d, want 1/2", result.PartialMatched[1].MatchCount, result.PartialMatched[1].MatchTotal)
	}
	if len(result.Unmatched) != 1 || result.Unmatched[0].MatchCount != 0 || result.Unmatched[0].MatchTotal != 2 {
		t.Fatalf("unmatched result = %#v, want one 0/2 block", result.Unmatched)
	}
}

func TestValidateServerSelectionRejectsUnmatchedBlocks(t *testing.T) {
	blocks := []NginxServerBlock{
		{ServerNames: []string{"a.example.com", "b.example.com"}, ConfigFile: "site.conf", ServerIndex: 0, StartLine: 1, EndLine: 4, BlockHash: "full", Listen: []string{"443 ssl"}},
		{ServerNames: []string{"a.example.com", "other.example.com"}, ConfigFile: "site.conf", ServerIndex: 1, StartLine: 5, EndLine: 8, BlockHash: "partial", Listen: []string{"443 ssl"}},
		{ServerNames: []string{"other.example.com", "another.example.com"}, ConfigFile: "site.conf", ServerIndex: 2, StartLine: 9, EndLine: 12, BlockHash: "none", Listen: []string{"443 ssl"}},
	}

	if err := validateServerSelection(blocks, blocks[:2], []string{"a.example.com", "b.example.com"}); err != nil {
		t.Fatalf("full and partial selections should be allowed: %v", err)
	}
	if err := validateServerSelection(blocks, blocks[2:], []string{"a.example.com", "b.example.com"}); err == nil || !strings.Contains(err.Error(), "0/2") {
		t.Fatalf("unmatched selection error = %v, want 0/2 rejection", err)
	}
}

func TestBaotaSiteNameFromRootSkipsUnsupportedRoots(t *testing.T) {
	cases := []string{
		"",
		"/var/www/example.com",
		"/www/wwwroot/",
		"/www/wwwroot",
	}
	for _, root := range cases {
		if got := baotaSiteNameFromRoot(root); got != "" {
			t.Fatalf("expected root %q to be skipped, got %q", root, got)
		}
	}
}

func TestManualRedirectOnlySelectionOnlyModifiesThatBlock(t *testing.T) {
	blocks := parseServerBlocksFromContent(duplicateServerConfig, "/etc/nginx/conf.d/site.conf")
	selected := blocks[0].block

	updated, err := updateSelectedServerBlocksSSL(
		duplicateServerConfig,
		"/etc/nginx/conf.d/site.conf",
		[]NginxServerBlock{selected},
		"/vk-cert/api.vip2003.cn.pem",
		"/vk-cert/api.vip2003.cn.key",
		"/vk-cert",
		nginxCapabilities{},
	)
	if err != nil {
		t.Fatalf("updateSelectedServerBlocksSSL returned error: %v", err)
	}

	updatedBlocks := parseServerBlocksFromContent(updated, "/etc/nginx/conf.d/site.conf")
	if got := updatedBlocks[0].block.SSLCertPath; got != "/vk-cert/api.vip2003.cn.pem" {
		t.Fatalf("selected redirect block was not modified, cert path = %q", got)
	}
	if got := updatedBlocks[1].block.SSLCertPath; got != "/vk-cert/dfexpress.cn-2.pem" {
		t.Fatalf("same-name proxy block was modified, cert path = %q", got)
	}
}

func TestUpdateSelectedServerBlocksSSLRejectsStaleHash(t *testing.T) {
	blocks := parseServerBlocksFromContent(duplicateServerConfig, "/etc/nginx/conf.d/site.conf")
	selected := blocks[1].block
	changedConfig := strings.Replace(duplicateServerConfig, "proxy_pass http://127.0.0.1:8000;", "proxy_pass http://127.0.0.1:9000;", 1)

	_, err := updateSelectedServerBlocksSSL(
		changedConfig,
		"/etc/nginx/conf.d/site.conf",
		[]NginxServerBlock{selected},
		"/vk-cert/api.vip2003.cn.pem",
		"/vk-cert/api.vip2003.cn.key",
		"/vk-cert",
		nginxCapabilities{},
	)
	if err == nil {
		t.Fatal("expected stale hash error, got nil")
	}
	if !strings.Contains(err.Error(), "重新扫描") {
		t.Fatalf("expected rescan hint, got %q", err.Error())
	}
}

func TestBaotaMappingCreatesSymlinksWithoutChangingConfigPaths(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows requires elevated privileges to create symlinks")
	}

	tempDir := t.TempDir()
	certPath := filepath.Join(tempDir, "api.vip2003.cn.pem")
	keyPath := filepath.Join(tempDir, "api.vip2003.cn.key")
	if err := os.WriteFile(certPath, []byte("cert"), 0644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, []byte("key"), 0600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	blocks := parseServerBlocksFromContent(duplicateServerConfig, "/etc/nginx/conf.d/site.conf")
	selected := blocks[1].block
	updated, err := updateSelectedServerBlocksSSL(
		duplicateServerConfig,
		"/etc/nginx/conf.d/site.conf",
		[]NginxServerBlock{selected},
		certPath,
		keyPath,
		tempDir,
		nginxCapabilities{},
	)
	if err != nil {
		t.Fatalf("updateSelectedServerBlocksSSL returned error: %v", err)
	}
	if strings.Contains(updated, "/www/server/panel/vhost/cert") {
		t.Fatal("nginx config should keep original certificate paths, not baota paths")
	}
	if !strings.Contains(updated, filepath.ToSlash(certPath)) {
		t.Fatal("nginx config should contain original cert path")
	}

	baotaBaseDir := filepath.Join(tempDir, "baota-cert")
	if _, err := syncBaotaCertMappingsToBase([]NginxServerBlock{selected}, certPath, keyPath, baotaBaseDir); err != nil {
		t.Fatalf("syncBaotaCertMappingsToBase returned error: %v", err)
	}

	fullchainLink := filepath.Join(baotaBaseDir, "api.vip2003.cn", "fullchain.pem")
	privkeyLink := filepath.Join(baotaBaseDir, "api.vip2003.cn", "privkey.pem")
	if got, err := os.Readlink(fullchainLink); err != nil || filepath.Clean(got) != filepath.Clean(certPath) {
		t.Fatalf("fullchain link target = %q, err = %v", got, err)
	}
	if got, err := os.Readlink(privkeyLink); err != nil || filepath.Clean(got) != filepath.Clean(keyPath) {
		t.Fatalf("privkey link target = %q, err = %v", got, err)
	}
}

func TestBaotaMappingSkipsServerWithoutBaotaRoot(t *testing.T) {
	tempDir := t.TempDir()
	if _, err := syncBaotaCertMappingsToBase(
		[]NginxServerBlock{{ServerNames: []string{"example.com"}, RootPath: "/var/www/example.com"}},
		filepath.Join(tempDir, "example.com.pem"),
		filepath.Join(tempDir, "example.com.key"),
		filepath.Join(tempDir, "baota-cert"),
	); err != nil {
		t.Fatalf("syncBaotaCertMappingsToBase should skip unsupported root without error: %v", err)
	}
}

func TestBaotaMappingRollsBackCreatedLinksOnFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows requires elevated privileges to create symlinks")
	}

	tempDir := t.TempDir()
	certPath := filepath.Join(tempDir, "cert.pem")
	keyPath := filepath.Join(tempDir, "cert.key")
	if err := os.WriteFile(certPath, []byte("cert"), 0644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, []byte("key"), 0600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	baotaBaseDir := filepath.Join(tempDir, "baota-cert")
	badSiteDir := filepath.Join(baotaBaseDir, "bad.example.com")
	if err := os.MkdirAll(filepath.Join(badSiteDir, "fullchain.pem"), 0755); err != nil {
		t.Fatalf("create blocking directory: %v", err)
	}

	_, err := syncBaotaCertMappingsToBase(
		[]NginxServerBlock{
			{ServerNames: []string{"ok.example.com"}, RootPath: "/www/wwwroot/ok.example.com"},
			{ServerNames: []string{"bad.example.com"}, RootPath: "/www/wwwroot/bad.example.com"},
		},
		certPath,
		keyPath,
		baotaBaseDir,
	)
	if err == nil {
		t.Fatal("expected sync failure")
	}

	okSiteDir := filepath.Join(baotaBaseDir, "ok.example.com")
	if _, err := os.Lstat(filepath.Join(okSiteDir, "fullchain.pem")); !os.IsNotExist(err) {
		t.Fatalf("expected ok fullchain link to be rolled back, err = %v", err)
	}
	if _, err := os.Lstat(filepath.Join(okSiteDir, "privkey.pem")); !os.IsNotExist(err) {
		t.Fatalf("expected ok privkey link to be rolled back, err = %v", err)
	}
}

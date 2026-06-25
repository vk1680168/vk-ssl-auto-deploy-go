package service

import (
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

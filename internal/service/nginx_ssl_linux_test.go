//go:build linux

package service

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vk-ssl-auto-deploy-go/internal/config"
)

// Opt-in real Nginx tests run in an isolated Linux environment. They create a
// separate prefix/master; the bind-failure/IPv6 cases need port 443 in that VM.
func TestRealNginxSSLDeployment(t *testing.T) {
	binary := os.Getenv("VK_SSL_REAL_NGINX")
	if binary == "" {
		t.Skip("set VK_SSL_REAL_NGINX to the Nginx binary in an isolated Linux test environment")
	}
	for _, scenario := range []string{"compact shared include", "reload bind failure", "IPv6 only", "dual stack", "proxy protocol", "inherited SSL policy"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "logs"), 0700); err != nil {
				t.Fatal(err)
			}
			oldCert, oldKey, newCert, newKey := filepath.Join(dir, "old.pem"), filepath.Join(dir, "old.key"), filepath.Join(dir, "new.pem"), filepath.Join(dir, "new.key")
			deploymentTestPair(t, oldCert, oldKey, "a.example.com", "b.example.com")
			deploymentTestPair(t, newCert, newKey, "a.example.com")
			portListener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			address := portListener.Addr().String()
			portListener.Close()
			site, main, wrapper, pid := filepath.Join(dir, "sites.conf"), filepath.Join(dir, "nginx.conf"), filepath.Join(dir, "nginx"), filepath.Join(dir, "nginx.pid")
			content := "server { listen " + address + "; server_name a.example.com; return 200 'ok'; }\n"
			if scenario == "proxy protocol" {
				content = strings.Replace(content, address+";", address+" proxy_protocol;", 1)
			}
			if scenario == "compact shared include" {
				snippet := "listen " + address + " ssl; ssl_certificate " + oldCert + "; ssl_certificate_key " + oldKey + ";"
				if err := os.WriteFile(filepath.Join(dir, "tls.conf"), []byte(snippet), 0600); err != nil {
					t.Fatal(err)
				}
				content = "server { server_name a.example.com; include tls.conf; return 200 'a'; } server { server_name b.example.com; include tls.conf; return 200 'b'; } # preserved\n"
			}
			if scenario == "IPv6 only" || scenario == "dual stack" {
				l, err := net.Listen("tcp6", "[::1]:0")
				if err != nil {
					t.Fatal(err)
				}
				_, port, _ := net.SplitHostPort(l.Addr().String())
				l.Close()
				listen := "listen [::1]:" + port + ";"
				if scenario == "dual stack" {
					listen += " listen 127.0.0.1:" + port + ";"
				}
				content = "server { " + listen + " server_name a.example.com; return 200 'ok'; }\n"
			}
			policy := ""
			if scenario == "inherited SSL policy" {
				policy = "ssl_session_cache shared:SSL:20m; ssl_protocols TLSv1.3; ssl_ciphers HIGH;"
			}
			for path, data := range map[string]string{
				site:    content,
				main:    fmt.Sprintf("worker_processes 1; error_log %s notice; pid %s; events { worker_connections 64; } http { %s access_log off; include %s; }\n", filepath.Join(dir, "error.log"), pid, policy, site),
				wrapper: fmt.Sprintf("#!/bin/sh\nexec '%s' -p '%s/' -c '%s' \"$@\"\n", binary, dir, main),
			} {
				if err := os.WriteFile(path, []byte(data), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if output, err := exec.Command(wrapper).CombinedOutput(); err != nil {
				t.Fatalf("start nginx: %s %v", output, err)
			}
			defer func() {
				exec.Command(wrapper, "-s", "quit").Run()
				deadline := time.Now().Add(3 * time.Second)
				for time.Now().Before(deadline) {
					if _, err := os.Stat(pid); os.IsNotExist(err) {
						return
					}
					time.Sleep(20 * time.Millisecond)
				}
				t.Error("Nginx master did not stop")
			}()
			cfg, err := config.Load(filepath.Join(dir, "config.json"))
			if err != nil {
				t.Fatal(err)
			}
			cfg.NginxDir = wrapper
			svc := NewNginxService(cfg)
			dump, err := svc.DumpConfig()
			if err != nil {
				t.Fatal(err)
			}
			blocks := svc.MatchCertDomains(svc.ParseServerBlocks(dump), []string{"a.example.com"}).Matched
			if len(blocks) != 1 {
				t.Fatalf("wrong selected blocks: %+v\n%s", blocks, dump)
			}
			if scenario == "inherited SSL policy" {
				// Exercise Baota's initial SSL defaults without depending on a
				// real panel installation or modifying /www in the test machine.
				updated, err := updateSelectedServerBlocksSSL(content, site, blocks, oldCert, oldKey, dir, nginxCapabilities{isBaota: true, supportsTLS13: true})
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(site, []byte(updated), 0700); err != nil {
					t.Fatal(err)
				}
				dump, err = svc.DumpConfig()
				if err != nil {
					t.Fatalf("inherited defaults produced invalid Nginx config: %v", err)
				}
				blocks = svc.MatchCertDomains(svc.ParseServerBlocks(dump), []string{"a.example.com"}).Matched
			}
			if scenario == "reload bind failure" {
				occupied, err := net.Listen("tcp4", "127.0.0.1:443")
				if err != nil {
					t.Fatal(err)
				}
				defer occupied.Close()
				go func() {
					for {
						c, err := occupied.Accept()
						if err != nil {
							return
						}
						c.Close()
					}
				}()
			}
			result := svc.DeploySSLToServers(newCert, newKey, blocks, dir, nil, false)
			if scenario == "reload bind failure" {
				if result.Success || !strings.Contains(result.Message, "证书未生效") {
					t.Fatalf("reload signal must not count as successful activation: %+v", result)
				}
				after, err := os.ReadFile(site)
				if err != nil || string(after) != content {
					t.Fatalf("rollback failed: %s %v", after, err)
				}
				if len(svc.ListDeployRecords()) != 0 {
					t.Fatal("failed reload was recorded as success")
				}
				client := http.Client{Timeout: time.Second}
				response, err := client.Get("http://" + address)
				if err != nil {
					t.Fatal(err)
				}
				response.Body.Close()
				if response.StatusCode != 200 {
					t.Fatalf("HTTP site unavailable: %d", response.StatusCode)
				}
				return
			}
			if !result.Success {
				log, _ := os.ReadFile(filepath.Join(dir, "error.log"))
				t.Fatalf("deploy: %+v\n%s", result, log)
			}
			if scenario == "compact shared include" {
				old, err := loadDeploymentCertificate(oldCert, oldKey)
				if err != nil {
					t.Fatal(err)
				}
				if err := probeDeployedCertificate(context.Background(), sslDeploymentProbe{address, "b.example.com", false}, old); err != nil {
					t.Fatalf("unselected virtual host changed: %v", err)
				}
				snippet, _ := os.ReadFile(filepath.Join(dir, "tls.conf"))
				if !strings.Contains(string(snippet), oldCert) {
					t.Fatal("shared include overwritten")
				}
			}
		})
	}
}

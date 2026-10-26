//go:build linux

package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// No master is started and no existing Nginx configuration is touched.
// VK_SSL_REAL_NGINX selects an installed Nginx executable with SSL support.
func TestRealNginxCertificateCleanup(t *testing.T) {
	binary := os.Getenv("VK_SSL_REAL_NGINX")
	if binary == "" {
		t.Skip("set VK_SSL_REAL_NGINX to run isolated real Nginx checks")
	}
	for _, scenario := range []string{"direct", "include", "inherited", "baota link", "unreferenced", "broken config"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			wrapper := filepath.Join(dir, "nginx-check")
			s, store := operationFixture(t, wrapper)
			files := operationPair(t, s.GetCertDir(), "a", time.Now().Add(-time.Hour))
			for name, value := range operationPair(t, s.GetCertDir(), "b", time.Now().Add(-time.Hour)) {
				files[name] = value
			}
			certPath, keyPath := filepath.Join(s.GetCertDir(), "a.pem"), filepath.Join(s.GetCertDir(), "a.key")
			if scenario == "baota link" {
				links := filepath.Join(dir, "baota", "example.com")
				if err := os.MkdirAll(links, 0700); err != nil {
					t.Fatal(err)
				}
				certLink, keyLink := filepath.Join(links, "fullchain.pem"), filepath.Join(links, "privkey.pem")
				if err := os.Symlink(certPath, certLink); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(keyPath, keyLink); err != nil {
					t.Fatal(err)
				}
				certPath, keyPath = certLink, keyLink
			}
			if scenario == "unreferenced" {
				operationPair(t, dir, "outside", time.Time{})
				certPath, keyPath = filepath.Join(dir, "outside.pem"), filepath.Join(dir, "outside.key")
			}
			tls := "ssl_certificate " + formatNginxPath(certPath) + "; ssl_certificate_key " + formatNginxPath(keyPath) + ";"
			httpTLS, serverTLS := "", tls
			if scenario == "include" {
				snippet := filepath.Join(dir, "tls.conf")
				if err := os.WriteFile(snippet, []byte(tls), 0600); err != nil {
					t.Fatal(err)
				}
				serverTLS = "include " + formatNginxPath(snippet) + ";"
			}
			if scenario == "inherited" {
				httpTLS, serverTLS = tls, ""
			}
			main := filepath.Join(dir, "nginx.conf")
			configText := "error_log stderr; pid " + formatNginxPath(filepath.Join(dir, "nginx.pid")) + "; events {} http { access_log off; " + httpTLS + " server { listen 127.0.0.1:18443 ssl; server_name example.com; " + serverTLS + " } }"
			if scenario == "broken config" {
				configText += " invalid_directive;"
			}
			if err := os.Mkdir(filepath.Join(dir, "logs"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(main, []byte(configText), 0600); err != nil {
				t.Fatal(err)
			}
			quote := func(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'" }
			script := "#!/bin/sh\nexec " + quote(binary) + " -p " + quote(dir+"/") + " -c " + quote(main) + " \"$@\"\n"
			if err := os.WriteFile(wrapper, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			// Confirm the reference cases start with a valid isolated configuration.
			if scenario != "broken config" {
				if result := store.testNginx(wrapper); !result.Success {
					t.Fatalf("fixture configuration invalid: %+v", result)
				}
			}
			result := store.Delete("", true, "127.0.0.1")
			if scenario == "unreferenced" {
				if !result.Success || result.Stats.Success != 2 {
					t.Fatalf("unreferenced cleanup: %+v", result)
				}
			} else {
				if result.Success || result.Stats.Failed != 2 || result.NginxCheck != "failed" {
					t.Fatalf("referenced cleanup: %+v", result)
				}
				assertOperationFiles(t, s.GetCertDir(), files)
			}
		})
	}
}

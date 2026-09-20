package service

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vk-ssl-auto-deploy-go/internal/config"
)

func TestBaotaMappingScansIncludedAndFormattedCertificates(t *testing.T) {
	base := filepath.Join(t.TempDir(), "cert")
	cert := formatNginxPath(filepath.Join(base, "a.example.com", "fullchain.pem"))
	key := formatNginxPath(filepath.Join(base, "a.example.com", "privkey.pem"))
	independentCert := formatNginxPath(filepath.Join(base, "b.example.com", "ecc.pem"))
	independentKey := formatNginxPath(filepath.Join(base, "b.example.com", "ecc.key"))
	pair := fmt.Sprintf("ssl_certificate %s;\nssl_certificate_key %s;\n", cert, key)
	independentPair := fmt.Sprintf("ssl_certificate %s;\nssl_certificate_key %s;\n", independentCert, independentKey)
	tests := []struct {
		name     string
		body     string
		fragment string
		conflict bool
	}{
		{"all TLS in include", "include snippets/tls.conf;", "listen 443 ssl;\n" + pair, false},
		{"tab separated TLS", fmt.Sprintf("listen\t443 ssl;\nssl_certificate\t%s;\nssl_certificate_key\t%s;", cert, key), "", false},
		{"second pair in include", "listen 443 ssl;\n" + independentPair + "include snippets/tls.conf;", pair, false},
		{"multiline TLS", fmt.Sprintf("listen\n443 ssl;\nssl_certificate\n%s;\nssl_certificate_key\n%s;", cert, key), "", false},
		{"multiple directives on one line", "listen 443 ssl; " + strings.ReplaceAll(pair, "\n", " "), "", false},
		{"single quoted paths", fmt.Sprintf("ssl_certificate '%s';\nssl_certificate_key '%s';", filepath.ToSlash(filepath.Join(base, "a.example.com", "fullchain.pem")), filepath.ToSlash(filepath.Join(base, "a.example.com", "privkey.pem"))), "", false},
		{"comment braces cannot hide certificates", "# }\n" + pair, "", false},
		{"independent TLS include", "include snippets/tls.conf;", "listen 443 ssl;\n" + independentPair, false},
		{"non TLS include", "include snippets/tls.conf;", "location / {\n return 200 'ssl_certificate { ignored; }';\n}\n# ssl_certificate ignored;", false},
		{"missing include", "include snippets/missing.conf;", "", true},
		{"empty wildcard", "include snippets/absent-*.conf;", "", false},
		{"unsupported glob character class", "include snippets/[!a]*.conf;", "", true},
		{"unsupported single character glob", "include snippets/tls?.conf;", "", true},
		{"truncated fragment", "include snippets/tls.conf;", "ssl_certificate", true},
		{"include cycle", "include snippets/tls.conf;", "include snippets/tls.conf;", true},
		{"variable certificate", "include snippets/tls.conf;", "ssl_certificate /cert/${host}.pem;\nssl_certificate_key /cert/${host}.key;", true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			// Includes in sites/b.conf still resolve against the main config directory.
			mainFile := filepath.Join(t.TempDir(), "nginx.conf")
			dir := filepath.Dir(mainFile)
			dump := "# configuration file " + mainFile + ":\nhttp {\n include sites/*.conf;\n}\n" +
				"# configuration file " + filepath.Join(dir, "sites", "a.conf") + ":\nserver {\n listen 80;\n server_name a.example.com;\n root /www/wwwroot/a.example.com;\n}\n" +
				"# configuration file " + filepath.Join(dir, "sites", "b.conf") + ":\nserver {\n server_name b.example.com;\n root /var/www/b.example.com;\n" + test.body + "\n}\n"
			if test.fragment != "" {
				dump += "# configuration file " + filepath.Join(dir, "snippets", "tls.conf") + ":\n" + test.fragment + "\n"
			}
			svc := &NginxService{}
			blocks := svc.ParseServerBlocks(dump)
			selected := svc.MatchCertDomains(blocks, []string{"a.example.com"}).Matched
			if len(selected) != 1 {
				t.Fatalf("expected one default selected site, got %d", len(selected))
			}
			err := validateBaotaMappingsToBase(blocks, selected, base)
			if (err != nil) != test.conflict {
				t.Fatalf("mapping error = %v, want conflict = %v", err, test.conflict)
			}
			if err != nil && !strings.Contains(err.Error(), "关闭") {
				t.Fatalf("missing recovery instructions: %v", err)
			}
			if err := validateBaotaMappingsToBase(blocks, nil, base); err != nil {
				t.Fatalf("no mappings requested: %v", err)
			}
		})
	}
}

func TestBaotaMappingTracksEachOwnerOfSharedNestedIncludes(t *testing.T) {
	base := filepath.Join(t.TempDir(), "cert")
	mainFile := filepath.Join(t.TempDir(), "nginx.conf")
	dir := filepath.Dir(mainFile)
	server := func(name, root, include string) string {
		return fmt.Sprintf("server {\n server_name %s;\n root %s;\n include %s;\n}\n", name, root, include)
	}
	for _, shared := range []bool{false, true} {
		t.Run(fmt.Sprintf("shared=%v", shared), func(t *testing.T) {
			otherInclude := "snippets/other.conf"
			if shared {
				otherInclude = "snippets/tls.conf"
			}
			dump := "# configuration file " + mainFile + ":\n" +
				server("a.example.com", "/www/wwwroot/a.example.com", "snippets/tls.conf") +
				server("b.example.com", "/www/wwwroot/a.example.com/public", otherInclude) +
				"# configuration file " + filepath.Join(dir, "snippets", "tls.conf") + ":\ninclude snippets/pair-*.conf;\n" +
				"# configuration file " + filepath.Join(dir, "snippets", "pair-cert.conf") + ":\nssl_certificate " + formatNginxPath(filepath.Join(base, "a.example.com", "fullchain.pem")) + ";\n" +
				"# configuration file " + filepath.Join(dir, "snippets", "pair-key.conf") + ":\nssl_certificate_key " + formatNginxPath(filepath.Join(base, "a.example.com", "privkey.pem")) + ";\n"
			if !shared {
				dump += "# configuration file " + filepath.Join(dir, "snippets", "other.conf") + ":\nlisten 80;\n"
			}
			svc := &NginxService{}
			blocks := svc.ParseServerBlocks(dump)
			selected := svc.MatchCertDomains(blocks, []string{"a.example.com"}).Matched
			if err := validateBaotaMappingsToBase(blocks, selected, base); (err != nil) == shared {
				t.Fatalf("shared=%v, mapping error=%v", shared, err)
			}
			if err := validateBaotaMappingsToBase(blocks, blocks, base); err != nil {
				t.Fatalf("all owners selected: %v", err)
			}
		})
	}
}

func TestBaotaMappingChecksReferencesOutsideRecognizedServers(t *testing.T) {
	base := filepath.Join(t.TempDir(), "cert")
	cert := formatNginxPath(filepath.Join(base, "a.example.com", "fullchain.pem"))
	key := formatNginxPath(filepath.Join(base, "a.example.com", "privkey.pem"))
	pair := fmt.Sprintf("ssl_certificate %s; ssl_certificate_key %s;", cert, key)
	for _, extra := range []string{
		// Inherited HTTP-level certificates are not inside a physical server block.
		pair + "\nserver {\n listen 443 ssl;\n server_name b.example.com;\n}\n",
		// The deployment UI's line-oriented parser does not recognize this layout.
		"server { listen 443 ssl; server_name b.example.com; " + pair + " }\n",
		// A long valid comment must not silently truncate the dump before another site.
		"#" + strings.Repeat("x", 70*1024) + "\nserver {\n server_name b.example.com;\n" + pair + "\n}\n",
	} {
		dump := "# configuration file sites.conf:\nserver {\n server_name a.example.com;\n root /www/wwwroot/a.example.com;\n}\n" + extra
		svc := &NginxService{}
		blocks := svc.ParseServerBlocks(dump)
		selected := svc.MatchCertDomains(blocks, []string{"a.example.com"}).Matched
		if err := validateBaotaMappingsToBase(blocks, selected, base); err != nil {
			t.Fatalf("shared references outside recognized server blocks are allowed: %v", err)
		}
		unresolvedDump := strings.Replace(dump, "a.example.com/fullchain.pem", "$host/fullchain.pem", 1)
		if err := validateBaotaMappingsToBase(svc.ParseServerBlocks(unresolvedDump), selected, base); err == nil {
			t.Fatal("unresolved references outside recognized server blocks must still be checked")
		}
	}
}

func TestBaotaDeploymentRejectsUnresolvedTLSBeforeWriting(t *testing.T) {
	for _, tls := range []string{"include", "tabs", "second pair include", "incomplete include"} {
		t.Run(tls, func(t *testing.T) {
			temp := t.TempDir()
			nginx, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Load(filepath.Join(temp, "config.json"))
			if err != nil {
				t.Fatal(err)
			}
			cfg.NginxDir = nginx
			svc := NewNginxService(cfg)
			cert, key := filepath.Join(temp, "a.pem"), filepath.Join(temp, "a.key")
			address := deploymentTestPair(t, cert, key, "a.example.com")
			certData, _ := os.ReadFile(cert)
			keyData, _ := os.ReadFile(key)
			configFile := filepath.Join(temp, "sites.conf")
			// A missing include is rejected on all platforms without touching /www.
			body := "include tls.conf;"
			fragment := "listen 443 ssl;\nssl_certificate /www/server/panel/vhost/cert/$host/fullchain.pem;\nssl_certificate_key /www/server/panel/vhost/cert/$host/privkey.pem;\n"
			if tls == "tabs" {
				body = strings.ReplaceAll(fragment, " ", "\t")
				fragment = ""
			} else if tls == "second pair include" {
				body = "ssl_certificate " + formatNginxPath(filepath.Join(temp, "independent.pem")) + ";\nssl_certificate_key " + formatNginxPath(filepath.Join(temp, "independent.key")) + ";\n" + body
			} else if tls == "incomplete include" {
				fragment = ""
			}
			content := "server {\n listen " + address + " ssl;\n server_name a.example.com;\n root /www/wwwroot/a.example.com;\n}\nserver {\n server_name b.example.com;\n root /var/www/b.example.com;\n" + body + "\n}\n"
			if err := os.WriteFile(configFile, []byte(content), 0644); err != nil {
				t.Fatal(err)
			}
			dump := "# configuration file " + configFile + ":\n" + content
			if fragment != "" {
				dump += "# configuration file " + filepath.Join(temp, "tls.conf") + ":\n" + fragment
			}
			dumpFile := filepath.Join(temp, "dump")
			if err := os.WriteFile(dumpFile, []byte(dump), 0644); err != nil {
				t.Fatal(err)
			}
			t.Setenv("VK_SSL_TEST_NGINX_DUMP", dumpFile)
			selected := svc.MatchCertDomains(svc.ParseServerBlocks(dump), []string{"a.example.com"}).Matched
			result := svc.DeploySSLToServers(cert, key, selected, temp, []string{"a.example.com"}, true)
			if result.Success || !strings.Contains(result.Error, "映射冲突") {
				t.Fatalf("expected rejection before deployment: %+v", result)
			}
			for file, want := range map[string]string{configFile: content, cert: string(certData), key: string(keyData), dumpFile + ".last-command": "-T"} {
				data, err := os.ReadFile(file)
				if err != nil || string(data) != want {
					t.Fatalf("file changed: %s, err=%v", file, err)
				}
			}
			if _, err := os.Stat(svc.getBackupBaseDir()); !os.IsNotExist(err) {
				t.Fatalf("unexpected backup writes: %v", err)
			}
			result = svc.DeploySSLToServers(cert, key, selected, temp, []string{"a.example.com"}, false)
			if tls == "incomplete include" {
				if result.Success || !strings.Contains(result.Error, "HTTPS 冲突") {
					t.Fatalf("missing include must block conflict checks even without mapping: %+v", result)
				}
				data, err := os.ReadFile(configFile)
				if err != nil || string(data) != content {
					t.Fatalf("rejected deployment changed the config: %v", err)
				}
				return
			}
			if !result.Success {
				t.Fatalf("deployment with mapping disabled should remain available: %+v", result)
			}
		})
	}
}

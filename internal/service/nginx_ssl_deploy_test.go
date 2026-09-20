package service

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"vk-ssl-auto-deploy-go/internal/config"
)

func sslDeploymentDirectives(t *testing.T, content string) map[string][][]string {
	t.Helper()
	start, end, err := nginxServerBody(content)
	if err != nil {
		t.Fatal(err)
	}
	ds, err := nginxScopeDirectives(content[start:end])
	if err != nil {
		t.Fatal(err)
	}
	result := make(map[string][][]string)
	for _, d := range ds {
		result[d.args[0]] = append(result[d.args[0]], d.args[1:])
	}
	return result
}

func TestSSLDeploymentPreservesImplicitHTTPListener(t *testing.T) {
	for _, pair := range []string{"", "ssl_certificate /old/a.pem; ssl_certificate_key /old/a.key;"} {
		content := "server {\n server_name a.example.com;\n root /srv/a;\n" + pair + "\n}\n"
		blocks := (&NginxService{}).ParseServerBlocks("# configuration file site.conf:\n" + content)
		updated, err := updateSelectedServerBlocksSSL(content, "site.conf", blocks, "/new/a.pem", "/new/a.key", "/new", nginxCapabilities{})
		if err != nil {
			t.Fatal(err)
		}
		port := "80"
		if runtime.GOOS != "windows" && os.Getuid() != 0 {
			port = "8000"
		}
		listens := sslDeploymentDirectives(t, updated)["listen"]
		if len(listens) != 2 || strings.Join(listens[0], " ") != port || strings.Join(listens[1], " ") != "443 ssl" {
			t.Fatalf("expected original HTTP plus HTTPS listeners, got %v", listens)
		}
	}
}

func TestSSLDeploymentResolvesIncludedNamesAndRejectsUnknownPeers(t *testing.T) {
	for _, pattern := range []string{"names.conf", "names*.conf", "names?.conf", "missing.conf"} {
		t.Run(pattern, func(t *testing.T) {
			temp := t.TempDir()
			mainFile, siteFile, namesFile := filepath.Join(temp, "nginx.conf"), filepath.Join(temp, "sites.conf"), filepath.Join(temp, "names.conf")
			content := "server {\n listen 80;\n server_name a.example.com;\n root /srv/http;\n}\n" +
				"server {\n listen 443 ssl;\n include " + pattern + ";\n root /srv/https;\n ssl_certificate /old/a.pem;\n ssl_certificate_key /old/a.key;\n}\n"
			dump := "# configuration file " + mainFile + ":\nhttp {\n include sites.conf;\n}\n" +
				"# configuration file " + siteFile + ":\n" + content +
				"# configuration file " + namesFile + ":\ninclude domain.conf;\n" +
				"# configuration file " + filepath.Join(temp, "domain.conf") + ":\nserver_name a.example.com;\n"
			svc := &NginxService{}
			blocks := svc.ParseServerBlocks(dump)
			if len(blocks) != 2 {
				t.Fatalf("blocks = %d", len(blocks))
			}
			if _, err := selectSSLDeploymentServers(blocks, blocks[:1]); err == nil {
				t.Fatal("new HTTP-to-HTTPS deployment must not shadow a peer or ignore unresolved includes")
			}
			if pattern == "names?.conf" || pattern == "missing.conf" {
				return
			}
			matched := svc.MatchCertDomains(blocks, []string{"a.example.com"}).Matched
			if len(matched) != 2 {
				t.Fatalf("included server_name must be visible in the deployment list: %+v", matched)
			}
			payload, err := json.Marshal(matched)
			if err != nil {
				t.Fatal(err)
			}
			var selection []NginxServerBlock
			if err := json.Unmarshal(payload, &selection); err != nil {
				t.Fatal(err)
			}
			if err := validateServerSelection(blocks, selection, []string{"a.example.com"}); err != nil {
				t.Fatal(err)
			}
			selected, err := selectSSLDeploymentServers(blocks, selection)
			if err != nil || len(selected) != 1 || selected[0].ServerIndex != 1 {
				t.Fatalf("expected HTTPS block only: %v, %v", selected, err)
			}
			updated, err := updateSelectedServerBlocksSSL(content, siteFile, selected, "/new/a.pem", "/new/a.key", "/new", nginxCapabilities{})
			if err != nil {
				t.Fatal(err)
			}
			after := parseServerBlocksFromContent(updated, siteFile)
			if len(after) != 2 || after[0].block.BlockHash != blocks[0].BlockHash || after[1].block.SSLCertPath != "/new/a.pem" || !strings.Contains(updated, "include "+pattern+";") {
				t.Fatalf("incorrect rewrite of included-name site: %s", updated)
			}
		})
	}
}

func TestSSLDeploymentRollbackKeepsDistinctBackups(t *testing.T) {
	temp := t.TempDir()
	cert, key := filepath.Join(temp, "a.pem"), filepath.Join(temp, "a.key")
	deploymentTestPair(t, cert, key, "a.example.com", "b.example.com")
	a, b := filepath.Join(temp, "a_b", "c.conf"), filepath.Join(temp, "a", "b_c.conf")
	originals := map[string]string{
		a: "server {\n listen 80;\n server_name a.example.com;\n root /srv/a;\n}\n",
		b: "server {\n listen 80;\n server_name b.example.com;\n root /srv/b;\n}\n",
	}
	dump := "# configuration file " + filepath.Join(temp, "nginx.conf") + ":\nhttp {\n include a_b/c.conf;\n include a/b_c.conf;\n}\n"
	for _, file := range []string{a, b} {
		if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(originals[file]), 0644); err != nil {
			t.Fatal(err)
		}
		dump += "# configuration file " + file + ":\n" + originals[file]
	}
	dumpFile := filepath.Join(temp, "dump")
	if err := os.WriteFile(dumpFile, []byte(dump), 0644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(filepath.Join(temp, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.NginxDir, err = os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	svc := NewNginxService(cfg)
	t.Setenv("VK_SSL_TEST_NGINX_DUMP", dumpFile)
	t.Setenv("VK_SSL_TEST_NGINX_FAIL_TEST", "1")
	for attempt := 0; attempt < 2; attempt++ {
		result := svc.DeploySSLToServers(cert, key, svc.ParseServerBlocks(dump), "/new", []string{"a.example.com", "b.example.com"}, false)
		if result.Success || !strings.Contains(result.Message, "Nginx配置测试失败") {
			t.Fatalf("expected simulated test failure after writes: %+v", result)
		}
		for file, want := range originals {
			got, err := os.ReadFile(file)
			if err != nil || string(got) != want {
				t.Fatalf("rollback corrupted %s: %s, %v", file, got, err)
			}
		}
	}
	dirs, err := os.ReadDir(svc.getBackupBaseDir())
	if err != nil || len(dirs) != 2 {
		t.Fatalf("expected independent backup directories per deployment: %v, %v", dirs, err)
	}
	for _, dir := range dirs {
		files, err := os.ReadDir(filepath.Join(svc.getBackupBaseDir(), dir.Name()))
		if err != nil || len(files) != 2 {
			t.Fatalf("expected one backup per config: %v, %v", files, err)
		}
	}
}

func TestSSLDeploymentRewritesWhitespaceAndKeepsOtherDirectives(t *testing.T) {
	for _, pair := range []string{
		"ssl_certificate\t/old/a.pem;\n ssl_certificate_key /old/a.key;",
		"ssl_certificate /old/a.pem;\n ssl_certificate_key\t/old/a.key;",
		"ssl_certificate\n /old/a.pem; ssl_certificate_key\n /old/a.key;",
		"ssl_certificate /old/a.pem; ssl_certificate_key /old/a.key;",
	} {
		t.Run(pair, func(t *testing.T) {
			content := "server {\n listen\t443 ssl;\n server_name a.example.com;\n " + pair + "\n add_header X-Keep yes;\n location / { return 200 'brace } and ssl_certificate'; }\n}\n"
			blocks := parseServerBlocksFromContent(content, "site.conf")
			if len(blocks) != 1 {
				t.Fatal("missing server block")
			}
			out, err := updateSelectedServerBlocksSSL(content, "site.conf", []NginxServerBlock{blocks[0].block}, "/new/a.pem", "/new/a.key", "/new", nginxCapabilities{})
			if err != nil {
				t.Fatal(err)
			}
			ds := sslDeploymentDirectives(t, out)
			for directive, want := range map[string]string{"ssl_certificate": "/new/a.pem", "ssl_certificate_key": "/new/a.key"} {
				if values := ds[directive]; len(values) != 1 || len(values[0]) != 1 || values[0][0] != want {
					t.Fatalf("%s = %v\n%s", directive, values, out)
				}
			}
			if len(ds["listen"]) != 1 || !strings.Contains(out, "add_header X-Keep yes;") || !strings.Contains(out, "location / { return 200") {
				t.Fatalf("unrelated directives changed: %s", out)
			}
		})
	}
}

func TestSSLDeploymentEnablesHTTPSWithExistingCertificatePair(t *testing.T) {
	for _, tc := range []struct {
		name, listens string
		want          []string
	}{
		{"HTTP only", "listen 80;", []string{"80", "443 ssl"}},
		{"plain HTTPS port", "listen 80;\n listen 443 default_server;", []string{"80", "443 default_server ssl"}},
		{"IPv6", "listen [::]:443;", []string{"[::]:443 ssl"}},
		{"both families", "listen 443;\n listen [::]:443;", []string{"443 ssl", "[::]:443 ssl"}},
		{"existing custom TLS port", "listen 8443 ssl;", []string{"8443 ssl"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			content := "server {\n " + tc.listens + "\n server_name a.example.com;\n ssl_certificate /old/a.pem;\n ssl_certificate_key /old/a.key;\n}\n"
			out, err := rewriteSSLServer(content, "/new/a.pem", "/new/a.key", "/new", nginxCapabilities{})
			if err != nil {
				t.Fatal(err)
			}
			ds := sslDeploymentDirectives(t, out)
			var got []string
			for _, args := range ds["listen"] {
				got = append(got, strings.Join(args, " "))
			}
			if len(got) != len(tc.want) {
				t.Fatalf("listeners = %v, want %v", got, tc.want)
			}
			for _, want := range tc.want {
				if !hasNginxArgument(got, want) {
					t.Fatalf("listeners = %v, missing %s", got, want)
				}
			}
		})
	}
}

func TestSSLDeploymentHTTP2RequiresCompiledModuleAndSupportedVersion(t *testing.T) {
	for _, tc := range []struct {
		version, modules string
		want             bool
	}{
		{"1.26.0", "--with-http_ssl_module", false},
		{"1.26.0", "--with-http_ssl_module --with-http_v2_module", true},
		{"1.25.0", "--with-http_v2_module", false},
		{"1.25.1", "--with-http_v2_module", true},
	} {
		t.Run(tc.version+tc.modules, func(t *testing.T) {
			caps := parseNginxCapabilities("nginx/"+tc.version+"\nconfigure arguments: "+tc.modules, false)
			out, err := rewriteSSLServer("server {\n listen 80;\n server_name a.example.com;\n}\n", "/new/a.pem", "/new/a.key", "/new", caps)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(sslDeploymentDirectives(t, out)["http2"]) == 1; got != tc.want {
				t.Fatalf("http2 inserted = %v, want %v\n%s", got, tc.want, out)
			}
		})
	}
}

func TestSSLDeploymentSelectsExistingHTTPSAndRejectsNewConflicts(t *testing.T) {
	content := "server {\n listen 80;\n server_name a.example.com;\n root /srv/http;\n}\n" +
		"server {\n listen 443 ssl;\n server_name a.example.com;\n root /srv/https;\n ssl_certificate /old/a.pem;\n ssl_certificate_key /old/a.key;\n}\n"
	svc := &NginxService{}
	blocks := svc.ParseServerBlocks("# configuration file site.conf:\n" + content)
	scan := svc.MatchCertDomains(blocks, []string{"a.example.com"})
	selected, err := selectSSLDeploymentServers(blocks, scan.Matched)
	if err != nil || len(selected) != 1 || selected[0].ServerIndex != 1 {
		t.Fatalf("expected existing HTTPS block only: %+v, %v", selected, err)
	}
	out, err := updateSelectedServerBlocksSSL(content, "site.conf", selected, "/new/a.pem", "/new/a.key", "/new", nginxCapabilities{})
	if err != nil {
		t.Fatal(err)
	}
	after := parseServerBlocksFromContent(out, "site.conf")
	if after[0].block.BlockHash != blocks[0].BlockHash || strings.Count(out, "listen 443 ssl;") != 1 {
		t.Fatalf("HTTP block changed or duplicate HTTPS added: %s", out)
	}
	if _, err := selectSSLDeploymentServers(blocks, blocks[:1]); err == nil {
		t.Fatal("HTTP-only selection must not shadow an unselected HTTPS block")
	}
	other := blocks[0]
	other.ConfigFile, other.ServerIndex, other.certificateScan = "other.conf", 0, nil
	if _, err := selectSSLDeploymentServers([]NginxServerBlock{blocks[0], other}, []NginxServerBlock{blocks[0], other}); err == nil {
		t.Fatal("two new HTTPS blocks with the same name must be rejected")
	}
	// Separate explicit listen addresses are separate virtual host namespaces.
	other.Listen = []string{"127.0.0.2:443 ssl"}
	if _, err := selectSSLDeploymentServers([]NginxServerBlock{blocks[0], other}, []NginxServerBlock{blocks[0]}); err != nil {
		t.Fatalf("independent address should remain deployable: %v", err)
	}
}

func TestSSLDeploymentPreservesCRLFBlockIdentity(t *testing.T) {
	content := "server {\r\n listen 80;\r\n server_name a.example.com;\r\n}\r\n"
	svc := &NginxService{}
	blocks := svc.ParseServerBlocks("# configuration file site.conf:\n" + content)
	if len(blocks) != 1 {
		t.Fatal("missing CRLF server block")
	}
	if _, err := updateSelectedServerBlocksSSL(content, "site.conf", blocks, "/new/a.pem", "/new/a.key", "/new", nginxCapabilities{}); err != nil {
		t.Fatalf("nginx dump and disk content should identify the same block: %v", err)
	}
}

func TestSSLDeploymentRejectsUnsafeIncludeBeforeWriting(t *testing.T) {
	for _, tc := range []struct {
		name, snippet string
	}{
		{"missing", ""},
		{"cycle", "include tls.conf;\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			content := "server {\n server_name a.example.com;\n include tls.conf;\n}\n"
			dump := "# configuration file site.conf:\n" + content
			if tc.snippet != "" {
				dump += "# configuration file tls.conf:\n" + tc.snippet
			}
			blocks := (&NginxService{}).ParseServerBlocks(dump)
			if _, err := selectSSLDeploymentServers(blocks, blocks); err == nil {
				t.Fatal("unresolved/cyclic selected include must not be deployed")
			}
		})
	}
}

func TestSSLDeploymentExpandsSharedTLSIncludesOnlyForSelectedServer(t *testing.T) {
	temp := t.TempDir()
	cert, key := filepath.Join(temp, "a.pem"), filepath.Join(temp, "a.key")
	address := deploymentTestPair(t, cert, key, "a.example.com")
	mainFile, siteFile := filepath.Join(temp, "nginx.conf"), filepath.Join(temp, "sites.conf")
	snippet, pairFile := filepath.Join(temp, "tls.conf"), filepath.Join(temp, "pair.conf")
	unrelated := filepath.Join(temp, "locations.conf")
	site := func(name string) string {
		return "server {\n server_name " + name + ";\n include tls.conf;\n include locations.conf;\n}\n"
	}
	content := site("a.example.com") + site("b.example.com")
	files := map[string]string{
		mainFile:  "http {\n include sites.conf;\n}\n",
		siteFile:  content,
		snippet:   "listen\t" + address + " ssl;\ninclude pair*.conf;\nssl_session_timeout 1d;\n",
		pairFile:  "ssl_certificate\n /old/shared.pem;\nssl_certificate_key\t/old/shared.key;\n",
		unrelated: "location / { return 200 'unchanged'; }\n",
	}
	dump := ""
	for _, file := range []string{mainFile, siteFile, snippet, pairFile, unrelated} {
		if err := os.WriteFile(file, []byte(files[file]), 0644); err != nil {
			t.Fatal(err)
		}
		dump += "# configuration file " + file + ":\n" + files[file]
	}
	dumpFile := filepath.Join(temp, "dump")
	if err := os.WriteFile(dumpFile, []byte(dump), 0644); err != nil {
		t.Fatal(err)
	}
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
	t.Setenv("VK_SSL_TEST_NGINX_DUMP", dumpFile)
	blocks := svc.ParseServerBlocks(dump)
	selected := svc.MatchCertDomains(blocks, []string{"a.example.com"}).Matched
	// Reproduce the API round-trip: private scan metadata is never supplied by
	// the browser and must come from the deployment's fresh server-side scan.
	payload, err := json.Marshal(selected)
	if err != nil {
		t.Fatal(err)
	}
	selected = nil
	if err := json.Unmarshal(payload, &selected); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VK_SSL_TEST_NGINX_FAIL_TEST", "1")
	failed := svc.DeploySSLToServers(cert, key, selected, "/new", []string{"a.example.com"}, false)
	if failed.Success {
		t.Fatal("failed nginx test must not report a successful deployment")
	}
	for file, original := range files {
		data, err := os.ReadFile(file)
		if err != nil || string(data) != original {
			t.Fatalf("failed deployment did not preserve %s: %v", file, err)
		}
	}
	t.Setenv("VK_SSL_TEST_NGINX_FAIL_TEST", "")
	result := svc.DeploySSLToServers(cert, key, selected, "/new", []string{"a.example.com"}, false)
	if !result.Success {
		t.Fatalf("deployment failed: %+v", result)
	}
	updated, err := os.ReadFile(siteFile)
	if err != nil {
		t.Fatal(err)
	}
	after := parseServerBlocksFromContent(string(updated), siteFile)
	if len(after) != 2 || after[1].block.BlockHash != blocks[1].BlockHash {
		t.Fatalf("unselected server changed: %s", updated)
	}
	ds := sslDeploymentDirectives(t, strings.Join(after[0].lines, "\n"))
	if len(ds["listen"]) != 1 || strings.Join(ds["listen"][0], " ") != address+" ssl" ||
		len(ds["ssl_certificate"]) != 1 || ds["ssl_certificate"][0][0] != filepath.ToSlash(cert) ||
		len(ds["ssl_certificate_key"]) != 1 || ds["ssl_certificate_key"][0][0] != filepath.ToSlash(key) ||
		len(ds["ssl_session_timeout"]) != 1 || ds["ssl_session_timeout"][0][0] != "1d" ||
		len(ds["include"]) != 1 || ds["include"][0][0] != "locations.conf" {
		t.Fatalf("incorrect effective SSL configuration: %s", updated)
	}
	for _, file := range []string{mainFile, snippet, pairFile, unrelated} {
		data, err := os.ReadFile(file)
		if err != nil || string(data) != files[file] {
			t.Fatalf("shared file changed: %s, %v", file, err)
		}
	}
}

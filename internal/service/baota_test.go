package service

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"vk-ssl-auto-deploy-go/internal/config"
)

func baotaTestFixture(t *testing.T, markers ...string) (baotaPaths, string) {
	t.Helper()
	root := t.TempDir()
	paths := baotaPaths{
		nginxDir:    filepath.Join(root, "www", "server", "nginx"),
		panelDir:    filepath.Join(root, "www", "server", "panel"),
		serviceFile: filepath.Join(root, "etc", "init.d", "bt"),
	}
	nginxPath := filepath.Join(paths.nginxDir, "sbin", "nginx")
	writeBaotaTestFile(t, nginxPath)
	for _, marker := range markers {
		switch marker {
		case "panel":
			writeBaotaTestFile(t, filepath.Join(paths.panelDir, "BT-Panel"))
		case "port":
			writeBaotaTestFile(t, filepath.Join(paths.panelDir, "data", "port.pl"))
		case "service":
			writeBaotaTestFile(t, paths.serviceFile)
		case "vhost", "panel-directory":
			directory := filepath.Join(paths.panelDir, "vhost", "nginx")
			if marker == "panel-directory" {
				directory = filepath.Join(paths.panelDir, "BT-Panel")
			}
			if err := os.MkdirAll(directory, 0755); err != nil {
				t.Fatal(err)
			}
		case "vhost-file":
			writeBaotaTestFile(t, filepath.Join(paths.panelDir, "vhost", "nginx"))
		default:
			t.Fatalf("unknown marker %q", marker)
		}
	}
	return paths, nginxPath
}

func writeBaotaTestFile(t *testing.T, filePath string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(filePath), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filePath, []byte("fixture"), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestDetectBaotaRequiresCombinedEvidence(t *testing.T) {
	tests := []struct {
		name            string
		operatingSystem string
		markers         []string
		wantDetected    bool
	}{
		{"standard port file", "linux", []string{"panel", "port", "vhost"}, true},
		{"standard service file", "linux", []string{"panel", "service", "vhost"}, true},
		{"both service markers", "linux", []string{"panel", "port", "service", "vhost"}, true},
		{"nginx path alone", "linux", nil, false},
		{"missing panel", "linux", []string{"port", "service", "vhost"}, false},
		{"panel is a directory", "linux", []string{"panel-directory", "port", "vhost"}, false},
		{"missing service markers", "linux", []string{"panel", "vhost"}, false},
		{"missing vhost", "linux", []string{"panel", "port"}, false},
		{"vhost is a file", "linux", []string{"panel", "port", "vhost-file"}, false},
		{"windows", "windows", []string{"panel", "port", "vhost"}, false},
		{"macOS", "darwin", []string{"panel", "port", "vhost"}, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			paths, nginxPath := baotaTestFixture(t, test.markers...)
			result := detectBaota(nginxPath, test.operatingSystem, paths,
				[]NginxServerBlock{{RootPath: "/www/wwwroot/example.com"}},
				[]NginxServerBlock{{RootPath: "/var/www/other.com", BaotaSiteName: "forged.com"}},
			)
			if result.Detected != test.wantDetected {
				t.Fatalf("detected = %v, want %v: %s", result.Detected, test.wantDetected, result.Message)
			}
			if result.SiteCount != 1 || result.NonBaotaSiteCount != 1 {
				t.Fatalf("unexpected site counts: %+v", result)
			}
			if result.Message == "" {
				t.Fatal("expected a detection message")
			}
		})
	}
}

func TestDetectBaotaRequiresRealNginxPath(t *testing.T) {
	paths, nginxPath := baotaTestFixture(t, "panel", "port", "vhost")
	lookalikePath := filepath.Join(paths.nginxDir+"-other", "sbin", "nginx")
	customPath := filepath.Join(filepath.Dir(paths.nginxDir), "custom", "nginx")
	writeBaotaTestFile(t, lookalikePath)
	writeBaotaTestFile(t, customPath)
	tests := []struct {
		name         string
		path         string
		wantDetected bool
	}{
		{"standard", nginxPath, true},
		{"whitespace", "  " + nginxPath + "  ", true},
		{"normalized", paths.nginxDir + "/sbin/../sbin/nginx", true},
		{"similar prefix", lookalikePath, false},
		{"nonstandard installation", customPath, false},
		{"directory instead of binary", paths.nginxDir, false},
		{"missing binary", filepath.Join(paths.nginxDir, "missing"), false},
		{"empty path", "", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := detectBaota(test.path, "linux", paths)
			if result.Detected != test.wantDetected {
				t.Fatalf("detected = %v, want %v: %s", result.Detected, test.wantDetected, result.Message)
			}
		})
	}
}

func TestDetectBaotaResolvesNginxSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows requires elevated privileges to create symlinks")
	}
	paths, nginxPath := baotaTestFixture(t, "panel", "port", "vhost")
	outsidePath := filepath.Join(filepath.Dir(paths.nginxDir), "outside-nginx")
	writeBaotaTestFile(t, outsidePath)
	tests := []struct {
		name         string
		link         string
		target       string
		wantDetected bool
	}{
		{"alias into standard directory", filepath.Join(filepath.Dir(paths.nginxDir), "nginx-alias"), nginxPath, true},
		{"link outside standard directory", filepath.Join(paths.nginxDir, "outside-link"), outsidePath, false},
		{"broken link", filepath.Join(paths.nginxDir, "broken-link"), filepath.Join(paths.nginxDir, "missing"), false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := os.Symlink(test.target, test.link); err != nil {
				if os.IsPermission(err) {
					t.Skipf("symlink creation unavailable: %v", err)
				}
				t.Fatal(err)
			}
			result := detectBaota(test.link, "linux", paths)
			if result.Detected != test.wantDetected {
				t.Fatalf("detected = %v, want %v: %s", result.Detected, test.wantDetected, result.Message)
			}
		})
	}
}

func TestDetectBaotaRejectsUnreadablePanel(t *testing.T) {
	paths, nginxPath := baotaTestFixture(t, "panel", "port", "vhost")
	panelPath := filepath.Join(paths.panelDir, "BT-Panel")
	if err := os.Chmod(panelPath, 0000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(panelPath, 0644) })
	if panel, err := os.Open(panelPath); err == nil {
		panel.Close()
		t.Skip("current platform or user can still read a file with mode 0000")
	}
	if result := detectBaota(nginxPath, "linux", paths); result.Detected {
		t.Fatal("unreadable BT-Panel must not confirm the environment")
	}
}

func TestBaotaSiteNameRequiresSafeRoot(t *testing.T) {
	tests := []struct {
		root string
		want string
	}{
		{"/www/wwwroot/example.com", "example.com"},
		{"/www/wwwroot/example.com/public/", "example.com"},
		{`"/www/wwwroot/example.com"`, "example.com"},
		{"/www/wwwroot/站点", "站点"},
		{"/www/wwwroot/", ""},
		{"/www/wwwroot//example.com", ""},
		{"/www/wwwroot-other/example.com", ""},
		{"/www/wwwroot/../example.com", ""},
		{"/www/wwwroot/example.com/../../outside", ""},
		{"/www/wwwroot/example.com/./public", ""},
		{"/www/wwwroot/$host", ""},
		{"/www/wwwroot/example.com/$variable", ""},
		{`/www/wwwroot/example.com\outside`, ""},
		{"/www/wwwroot/C:outside", ""},
		{"/www/wwwroot/exam\x00ple.com", ""},
		{"/www/wwwroot/exam\nple.com", ""},
	}
	for _, test := range tests {
		t.Run(test.root, func(t *testing.T) {
			if got := baotaSiteNameFromRoot(test.root); got != test.want {
				t.Fatalf("site name = %q, want %q", got, test.want)
			}
		})
	}
}

func TestBaotaDeploymentRejectsForgedRoot(t *testing.T) {
	parsed := parseServerBlocksFromContent(duplicateServerConfig, "/etc/nginx/conf.d/site.conf")
	current := parsed[1].block
	if current.BaotaSiteName != "api.vip2003.cn" {
		t.Fatalf("parsed baotaSiteName = %q", current.BaotaSiteName)
	}
	selected := current
	selected.RootPath = "/www/wwwroot/other.com"
	err := validateServerSelection([]NginxServerBlock{current}, []NginxServerBlock{selected}, current.ServerNames)
	if err == nil || !strings.Contains(err.Error(), "重新扫描") {
		t.Fatalf("forged root error = %v", err)
	}
	_, err = updateSelectedServerBlocksSSL(duplicateServerConfig, current.ConfigFile, []NginxServerBlock{selected}, "/vk-cert/cert.pem", "/vk-cert/cert.key", "/vk-cert", nginxCapabilities{})
	if err == nil {
		t.Fatal("config update must reject a forged root before writing certificate mappings")
	}
}

func TestBaotaMappingConflicts(t *testing.T) {
	base := filepath.Join(t.TempDir(), "panel-cert")
	selected := NginxServerBlock{ConfigFile: "sites.conf", ServerIndex: 1, RootPath: "/www/wwwroot/a.example.com", ServerNames: []string{"b.example.com"}}
	cert := filepath.Join(base, "a.example.com", "fullchain.pem")
	key := filepath.Join(base, "a.example.com", "privkey.pem")
	tests := []struct {
		name         string
		other        NginxServerBlock
		wantConflict bool
	}{
		{"shared root", NginxServerBlock{RootPath: "/www/wwwroot/a.example.com/public"}, true},
		{"shared root and shared certificate", NginxServerBlock{RootPath: "/www/wwwroot/a.example.com/public", SSLCertPath: cert, SSLKeyPath: key, HasSSL: true}, false},
		{"certificate reference with another root", NginxServerBlock{RootPath: "/var/www/other", SSLCertPath: cert}, false},
		{"key reference only", NginxServerBlock{SSLKeyPath: key}, false},
		{"quoted reference", NginxServerBlock{SSLCertPath: `"` + cert + `"`}, false},
		{"normalized reference", NginxServerBlock{SSLCertPath: filepath.Dir(cert) + "/../a.example.com/fullchain.pem"}, false},
		{"similar filename", NginxServerBlock{SSLCertPath: cert + ".other"}, false},
		{"independent site", NginxServerBlock{RootPath: "/www/wwwroot/other", SSLCertPath: filepath.Join(base, "other", "fullchain.pem")}, false},
		{"HTTP only independent site", NginxServerBlock{RootPath: "/var/www/other"}, false},
		{"variable path", NginxServerBlock{SSLCertPath: filepath.Join(base, "$host", "fullchain.pem")}, true},
		{"relative path", NginxServerBlock{SSLKeyPath: "cert/privkey.pem"}, true},
		{"inherited SSL configuration", NginxServerBlock{HasSSL: true}, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			other := test.other
			other.ConfigFile = selected.ConfigFile
			other.ServerNames = []string{"a.example.com"}
			blocks := []NginxServerBlock{other, selected}
			err := validateBaotaMappingsToBase(blocks, []NginxServerBlock{selected}, base)
			if (err != nil) != test.wantConflict {
				t.Fatalf("conflict = %v, want %v", err, test.wantConflict)
			}
			if err != nil && (!strings.Contains(err.Error(), "a.example.com") || !strings.Contains(err.Error(), "关闭")) {
				t.Fatalf("missing actionable conflict message: %v", err)
			}
			if err := validateBaotaMappingsToBase(blocks, blocks, base); err != nil {
				t.Fatalf("all affected sites are selected: %v", err)
			}
			if err := validateBaotaMappingsToBase(blocks, nil, base); err != nil {
				t.Fatalf("no mappings requested: %v", err)
			}
		})
	}
}

func TestBaotaMappingAllowsReportedSharedCertificate(t *testing.T) {
	for _, sharedRoot := range []bool{false, true} {
		t.Run(fmt.Sprintf("sharedRoot=%v", sharedRoot), func(t *testing.T) {
			temp := t.TempDir()
			base := filepath.Join(temp, "panel", "vhost", "cert")
			file := filepath.Join(temp, "sites.conf")
			cert := filepath.Join(base, "aa.vk520.cc", "fullchain.pem")
			key := filepath.Join(base, "aa.vk520.cc", "privkey.pem")
			root := "/www/wwwroot/aa.aa.vk520.cc"
			if sharedRoot {
				root = "/www/wwwroot/aa.vk520.cc/public"
			}
			content := "server {\n listen 443 ssl;\n server_name aa.vk520.cc;\n root /www/wwwroot/aa.vk520.cc;\n" +
				" ssl_certificate " + formatNginxPath(cert) + ";\n ssl_certificate_key " + formatNginxPath(key) + ";\n}\n" +
				"server {\n listen 443 ssl;\n server_name aa.aa.vk520.cc 22.aa.vk520.cc 22.aa.com;\n root " + root + ";\n" +
				" ssl_certificate " + formatNginxPath(cert) + ";\n ssl_certificate_key " + formatNginxPath(key) + ";\n}\n"
			svc := &NginxService{}
			blocks := svc.ParseServerBlocks("# configuration file " + file + ":\n" + content)
			scan := svc.MatchCertDomains(blocks, []string{"aa.vk520.cc", "*.aa.vk520.cc"})
			if len(scan.Matched) != 1 || len(scan.PartialMatched) != 1 {
				t.Fatalf("expected default selection plus an unselected partial match: %+v", scan)
			}
			if err := validateBaotaMappingsToBase(blocks, scan.Matched, base); err != nil {
				t.Fatalf("existing shared certificate must not produce a mapping warning: %v", err)
			}
			newCert, newKey := filepath.Join(temp, "aa.vk520.cc.pem"), filepath.Join(temp, "aa.vk520.cc.key")
			updated, err := updateSelectedServerBlocksSSL(content, file, scan.Matched, newCert, newKey, temp, nginxCapabilities{})
			if err != nil {
				t.Fatal(err)
			}
			after := parseServerBlocksFromContent(updated, file)
			if len(after) != 2 || after[0].block.SSLCertPath != filepath.ToSlash(newCert) || after[1].block.BlockHash != blocks[1].BlockHash {
				t.Fatal("only the selected nginx block should be rewritten; shared consumers keep their existing paths")
			}
		})
	}
}

func TestBaotaMappingChecksHiddenBlocksAndAllCertificates(t *testing.T) {
	base := filepath.Join(t.TempDir(), "cert")
	content := "server {\n    server_name b.example.com;\n    root /www/wwwroot/a.example.com;\n}\n" +
		"server {\n    server_name _;\n    listen 443 ssl;\n" +
		"    ssl_certificate " + formatNginxPath(filepath.Join(base, "a.example.com", "fullchain.pem")) + ";\n" +
		"    ssl_certificate " + formatNginxPath(filepath.Join(base, "other", "ecc.pem")) + ";\n" +
		"    ssl_certificate_key " + formatNginxPath(filepath.Join(base, "other", "privkey.pem")) + ";\n}\n"
	parsed := parseServerBlocksFromContent(content, "sites.conf")
	blocks := []NginxServerBlock{parsed[0].block, parsed[1].block}
	scan := (&NginxService{}).MatchCertDomains(blocks, []string{"b.example.com"})
	if len(scan.Matched) != 1 || len(scan.Unmatched) != 0 {
		t.Fatalf("expected default block to be hidden: %+v", scan)
	}
	if err := validateBaotaMappingsToBase(blocks, scan.Matched, base); err != nil {
		t.Fatalf("hidden default blocks may share certificates: %v", err)
	}
	// nginx also allows default blocks without an explicit server_name.
	content = strings.Replace(content, "    server_name _;\n", "", 1)
	svc := &NginxService{}
	blocks = svc.ParseServerBlocks("# configuration file sites.conf:\n" + content)
	scan = svc.MatchCertDomains(blocks, []string{"b.example.com"})
	if len(blocks) != 2 || len(scan.Matched) != 1 || len(scan.Unmatched) != 0 {
		t.Fatalf("unnamed block must be scanned but not offered for deployment: blocks=%d, scan=%+v", len(blocks), scan)
	}
	if err := validateBaotaMappingsToBase(blocks, scan.Matched, base); err != nil {
		t.Fatalf("unnamed blocks may share certificates: %v", err)
	}
	content = strings.Replace(content, "a.example.com/fullchain.pem", "$host/fullchain.pem", 1)
	blocks = svc.ParseServerBlocks("# configuration file sites.conf:\n" + content)
	if err := validateBaotaMappingsToBase(blocks, scan.Matched, base); err == nil {
		t.Fatal("an unresolved first certificate must still be checked in a hidden dual-certificate block")
	}
}

func TestBaotaMappingChecksSymlinkAliases(t *testing.T) {
	temp := t.TempDir()
	base := filepath.Join(temp, "cert")
	target := filepath.Join(base, "a.example.com", "fullchain.pem")
	writeBaotaTestFile(t, target)
	alias := filepath.Join(temp, "alias.pem")
	if err := os.Symlink(target, alias); err != nil {
		if runtime.GOOS == "windows" || os.IsPermission(err) {
			t.Skipf("symlink creation unavailable: %v", err)
		}
		t.Fatal(err)
	}
	selected := NginxServerBlock{ConfigFile: "b.conf", RootPath: "/www/wwwroot/a.example.com"}
	other := NginxServerBlock{ConfigFile: "a.conf", SSLCertPath: alias}
	if err := validateBaotaMappingsToBase([]NginxServerBlock{selected, other}, []NginxServerBlock{selected}, base); err != nil {
		t.Fatalf("symlink aliases may share certificates: %v", err)
	}
}

// The test executable doubles as Nginx for the deployment regression below.
// The opt-in environment variable exists only while that test is running.
func init() {
	dumpPath := os.Getenv("VK_SSL_TEST_NGINX_DUMP")
	if dumpPath == "" {
		return
	}
	args := strings.Join(os.Args[1:], " ")
	if err := os.WriteFile(dumpPath+".last-command", []byte(args), 0600); err != nil {
		os.Exit(2)
	}
	switch args {
	case "-T":
		data, err := os.ReadFile(dumpPath)
		if err != nil {
			os.Exit(2)
		}
		fmt.Print(string(data))
	case "-V":
		fmt.Print("nginx/1.24.0 built with OpenSSL 1.1.1")
	case "-t":
		if gate := os.Getenv("VK_SSL_TEST_DEPLOY_GATE"); gate != "" {
			if f, err := os.OpenFile(gate+".entered", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600); err == nil {
				f.Close()
				deadline := time.Now().Add(5 * time.Second)
				for time.Now().Before(deadline) {
					if _, err := os.Stat(gate + ".release"); err == nil {
						break
					}
					time.Sleep(10 * time.Millisecond)
				}
				fmt.Print("first deployment rejected")
				os.Exit(1)
			}
		}
		if os.Getenv("VK_SSL_TEST_NGINX_FAIL_TEST") == "1" {
			fmt.Print("simulated nginx config test failure")
			os.Exit(1)
		}
	case "-s reload":
	default:
		os.Exit(2)
	}
	os.Exit(0)
}

func TestBaotaDeploymentRejectsConflictBeforeWriting(t *testing.T) {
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
	newCert, newKey := filepath.Join(temp, "b.pem"), filepath.Join(temp, "b.key")
	address := deploymentTestPair(t, newCert, newKey, "b.example.com")
	configFile := filepath.Join(temp, "sites.conf")
	oldCert := filepath.Join(temp, "a.example.com.pem")
	oldKey := filepath.Join(temp, "a.example.com.key")
	writeBaotaTestFile(t, oldCert)
	writeBaotaTestFile(t, oldKey)
	content := "server {\n    listen 443 ssl;\n    server_name a.example.com;\n    root /www/wwwroot/a.example.com;\n" +
		"    ssl_certificate " + formatNginxPath(oldCert) + ";\n    ssl_certificate_key " + formatNginxPath(oldKey) + ";\n}\n" +
		"server {\n    listen " + address + " ssl;\n    server_name b.example.com;\n    root /www/wwwroot/a.example.com;\n" +
		"    ssl_certificate /old/b.pem;\n    ssl_certificate_key /old/b.key;\n}\n"
	if err := os.WriteFile(configFile, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	dumpPath := filepath.Join(temp, "nginx-dump")
	if err := os.WriteFile(dumpPath, []byte("# configuration file "+configFile+":\n"+content), 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VK_SSL_TEST_NGINX_DUMP", dumpPath)
	blocks := parseServerBlocksFromContent(content, configFile)
	selected := []NginxServerBlock{blocks[1].block}
	result := svc.DeploySSLToServers(newCert, newKey, selected, temp, []string{"b.example.com"}, true)
	if result.Success || !strings.Contains(result.Error, "映射冲突") {
		t.Fatalf("manual mapping must reject the conflict: %+v", result)
	}
	for file, want := range map[string]string{configFile: content, oldCert: "fixture", oldKey: "fixture", dumpPath + ".last-command": "-T"} {
		data, err := os.ReadFile(file)
		if err != nil || string(data) != want {
			t.Fatalf("file changed: %s, err=%v", file, err)
		}
	}
	if _, err := os.Stat(svc.getBackupBaseDir()); !os.IsNotExist(err) {
		t.Fatalf("conflict should be caught before backup or config writes: %v", err)
	}
	result = svc.DeploySSLToServers(newCert, newKey, selected, temp, []string{"b.example.com"}, false)
	if !result.Success {
		t.Fatalf("disabling mapping should allow deployment: %+v", result)
	}
	updated, err := os.ReadFile(configFile)
	if err != nil {
		t.Fatal(err)
	}
	after := parseServerBlocksFromContent(string(updated), configFile)
	if after[0].block.BlockHash != blocks[0].block.BlockHash || after[1].block.SSLCertPath != filepath.ToSlash(newCert) {
		t.Fatal("only the selected site's configuration should change")
	}
}

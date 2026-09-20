package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"vk-ssl-auto-deploy-go/internal/config"
)

func deploymentTestPair(t *testing.T, certPath, keyPath string, domains ...string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), DNSNames: domains,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string][]byte{
		certPath: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPath:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: priv}),
	} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(time.Second))
				conn.(*tls.Conn).Handshake()
			}(conn)
		}
	}()
	return listener.Addr().String()
}

func TestVerifySSLDeploymentChecksEveryAddressAndCertificate(t *testing.T) {
	dir := t.TempDir()
	aCert, aKey, bCert, bKey := filepath.Join(dir, "a.pem"), filepath.Join(dir, "a.key"), filepath.Join(dir, "b.pem"), filepath.Join(dir, "b.key")
	a := deploymentTestPair(t, aCert, aKey, "a.example.com")
	b := deploymentTestPair(t, bCert, bKey, "a.example.com")
	cert, err := loadDeploymentCertificate(aCert, aKey)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := verifySSLDeployment(ctx, []sslDeploymentProbe{{a, "a.example.com", false}}, cert); err != nil {
		t.Fatal(err)
	}
	if err := probeDeployedCertificate(context.Background(), sslDeploymentProbe{b, "a.example.com", false}, cert); err == nil || !strings.Contains(err.Error(), "其他证书") {
		t.Fatalf("incorrect leaf accepted: %v", err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	err = verifySSLDeployment(ctx, []sslDeploymentProbe{{a, "a.example.com", false}, {b, "a.example.com", false}}, cert)
	if err == nil {
		t.Fatalf("wrong certificate must fail: %v", err)
	}
}

func TestCompactServersAreIndependentlyScannedAndRewritten(t *testing.T) {
	content := "http { server { listen 80; server_name a.example.com; root /a; } server { listen 443 ssl; server_name a.example.com; ssl_certificate /old/a; ssl_certificate_key /old/k; } } # untouched\n"
	svc := &NginxService{}
	blocks := svc.ParseServerBlocks("# configuration file main.conf:\n" + content)
	if len(blocks) != 2 {
		t.Fatalf("missing same-line server blocks: %d", len(blocks))
	}
	if _, err := selectSSLDeploymentServers(blocks, blocks[:1]); err == nil {
		t.Fatal("missed compact HTTPS peer")
	}
	selected, err := selectSSLDeploymentServers(blocks, blocks)
	if err != nil || len(selected) != 1 || selected[0].ServerIndex != 1 {
		t.Fatalf("wrong selection: %v %v", selected, err)
	}
	out, err := updateSelectedServerBlocksSSL(content, "main.conf", selected, "/new/a.pem", "/new/a.key", "/new", nginxCapabilities{})
	if err != nil {
		t.Fatal(err)
	}
	after := parseServerBlocksFromContent(out, "main.conf")
	if len(after) != 2 || after[0].block.BlockHash != blocks[0].BlockHash || after[1].block.SSLCertPath != "/new/a.pem" || !strings.HasSuffix(out, " } # untouched\n") {
		t.Fatalf("incorrect targeted update: %s", out)
	}
}

func TestHTTPSListenerPlanPreservesBinding(t *testing.T) {
	for _, tc := range []struct{ listen, want string }{
		{"[::]:80", "[::]:443"}, {"[2001:db8::1]:80", "[2001:db8::1]:443"},
		{"127.0.0.2:8080", "127.0.0.2:443"}, {"[::]:80 ipv6only=off", "[::]:443 ssl ipv6only=off"},
		{"127.0.0.1:80 proxy_protocol", "127.0.0.1:443 ssl proxy_protocol"},
	} {
		t.Run(tc.listen, func(t *testing.T) {
			content := "server { listen " + tc.listen + "; server_name a.example.com; }"
			out, err := rewriteSSLServer(content, "/new/a.pem", "/new/a.key", "/new", nginxCapabilities{supportsHTTP3: true})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out, "listen "+tc.want) || strings.Contains(out, "listen 443 ") || strings.Contains(out, "quic") {
				t.Fatalf("binding changed: %s", out)
			}
		})
	}
}

func TestDeploymentRollbackCannotOverwriteConcurrentSuccess(t *testing.T) {
	dir := t.TempDir()
	certA, keyA := filepath.Join(dir, "a.pem"), filepath.Join(dir, "a.key")
	certB, keyB := filepath.Join(dir, "b.pem"), filepath.Join(dir, "b.key")
	deploymentTestPair(t, certA, keyA, "a.example.com")
	address := deploymentTestPair(t, certB, keyB, "a.example.com")
	cfg, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.NginxDir, err = os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	a, b := NewNginxService(cfg), NewNginxService(cfg)
	site, dumpFile, gate := filepath.Join(dir, "site.conf"), filepath.Join(dir, "dump"), filepath.Join(dir, "gate")
	content := "server { listen " + address + " ssl; server_name a.example.com; root /srv/a; }\n"
	dump := "# configuration file " + site + ":\n" + content
	for path, data := range map[string]string{site: content, dumpFile: dump} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("VK_SSL_TEST_NGINX_DUMP", dumpFile)
	t.Setenv("VK_SSL_TEST_DEPLOY_GATE", gate)
	selected := a.ParseServerBlocks(dump)
	resultA, resultB := make(chan *NginxResult, 1), make(chan *NginxResult, 1)
	go func() { resultA <- a.DeploySSLToServers(certA, keyA, selected, dir, nil, false) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(gate + ".entered"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("first deployment did not reach config test")
		}
		time.Sleep(10 * time.Millisecond)
	}
	go func() { resultB <- b.DeploySSLToServers(certB, keyB, selected, dir, nil, false) }()
	select {
	case result := <-resultB:
		t.Fatalf("second transaction ran before rollback: %+v", result)
	case <-time.After(100 * time.Millisecond):
	}
	if err := os.WriteFile(gate+".release", nil, 0600); err != nil {
		t.Fatal(err)
	}
	if result := <-resultA; result.Success {
		t.Fatal("first transaction should fail")
	}
	if result := <-resultB; !result.Success {
		t.Fatalf("second transaction failed: %+v", result)
	}
	after, err := os.ReadFile(site)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(after), filepath.ToSlash(certB)) {
		t.Fatalf("successful deployment overwritten: %s", after)
	}
	records := b.ListDeployRecords()
	if len(records) != 1 || records[0].CertFileName != "b.pem" {
		t.Fatalf("wrong success records: %+v", records)
	}
}

func TestSSLDeploymentPreservesInheritedPolicy(t *testing.T) {
	main := "http { include policy.conf; include sites.conf; }"
	policy := "ssl_session_cache shared:SSL:20m; ssl_protocols TLSv1.3; ssl_ciphers HIGH; ssl_session_tickets off;"
	site := "server { listen 80; server_name a.example.com; root /www/wwwroot/a.example.com; }"
	dump := "# configuration file nginx.conf:\n" + main + "\n# configuration file policy.conf:\n" + policy + "\n# configuration file sites.conf:\n" + site
	blocks := (&NginxService{}).ParseServerBlocks(dump)
	updated, err := updateSelectedServerBlocksSSL(site, "sites.conf", blocks, "/new/a.pem", "/new/a.key", "/new", nginxCapabilities{isBaota: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ssl_session_cache", "ssl_protocols", "ssl_ciphers", "ssl_session_tickets"} {
		if strings.Contains(updated, name) {
			t.Fatalf("inherited SSL policy overridden: %s", updated)
		}
	}
}

func TestDeploymentRejectsExpiredAndFutureCertificate(t *testing.T) {
	for _, expired := range []bool{true, false} {
		dir := t.TempDir()
		certPath, keyPath := filepath.Join(dir, "a.pem"), filepath.Join(dir, "a.key")
		deploymentTestPair(t, certPath, keyPath, "a.example.com")
		pair, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		if expired {
			cert.NotBefore = time.Now().Add(-2 * time.Hour)
			cert.NotAfter = time.Now().Add(-time.Hour)
		} else {
			cert.NotBefore = time.Now().Add(time.Hour)
			cert.NotAfter = time.Now().Add(2 * time.Hour)
		}
		key := pair.PrivateKey.(*ecdsa.PrivateKey)
		der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadDeploymentCertificate(certPath, keyPath); err == nil {
			t.Fatal("certificate outside validity period accepted")
		}
	}
}

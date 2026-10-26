package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"vk-ssl-auto-deploy-go/internal/config"
	"vk-ssl-auto-deploy-go/internal/service"
)

// Run only in subprocesses explicitly launched as the fixture's Nginx binary.
func init() {
	path := os.Getenv("VK_SSL_API_TEST_NGINX_DUMP")
	if path == "" {
		return
	}
	args := strings.Join(os.Args[1:], " ")
	f, err := os.OpenFile(path+".commands", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		os.Exit(2)
	}
	if _, err := fmt.Fprintln(f, args); err != nil {
		os.Exit(2)
	}
	f.Close()
	switch args {
	case "-T":
		data, err := os.ReadFile(path)
		if err != nil {
			os.Exit(2)
		}
		fmt.Print(string(data))
	case "-V":
		fmt.Print("nginx/1.24.0 built with OpenSSL 1.1.1")
	case "-t":
		if certPath := os.Getenv("VK_SSL_API_TEST_NGINX_CERT"); certPath != "" {
			if _, err := os.Stat(certPath); err != nil {
				fmt.Fprintln(os.Stderr, "nginx: cannot load certificate", certPath)
				os.Exit(1)
			}
		}
	case "-s reload":
	default:
		os.Exit(2)
	}
	os.Exit(0)
}

func deploymentCertificate(t *testing.T, cn string, dns []string) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, DNSNames: dns,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: pk})
}

func TestNginxAPIDeploysOnlyActualPEMSANDomains(t *testing.T) {
	for _, tc := range []struct {
		name, cn string
		dns      []string
		allowed  bool
	}{
		{"matching SAN", "display.example.com", []string{"a.example.com"}, true},
		{"crt differs from pem", "b.example.com", []string{"b.example.com"}, false},
		{"CN outside SAN", "a.example.com", []string{"b.example.com"}, false},
		{"CN only", "a.example.com", nil, false},
		{"wildcard SAN", "display.example.com", []string{"*.example.com"}, true},
		{"missing crt", "a.example.com", []string{"a.example.com"}, true},
		{"missing pem", "a.example.com", []string{"a.example.com"}, false},
		{"invalid pem", "a.example.com", []string{"a.example.com"}, false},
		{"mismatched key", "a.example.com", []string{"a.example.com"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			temp := t.TempDir()
			cfg, err := config.Load(filepath.Join(temp, "config.json"))
			if err != nil {
				t.Fatal(err)
			}
			cfg.CertSaveDir = temp
			cfg.NginxDir, err = os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			crt, otherKey := deploymentCertificate(t, "a.example.com", []string{"a.example.com"})
			actual, key := deploymentCertificate(t, tc.cn, tc.dns)
			if tc.name == "invalid pem" {
				actual = []byte("invalid PEM")
			}
			if tc.name == "mismatched key" {
				key = otherKey
			}
			for ext, data := range map[string][]byte{".crt": crt, ".pem": actual, ".key": key} {
				if (tc.name == "missing crt" && ext == ".crt") || (tc.name == "missing pem" && ext == ".pem") {
					continue
				}
				if err := os.WriteFile(filepath.Join(temp, "target"+ext), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			site := filepath.Join(temp, "site.conf")
			address := "127.0.0.1:443"
			if tc.allowed {
				pair, err := tls.X509KeyPair(actual, key)
				if err != nil {
					t.Fatal(err)
				}
				listener := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
				listener.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
				listener.StartTLS()
				defer listener.Close()
				address = listener.Listener.Addr().String()
			}
			content := "server {\n listen " + address + " ssl;\n server_name a.example.com;\n root /srv/a;\n}\n"
			dump := "# configuration file " + site + ":\n" + content
			dumpFile := filepath.Join(temp, "dump")
			for path, data := range map[string]string{site: content, dumpFile: dump} {
				if err := os.WriteFile(path, []byte(data), 0644); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("VK_SSL_API_TEST_NGINX_DUMP", dumpFile)
			certSvc := service.NewCertService(cfg)
			s := &Server{config: cfg, certService: certSvc}
			router := gin.New()
			router.POST("/scan", s.ScanNginxServers)
			router.POST("/deploy", s.DeploySSLToNginx)
			post := func(path string, body interface{}) *httptest.ResponseRecorder {
				t.Helper()
				payload, err := json.Marshal(body)
				if err != nil {
					t.Fatal(err)
				}
				w := httptest.NewRecorder()
				r := httptest.NewRequest("POST", path, bytes.NewReader(payload))
				r.Header.Set("Content-Type", "application/json")
				router.ServeHTTP(w, r)
				return w
			}
			scan := post("/scan", map[string]string{"fileName": "target"})
			var scanned struct {
				Code int
				Data struct {
					CertDomains []string
					Matched     []service.NginxServerBlock
				}
			}
			if err := json.Unmarshal(scan.Body.Bytes(), &scanned); err != nil {
				t.Fatal(err)
			}
			if tc.name == "missing pem" || tc.name == "invalid pem" {
				if scanned.Code == 0 {
					t.Fatal("scan must reject unavailable actual certificate")
				}
			} else {
				if scanned.Code != 0 || len(scanned.Data.CertDomains) != len(tc.dns) {
					t.Fatalf("scan did not use PEM SANs: %s", scan.Body.String())
				}
				for i, name := range tc.dns {
					if scanned.Data.CertDomains[i] != name {
						t.Fatalf("wrong scan domains: %v", scanned.Data.CertDomains)
					}
				}
				if (len(scanned.Data.Matched) == 1) != (tc.allowed || tc.name == "mismatched key") {
					t.Fatalf("wrong scan matches: %+v", scanned.Data.Matched)
				}
			}
			// Also submit a stale/forged selection: deployment must revalidate
			// against the actual PEM instead of trusting the scan or browser.
			selected := certSvc.GetNginxService().ParseServerBlocks(dump)
			response := post("/deploy", map[string]interface{}{"fileName": "target", "servers": selected})
			var result struct{ Code int }
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if response.Code != 200 || (result.Code == 0) != tc.allowed {
				t.Fatalf("unexpected deployment response: %s", response.Body.String())
			}
			updated, err := os.ReadFile(site)
			if err != nil {
				t.Fatal(err)
			}
			commands, _ := os.ReadFile(dumpFile + ".commands")
			if tc.allowed {
				if !strings.Contains(string(updated), filepath.ToSlash(filepath.Join(temp, "target.pem"))) || !strings.Contains(string(commands), "-s reload") {
					t.Fatalf("valid SAN certificate was not deployed: %s, %s", updated, commands)
				}
			} else {
				if string(updated) != content || strings.Contains(string(commands), "-s reload") {
					t.Fatal("invalid certificate changed config or triggered reload")
				}
				if _, err := os.Stat(filepath.Join(temp, "nginx-config-backup")); !os.IsNotExist(err) {
					t.Fatalf("rejected certificate caused backup writes: %v", err)
				}
			}
		})
	}
}

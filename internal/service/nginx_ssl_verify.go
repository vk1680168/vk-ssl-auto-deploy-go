package service

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"time"
)

func loadDeploymentCertificate(certPath, keyPath string) (*x509.Certificate, error) {
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("证书与私钥校验失败: %w", err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return nil, fmt.Errorf("证书不在有效期内（%s 至 %s）", cert.NotBefore.Format(time.RFC3339), cert.NotAfter.Format(time.RFC3339))
	}
	return cert, nil
}

type sslDeploymentProbe struct {
	address       string
	name          string
	proxyProtocol bool
}

func deploymentProbes(servers []NginxServerBlock, cert *x509.Certificate) ([]sslDeploymentProbe, error) {
	var probes []sslDeploymentProbe
	seen := make(map[sslDeploymentProbe]bool)
	for _, server := range servers {
		ds, err := effectiveBlockDirectives(server)
		if err != nil {
			return nil, err
		}
		existing, endpoints := sslListenerPlan(ds)
		for endpoint := range endpoints {
			host, port, err := net.SplitHostPort(endpoint)
			if err != nil {
				return nil, fmt.Errorf("暂不支持验证此 HTTPS 监听: %s", endpoint)
			}
			if host == "0.0.0.0" {
				host = "127.0.0.1"
			}
			if host == "::" {
				host = "::1"
			}
			proxy := false
			for _, d := range ds {
				if d.args[0] != "listen" || len(d.args) < 2 || hasNginxArgument(d.args[2:], "quic") {
					continue
				}
				// An existing/upgraded HTTPS listener keeps its own options;
				// an unrelated HTTP port must not change its probe protocol.
				if listenEndpoint(d.args[1]) == endpoint {
					proxy = hasNginxArgument(d.args[2:], "proxy_protocol")
					break
				}
				if len(existing) == 0 && httpsEndpoint(d.args[1]) == endpoint {
					proxy = proxy || hasNginxArgument(d.args[2:], "proxy_protocol")
				}
			}
			for _, name := range server.ServerNames {
				covered := false
				for _, dns := range cert.DNSNames {
					covered = covered || domainMatches(dns, name)
				}
				if !covered {
					continue
				} // The UI explicitly allows a partial match.
				if strings.HasPrefix(name, "*.") {
					name = "vk-ssl-verify" + name[1:]
				}
				if err := cert.VerifyHostname(name); err != nil {
					return nil, fmt.Errorf("无法验证站点域名 %s: %w", name, err)
				}
				probe := sslDeploymentProbe{net.JoinHostPort(host, port), name, proxy}
				if !seen[probe] {
					probes = append(probes, probe)
					seen[probe] = true
				}
			}
		}
	}
	if len(probes) == 0 {
		return nil, fmt.Errorf("没有可验证的 HTTPS 站点")
	}
	return probes, nil
}

// Reload only acknowledges delivery of a signal. Poll fresh TLS connections
// until every selected address/SNI actually serves the intended leaf certificate.
func verifySSLDeployment(ctx context.Context, probes []sslDeploymentProbe, cert *x509.Certificate) error {
	var last error
	for {
		allOK := true
		for _, probe := range probes {
			if err := probeDeployedCertificate(ctx, probe, cert); err != nil {
				allOK = false
				if ctx.Err() == nil || last == nil {
					last = err
				}
			}
			if ctx.Err() != nil {
				if last == nil {
					last = ctx.Err()
				}
				return fmt.Errorf("未确认新证书生效: %w", last)
			}
		}
		if allOK {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("未确认新证书生效: %w", last)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func probeDeployedCertificate(ctx context.Context, probe sslDeploymentProbe, expected *x509.Certificate) error {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", probe.address)
	if err != nil {
		return fmt.Errorf("%s (%s): %w", probe.name, probe.address, err)
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	if probe.proxyProtocol {
		if _, err := conn.Write([]byte("PROXY UNKNOWN\r\n")); err != nil {
			return err
		}
	}
	client := tls.Client(conn, &tls.Config{
		ServerName: probe.name,
		// Verify the exact selected certificate, including self-signed/private CA
		// certificates. Public CA trust is not a condition of deploying a file.
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if time.Now().Before(expected.NotBefore) || !time.Now().Before(expected.NotAfter) {
				return fmt.Errorf("证书不在有效期内")
			}
			if len(state.PeerCertificates) == 0 || !bytes.Equal(state.PeerCertificates[0].Raw, expected.Raw) {
				return fmt.Errorf("%s (%s) 仍在提供其他证书", probe.name, probe.address)
			}
			return nil
		},
	})
	if err := client.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("%s (%s): %w", probe.name, probe.address, err)
	}
	return nil
}

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"
)

type apiClient struct{ http *http.Client }
type envelope struct {
	Code                 int             `json:"code"`
	Msg                  string          `json:"msg"`
	Error                string          `json:"error"`
	Output               string          `json:"output"`
	Data                 json.RawMessage `json:"data"`
	AutoRenewalAvailable bool            `json:"autoRenewalExpireTimeAvailable"`
	NginxPath            string          `json:"nginxPath"`
}

func newAPIClient() *apiClient {
	return &apiClient{http: &http.Client{
		Transport:     &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}
func localHost(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	addresses, _ := net.InterfaceAddrs()
	for _, address := range addresses {
		local, _, err := net.ParseCIDR(address.String())
		if err == nil && ip.Equal(local) {
			return true
		}
	}
	return false
}
func (a *App) endpoint() (string, string, error) {
	c, err := a.readConfig()
	if err != nil {
		return "", "", err
	}
	port := c.GetPort()
	if a.portOverride != 0 {
		port = a.portOverride
	}
	host := a.host
	if host == "" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, strconv.Itoa(port)), c.GetPassword(), nil
}
func (a *App) request(ctx context.Context, method, path string, input any) (*http.Response, error) {
	base, password, err := a.endpoint()
	if err != nil {
		return nil, err
	}
	var body io.Reader
	if input != nil {
		b, err := json.Marshal(input)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Password", password)
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return a.api.http.Do(req)
}
func (a *App) call(method, path string, input, output any) (*envelope, error) {
	timeout := 90 * time.Second
	if path == "/api/cert/status" {
		timeout = 3 * time.Second
	}
	return a.callTimeout(method, path, input, output, timeout)
}
func (a *App) callTimeout(method, path string, input, output any, timeout time.Duration) (*envelope, error) {
	interrupt, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return a.callTimeoutContext(interrupt, method, path, input, output, timeout)
}
func (a *App) callTimeoutContext(parent context.Context, method, path string, input, output any, timeout time.Duration) (*envelope, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	resp, err := a.request(ctx, method, path, input)
	if err != nil {
		return nil, fmt.Errorf("后台请求失败（修改操作不会自动重试）: %w", err)
	}
	defer resp.Body.Close()
	var result envelope
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &result); err != nil {
		return nil, fmt.Errorf("后台返回无效响应 (HTTP %d)", resp.StatusCode)
	}
	// A JSON object missing a business code is not a successful API response.
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(b, &fields)
	if _, ok := fields["code"]; !ok {
		return nil, fmt.Errorf("后台响应缺少业务状态码")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || result.Code != 0 {
		return &result, fmt.Errorf("HTTP %d / %d: %s %s %s", resp.StatusCode, result.Code, result.Msg, result.Error, result.Output)
	}
	if output != nil && len(result.Data) > 0 && string(result.Data) != "null" {
		if err := json.Unmarshal(result.Data, output); err != nil {
			return nil, fmt.Errorf("解析后台数据失败: %w", err)
		}
	}
	return &result, nil
}
func (a *App) showCall(method, path string, body any) error {
	res, err := a.call(method, path, body, nil)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.out, strings.TrimSpace(res.Msg+"\n"+res.Output))
	return nil
}

package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"vk-ssl-auto-deploy-go/internal/service"
)

func TestWebConsoleCommandAndMenuShowServerURLPasswordAndSecurityGroup(t *testing.T) {
	for _, menu := range []bool{false, true} {
		calls := 0
		a, output := testApp(t, func(w http.ResponseWriter, r *http.Request) {
			calls++
			if r.Method != "POST" || r.URL.Path != "/admin/api/system/web-console" || r.Header.Get("X-Password") != "secret" {
				t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
			}
			json.NewEncoder(w).Encode(map[string]interface{}{"code": 0, "data": service.WebConsoleInfo{
				URL: "http://8.8.8.8:18001/admin", Port: 18001, Password: "configured-password",
				FirewallMessages:  []string{"已放行 TCP 18001，允许任意来源"},
				SecurityGroupHint: "请前往服务器安全组放行 TCP 18001，来源 0.0.0.0/0",
			}})
		})
		var err error
		if menu {
			a.interactive = true
			a.in = bufio.NewReader(strings.NewReader("10\n0\n"))
			err = a.menu(context.Background())
		} else {
			err = a.dispatch(context.Background(), []string{"web"})
		}
		if err != nil || calls != 1 {
			t.Fatalf("console command: %v, calls=%d", err, calls)
		}
		for _, want := range []string{"http://8.8.8.8:18001/admin", "管理口令：configured-password", "[SUCCESS]", "安全组", "0.0.0.0/0"} {
			if !strings.Contains(output.String(), want) {
				t.Fatalf("missing %q: %s", want, output.String())
			}
		}
	}
}

func TestWebConsoleKeepsAddressAndPasswordVisibleOnFirewallFailure(t *testing.T) {
	a, output := testApp(t, func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]interface{}{"code": 0, "data": service.WebConsoleInfo{
			URL: "http://8.8.8.8:18001/admin", Port: 18001, Password: "custom-password",
			SecurityGroupHint: "请在安全组放行 TCP 18001", Error: "防火墙权限不足",
		}})
	})
	err := a.dispatch(context.Background(), []string{"web"})
	if err == nil || !strings.Contains(err.Error(), "权限不足") {
		t.Fatalf("firewall failure reported success: %v", err)
	}
	for _, want := range []string{"http://8.8.8.8:18001/admin", "custom-password", "安全组"} {
		if !strings.Contains(output.String(), want) {
			t.Fatal("failed firewall check hid console information")
		}
	}
	if strings.Contains(output.String(), "[SUCCESS]") {
		t.Fatal("failed firewall change reported success")
	}
}

func TestWebConsoleRejectsUnexpectedArgumentsBeforeOpeningFirewall(t *testing.T) {
	a, _ := testApp(t, func(http.ResponseWriter, *http.Request) { t.Fatal("invalid command reached backend") })
	if err := a.dispatch(context.Background(), []string{"web", "22"}); err == nil {
		t.Fatal("accepted arbitrary firewall port")
	}
}

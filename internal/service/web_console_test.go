package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

type firewallExit int

func (e firewallExit) Error() string { return fmt.Sprintf("exit %d", e) }
func (e firewallExit) ExitCode() int { return int(e) }

func firewallFixture(names []string, run func(context.Context, string, ...string) (string, error)) *webFirewall {
	return &webFirewall{goos: "linux", run: run, exists: func(name string) bool {
		for _, installed := range names {
			if name == installed {
				return true
			}
		}
		return false
	}}
}

func TestPublicIPLookupFallsBackAndRejectsNonPublicResponses(t *testing.T) {
	for _, invalid := range []string{"127.0.0.1", "10.0.0.1", "100.64.1.1", "169.254.169.254", "0.0.0.0", "::1", "fc00::1", "<html>error</html>"} {
		t.Run(invalid, func(t *testing.T) {
			var calls []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls = append(calls, r.URL.Path)
				if r.Header.Get("X-Password") != "" {
					t.Error("public IP lookup leaked admin credentials")
				}
				if r.URL.Path == "/first" {
					fmt.Fprint(w, invalid)
				} else {
					fmt.Fprint(w, "8.8.8.8\n")
				}
			}))
			defer srv.Close()
			ip, err := publicIPFromSources(context.Background(), srv.Client(), []string{srv.URL + "/first", srv.URL + "/second"}, false)
			if err != nil || ip != "8.8.8.8" || !reflect.DeepEqual(calls, []string{"/first", "/second"}) {
				t.Fatalf("lookup=%q, %v, calls=%v", ip, err, calls)
			}
		})
	}
}

func TestPrepareWebConsoleUsesActualListenerAndDoesNotOpenOnLookupFailure(t *testing.T) {
	for _, tc := range []struct {
		listen, publicIP, wantURL string
		lookupFail, wantFirewall  bool
	}{
		{"0.0.0.0:18001", "8.8.8.8", "http://8.8.8.8:18001/admin", false, true},
		{"[::]:19001", "2001:4860:4860::8888", "http://[2001:4860:4860::8888]:19001/admin", false, true},
		{"127.0.0.1:18001", "", "", false, false},
		{"0.0.0.0:18001", "", "", true, false},
	} {
		t.Run(tc.listen+tc.publicIP, func(t *testing.T) {
			calls := 0
			s := &WebConsoleService{publicIP: func(_ context.Context, ipv6 bool) (string, error) {
				if tc.lookupFail {
					return "", errors.New("lookup unavailable")
				}
				if ipv6 != (net.ParseIP(tc.publicIP).To4() == nil) {
					return "", errors.New("address family unavailable")
				}
				return tc.publicIP, nil
			}, firewall: firewallFixture([]string{"ufw"}, func(_ context.Context, name string, args ...string) (string, error) {
				calls++
				if strings.Join(args, " ") == "status" {
					return "Status: active", nil
				}
				_, port, _ := net.SplitHostPort(tc.listen)
				if args[len(args)-1] != port {
					t.Fatalf("opened wrong port: %v", args)
				}
				return "Rules updated", nil
			})}
			info, err := s.Prepare(context.Background(), tc.listen)
			if err != nil || info.URL != tc.wantURL || (calls > 0) != tc.wantFirewall || !strings.Contains(info.SecurityGroupHint, "安全组") {
				t.Fatalf("prepare=%+v, %v, firewall calls=%d", info, err, calls)
			}
			if !tc.wantFirewall && info.Error == "" {
				t.Fatal("unavailable console reported success")
			}
		})
	}
}

func TestFirewalldOpensActiveAndDefaultZonesWithoutReload(t *testing.T) {
	var calls []string
	f := firewallFixture([]string{"firewall-cmd", "iptables", "nft"}, func(_ context.Context, name string, args ...string) (string, error) {
		key := name + " " + strings.Join(args, " ")
		calls = append(calls, key)
		switch key {
		case "firewall-cmd --state":
			return "running", nil
		case "firewall-cmd --get-active-zones":
			return "public\n  interfaces: eth0\ninternal\n  sources: 10.0.0.0/8", nil
		case "firewall-cmd --get-default-zone":
			return "public", nil
		}
		if !strings.HasPrefix(key, "firewall-cmd --zone=") || !strings.Contains(key, "--add-port=18001/tcp") {
			t.Fatalf("unexpected firewall mutation: %s", key)
		}
		return "success", nil
	})
	messages, err := f.open(context.Background(), 18001, false)
	if err != nil || len(messages) != 1 {
		t.Fatalf("open=%v, %v", messages, err)
	}
	want := []string{
		"firewall-cmd --state", "firewall-cmd --get-active-zones", "firewall-cmd --get-default-zone",
		"firewall-cmd --zone=public --add-port=18001/tcp", "firewall-cmd --zone=public --add-port=18001/tcp --permanent",
		"firewall-cmd --zone=internal --add-port=18001/tcp", "firewall-cmd --zone=internal --add-port=18001/tcp --permanent",
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("firewall changes=%v", calls)
	}
}

func TestUFWOnlyOpensPortWhenActive(t *testing.T) {
	for _, state := range []string{"Status: active", "Status: inactive", "permission denied"} {
		t.Run(state, func(t *testing.T) {
			var mutations []string
			f := firewallFixture([]string{"ufw", "iptables"}, func(_ context.Context, name string, args ...string) (string, error) {
				key := name + " " + strings.Join(args, " ")
				if key == "ufw status" {
					if state == "permission denied" {
						return state, firewallExit(1)
					}
					return state, nil
				}
				if key == "iptables -w 5 -S INPUT" {
					return "-P INPUT ACCEPT", nil
				}
				mutations = append(mutations, key)
				return "Rules updated", nil
			})
			_, err := f.open(context.Background(), 18001, false)
			if (err != nil) != (state == "permission denied") {
				t.Fatalf("open error=%v", err)
			}
			if state == "Status: active" {
				if !reflect.DeepEqual(mutations, []string{"ufw insert 1 allow in proto tcp from any to any port 18001"}) {
					t.Fatal(mutations)
				}
			} else if len(mutations) != 0 {
				t.Fatalf("inactive/unreadable firewall changed: %v", mutations)
			}
		})
	}
}

func TestIPTablesRuleIsNarrowAndIdempotent(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		name := "iptables"
		if ipv6 {
			name = "ip6tables"
		}
		t.Run(name, func(t *testing.T) {
			inserted := false
			changes := 0
			f := firewallFixture([]string{name}, func(_ context.Context, command string, args ...string) (string, error) {
				if command != name {
					t.Fatal("changed wrong IP family")
				}
				switch args[2] {
				case "-S":
					return "-P INPUT DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT", nil
				case "-C":
					if !inserted {
						return "", firewallExit(1)
					}
				case "-I":
					want := "-w 5 -I INPUT 1 -p tcp --dport 18001 -m comment --comment vk-ssl-web-console-18001 -j ACCEPT"
					if strings.Join(args, " ") != want {
						t.Fatalf("unexpected rule: %v", args)
					}
					inserted = true
					changes++
				default:
					t.Fatalf("unexpected firewall operation: %v", args)
				}
				return "", nil
			})
			for i := 0; i < 2; i++ {
				if _, err := f.open(context.Background(), 18001, ipv6); err != nil {
					t.Fatal(err)
				}
			}
			if changes != 1 {
				t.Fatalf("duplicate rules: %d", changes)
			}
		})
	}
}

func TestNFTAddsToEachInputChainAndSkipsOtherHooks(t *testing.T) {
	changes := 0
	rule := ""
	f := firewallFixture([]string{"nft"}, func(_ context.Context, name string, args ...string) (string, error) {
		if strings.Join(args, " ") == "-j list ruleset" {
			return `{"nftables":[
				{"chain":{"family":"inet","table":"filter","name":"input","type":"filter","hook":"input"}},
				{"chain":{"family":"inet","table":"filter","name":"forward","type":"filter","hook":"forward"}},
				{"chain":{"family":"ip6","table":"other","name":"input","type":"filter","hook":"input"}}` + rule + `]}`, nil
		}
		want := `insert rule inet "filter" "input" tcp dport 18001 accept comment "vk-ssl-web-console-18001"`
		if strings.Join(args, " ") != want {
			t.Fatalf("unexpected nft operation: %v", args)
		}
		changes++
		rule = `,{"rule":{"family":"inet","table":"filter","chain":"input","comment":"vk-ssl-web-console-18001"}}`
		return "", nil
	})
	for i := 0; i < 2; i++ {
		if _, err := f.open(context.Background(), 18001, false); err != nil {
			t.Fatal(err)
		}
	}
	if changes != 1 {
		t.Fatalf("duplicate nft rules: %d", changes)
	}
}

func TestFirewallRejectsInvalidPortsAndDoesNotHideFailures(t *testing.T) {
	for _, port := range []int{0, -1, 65536} {
		f := firewallFixture(nil, func(context.Context, string, ...string) (string, error) {
			t.Fatal("invalid port executed command")
			return "", nil
		})
		if _, err := f.open(context.Background(), port, false); err == nil {
			t.Fatal("accepted invalid port")
		}
	}
	f := firewallFixture([]string{"ufw"}, func(_ context.Context, _ string, args ...string) (string, error) {
		if args[0] == "status" {
			return "Status: active", nil
		}
		return "permission denied", firewallExit(1)
	})
	messages, err := f.open(context.Background(), 18001, false)
	if err == nil || len(messages) != 0 {
		t.Fatalf("failed change reported success: %v %v", messages, err)
	}
}

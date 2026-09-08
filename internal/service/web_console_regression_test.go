package service

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestFirewalldNormalizesAndValidatesAllZonesBeforeChangingRules(t *testing.T) {
	for _, tc := range []struct {
		name, active string
		wantError    bool
	}{
		{"default-label", "public (default)\n  interfaces: eth0\ninternal\n  sources: 10.0.0.0/8", false},
		{"default-label-crlf", "public (default)\r\n  interfaces: eth0\r\ninternal\r\n", false},
		{"invalid-later-zone", "public (default)\ninternal\nbad zone\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mutations []string
			f := firewallFixture([]string{"firewall-cmd"}, func(_ context.Context, name string, args ...string) (string, error) {
				switch strings.Join(args, " ") {
				case "--state":
					return "running", nil
				case "--get-active-zones":
					return tc.active, nil
				case "--get-default-zone":
					return "public", nil
				}
				mutations = append(mutations, strings.Join(args, " "))
				return "success", nil
			})
			_, err := f.open(context.Background(), 18001, false)
			if (err != nil) != tc.wantError {
				t.Fatalf("open error=%v, mutations=%v", err, mutations)
			}
			if tc.wantError {
				if len(mutations) != 0 {
					t.Fatalf("invalid zone caused partial changes: %v", mutations)
				}
				return
			}
			want := []string{
				"--zone=public --add-port=18001/tcp", "--zone=public --add-port=18001/tcp --permanent",
				"--zone=internal --add-port=18001/tcp", "--zone=internal --add-port=18001/tcp --permanent",
			}
			if !reflect.DeepEqual(mutations, want) {
				t.Fatalf("zone changes=%v, want %v", mutations, want)
			}
		})
	}
}

func TestMixedIPTablesAndNFTOnlySkipSharedBackendChain(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		for _, version := range []string{"v1.8.11 (legacy)", "v1.8.11 (nf_tables)", "v1.4.21"} {
			name, family := "iptables", "ip"
			if ipv6 {
				name, family = "ip6tables", "ip6"
			}
			t.Run(name+"-"+version, func(t *testing.T) {
				iptablesChanges, nftChanges := 0, 0
				f := firewallFixture([]string{name, "nft"}, func(_ context.Context, command string, args ...string) (string, error) {
					key := strings.Join(args, " ")
					if command == name {
						if key == "--version" {
							return name + " " + version, nil
						}
						switch args[2] {
						case "-S":
							return "-P INPUT DROP", nil
						case "-C":
							if iptablesChanges == 0 {
								return "", firewallExit(1)
							}
						case "-I":
							iptablesChanges++
						default:
							t.Fatalf("unexpected iptables command: %v", args)
						}
						return "", nil
					}
					if command == "nft" && key == "-j list ruleset" {
						rule := ""
						if nftChanges > 0 {
							rule = fmt.Sprintf(`,{"rule":{"family":%q,"table":"filter","chain":"INPUT","comment":"vk-ssl-web-console-18001"}}`, family)
						}
						return fmt.Sprintf(`{"nftables":[{"chain":{"family":%q,"table":"filter","name":"INPUT","type":"filter","hook":"input","policy":"drop"}}%s]}`, family, rule), nil
					}
					want := fmt.Sprintf(`insert rule %s "filter" "INPUT" tcp dport 18001 accept comment "vk-ssl-web-console-18001"`, family)
					if command != "nft" || key != want {
						t.Fatalf("unexpected firewall command: %s %s", command, key)
					}
					nftChanges++
					return "", nil
				})
				for i := 0; i < 2; i++ {
					if _, err := f.open(context.Background(), 18001, ipv6); err != nil {
						t.Fatal(err)
					}
				}
				wantNFTChanges := 1
				if strings.Contains(version, "(nf_tables)") {
					wantNFTChanges = 0
				}
				if iptablesChanges != 1 || nftChanges != wantNFTChanges {
					t.Fatalf("changes: iptables=%d nft=%d, want 1/%d", iptablesChanges, nftChanges, wantNFTChanges)
				}
			})
		}
	}
}

func TestWebConsolePrefersIPv4AndUsesSelectedAddressFamily(t *testing.T) {
	for _, tc := range []struct {
		name, listen, ipv4, ipv6, wantURL, firewall string
		wantQueries                                 []bool
	}{
		{"dual-stack-prefers-ipv4", "[::]:18001", "8.8.8.8", "2001:4860:4860::8888", "http://8.8.8.8:18001/admin", "iptables", []bool{false}},
		{"dual-stack-ipv4-only-network", "[::]:18001", "8.8.8.8", "", "http://8.8.8.8:18001/admin", "iptables", []bool{false}},
		{"dual-stack-ipv6-fallback", "[::]:18001", "", "2001:4860:4860::8888", "http://[2001:4860:4860::8888]:18001/admin", "ip6tables", []bool{false, true}},
		{"empty-wildcard", ":18001", "8.8.8.8", "2001:4860:4860::8888", "http://8.8.8.8:18001/admin", "iptables", []bool{false}},
		{"default-wildcard", "0.0.0.0:18001", "8.8.8.8", "2001:4860:4860::8888", "http://8.8.8.8:18001/admin", "iptables", []bool{false}},
		{"default-wildcard-ipv6-fallback", "0.0.0.0:18001", "", "2001:4860:4860::8888", "http://[2001:4860:4860::8888]:18001/admin", "ip6tables", []bool{false, true}},
		{"wildcard-both-unavailable", "[::]:18001", "", "", "", "", []bool{false, true}},
		{"ipv4-binding-cannot-use-ipv6", "192.168.1.2:18001", "", "2001:4860:4860::8888", "", "", []bool{false}},
		{"specific-public-ipv4", "8.8.8.8:18001", "", "", "http://8.8.8.8:18001/admin", "iptables", nil},
		{"specific-public-ipv6", "[2001:4860:4860::8888]:18001", "8.8.8.8", "", "http://[2001:4860:4860::8888]:18001/admin", "ip6tables", nil},
		{"specific-private-ipv6", "[fd00::2]:18001", "8.8.8.8", "2001:4860:4860::8888", "http://[2001:4860:4860::8888]:18001/admin", "ip6tables", []bool{true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var queries []bool
			var commands []string
			s := &WebConsoleService{publicIP: func(_ context.Context, ipv6 bool) (string, error) {
				queries = append(queries, ipv6)
				ip := tc.ipv4
				if ipv6 {
					ip = tc.ipv6
				}
				if ip == "" {
					return "", errors.New("address family unavailable")
				}
				return ip, nil
			}, firewall: firewallFixture([]string{"iptables", "ip6tables"}, func(_ context.Context, name string, args ...string) (string, error) {
				commands = append(commands, name)
				if strings.Join(args, " ") != "-w 5 -S INPUT" {
					t.Fatalf("unexpected command: %v", args)
				}
				return "-P INPUT ACCEPT", nil
			})}
			info, err := s.Prepare(context.Background(), tc.listen)
			if err != nil || info.URL != tc.wantURL || !reflect.DeepEqual(queries, tc.wantQueries) {
				t.Fatalf("prepare=%+v, err=%v, queries=%v, want=%v", info, err, queries, tc.wantQueries)
			}
			if tc.firewall == "" {
				if len(commands) != 0 || info.Error == "" {
					t.Fatalf("unavailable address changed firewall: %+v, %v", info, commands)
				}
				return
			}
			if info.Error != "" || !reflect.DeepEqual(commands, []string{tc.firewall}) {
				t.Fatalf("wrong firewall family: %+v, %v", info, commands)
			}
			wantSource := "0.0.0.0/0"
			if tc.firewall == "ip6tables" {
				wantSource = "::/0"
			}
			if !strings.Contains(info.SecurityGroupHint, wantSource) {
				t.Fatalf("wrong security group family: %s", info.SecurityGroupHint)
			}
		})
	}
}

func TestWebConsoleCancellationDoesNotTryAnotherFamilyOrOpenFirewall(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	queries := 0
	s := &WebConsoleService{publicIP: func(ctx context.Context, ipv6 bool) (string, error) {
		queries++
		if ipv6 {
			t.Fatal("cancelled IPv4 lookup fell back to IPv6")
		}
		cancel()
		return "", ctx.Err()
	}, firewall: firewallFixture([]string{"ufw"}, func(context.Context, string, ...string) (string, error) {
		t.Fatal("cancelled lookup changed firewall")
		return "", nil
	})}
	info, err := s.Prepare(ctx, "[::]:18001")
	if err != nil || queries != 1 || info.URL != "" || info.Error == "" {
		t.Fatalf("cancelled prepare=%+v, err=%v, queries=%d", info, err, queries)
	}
}

func TestUnknownIPTablesBackendFailsBeforeChangingEitherFirewall(t *testing.T) {
	f := firewallFixture([]string{"iptables", "nft"}, func(_ context.Context, name string, args ...string) (string, error) {
		if name == "iptables" && strings.Join(args, " ") == "-w 5 -S INPUT" {
			return "-P INPUT DROP", nil
		}
		if name == "iptables" && strings.Join(args, " ") == "--version" {
			return "backend unavailable", firewallExit(1)
		}
		t.Fatalf("unknown backend changed firewall: %s %v", name, args)
		return "", nil
	})
	messages, err := f.open(context.Background(), 18001, false)
	if err == nil || len(messages) != 0 {
		t.Fatalf("unknown backend reported success: %v, %v", messages, err)
	}
}

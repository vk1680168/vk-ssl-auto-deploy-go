package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type webFirewall struct {
	goos   string
	exists func(string) bool
	run    func(context.Context, string, ...string) (string, error)
}

func newWebFirewall() *webFirewall {
	return &webFirewall{
		goos:   runtime.GOOS,
		exists: func(name string) bool { _, err := exec.LookPath(name); return err == nil },
		run: func(ctx context.Context, name string, args ...string) (string, error) {
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, name, args...)
			cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
			var diagnostics bytes.Buffer
			cmd.Stderr = &diagnostics
			output, err := cmd.Output()
			if err != nil {
				return strings.TrimSpace(string(output) + "\n" + diagnostics.String()), err
			}
			return strings.TrimSpace(string(output)), err
		},
	}
}

func (f *webFirewall) command(ctx context.Context, name string, args ...string) (string, error) {
	output, err := f.run(ctx, name, args...)
	if err != nil {
		return output, fmt.Errorf("%s %s 执行失败: %w；%s", name, strings.Join(args, " "), err, output)
	}
	return output, nil
}

func (f *webFirewall) open(ctx context.Context, port int, ipv6 bool) ([]string, error) {
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("无效端口")
	}
	if f.goos != "linux" {
		return nil, fmt.Errorf("%s 暂不支持自动配置防火墙，请手动放行 TCP %d", f.goos, port)
	}
	var messages []string
	managed := false
	if f.exists("firewall-cmd") {
		state, err := f.run(ctx, "firewall-cmd", "--state")
		if err == nil && strings.TrimSpace(state) == "running" {
			managed = true
			if err := f.openFirewalld(ctx, port); err != nil {
				return messages, err
			}
			messages = append(messages, fmt.Sprintf("firewalld：已放行 TCP %d，允许任意来源，并保存永久规则", port))
		} else if strings.TrimSpace(state) != "not running" {
			return messages, fmt.Errorf("无法确认 firewalld 状态: %s (%v)", state, err)
		}
	}
	if f.exists("ufw") {
		state, err := f.command(ctx, "ufw", "status")
		if err != nil {
			return messages, err
		}
		if strings.HasPrefix(state, "Status: active") {
			managed = true
			if _, err := f.command(ctx, "ufw", "insert", "1", "allow", "in", "proto", "tcp", "from", "any", "to", "any", "port", strconv.Itoa(port)); err != nil {
				return messages, err
			}
			messages = append(messages, fmt.Sprintf("UFW：已放行 TCP %d，允许任意来源，并保存规则", port))
		} else if !strings.HasPrefix(state, "Status: inactive") {
			return messages, fmt.Errorf("无法确认 UFW 状态: %s", state)
		}
	}
	if managed {
		return messages, nil
	}
	// 未由 firewalld/UFW 管理时，仅修改实际存在的入站链，不启用或清空防火墙。
	iptables := "iptables"
	if ipv6 {
		iptables = "ip6tables"
	}
	inspected, iptablesNFTInputHandled := false, false
	if f.exists(iptables) {
		inspected = true
		rules, err := f.command(ctx, iptables, "-w", "5", "-S", "INPUT")
		if err != nil {
			return messages, err
		}
		if !strings.HasPrefix(strings.TrimSpace(rules), "-P INPUT ") {
			return messages, fmt.Errorf("无法识别 %s 入站规则，未修改防火墙", iptables)
		}
		if strings.TrimSpace(rules) != "-P INPUT ACCEPT" {
			if f.exists("nft") {
				version, err := f.command(ctx, iptables, "--version")
				if err != nil {
					return messages, err
				}
				// 只有 nf_tables 后端的 INPUT 链才与 nft 的同名链共享规则。
				iptablesNFTInputHandled = strings.Contains(version, "(nf_tables)")
			}
			rule := []string{"INPUT", "-p", "tcp", "--dport", strconv.Itoa(port), "-m", "comment", "--comment", "vk-ssl-web-console-" + strconv.Itoa(port), "-j", "ACCEPT"}
			_, err := f.run(ctx, iptables, append([]string{"-w", "5", "-C"}, rule...)...)
			if err != nil {
				var exitErr interface{ ExitCode() int }
				if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
					return messages, fmt.Errorf("检查 %s 端口规则失败: %w", iptables, err)
				}
				if _, err := f.command(ctx, iptables, append([]string{"-w", "5", "-I", "INPUT", "1"}, rule[1:]...)...); err != nil {
					return messages, err
				}
			}
			messages = append(messages, fmt.Sprintf("%s：已放行 TCP %d，允许任意来源（运行时规则，重启后请重新执行 vk-ssl web）", iptables, port))
		}
	}
	if f.exists("nft") {
		inspected = true
		opened, err := f.openNFT(ctx, port, ipv6, iptablesNFTInputHandled)
		if err != nil {
			return messages, err
		}
		if opened {
			messages = append(messages, fmt.Sprintf("nftables：已放行 TCP %d，允许任意来源（运行时规则，重启后请重新执行 vk-ssl web）", port))
		}
	}
	if !inspected {
		return messages, fmt.Errorf("未找到可用于检查防火墙的工具，请确认本机入站 TCP %d 已放行", port)
	}
	if len(messages) == 0 {
		messages = append(messages, "未检测到已启用的本机入站过滤规则，无需添加端口规则")
	}
	return messages, nil
}

var firewallNamePattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]*$`)

func (f *webFirewall) openFirewalld(ctx context.Context, port int) error {
	active, err := f.command(ctx, "firewall-cmd", "--get-active-zones")
	if err != nil {
		return err
	}
	defaultZone, err := f.command(ctx, "firewall-cmd", "--get-default-zone")
	if err != nil {
		return err
	}
	zones := []string{strings.TrimSpace(defaultZone)}
	for _, line := range strings.Split(active, "\n") {
		if line != "" && line[0] != ' ' && line[0] != '\t' {
			// 新版 firewalld 会在默认区域后附加展示用的 (default)。
			zone := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line), "(default)"))
			zones = append(zones, zone)
		}
	}
	seen := map[string]bool{}
	var validatedZones []string
	// 先校验所有区域，避免遇到后面的无效输出时已修改部分规则。
	for _, zone := range zones {
		if !firewallNamePattern.MatchString(zone) {
			return fmt.Errorf("无法识别 firewalld 区域: %q", zone)
		}
		if seen[zone] {
			continue
		}
		seen[zone] = true
		validatedZones = append(validatedZones, zone)
	}
	for _, zone := range validatedZones {
		for _, permanent := range []bool{false, true} {
			args := []string{"--zone=" + zone, "--add-port=" + strconv.Itoa(port) + "/tcp"}
			if permanent {
				args = append(args, "--permanent")
			}
			if _, err := f.command(ctx, "firewall-cmd", args...); err != nil {
				return err
			}
		}
	}
	return nil
}

type nftChain struct {
	Family string `json:"family"`
	Table  string `json:"table"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Hook   string `json:"hook"`
	Policy string `json:"policy"`
}

func (f *webFirewall) openNFT(ctx context.Context, port int, ipv6, iptablesNFTInputHandled bool) (bool, error) {
	output, err := f.command(ctx, "nft", "-j", "list", "ruleset")
	if err != nil {
		return false, err
	}
	var ruleset struct {
		Entries []struct {
			Chain *nftChain `json:"chain"`
			Rule  *struct {
				Family  string `json:"family"`
				Table   string `json:"table"`
				Chain   string `json:"chain"`
				Comment string `json:"comment"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(output), &ruleset); err != nil {
		return false, fmt.Errorf("无法解析 nftables 规则: %w", err)
	}
	if ruleset.Entries == nil {
		return false, fmt.Errorf("nftables 未返回有效规则列表，无法确认防火墙状态")
	}
	family := "ip"
	if ipv6 {
		family = "ip6"
	}
	marker := "vk-ssl-web-console-" + strconv.Itoa(port)
	existing := map[string]bool{}
	ruleCounts := map[string]int{}
	for _, entry := range ruleset.Entries {
		if r := entry.Rule; r != nil {
			key := r.Family + "/" + r.Table + "/" + r.Chain
			ruleCounts[key]++
			if r.Comment == marker {
				existing[key] = true
			}
		}
	}
	opened := false
	for _, entry := range ruleset.Entries {
		c := entry.Chain
		if c == nil || c.Hook != "input" || c.Type != "filter" || (c.Family != family && c.Family != "inet") {
			continue
		}
		if iptablesNFTInputHandled && c.Family == family && c.Table == "filter" && c.Name == "INPUT" {
			continue
		}
		key := c.Family + "/" + c.Table + "/" + c.Name
		if c.Policy == "accept" && ruleCounts[key] == 0 {
			continue
		}
		if !firewallNamePattern.MatchString(c.Table) || !firewallNamePattern.MatchString(c.Name) {
			return opened, fmt.Errorf("nftables 入站链名称无法自动处理: %s/%s", c.Table, c.Name)
		}
		if !existing[key] {
			if _, err := f.command(ctx, "nft", "insert", "rule", c.Family, strconv.Quote(c.Table), strconv.Quote(c.Name),
				"tcp", "dport", strconv.Itoa(port), "accept", "comment", strconv.Quote(marker)); err != nil {
				return opened, err
			}
		}
		opened = true
	}
	return opened, nil
}

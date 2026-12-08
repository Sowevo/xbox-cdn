package main

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const nftTableName = "xbox_cdn"

// RenderNFTTable generates the nftables configuration for transparent DNS/HTTP hijack
// and multi-node DNAT load balancing scoped exclusively to cfg.Clients.
func RenderNFTTable(cfg *Config) string {
	var b strings.Builder
	clientsSet := "{ " + strings.Join(cfg.Clients, ", ") + " }"

	fmt.Fprintf(&b, "table ip %s {\n", nftTableName)
	b.WriteString("  chain prerouting {\n")
	b.WriteString("    type nat hook prerouting priority dstnat - 10; policy accept;\n")
	fmt.Fprintf(&b, "    ip saddr %s meta l4proto { udp, tcp } th dport 53 redirect to :%d\n", clientsSet, cfg.DNSPort)
	fmt.Fprintf(&b, "    ip saddr %s ip daddr %s tcp dport 80 redirect to :%d\n", clientsSet, cfg.RouterIP, cfg.HTTPPort)

	if len(cfg.Nodes) > 1 {
		anchor := cfg.AnchorIP()
		entries := make([]string, len(cfg.Nodes))
		for i, ip := range cfg.Nodes {
			entries[i] = fmt.Sprintf("%d : %s", i, ip)
		}
		fmt.Fprintf(&b, "    ip saddr %s ip daddr %s tcp dport 80 ct state new dnat to numgen inc mod %d map { %s }\n",
			clientsSet, anchor, len(cfg.Nodes), strings.Join(entries, ", "))
	}

	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String()
}

// ApplyNFT replaces table ip xbox_cdn atomically via `nft -f -`.
func ApplyNFT(cfg *Config) error {
	_ = CleanNFT()

	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(RenderNFTTable(cfg))
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft apply failed: %w: %s", err, strings.TrimSpace(out.String()))
	}
	return nil
}

// CleanNFT removes table ip xbox_cdn if present.
func CleanNFT() error {
	if !NFTTableExists() {
		return nil
	}
	cmd := exec.Command("nft", "delete", "table", "ip", nftTableName)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft delete failed: %w: %s", err, strings.TrimSpace(out.String()))
	}
	return nil
}

// NFTTableExists checks whether table ip xbox_cdn is currently loaded in the kernel.
func NFTTableExists() bool {
	cmd := exec.Command("nft", "list", "table", "ip", nftTableName)
	return cmd.Run() == nil
}

// KickConnections briefly rejects TCP port-80 traffic between clients and target IPs
// with TCP RST so active downloads reconnect across the updated node pool.
func KickConnections(clients, ips []string) error {
	if len(clients) == 0 || len(ips) == 0 {
		return nil
	}
	clientsSet := "{ " + strings.Join(clients, ", ") + " }"
	ipsSet := "{ " + strings.Join(ips, ", ") + " }"

	rule := fmt.Sprintf(`table inet xb_kick {
  chain forward {
    type filter hook forward priority -10; policy accept;
    ip saddr %s ip daddr %s tcp dport 80 reject with tcp reset
    ip saddr %s ip daddr %s tcp sport 80 reject with tcp reset
  }
}
`, clientsSet, ipsSet, ipsSet, clientsSet)

	_ = exec.Command("nft", "delete", "table", "inet", "xb_kick").Run()
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rule)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft kick apply failed: %w: %s", err, strings.TrimSpace(out.String()))
	}

	time.Sleep(2 * time.Second)
	_ = exec.Command("nft", "delete", "table", "inet", "xb_kick").Run()
	return nil
}

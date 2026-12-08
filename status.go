package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// RunStatus prints service status, nftables table state, active Xbox connections, and 2s throughput.
func RunStatus(cfg *Config) error {
	pidState := "stopped"
	if data, err := os.ReadFile(cfg.PIDFile); err == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && pid > 0 {
			if proc, err := os.FindProcess(pid); err == nil && proc.Signal(syscall.Signal(0)) == nil {
				pidState = fmt.Sprintf("running (pid %d)", pid)
			} else {
				pidState = fmt.Sprintf("stale pid file (%d)", pid)
			}
		}
	}

	nftState := "not loaded"
	if NFTTableExists() {
		nftState = "loaded (table ip xbox_cdn)"
	}

	fmt.Printf("Service:       %s\n", pidState)
	fmt.Printf("nftables:      %s\n", nftState)
	fmt.Printf("Clients:       %s\n", strings.Join(cfg.Clients, ", "))
	fmt.Printf("Domestic Host: %s\n", cfg.DomesticHost)
	fmt.Printf("Active Nodes:  %s\n", strings.Join(cfg.Nodes, ", "))

	if data, err := os.ReadFile(cfg.LastPathFile); err == nil {
		if p := strings.TrimSpace(string(data)); p != "" {
			fmt.Printf("Last Path:     %s\n", p)
		}
	}

	printConntrackSummary(cfg.Clients)
	printThroughputSample(cfg.WANInterface, "eth3")
	return nil
}

func printConntrackSummary(clients []string) {
	data, err := os.ReadFile("/proc/net/nf_conntrack")
	if err != nil {
		return
	}
	clientSet := make(map[string]struct{}, len(clients))
	for _, c := range clients {
		clientSet[c] = struct{}{}
	}

	counts := make(map[string]int)
	total := 0
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.Contains(line, "ESTABLISHED") || !strings.Contains(line, "dport=80 ") {
			continue
		}
		fields := strings.Fields(line)
		var origSrc, replySrc string
		for _, f := range fields {
			if strings.HasPrefix(f, "src=") {
				ip := strings.TrimPrefix(f, "src=")
				if origSrc == "" {
					origSrc = ip
				} else if replySrc == "" {
					replySrc = ip
				}
			}
		}
		if _, ok := clientSet[origSrc]; ok && replySrc != "" {
			counts[replySrc]++
			total++
		}
	}

	fmt.Printf("\nActive Xbox HTTP/80 connections: %d\n", total)
	for ip, n := range counts {
		fmt.Printf("  %-16s -> %d connection(s)\n", ip, n)
	}
}

func printThroughputSample(wanIface, lanIface string) {
	wanPath := fmt.Sprintf("/sys/class/net/%s/statistics/rx_bytes", wanIface)
	lanPath := fmt.Sprintf("/sys/class/net/%s/statistics/tx_bytes", lanIface)
	w1, errW := readUint64File(wanPath)
	l1, errL := readUint64File(lanPath)
	if errW != nil && errL != nil {
		return
	}
	time.Sleep(2 * time.Second)
	w2, _ := readUint64File(wanPath)
	l2, _ := readUint64File(lanPath)

	fmt.Println("\n2s Throughput Sample:")
	if errW == nil && w2 >= w1 {
		fmt.Printf("  %-12s RX: %.2f Mbps\n", wanIface, float64(w2-w1)*8/2/1e6)
	}
	if errL == nil && l2 >= l1 {
		fmt.Printf("  %-12s TX: %.2f Mbps\n", lanIface, float64(l2-l1)*8/2/1e6)
	}
}

func readUint64File(path string) (uint64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
}

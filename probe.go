package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ProbeOptions controls `xbox-cdn probe` execution.
type ProbeOptions struct {
	Path      string
	Offset    int64
	ChunkSize int64
	DryRun    bool
	Kick      bool
}

type probeResult struct {
	IP         string
	Host       string
	Code       int
	Bytes      int64
	Secs       float64
	Mbps       float64
	BurstMbps  float64
	SteadyMbps float64
	Server     string
	Cache      string
	Err        string
}

// RunProbe discovers candidate CDN IPs across multiple DNS servers, benchmarks them
// at a deep byte offset over the WAN interface, and updates Config (+ live service/nftables).
func RunProbe(cfg *Config, cfgPath string, opts ProbeOptions) error {
	offset := opts.Offset
	if offset < 0 {
		offset = cfg.DefaultTestOffset
	}
	chunk := opts.ChunkSize
	if chunk <= 0 {
		chunk = cfg.TestChunkBytes
	}

	testPath := resolveTestPath(cfg, opts.Path)
	fmt.Printf("Probe path:   %s\n", testPath)
	fmt.Printf("Probe range:  bytes=%d-%d (%.1f MiB)\n", offset, offset+chunk-1, float64(chunk)/(1024*1024))

	candidates := discoverCandidateIPs(cfg)
	if len(candidates) == 0 {
		return errors.New("no candidate CDN IPs discovered from probe_dns")
	}
	fmt.Printf("Discovered %d unique candidate IP(s): %s\n\n", len(candidates), strings.Join(candidates, ", "))

	localIP := interfaceIPv4(cfg.WANInterface)
	if localIP != nil {
		fmt.Printf("Binding WAN interface %s (%s)\n", cfg.WANInterface, localIP.String())
	}

	results := make([]probeResult, 0, len(candidates))
	for _, ip := range candidates {
		res := benchmarkNode(ip, cfg.DomesticHost, testPath, offset, chunk, localIP)
		if res.Code != http.StatusPartialContent && cfg.DomesticHost != "assets1.xboxlive.cn" {
			alt := benchmarkNode(ip, "assets1.xboxlive.cn", testPath, offset, chunk, localIP)
			if alt.Code == http.StatusPartialContent {
				res = alt
			}
		}
		results = append(results, res)
		printProbeLine(res)
	}

	sort.SliceStable(results, func(i, j int) bool {
		iOK := results[i].Code == http.StatusPartialContent && results[i].Host == cfg.DomesticHost
		jOK := results[j].Code == http.StatusPartialContent && results[j].Host == cfg.DomesticHost
		if iOK != jOK {
			return iOK
		}
		if (results[i].Code == http.StatusPartialContent) != (results[j].Code == http.StatusPartialContent) {
			return results[i].Code == http.StatusPartialContent
		}
		return results[i].Mbps > results[j].Mbps
	})

	var finalists []probeResult
	for _, r := range results {
		if r.Host == cfg.DomesticHost && r.Code == http.StatusPartialContent {
			finalists = append(finalists, r)
			if len(finalists) >= 6 {
				break
			}
		}
	}
	if len(finalists) == 0 {
		return fmt.Errorf("no healthy HTTP 206 nodes found for %s", cfg.DomesticHost)
	}

	fmt.Printf("\nStage 2: 5s sustained steady-state test on top %d finalists (ignoring first 1s burst)...\n", len(finalists))
	sustained := make([]probeResult, 0, len(finalists))
	sustainedOffset := offset + 32*1024*1024
	for _, f := range finalists {
		sr := benchmarkSustained(f.IP, cfg.DomesticHost, testPath, sustainedOffset, 5*time.Second, 1*time.Second, localIP)
		sustained = append(sustained, sr)
		printSustainedLine(sr)
	}

	sort.SliceStable(sustained, func(i, j int) bool {
		iOK := sustained[i].Code == http.StatusPartialContent
		jOK := sustained[j].Code == http.StatusPartialContent
		if iOK != jOK {
			return iOK
		}
		return sustained[i].SteadyMbps > sustained[j].SteadyMbps
	})

	selected := selectTopNodes(sustained, cfg.DomesticHost, cfg.MaxNodes, cfg.MinSpeedMbps)
	if len(selected) == 0 {
		return fmt.Errorf("no healthy HTTP 206 nodes found for %s", cfg.DomesticHost)
	}

	fmt.Printf("\nSelected top %d node(s) for %s: %s\n", len(selected), cfg.DomesticHost, strings.Join(selected, ", "))
	if opts.DryRun {
		fmt.Println("Dry run: configuration and nftables were not modified.")
		return nil
	}

	oldNodes := append([]string(nil), cfg.Nodes...)
	cfg.Nodes = selected
	if err := SaveConfig(cfgPath, cfg); err != nil {
		return fmt.Errorf("save config: %w", err)
	}
	fmt.Printf("Updated %s\n", cfgPath)

	if NFTTableExists() {
		if err := ApplyNFT(cfg); err != nil {
			return fmt.Errorf("reload nftables: %w", err)
		}
		fmt.Println("Reloaded nftables table ip xbox_cdn")
	}
	if err := signalRunningDaemon(cfg.PIDFile); err != nil {
		fmt.Printf("Note: %v\n", err)
	}
	if opts.Kick {
		fmt.Printf("Resetting active client connections to old nodes (%s)...\n", strings.Join(oldNodes, ", "))
		if err := KickConnections(cfg.Clients, oldNodes); err != nil {
			return fmt.Errorf("kick connections: %w", err)
		}
		fmt.Println("Old connections reset cleanly.")
	}
	return nil
}

func resolveTestPath(cfg *Config, flagPath string) string {
	if p := strings.TrimSpace(flagPath); p != "" {
		return p
	}
	if cfg.LastPathFile != "" {
		if data, err := os.ReadFile(cfg.LastPathFile); err == nil {
			if p := strings.TrimSpace(string(data)); isPackagePath(p) {
				return p
			}
		}
	}
	return cfg.DefaultTestPath
}

func discoverCandidateIPs(cfg *Config) []string {
	type dnsTask struct {
		server string
		host   string
	}
	var tasks []dnsTask
	for _, h := range cfg.ProbeHosts {
		for _, d := range cfg.ProbeDNS {
			tasks = append(tasks, dnsTask{server: d, host: h})
		}
	}

	type dnsOut struct {
		task dnsTask
		ips  []string
		err  error
	}
	ch := make(chan dnsOut, len(tasks))
	var wg sync.WaitGroup
	for _, t := range tasks {
		wg.Add(1)
		go func(tk dnsTask) {
			defer wg.Done()
			ips, err := QueryDNSA(tk.server, tk.host, 2500*time.Millisecond)
			ch <- dnsOut{task: tk, ips: ips, err: err}
		}(t)
	}
	wg.Wait()
	close(ch)

	seen := make(map[string]struct{})
	var unique []string
	// Preserve order by iterating deterministic results collected from channel.
	var outputs []dnsOut
	for o := range ch {
		outputs = append(outputs, o)
	}
	sort.Slice(outputs, func(i, j int) bool {
		if outputs[i].task.host != outputs[j].task.host {
			return outputs[i].task.host < outputs[j].task.host
		}
		return outputs[i].task.server < outputs[j].task.server
	})
	for _, o := range outputs {
		if o.err != nil {
			fmt.Printf("  DNS %-15s %-19s -> error (%v)\n", o.task.server, o.task.host, o.err)
			continue
		}
		if len(o.ips) == 0 {
			fmt.Printf("  DNS %-15s %-19s -> NONE\n", o.task.server, o.task.host)
			continue
		}
		fmt.Printf("  DNS %-15s %-19s -> %s\n", o.task.server, o.task.host, strings.Join(o.ips, " "))
		for _, ip := range o.ips {
			if net.ParseIP(ip) == nil {
				continue
			}
			if _, ok := seen[ip]; !ok {
				seen[ip] = struct{}{}
				unique = append(unique, ip)
			}
		}
	}
	return unique
}

func interfaceIPv4(ifaceName string) net.IP {
	if ifaceName == "" {
		return nil
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok {
			if v4 := ipNet.IP.To4(); v4 != nil {
				return v4
			}
		}
	}
	return nil
}

func benchmarkNode(ip, host, reqPath string, offset, chunk int64, localIP net.IP) probeResult {
	res := probeResult{IP: ip, Host: host}
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	if localIP != nil {
		dialer.LocalAddr = &net.TCPAddr{IP: localIP}
	}

	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", net.JoinHostPort(ip, "80"))
		},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   6 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	url := "http://" + host + reqPath
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	req.Host = host
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", offset, offset+chunk-1))

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		res.Secs = time.Since(start).Seconds()
		res.Err = err.Error()
		return res
	}
	defer resp.Body.Close()

	res.Code = resp.StatusCode
	res.Server = resp.Header.Get("Server")
	if xc := resp.Header.Get("X-Cache"); xc != "" {
		res.Cache = xc
	} else if xcl := resp.Header.Get("X-Cache-Lookup"); xcl != "" {
		res.Cache = xcl
	}

	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, chunk+1024))
	elapsed := time.Since(start).Seconds()
	if elapsed <= 0 {
		elapsed = 0.001
	}
	res.Bytes = n
	res.Secs = elapsed
	res.Mbps = float64(n) * 8 / elapsed / 1e6
	if err != nil && n == 0 {
		res.Err = err.Error()
	}
	return res
}

func benchmarkSustained(ip, host, reqPath string, offset int64, totalDur, warmupDur time.Duration, localIP net.IP) probeResult {
	res := probeResult{IP: ip, Host: host}
	targetAddr := ip
	if !strings.Contains(targetAddr, ":") {
		targetAddr = net.JoinHostPort(ip, "80")
	}

	dialer := &net.Dialer{Timeout: 2 * time.Second}
	if localIP != nil {
		dialer.LocalAddr = &net.TCPAddr{IP: localIP}
	}

	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", targetAddr)
		},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(context.Background(), totalDur+3*time.Second)
	defer cancel()

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	const rangeSize int64 = 150 * 1024 * 1024
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+host+reqPath, nil)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	req.Host = host
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", offset, offset+rangeSize-1))

	resp, err := client.Do(req)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	defer resp.Body.Close()

	res.Code = resp.StatusCode
	res.Server = resp.Header.Get("Server")
	if xc := resp.Header.Get("X-Cache"); xc != "" {
		res.Cache = xc
	} else if xcl := resp.Header.Get("X-Cache-Lookup"); xcl != "" {
		res.Cache = xcl
	}

	buf := make([]byte, 32*1024)
	readStart := time.Now()
	var warmupBytes, steadyBytes int64
	var warmupEnded time.Duration
	for {
		if time.Since(readStart) >= totalDur {
			break
		}
		n, rerr := resp.Body.Read(buf)
		elapsed := time.Since(readStart)
		if n > 0 {
			if elapsed <= warmupDur {
				warmupBytes += int64(n)
				warmupEnded = elapsed
			} else {
				steadyBytes += int64(n)
			}
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) && warmupBytes+steadyBytes == 0 {
				res.Err = rerr.Error()
			}
			break
		}
	}

	totalElapsed := time.Since(readStart)
	if totalElapsed <= 0 {
		totalElapsed = time.Millisecond
	}
	totalBytes := warmupBytes + steadyBytes
	res.Bytes = totalBytes
	res.Secs = totalElapsed.Seconds()
	res.Mbps = float64(totalBytes) * 8 / res.Secs / 1e6

	if warmupEnded > 0 {
		res.BurstMbps = float64(warmupBytes) * 8 / warmupEnded.Seconds() / 1e6
	}
	steadyDur := totalElapsed - warmupDur
	if steadyDur > 50*time.Millisecond && steadyBytes > 0 {
		res.SteadyMbps = float64(steadyBytes) * 8 / steadyDur.Seconds() / 1e6
	} else {
		res.SteadyMbps = res.Mbps
	}
	return res
}

func printProbeLine(r probeResult) {
	if r.Err != "" && r.Bytes == 0 {
		fmt.Printf("  %-16s | %-19s | ERR: %s\n", r.IP, r.Host, r.Err)
		return
	}
	fmt.Printf("  %-16s | %-19s | HTTP %-3d | %6.2f Mbps | %4.2fs | %s (%s)\n",
		r.IP, r.Host, r.Code, r.Mbps, r.Secs, r.Server, r.Cache)
}

func printSustainedLine(r probeResult) {
	if r.Err != "" && r.Bytes == 0 {
		fmt.Printf("  %-16s | ERR: %s\n", r.IP, r.Err)
		return
	}
	mib := float64(r.Bytes) / (1024 * 1024)
	fmt.Printf("  %-16s | HTTP %-3d | burst %6.2f Mbps -> steady %6.2f Mbps (%.1f MiB in %.2fs)\n",
		r.IP, r.Code, r.BurstMbps, r.SteadyMbps, mib, r.Secs)
}

func selectTopNodes(sorted []probeResult, targetHost string, maxNodes int, minMbps float64) []string {
	var fast []string
	var fallback []string
	for _, r := range sorted {
		if r.Host != targetHost || r.Code != http.StatusPartialContent {
			continue
		}
		fallback = append(fallback, r.IP)
		score := r.SteadyMbps
		if score == 0 {
			score = r.Mbps
		}
		if score >= minMbps {
			fast = append(fast, r.IP)
		}
		if len(fast) >= maxNodes {
			break
		}
	}
	if len(fast) > 0 {
		return fast
	}
	if len(fallback) > maxNodes {
		return fallback[:maxNodes]
	}
	return fallback
}

func signalRunningDaemon(pidFile string) error {
	if pidFile == "" {
		return errors.New("no pid_file configured")
	}
	data, err := os.ReadFile(pidFile)
	if err != nil {
		return fmt.Errorf("daemon not running (%s missing)", pidFile)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return fmt.Errorf("invalid pid in %s", pidFile)
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	if err := proc.Signal(syscall.SIGHUP); err != nil {
		return fmt.Errorf("failed to send SIGHUP to pid %d: %w", pid, err)
	}
	fmt.Printf("Signaled running xbox-cdn (pid %d) with SIGHUP\n", pid)
	return nil
}

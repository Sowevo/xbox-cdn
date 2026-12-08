package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func buildTestQuery(id uint16, name string, qtype uint16) []byte {
	qname := encodeDNSName(name)
	pkt := make([]byte, 0, 12+len(qname)+4)
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	pkt = append(pkt, hdr...)
	pkt = append(pkt, qname...)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], dnsClassIN)
	pkt = append(pkt, tail[:]...)
	return pkt
}

func startMockUpstreamDNS(t *testing.T, answerIP string) string {
	t.Helper()
	udpAddr, err := net.ResolveUDPAddr("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenUDP("udp4", udpAddr)
	if err != nil {
		t.Fatal(err)
	}
	tcpLn, err := net.Listen("tcp4", pc.LocalAddr().String())
	if err != nil {
		pc.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pc.Close()
		tcpLn.Close()
	})

	go func() {
		buf := make([]byte, 2048)
		for {
			n, ra, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			id, flags, q, err := parseDNSQuery(buf[:n])
			if err != nil {
				continue
			}
			resp, err := buildAReply(buf[:n], id, flags, q.rawEnd, answerIP)
			if err == nil {
				_, _ = pc.WriteToUDP(resp, ra)
			}
		}
	}()

	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lb [2]byte
				if _, err := io.ReadFull(conn, lb[:]); err != nil {
					return
				}
				ml := int(binary.BigEndian.Uint16(lb[:]))
				pkt := make([]byte, ml)
				if _, err := io.ReadFull(conn, pkt); err != nil {
					return
				}
				id, flags, q, err := parseDNSQuery(pkt)
				if err != nil {
					return
				}
				resp, err := buildAReply(pkt, id, flags, q.rawEnd, answerIP)
				if err != nil {
					return
				}
				binary.BigEndian.PutUint16(lb[:], uint16(len(resp)))
				_, _ = conn.Write(lb[:])
				_, _ = conn.Write(resp)
			}(c)
		}
	}()

	return pc.LocalAddr().String()
}

func TestDNSServerBehavior(t *testing.T) {
	upstream := startMockUpstreamDNS(t, "9.9.9.9")
	cfg := DefaultConfig()
	cfg.UpstreamDNS = upstream
	state := NewRuntimeState(cfg)
	srv := NewDNSServer(state)

	// 1. DomesticHost -> AnchorIP (Nodes[0])
	pkt := buildTestQuery(0x1111, "assets2.xboxlive.cn", dnsTypeA)
	resp := srv.handlePacket("10.0.0.7", pkt, false)
	if rcode := binary.BigEndian.Uint16(resp[2:4]) & 0x0f; rcode != dnsRCodeOK {
		t.Fatalf("expected NOERROR, got rcode=%d", rcode)
	}
	if an := binary.BigEndian.Uint16(resp[6:8]); an != 1 {
		t.Fatalf("expected 1 answer, got %d", an)
	}
	gotIP := net.IP(resp[len(resp)-4:]).String()
	if gotIP != cfg.Nodes[0] {
		t.Fatalf("expected %s, got %s", cfg.Nodes[0], gotIP)
	}

	// 2. DomesticHost AAAA -> empty NOERROR
	pktAAAA := buildTestQuery(0x1112, "assets2.xboxlive.cn", 28)
	respAAAA := srv.handlePacket("10.0.0.7", pktAAAA, false)
	if an := binary.BigEndian.Uint16(respAAAA[6:8]); an != 0 {
		t.Fatalf("expected 0 AAAA answers, got %d", an)
	}

	// 3. Hijacked CDN host -> RouterIP
	for _, h := range []string{"assets1.xboxlive.com", "assets1.xboxlive.cn"} {
		q := buildTestQuery(0x2222, h, dnsTypeA)
		r := srv.handlePacket("10.0.0.8", q, false)
		ip := net.IP(r[len(r)-4:]).String()
		if ip != cfg.RouterIP {
			t.Fatalf("host %s: expected %s, got %s", h, cfg.RouterIP, ip)
		}
	}

	// 4. SRV query -> assets1.xboxlive.com:80
	qSRV := buildTestQuery(0x3333, SRVName, dnsTypeSRV)
	rSRV := srv.handlePacket("10.0.0.7", qSRV, false)
	if an := binary.BigEndian.Uint16(rSRV[6:8]); an != 1 {
		t.Fatalf("expected 1 SRV answer, got %d", an)
	}

	// 5. Unauthorized client -> REFUSED
	rRef := srv.handlePacket("10.0.0.99", pkt, false)
	if rcode := binary.BigEndian.Uint16(rRef[2:4]) & 0x0f; rcode != dnsRCodeRef {
		t.Fatalf("expected REFUSED (5), got %d", rcode)
	}

	// 6. Upstream forwarding over UDP and TCP
	for _, isTCP := range []bool{false, true} {
		qExt := buildTestQuery(0x4444, "example.com", dnsTypeA)
		rExt := srv.handlePacket("10.0.0.7", qExt, isTCP)
		gotExt := net.IP(rExt[len(rExt)-4:]).String()
		if gotExt != "9.9.9.9" {
			t.Fatalf("tcp=%v: expected forwarded 9.9.9.9, got %s", isTCP, gotExt)
		}
	}
}

func TestDNSLiveUDPAndQueryDNSA(t *testing.T) {
	upstream := startMockUpstreamDNS(t, "8.8.4.4")
	cfg := DefaultConfig()
	cfg.UpstreamDNS = upstream
	state := NewRuntimeState(cfg)
	srv := NewDNSServer(state)

	// Pick free port
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	pc.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = srv.Serve(ctx, addr)
	}()
	time.Sleep(80 * time.Millisecond)

	ips, err := QueryDNSA(addr, "assets2.xboxlive.cn", time.Second)
	if err != nil {
		t.Fatalf("QueryDNSA failed: %v", err)
	}
	if len(ips) != 1 || ips[0] != cfg.Nodes[0] {
		t.Fatalf("unexpected QueryDNSA result: %v", ips)
	}

	fwd, err := QueryDNSA(addr, "example.org", time.Second)
	if err != nil {
		t.Fatalf("QueryDNSA forward failed: %v", err)
	}
	if len(fwd) != 1 || fwd[0] != "8.8.4.4" {
		t.Fatalf("unexpected forwarded QueryDNSA result: %v", fwd)
	}
}

func TestHTTPRedirectServer(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.LastPathFile = filepath.Join(dir, "last-path")
	state := NewRuntimeState(cfg)
	srv := NewHTTPServer(state, ":0")

	// Valid redirect + path persistence
	req := httptest.NewRequest(http.MethodGet, "/Z/game/1.0/package.xvc", nil)
	req.Host = "assets1.xboxlive.com"
	req.RemoteAddr = "10.0.0.7:51234"
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "http://assets2.xboxlive.cn/Z/game/1.0/package.xvc" {
		t.Fatalf("unexpected Location: %q", loc)
	}
	saved, err := os.ReadFile(cfg.LastPathFile)
	if err != nil {
		t.Fatalf("expected last-path file: %v", err)
	}
	if strings.TrimSpace(string(saved)) != "/Z/game/1.0/package.xvc" {
		t.Fatalf("unexpected saved path: %q", string(saved))
	}

	// Disallowed host -> 403
	reqBadHost := httptest.NewRequest(http.MethodGet, "/test", nil)
	reqBadHost.Host = "evil.example.com"
	reqBadHost.RemoteAddr = "10.0.0.7:51235"
	recBadHost := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recBadHost, reqBadHost)
	if recBadHost.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unknown host, got %d", recBadHost.Code)
	}

	// Disallowed client -> 403
	reqBadClient := httptest.NewRequest(http.MethodGet, "/test", nil)
	reqBadClient.Host = "assets1.xboxlive.cn"
	reqBadClient.RemoteAddr = "10.0.0.99:51236"
	recBadClient := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recBadClient, reqBadClient)
	if recBadClient.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unknown client, got %d", recBadClient.Code)
	}

	// Protocol-relative path -> 400
	reqSlash := httptest.NewRequest(http.MethodGet, "//evil.com/x", nil)
	reqSlash.Host = "assets1.xboxlive.com"
	reqSlash.RemoteAddr = "10.0.0.7:51237"
	recSlash := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recSlash, reqSlash)
	if recSlash.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for // path, got %d", recSlash.Code)
	}
}

func TestRenderNFTTableAndConfigRoundtrip(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "xbox-cdn.json")
	cfg := DefaultConfig()
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}
	loaded, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	if len(loaded.Nodes) != 4 || loaded.Nodes[0] != "60.28.127.200" {
		t.Fatalf("unexpected loaded nodes: %v", loaded.Nodes)
	}

	nft4 := RenderNFTTable(loaded)
	for _, want := range []string{
		"table ip xbox_cdn",
		"priority dstnat - 10",
		"ip saddr { 10.0.0.7, 10.0.0.8 } meta l4proto { udp, tcp } th dport 53 redirect to :15353",
		"ip saddr { 10.0.0.7, 10.0.0.8 } ip daddr 10.0.0.1 tcp dport 80 redirect to :18080",
		"numgen inc mod 4 map { 0 : 60.28.127.200, 1 : 123.6.190.174, 2 : 60.28.127.201, 3 : 123.6.190.239 }",
	} {
		if !strings.Contains(nft4, want) {
			t.Fatalf("RenderNFTTable missing %q in:\n%s", want, nft4)
		}
	}

	loaded.Nodes = []string{"60.28.127.200"}
	nft1 := RenderNFTTable(loaded)
	if strings.Contains(nft1, "numgen") {
		t.Fatalf("single node should not emit numgen:\n%s", nft1)
	}
}

func TestSustainedBenchmarkDetectsThrottle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Range", "bytes 0-9999999/10000000")
		w.WriteHeader(http.StatusPartialContent)
		flusher, _ := w.(http.Flusher)

		// Burst 512 KiB immediately, then throttle to small chunks.
		burst := make([]byte, 512*1024)
		_, _ = w.Write(burst)
		if flusher != nil {
			flusher.Flush()
		}
		time.Sleep(180 * time.Millisecond)

		slow := make([]byte, 16*1024)
		for i := 0; i < 6; i++ {
			_, err := w.Write(slow)
			if err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
			time.Sleep(70 * time.Millisecond)
		}
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "http://")
	res := benchmarkSustained(addr, "assets2.xboxlive.cn", "/Z/test.xvc", 0, 500*time.Millisecond, 150*time.Millisecond, nil)
	if res.Code != http.StatusPartialContent {
		t.Fatalf("expected 206, got %d (err=%s)", res.Code, res.Err)
	}
	if res.BurstMbps <= res.SteadyMbps*2 {
		t.Fatalf("expected burst (%.2f Mbps) >> steady (%.2f Mbps)", res.BurstMbps, res.SteadyMbps)
	}
}

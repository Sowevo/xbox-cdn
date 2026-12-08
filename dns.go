package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	dnsTypeA    uint16 = 1
	dnsTypeSRV  uint16 = 33
	dnsClassIN  uint16 = 1
	dnsRCodeOK  uint16 = 0
	dnsRCodeFmt uint16 = 1
	dnsRCodeSrv uint16 = 2
	dnsRCodeRef uint16 = 5
	dnsTTL             = 15
)

type dnsQuestion struct {
	name   string
	qtype  uint16
	qclass uint16
	rawEnd int
}

// parseDNSQuery parses the 12-byte header and the first question of a DNS packet.
func parseDNSQuery(pkt []byte) (id uint16, flags uint16, q dnsQuestion, err error) {
	if len(pkt) < 12 {
		return 0, 0, q, errors.New("dns packet too short")
	}
	id = binary.BigEndian.Uint16(pkt[0:2])
	flags = binary.BigEndian.Uint16(pkt[2:4])
	qdCount := binary.BigEndian.Uint16(pkt[4:6])
	if qdCount == 0 {
		return id, flags, q, errors.New("dns packet has no questions")
	}
	name, next, err := readDNSName(pkt, 12)
	if err != nil {
		return id, flags, q, err
	}
	if next+4 > len(pkt) {
		return id, flags, q, errors.New("dns question truncated")
	}
	q.name = strings.TrimSuffix(strings.ToLower(name), ".")
	q.qtype = binary.BigEndian.Uint16(pkt[next : next+2])
	q.qclass = binary.BigEndian.Uint16(pkt[next+2 : next+4])
	q.rawEnd = next + 4
	return id, flags, q, nil
}

// readDNSName decodes a DNS domain name starting at offset, handling compression pointers.
// It returns the decoded name and the offset immediately following the name in the original stream.
func readDNSName(pkt []byte, offset int) (string, int, error) {
	var labels []string
	cur := offset
	nextOffset := -1
	jumped := 0
	for {
		if cur >= len(pkt) {
			return "", 0, errors.New("dns name out of bounds")
		}
		l := int(pkt[cur])
		if l == 0 {
			if nextOffset < 0 {
				nextOffset = cur + 1
			}
			break
		}
		if l&0xc0 == 0xc0 {
			if cur+1 >= len(pkt) {
				return "", 0, errors.New("dns compression pointer truncated")
			}
			ptr := int(binary.BigEndian.Uint16(pkt[cur:cur+2]) & 0x3fff)
			if nextOffset < 0 {
				nextOffset = cur + 2
			}
			cur = ptr
			jumped++
			if jumped > 16 {
				return "", 0, errors.New("dns compression loop")
			}
			continue
		}
		if l&0xc0 != 0 {
			return "", 0, errors.New("invalid dns label length")
		}
		cur++
		if cur+l > len(pkt) {
			return "", 0, errors.New("dns label truncated")
		}
		labels = append(labels, string(pkt[cur:cur+l]))
		cur += l
	}
	return strings.Join(labels, "."), nextOffset, nil
}

// encodeDNSName writes a dotted domain name in uncompressed DNS label wire format.
func encodeDNSName(name string) []byte {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return []byte{0}
	}
	parts := strings.Split(name, ".")
	out := make([]byte, 0, len(name)+2)
	for _, p := range parts {
		if len(p) > 63 {
			p = p[:63]
		}
		out = append(out, byte(len(p)))
		out = append(out, p...)
	}
	out = append(out, 0)
	return out
}

func buildDNSHeader(id, reqFlags, rcode, qdCount, anCount uint16) []byte {
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], id)
	rd := reqFlags & 0x0100
	respFlags := uint16(0x8000) | rd | 0x0080 | (rcode & 0x000f) // QR=1, RA=1
	binary.BigEndian.PutUint16(hdr[2:4], respFlags)
	binary.BigEndian.PutUint16(hdr[4:6], qdCount)
	binary.BigEndian.PutUint16(hdr[6:8], anCount)
	return hdr
}

func buildEmptyReply(req []byte, id, flags uint16, qEnd int, rcode uint16) []byte {
	if qEnd > len(req) || qEnd < 12 {
		return buildDNSHeader(id, flags, rcode, 0, 0)
	}
	hdr := buildDNSHeader(id, flags, rcode, 1, 0)
	out := make([]byte, 0, qEnd)
	out = append(out, hdr...)
	out = append(out, req[12:qEnd]...)
	return out
}

func buildAReply(req []byte, id, flags uint16, qEnd int, ipStr string) ([]byte, error) {
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return nil, fmt.Errorf("invalid IPv4 address %q", ipStr)
	}
	hdr := buildDNSHeader(id, flags, dnsRCodeOK, 1, 1)
	out := make([]byte, 0, qEnd+16)
	out = append(out, hdr...)
	out = append(out, req[12:qEnd]...)
	// Name pointer to offset 12 (0xc00c)
	out = append(out, 0xc0, 0x0c)
	var rr [10]byte
	binary.BigEndian.PutUint16(rr[0:2], dnsTypeA)
	binary.BigEndian.PutUint16(rr[2:4], dnsClassIN)
	binary.BigEndian.PutUint32(rr[4:8], dnsTTL)
	binary.BigEndian.PutUint16(rr[8:10], 4)
	out = append(out, rr[:]...)
	out = append(out, ip...)
	return out, nil
}

func buildSRVReply(req []byte, id, flags uint16, qEnd int, priority, weight, port uint16, target string) []byte {
	targetWire := encodeDNSName(target)
	rdLen := uint16(6 + len(targetWire))
	hdr := buildDNSHeader(id, flags, dnsRCodeOK, 1, 1)
	out := make([]byte, 0, qEnd+12+int(rdLen))
	out = append(out, hdr...)
	out = append(out, req[12:qEnd]...)
	out = append(out, 0xc0, 0x0c)
	var rr [10]byte
	binary.BigEndian.PutUint16(rr[0:2], dnsTypeSRV)
	binary.BigEndian.PutUint16(rr[2:4], dnsClassIN)
	binary.BigEndian.PutUint32(rr[4:8], dnsTTL)
	binary.BigEndian.PutUint16(rr[8:10], rdLen)
	out = append(out, rr[:]...)
	var srv [6]byte
	binary.BigEndian.PutUint16(srv[0:2], priority)
	binary.BigEndian.PutUint16(srv[2:4], weight)
	binary.BigEndian.PutUint16(srv[4:6], port)
	out = append(out, srv[:]...)
	out = append(out, targetWire...)
	return out
}

// DNSServer handles UDP and TCP DNS queries with Xbox CDN hijacking and upstream forwarding.
type DNSServer struct {
	state *RuntimeState
}

// NewDNSServer creates a DNSServer backed by RuntimeState.
func NewDNSServer(state *RuntimeState) *DNSServer {
	return &DNSServer{state: state}
}

func (s *DNSServer) handlePacket(clientIP string, pkt []byte, isTCP bool) []byte {
	cfg := s.state.Get()
	id, flags, q, err := parseDNSQuery(pkt)
	if err != nil {
		if len(pkt) >= 2 {
			id = binary.BigEndian.Uint16(pkt[0:2])
		}
		if len(pkt) >= 4 {
			flags = binary.BigEndian.Uint16(pkt[2:4])
		}
		return buildDNSHeader(id, flags, dnsRCodeFmt, 0, 0)
	}

	allowed := cfg.AllowedClients()
	if _, ok := allowed[clientIP]; !ok {
		return buildEmptyReply(pkt, id, flags, q.rawEnd, dnsRCodeRef)
	}

	isXboxClient := false
	for _, c := range cfg.Clients {
		if c == clientIP {
			isXboxClient = true
			break
		}
	}

	if q.name == cfg.DomesticHost {
		if q.qtype == dnsTypeA {
			if reply, err := buildAReply(pkt, id, flags, q.rawEnd, cfg.AnchorIP()); err == nil {
				if isXboxClient {
					log.Printf("Xbox DNS A %s -> %s", q.name, cfg.AnchorIP())
				}
				return reply
			}
		}
		return buildEmptyReply(pkt, id, flags, q.rawEnd, dnsRCodeOK)
	}

	if _, ok := cfg.HTTPFlowsHosts()[q.name]; ok {
		if q.qtype == dnsTypeA {
			if reply, err := buildAReply(pkt, id, flags, q.rawEnd, cfg.RouterIP); err == nil {
				if isXboxClient {
					log.Printf("Xbox DNS A %s -> %s (302 trap)", q.name, cfg.RouterIP)
				}
				return reply
			}
		}
		return buildEmptyReply(pkt, id, flags, q.rawEnd, dnsRCodeOK)
	}

	if q.name == SRVName {
		if q.qtype == dnsTypeSRV {
			if isXboxClient {
				log.Printf("Xbox DNS SRV %s -> assets1.xboxlive.com:80", q.name)
			}
			return buildSRVReply(pkt, id, flags, q.rawEnd, 0, 100, 80, "assets1.xboxlive.com")
		}
		return buildEmptyReply(pkt, id, flags, q.rawEnd, dnsRCodeOK)
	}

	resp, err := forwardDNS(cfg.UpstreamDNS, pkt, isTCP, 3*time.Second)
	if err != nil {
		return buildEmptyReply(pkt, id, flags, q.rawEnd, dnsRCodeSrv)
	}
	return resp
}

func forwardDNS(upstream string, pkt []byte, isTCP bool, timeout time.Duration) ([]byte, error) {
	if !strings.Contains(upstream, ":") {
		upstream = net.JoinHostPort(upstream, "53")
	}
	if isTCP {
		conn, err := net.DialTimeout("tcp", upstream, timeout)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(timeout))
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(pkt)))
		if _, err := conn.Write(lenBuf[:]); err != nil {
			return nil, err
		}
		if _, err := conn.Write(pkt); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return nil, err
		}
		respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if respLen < 12 || respLen > 65535 {
			return nil, fmt.Errorf("invalid tcp dns response length %d", respLen)
		}
		resp := make([]byte, respLen)
		if _, err := io.ReadFull(conn, resp); err != nil {
			return nil, err
		}
		return resp, nil
	}

	conn, err := net.DialTimeout("udp", upstream, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(pkt); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// Serve starts both UDP and TCP DNS listeners on addr (e.g. ":15353") and blocks until ctx is canceled.
func (s *DNSServer) Serve(ctx context.Context, addr string) error {
	udpAddr, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return err
	}
	udpConn, err := net.ListenUDP("udp4", udpAddr)
	if err != nil {
		return err
	}
	tcpLn, err := net.Listen("tcp4", addr)
	if err != nil {
		udpConn.Close()
		return err
	}

	var wg sync.WaitGroup
	go func() {
		<-ctx.Done()
		udpConn.Close()
		tcpLn.Close()
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 4096)
		for {
			n, raddr, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			clientIP := raddr.IP.String()
			wg.Add(1)
			go func() {
				defer wg.Done()
				resp := s.handlePacket(clientIP, pkt, false)
				if len(resp) > 0 {
					_, _ = udpConn.WriteToUDP(resp, raddr)
				}
			}()
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := tcpLn.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				s.handleTCPConn(c)
			}(conn)
		}
	}()

	wg.Wait()
	return nil
}

func (s *DNSServer) handleTCPConn(conn net.Conn) {
	clientIP := ""
	if ra, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		clientIP = ra.IP.String()
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var lenBuf [2]byte
	for {
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if msgLen < 12 || msgLen > 65535 {
			return
		}
		pkt := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, pkt); err != nil {
			return
		}
		resp := s.handlePacket(clientIP, pkt, true)
		if len(resp) == 0 {
			return
		}
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
		if _, err := conn.Write(lenBuf[:]); err != nil {
			return
		}
		if _, err := conn.Write(resp); err != nil {
			return
		}
	}
}

// QueryDNSA sends a standard UDP A query to server and returns all IPv4 answers.
func QueryDNSA(server, host string, timeout time.Duration) ([]string, error) {
	if !strings.Contains(server, ":") {
		server = net.JoinHostPort(server, "53")
	}
	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	id := binary.BigEndian.Uint16(idBytes[:])

	qname := encodeDNSName(host)
	pkt := make([]byte, 0, 12+len(qname)+4)
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT=1
	pkt = append(pkt, hdr...)
	pkt = append(pkt, qname...)
	pkt = append(pkt, 0, 1, 0, 1) // QTYPE=A, QCLASS=IN

	conn, err := net.DialTimeout("udp4", server, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(pkt); err != nil {
		return nil, err
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	resp := buf[:n]
	if len(resp) < 12 {
		return nil, errors.New("short dns response")
	}
	if binary.BigEndian.Uint16(resp[0:2]) != id {
		return nil, errors.New("dns transaction id mismatch")
	}
	qdCount := int(binary.BigEndian.Uint16(resp[4:6]))
	anCount := int(binary.BigEndian.Uint16(resp[6:8]))

	offset := 12
	for i := 0; i < qdCount; i++ {
		_, next, err := readDNSName(resp, offset)
		if err != nil || next+4 > len(resp) {
			return nil, errors.New("malformed dns question in response")
		}
		offset = next + 4
	}

	var ips []string
	for i := 0; i < anCount; i++ {
		_, next, err := readDNSName(resp, offset)
		if err != nil || next+10 > len(resp) {
			break
		}
		rtype := binary.BigEndian.Uint16(resp[next : next+2])
		rclass := binary.BigEndian.Uint16(resp[next+2 : next+4])
		rdlen := int(binary.BigEndian.Uint16(resp[next+8 : next+10]))
		rdataStart := next + 10
		if rdataStart+rdlen > len(resp) {
			break
		}
		if rtype == dnsTypeA && rclass == dnsClassIN && rdlen == 4 {
			ips = append(ips, net.IP(resp[rdataStart:rdataStart+4]).String())
		}
		offset = rdataStart + rdlen
	}
	return ips, nil
}

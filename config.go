package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	DefaultConfigPath = "/etc/xbox-cdn.json"
	SRVName           = "assets-srvs.xboxlive.com"
)

// CDNHostsBase lists all known Xbox download hostnames that should be redirected
// to the active DomesticHost (excluding DomesticHost itself).
var CDNHostsBase = []string{
	"5.xb.delivery.microsoft.com",
	"assets1.xboxlive.com.edgesuite.net",
	"cl-glcb907925.gcdn.co",
	"fg.microsoft.map.fastly.net",
	"assets1.xboxlive.com",
	"assets1.xboxlive.cn",
	"assets2.xboxlive.cn",
}

// Config holds all runtime and probe settings for xbox-cdn.
type Config struct {
	Clients           []string `json:"clients"`
	RouterIP          string   `json:"router_ip"`
	UpstreamDNS       string   `json:"upstream_dns"`
	DNSPort           int      `json:"dns_port"`
	HTTPPort          int      `json:"http_port"`
	WANInterface      string   `json:"wan_interface"`
	DomesticHost      string   `json:"domestic_host"`
	Nodes             []string `json:"nodes"`
	ProbeDNS          []string `json:"probe_dns"`
	ProbeHosts        []string `json:"probe_hosts"`
	MaxNodes          int      `json:"max_nodes"`
	MinSpeedMbps      float64  `json:"min_speed_mbps"`
	PIDFile           string   `json:"pid_file"`
	LastPathFile      string   `json:"last_path_file"`
	DefaultTestPath   string   `json:"default_test_path"`
	DefaultTestOffset int64    `json:"default_test_offset"`
	TestChunkBytes    int64    `json:"test_chunk_bytes"`
}

// DefaultConfig returns a Config populated with the verified defaults.
func DefaultConfig() *Config {
	return &Config{
		Clients:      []string{"10.0.0.7", "10.0.0.8"},
		RouterIP:     "10.0.0.1",
		UpstreamDNS:  "127.0.0.1:53",
		DNSPort:      15353,
		HTTPPort:     18080,
		WANInterface: "pppoe-wan",
		DomesticHost: "assets2.xboxlive.cn",
		Nodes: []string{
			"60.28.127.200",
			"123.6.190.174",
			"60.28.127.201",
			"123.6.190.239",
		},
		ProbeDNS: []string{
			"117.50.10.10",
			"202.106.0.20",
			"223.5.5.5",
			"119.29.29.29",
			"114.114.114.114",
			"180.76.76.76",
			"180.184.1.1",
		},
		ProbeHosts: []string{
			"assets1.xboxlive.cn",
			"assets2.xboxlive.cn",
		},
		MaxNodes:          4,
		MinSpeedMbps:      80,
		PIDFile:           "/var/run/xbox-cdn.pid",
		LastPathFile:      "/tmp/xbox-cdn-last-path",
		DefaultTestPath:   "/Z/c0d4c42a-faf2-4ac9-b70e-cb26ffc0487b/3202719e-b4b4-421c-9f8f-70d1c4a7d60b/1.0.3.1.dfc98592-cd42-443b-b7af-4a9b6b2c873c/RockstarGamesInc.28872443D20A7_1.0.3.1_neutral__k2ss7vbb13xte_xs.xvc",
		DefaultTestOffset: 140000000000,
		TestChunkBytes:    20971520,
	}
}

// LoadConfig reads JSON config from path, applying defaults for any omitted fields.
func LoadConfig(path string) (*Config, error) {
	cfg := DefaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate checks required fields and normalizes hostnames.
func (c *Config) Validate() error {
	c.DomesticHost = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(c.DomesticHost)), ".")
	if c.DomesticHost == "" {
		return errors.New("domestic_host must not be empty")
	}
	if net.ParseIP(c.RouterIP) == nil {
		return fmt.Errorf("invalid router_ip: %q", c.RouterIP)
	}
	if len(c.Clients) == 0 {
		return errors.New("clients must not be empty")
	}
	for _, ip := range c.Clients {
		if net.ParseIP(ip) == nil {
			return fmt.Errorf("invalid client IP: %q", ip)
		}
	}
	if len(c.Nodes) == 0 {
		return errors.New("nodes must not be empty")
	}
	for _, ip := range c.Nodes {
		if net.ParseIP(ip) == nil {
			return fmt.Errorf("invalid node IP: %q", ip)
		}
	}
	if c.DNSPort <= 0 || c.DNSPort > 65535 {
		return fmt.Errorf("invalid dns_port: %d", c.DNSPort)
	}
	if c.HTTPPort <= 0 || c.HTTPPort > 65535 {
		return fmt.Errorf("invalid http_port: %d", c.HTTPPort)
	}
	if c.MaxNodes <= 0 {
		c.MaxNodes = 4
	}
	if c.TestChunkBytes <= 0 {
		c.TestChunkBytes = 20971520
	}
	return nil
}

// SaveConfig atomically writes cfg as indented JSON to path.
func SaveConfig(path string, cfg *Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".xbox-cdn-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return err
	}
	return nil
}

// HTTPFlowsHosts returns all CDN hostnames that should be hijacked and 302-redirected
// to DomesticHost (every CDNHostsBase entry except DomesticHost itself).
func (c *Config) HTTPFlowsHosts() map[string]struct{} {
	dom := strings.TrimSuffix(strings.ToLower(c.DomesticHost), ".")
	m := make(map[string]struct{}, len(CDNHostsBase))
	for _, h := range CDNHostsBase {
		lh := strings.ToLower(h)
		if lh == dom {
			continue
		}
		m[lh] = struct{}{}
	}
	return m
}

// AllowedClients returns a set of IPs allowed to query DNS and HTTP services.
func (c *Config) AllowedClients() map[string]struct{} {
	m := make(map[string]struct{}, len(c.Clients)+2)
	for _, ip := range c.Clients {
		m[ip] = struct{}{}
	}
	m["127.0.0.1"] = struct{}{}
	if c.RouterIP != "" {
		m[c.RouterIP] = struct{}{}
	}
	return m
}

// AnchorIP returns the primary node IP returned in DNS A responses for DomesticHost.
func (c *Config) AnchorIP() string {
	if len(c.Nodes) == 0 {
		return ""
	}
	return c.Nodes[0]
}

// RuntimeState provides thread-safe access to Config across DNS/HTTP handlers and SIGHUP reloads.
type RuntimeState struct {
	mu  sync.RWMutex
	cfg *Config
}

// NewRuntimeState wraps an initial Config.
func NewRuntimeState(cfg *Config) *RuntimeState {
	return &RuntimeState{cfg: cfg}
}

// Get returns the current Config snapshot.
func (s *RuntimeState) Get() *Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

// Set replaces the current Config snapshot.
func (s *RuntimeState) Set(cfg *Config) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg = cfg
}

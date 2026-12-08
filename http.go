package main

import (
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// NewHTTPServer builds the HTTP 302 redirect server for Xbox CDN domains.
func NewHTTPServer(state *RuntimeState, addr string) *http.Server {
	var mu sync.Mutex
	var lastSavedPath string
	var lastLoggedKey string

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		cfg := state.Get()
		clientIP, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			clientIP = r.RemoteAddr
		}
		if _, ok := cfg.AllowedClients()[clientIP]; !ok {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}

		host := strings.ToLower(strings.TrimSpace(r.Host))
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		} else if idx := strings.IndexByte(host, ':'); idx >= 0 {
			host = host[:idx]
		}
		host = strings.TrimSuffix(host, ".")

		if _, ok := cfg.HTTPFlowsHosts()[host]; !ok {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}

		reqPath := r.URL.RequestURI()
		if !strings.HasPrefix(reqPath, "/") || strings.HasPrefix(reqPath, "//") {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}

		if isPackagePath(reqPath) && cfg.LastPathFile != "" {
			mu.Lock()
			changed := reqPath != lastSavedPath
			if changed {
				lastSavedPath = reqPath
			}
			mu.Unlock()
			if changed {
				saveLastPath(cfg.LastPathFile, reqPath)
			}
		}

		target := "http://" + cfg.DomesticHost + reqPath
		w.Header().Set("Location", target)
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusFound)

		for _, c := range cfg.Clients {
			if c == clientIP {
				logKey := host + "|" + cfg.DomesticHost + "|" + reqPath
				mu.Lock()
				shouldLog := logKey != lastLoggedKey
				if shouldLog {
					lastLoggedKey = logKey
				}
				mu.Unlock()
				if shouldLog {
					log.Printf("Xbox HTTP 302 %s -> %s (%s)", host, cfg.DomesticHost, reqPath)
				}
				break
			}
		}
	})

	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
}

func isPackagePath(p string) bool {
	if len(p) < 12 || strings.Contains(p, "?") {
		return false
	}
	lower := strings.ToLower(p)
	return !strings.HasPrefix(lower, "/z/routing/")
}

func saveLastPath(pathFile, reqPath string) {
	dir := filepath.Dir(pathFile)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, ".last-path-*")
	if err != nil {
		return
	}
	name := tmp.Name()
	if _, err := tmp.WriteString(reqPath + "\n"); err != nil {
		tmp.Close()
		os.Remove(name)
		return
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return
	}
	if err := os.Rename(name, pathFile); err != nil {
		os.Remove(name)
	}
}

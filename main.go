package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"
)

const version = "0.1.0"

func main() {
	log.SetFlags(log.LstdFlags)
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	sub := os.Args[1]
	args := os.Args[2:]

	var err error
	switch sub {
	case "serve":
		err = cmdServe(args)
	case "probe":
		err = cmdProbe(args)
	case "status":
		err = cmdStatus(args)
	case "nft-print":
		err = cmdNFTPrint(args)
	case "version", "-v", "--version":
		fmt.Printf("xbox-cdn %s\n", version)
		return
	case "help", "-h", "--help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "Unknown subcommand: %s\n\n", sub)
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		log.Fatalf("error: %v", err)
	}
}

func printUsage() {
	fmt.Println(`Usage: xbox-cdn <command> [flags]

Commands:
  serve       Run DNS/HTTP redirect servers and manage nftables rules
  probe       Discover CDN IPs across multiple DNS servers and benchmark them
  status      Show service state, active nodes, connections, and throughput
  nft-print   Print the generated nftables table for the given config
  version     Print version`)
}

func loadConfigOrDefault(path string) (*Config, error) {
	cfg, err := LoadConfig(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && path == DefaultConfigPath {
			return DefaultConfig(), nil
		}
		return nil, err
	}
	return cfg, nil
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", DefaultConfigPath, "path to config JSON")
	noNFT := fs.Bool("no-nft", false, "skip applying/cleaning nftables (for local testing)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := loadConfigOrDefault(*cfgPath)
	if err != nil {
		return err
	}

	state := NewRuntimeState(cfg)
	if !*noNFT {
		if err := ApplyNFT(cfg); err != nil {
			return err
		}
		defer func() {
			if err := CleanNFT(); err != nil {
				log.Printf("cleanup nft failed: %v", err)
			}
		}()
	}

	if cfg.PIDFile != "" {
		_ = os.WriteFile(cfg.PIDFile, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o644)
		defer os.Remove(cfg.PIDFile)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dnsSrv := NewDNSServer(state)
	httpSrv := NewHTTPServer(state, fmt.Sprintf(":%d", cfg.HTTPPort))

	var wg sync.WaitGroup
	errCh := make(chan error, 2)

	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := dnsSrv.Serve(ctx, fmt.Sprintf(":%d", cfg.DNSPort)); err != nil && !errors.Is(err, context.Canceled) {
			errCh <- fmt.Errorf("dns server: %w", err)
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("http server: %w", err)
		}
	}()

	log.Printf("xbox-cdn %s started | DNS :%d | HTTP :%d | Host %s -> %v | Clients %v",
		version, cfg.DNSPort, cfg.HTTPPort, cfg.DomesticHost, cfg.Nodes, cfg.Clients)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigCh)

	for {
		select {
		case sig := <-sigCh:
			if sig == syscall.SIGHUP {
				newCfg, err := loadConfigOrDefault(*cfgPath)
				if err != nil {
					log.Printf("SIGHUP reload failed: %v", err)
					continue
				}
				state.Set(newCfg)
				if !*noNFT {
					if err := ApplyNFT(newCfg); err != nil {
						log.Printf("SIGHUP nft reload failed: %v", err)
					}
				}
				log.Printf("Reloaded config: %s -> %v", newCfg.DomesticHost, newCfg.Nodes)
				continue
			}
			log.Printf("Received %s, shutting down...", sig)
			cancel()
			shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = httpSrv.Shutdown(shutCtx)
			shutCancel()
			wg.Wait()
			return nil
		case err := <-errCh:
			cancel()
			shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = httpSrv.Shutdown(shutCtx)
			shutCancel()
			wg.Wait()
			return err
		}
	}
}

func cmdProbe(args []string) error {
	fs := flag.NewFlagSet("probe", flag.ExitOnError)
	cfgPath := fs.String("config", DefaultConfigPath, "path to config JSON")
	testPath := fs.String("path", "", "override test package path")
	offset := fs.Int64("offset", -1, "byte offset for range benchmark (default from config)")
	chunk := fs.Int64("chunk", 0, "bytes to download per node (default from config)")
	dryRun := fs.Bool("dry-run", false, "benchmark only without saving config or reloading nftables")
	kick := fs.Bool("kick", false, "reset existing Xbox connections to old nodes after updating")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := loadConfigOrDefault(*cfgPath)
	if err != nil {
		return err
	}

	return RunProbe(cfg, *cfgPath, ProbeOptions{
		Path:      *testPath,
		Offset:    *offset,
		ChunkSize: *chunk,
		DryRun:    *dryRun,
		Kick:      *kick,
	})
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	cfgPath := fs.String("config", DefaultConfigPath, "path to config JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadConfigOrDefault(*cfgPath)
	if err != nil {
		return err
	}
	return RunStatus(cfg)
}

func cmdNFTPrint(args []string) error {
	fs := flag.NewFlagSet("nft-print", flag.ExitOnError)
	cfgPath := fs.String("config", DefaultConfigPath, "path to config JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadConfigOrDefault(*cfgPath)
	if err != nil {
		return err
	}
	fmt.Print(RenderNFTTable(cfg))
	return nil
}

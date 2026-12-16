package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func main() {
	healthcheck := flag.Bool("healthcheck", false, "check proxy Unix socket health via GET /healthz (upstream ping + STATE_FILE writability) and exit")
	flag.Parse()

	logger := log.New(os.Stdout, "grimsel-docker-proxy ", log.LstdFlags|log.LUTC)

	if *healthcheck {
		sock := envOrDefault("LISTEN_DOCKER_SOCK", defaultListenSock)
		if err := runHealthcheck(sock); err != nil {
			fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	cfg, err := LoadConfigFromEnv(logger)
	if err != nil {
		logger.Fatalf("config error: %v", err)
	}

	listener, err := listenUnixSocket(cfg.ListenSock, cfg.ListenSockMode, cfg.ListenSockGID)
	if err != nil {
		logger.Fatalf("listen error on %s: %v", cfg.ListenSock, err)
	}

	proxy := NewDockerProxy(cfg, logger)
	defer proxy.Close()

	srv := &http.Server{
		Handler:           proxy,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          logger,
	}

	logger.Printf("starting upstream=%s listen=%s mode=%04o target_images=%q label_key=%q prefix=%q security_opt=%q unconfined_systempaths=%t scoped=%t allow_kvm=%t allow_host_network=%t state_file=%q grimsel_minting=%t grimsel_admin_url=%q grimsel_group_id=%q",
		cfg.UpstreamSock,
		cfg.ListenSock,
		cfg.ListenSockMode.Perm(),
		strings.Join(cfg.TargetImages, ","),
		cfg.TargetLabelKey,
		cfg.TargetContainerPrefix,
		strings.Join(cfg.InjectSecurityOpt, ","),
		cfg.InjectUnconfinedSystempaths,
		cfg.ScopedContainerAccess,
		cfg.AllowKVMDevice,
		cfg.AllowHostNetwork,
		cfg.StateFile,
		cfg.grimselMintingEnabled(),
		cfg.GrimselAdminURL,
		cfg.GrimselGroupID,
	)

	errCh := make(chan error, 1)
	go func() {
		if serveErr := srv.Serve(listener); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		logger.Printf("received signal %s, shutting down", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			logger.Printf("shutdown error: %v", err)
		}
	case serveErr := <-errCh:
		if serveErr != nil {
			logger.Fatalf("server exited with error: %v", serveErr)
		}
	}
}

func listenUnixSocket(sockPath string, mode os.FileMode, gid int) (net.Listener, error) {
	if sockPath == "" {
		return nil, errors.New("LISTEN_DOCKER_SOCK must not be empty")
	}
	dir := filepath.Dir(sockPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create socket directory %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		return nil, fmt.Errorf("chmod socket directory %s: %w", dir, err)
	}

	if fi, err := os.Lstat(sockPath); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to remove non-socket path %s", sockPath)
		}
		if err := os.Remove(sockPath); err != nil {
			return nil, fmt.Errorf("remove stale socket %s: %w", sockPath, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat %s: %w", sockPath, err)
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sockPath, mode); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("chmod %s: %w", sockPath, err)
	}
	if gid >= 0 {
		if err := os.Chown(sockPath, -1, gid); err != nil {
			_ = ln.Close()
			return nil, fmt.Errorf("chown gid %d on %s: %w", gid, sockPath, err)
		}
	}
	return ln, nil
}

func runHealthcheck(sockPath string) error {
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", sockPath)
			},
		},
		Timeout: 3 * time.Second,
	}
	resp, err := client.Get("http://docker/healthz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

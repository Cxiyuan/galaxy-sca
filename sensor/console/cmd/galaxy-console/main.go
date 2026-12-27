// Command galaxy-console serves the Galaxy SCA management console.
//
// It exposes a small JSON API and the embedded web UI, and runs collector
// actions (check, prepare, render, rules, up, down, restart) as serialized
// subprocesses. Read-only data comes from the collector's internal packages;
// the console never captures packets.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Cxiyuan/galaxy-sca/sensor/console/internal/backend"
	"github.com/Cxiyuan/galaxy-sca/sensor/console/internal/jobs"
	"github.com/Cxiyuan/galaxy-sca/sensor/console/internal/server"
	"github.com/Cxiyuan/galaxy-sca/sensor/console/web"
)

const (
	defaultListen     = "127.0.0.1:8080"
	defaultConfigPath = "/etc/galaxy-sca/collector.yaml"
	shutdownTimeout   = 10 * time.Second
)

// version is overridden at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	flagSet := flag.NewFlagSet("galaxy-console", flag.ContinueOnError)
	flagSet.SetOutput(os.Stderr)

	listen := flagSet.String("listen", defaultListen, "HTTP listen address")
	configPath := flagSet.String("config", envOr("GALAXY_COLLECTOR_CONFIG", defaultConfigPath), "collector YAML path")
	collectorBin := flagSet.String("collector-bin", "", "galaxy-collector binary (default: search PATH)")
	token := flagSet.String("token", envOr("GALAXY_CONSOLE_TOKEN", ""), "bearer token (default: $GALAXY_CONSOLE_TOKEN)")
	tokenFile := flagSet.String("token-file", "", "read the bearer token from the first line of this file")
	readOnly := flagSet.Bool("read-only", false, "disable configuration writes and collector actions")
	showVersion := flagSet.Bool("version", false, "print the build version and exit")

	if err := flagSet.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flagSet.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "galaxy-console: unexpected arguments: %s\n", strings.Join(flagSet.Args(), " "))
		return 2
	}
	if *showVersion {
		fmt.Printf("galaxy-console %s\n", version)
		return 0
	}
	if *listen == "" {
		fmt.Fprintln(os.Stderr, "galaxy-console: --listen must not be empty")
		return 2
	}
	if *configPath == "" {
		fmt.Fprintln(os.Stderr, "galaxy-console: --config must not be empty")
		return 2
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	resolvedToken, generated, err := resolveToken(*token, *tokenFile)
	if err != nil {
		logger.Error("resolve bearer token", "error", err)
		return 2
	}
	if generated {
		fmt.Fprintf(os.Stderr, "galaxy-console: generated ephemeral token (valid for this process only): %s\n", resolvedToken)
	}

	bin, available := resolveCollectorBin(*collectorBin)
	switch {
	case available:
		logger.Info("collector binary resolved", "path", bin)
	case *collectorBin != "":
		logger.Warn("collector binary is not executable; actions are disabled", "path", *collectorBin)
	default:
		logger.Warn("galaxy-collector not found in PATH; actions are disabled")
	}
	if *readOnly {
		logger.Info("read-only mode enabled: configuration writes and actions are disabled")
	}

	webFS, err := fs.Sub(web.FS, "dist")
	if err != nil {
		logger.Error("open embedded frontend", "error", err)
		return 1
	}
	if _, err := fs.Stat(webFS, "index.html"); err != nil {
		logger.Warn("web frontend is not built; serving the placeholder page", "error", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	be := backend.New(backend.Options{
		ConfigPath:         *configPath,
		CollectorBin:       bin,
		CollectorAvailable: available,
	})

	// Actions must fail fast when the binary is not usable instead of
	// launching a subprocess that cannot exec.
	actionBin := ""
	if available {
		actionBin = bin
	}
	jobManager := jobs.New(ctx, actionBin, *configPath)

	handler := server.New(server.Config{
		Backend:  be,
		Jobs:     jobManager,
		WebFS:    webFS,
		Token:    resolvedToken,
		Version:  version,
		ReadOnly: *readOnly,
		Logger:   logger,
	}).Handler()

	if !isLoopbackListen(*listen) {
		logger.Warn("listening on a non-loopback address; expose the console behind a TLS reverse proxy", "listen", *listen)
	}
	logger.Info("galaxy-console starting",
		"version", version,
		"listen", *listen,
		"config", *configPath,
		"read_only", *readOnly,
	)

	httpServer := &http.Server{
		Addr:              *listen,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelError),
	}

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- httpServer.ListenAndServe()
	}()

	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server stopped", "error", err)
			return 1
		}
		return 0
	case <-ctx.Done():
		logger.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "error", err)
			_ = httpServer.Close()
			return 1
		}
		return 0
	}
}

// resolveToken applies the precedence flag/env, then --token-file, then a
// fresh 32-byte random token. The returned bool reports whether the token was
// generated for this process only.
func resolveToken(flagToken, tokenFile string) (string, bool, error) {
	if token := strings.TrimSpace(flagToken); token != "" {
		return token, false, nil
	}

	if tokenFile != "" {
		data, err := os.ReadFile(tokenFile)
		if err != nil {
			return "", false, fmt.Errorf("read token file %s: %w", tokenFile, err)
		}
		firstLine, _, _ := strings.Cut(string(data), "\n")
		token := strings.TrimSpace(firstLine)
		if token == "" {
			return "", false, fmt.Errorf("token file %s has an empty first line", tokenFile)
		}
		return token, false, nil
	}

	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", false, fmt.Errorf("generate token: %w", err)
	}

	return hex.EncodeToString(raw[:]), true, nil
}

// resolveCollectorBin finds the collector binary. When requested is empty it
// searches PATH; an explicit path is still resolved through exec.LookPath so
// availability reflects executability. The returned path is the original
// value when it cannot be executed, so the UI can show what was configured.
func resolveCollectorBin(requested string) (string, bool) {
	name := requested
	if name == "" {
		name = "galaxy-collector"
	}

	path, err := exec.LookPath(name)
	if err != nil {
		return requested, false
	}

	return path, true
}

func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)

	return ip != nil && ip.IsLoopback()
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}

	return fallback
}

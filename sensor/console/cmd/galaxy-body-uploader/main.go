package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Cxiyuan/galaxy-sca/sensor/console/internal/uploader"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		// Best effort: stderr is the last-resort error channel.
		fmt.Fprintln(os.Stderr, "galaxy-body-uploader:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	cfg, err := uploader.LoadConfig(args, os.Getenv)
	if err != nil {
		return err
	}
	if cfg.ShowVersion {
		_, _ = fmt.Println(uploader.Version)
		return nil
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	httpClient, err := cfg.NewHTTPClient()
	if err != nil {
		return err
	}
	s3, err := uploader.NewS3Client(uploader.S3Config{
		Endpoint:    cfg.S3Endpoint,
		Bucket:      cfg.S3Bucket,
		Region:      cfg.S3Region,
		PathStyle:   cfg.S3PathStyle,
		SSE:         cfg.S3SSE,
		SSEKMSKeyID: cfg.S3KMSKeyID,
		HTTPClient:  httpClient,
		Signer: uploader.SigV4Signer{
			Credentials: uploader.Credentials{
				AccessKeyID:     cfg.S3AccessKey,
				SecretAccessKey: cfg.S3SecretKey,
				SessionToken:    cfg.S3SessionToken,
			},
			Region: cfg.S3Region,
		},
		MaxAttempts: cfg.S3MaxAttempts,
	})
	if err != nil {
		return err
	}

	server := uploader.NewServer(cfg, s3, logger)
	logger.Info("starting body uploader",
		"version", uploader.Version,
		"socket", cfg.SocketPath,
		"bucket", cfg.S3Bucket,
		"region", cfg.S3Region,
		"endpoint", cfg.S3Endpoint.Redacted(),
		"sse", cfg.S3SSE,
	)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		errCh <- server.ListenAndServe(ctx)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			return err
		}
		err := <-errCh
		if err != nil && !errors.Is(err, context.Canceled) {
			return err
		}
		return nil
	}
}

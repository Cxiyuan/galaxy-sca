package uploader

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestServerEndToEnd(t *testing.T) {
	client, fake := newFakeS3(t)
	dir := t.TempDir()
	cfg := Config{
		SocketPath:       filepath.Join(dir, "body.sock"),
		MaxConnections:   1,
		PartSize:         8,
		MaxBodyBytes:     16,
		BodyTimeout:      time.Minute,
		IdleTimeout:      time.Minute,
		S3RetentionClass: "standard",
	}
	server := NewServer(cfg, client, slog.New(slog.NewTextHandler(io.Discard, nil)))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- server.ListenAndServe(ctx)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(cfg.SocketPath); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("socket was not created")
		}
		time.Sleep(10 * time.Millisecond)
	}

	conn, err := net.Dial("unix", cfg.SocketPath)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	meta := validBodyStart()
	meta.StartedTS = float64(time.Now().Unix())
	startPayload, err := marshalPayload(meta)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := NewFrame(FrameBodyStart, 1, meta.BodyID, startPayload)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(conn, frame); err != nil {
		t.Fatalf("write BODY_START: %v", err)
	}

	data := []byte("hello")
	chunk, err := EncodeChunk(0, data)
	if err != nil {
		t.Fatal(err)
	}
	frame, err = NewFrame(FrameChunk, 2, meta.BodyID, chunk)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(conn, frame); err != nil {
		t.Fatalf("write CHUNK: %v", err)
	}

	end := BodyEnd{
		Offset:      uint64(len(data)),
		BodySHA256:  sha256Hex(data),
		DecodedSize: uint64(len(data)),
		Complete:    true,
	}
	endPayload, err := marshalPayload(end)
	if err != nil {
		t.Fatal(err)
	}
	frame, err = NewFrame(FrameBodyEnd, 3, meta.BodyID, endPayload)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(conn, frame); err != nil {
		t.Fatalf("write BODY_END: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	ackFrame, err := ReadFrame(conn)
	if err != nil {
		t.Fatalf("read ACK: %v", err)
	}
	if ackFrame.Header.Type != FrameAck {
		t.Fatalf("frame type = %s, want ACK", ackFrame.Header.Type)
	}
	var ack Ack
	if err := unmarshalPayload(ackFrame.Payload, &ack); err != nil {
		t.Fatalf("decode ACK: %v", err)
	}
	if ack.Status != AckStatusStored {
		t.Fatalf("ack status = %q, error = %q", ack.Status, ack.Error)
	}
	if len(fake.object("/b/v1/manifests/"+meta.BodyID+".json")) == 0 {
		t.Fatal("manifest was not written")
	}

	_ = conn.Close()
	cancel()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer shutdownCancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ListenAndServe: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not stop")
	}
}

func TestServerOversizeAbort(t *testing.T) {
	client, _ := newFakeS3(t)
	dir := t.TempDir()
	cfg := Config{
		SocketPath:       filepath.Join(dir, "body.sock"),
		MaxConnections:   1,
		PartSize:         8,
		MaxBodyBytes:     4,
		BodyTimeout:      time.Minute,
		IdleTimeout:      time.Minute,
		S3RetentionClass: "standard",
	}
	server := NewServer(cfg, client, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- server.ListenAndServe(ctx)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(cfg.SocketPath); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("socket was not created")
		}
		time.Sleep(10 * time.Millisecond)
	}

	conn, err := net.Dial("unix", cfg.SocketPath)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	meta := validBodyStart()
	meta.StartedTS = float64(time.Now().Unix())
	startPayload, err := marshalPayload(meta)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := NewFrame(FrameBodyStart, 1, meta.BodyID, startPayload)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(conn, frame); err != nil {
		t.Fatalf("write BODY_START: %v", err)
	}

	chunk, err := EncodeChunk(0, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	frame, err = NewFrame(FrameChunk, 2, meta.BodyID, chunk)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(conn, frame); err != nil {
		t.Fatalf("write oversize CHUNK: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	abortFrame, err := ReadFrame(conn)
	if err != nil {
		t.Fatalf("read ABORT: %v", err)
	}
	if abortFrame.Header.Type != FrameAbort {
		t.Fatalf("frame type = %s, want ABORT", abortFrame.Header.Type)
	}
	var abort Abort
	if err := unmarshalPayload(abortFrame.Payload, &abort); err != nil {
		t.Fatalf("decode ABORT: %v", err)
	}
	if abort.Reason != "oversize" {
		t.Fatalf("abort reason = %q, want oversize", abort.Reason)
	}

	cancel()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer shutdownCancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ListenAndServe: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not stop")
	}
}

func TestServerShutdownBeforeListen(t *testing.T) {
	client, _ := newFakeS3(t)
	cfg := Config{
		SocketPath:       filepath.Join(t.TempDir(), "body.sock"),
		MaxConnections:   1,
		PartSize:         8,
		MaxBodyBytes:     16,
		BodyTimeout:      time.Minute,
		IdleTimeout:      time.Minute,
		S3RetentionClass: "standard",
	}
	server := NewServer(cfg, client, slog.New(slog.NewTextHandler(io.Discard, nil)))

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer shutdownCancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Shutdown before ListenAndServe: %v", err)
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- server.ListenAndServe(context.Background())
	}()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ListenAndServe after shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ListenAndServe did not return after pre-shutdown")
	}
	if _, err := os.Stat(cfg.SocketPath); !os.IsNotExist(err) {
		t.Fatalf("socket %s exists after shutdown; stat err = %v", cfg.SocketPath, err)
	}
}

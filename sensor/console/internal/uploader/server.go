package uploader

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Server accepts Zeek UDS connections and runs one body session at a time per
// connection. It deliberately has no per-chunk queue: a slow S3 upload blocks
// that connection's socket read, which is the backpressure Zeek sees.
type Server struct {
	cfg    Config
	client *S3Client
	log    *slog.Logger

	ln     net.Listener
	sem    chan struct{}
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool

	closeOnce sync.Once
}

func NewServer(cfg Config, client *S3Client, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	maxConns := cfg.MaxConnections
	if maxConns <= 0 {
		maxConns = defaultMaxConns
	}
	return &Server{
		cfg:    cfg,
		client: client,
		log:    logger,
		sem:    make(chan struct{}, maxConns),
		conns:  make(map[net.Conn]struct{}),
	}
}

// SocketPath returns the configured UDS path. It is useful for tests and
// readiness checks.
func (s *Server) SocketPath() string {
	return s.cfg.SocketPath
}

// ListenAndServe creates the socket and accepts connections until ctx is
// canceled. The socket is removed on exit.
func (s *Server) ListenAndServe(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := prepareSocketDir(s.cfg.SocketPath); err != nil {
		return err
	}
	if err := removeStaleSocket(s.cfg.SocketPath); err != nil {
		return err
	}

	ln, err := net.Listen("unix", s.cfg.SocketPath)
	if err != nil {
		return fmt.Errorf("listen %s: %w", s.cfg.SocketPath, err)
	}
	if err := os.Chmod(s.cfg.SocketPath, socketFileMode); err != nil {
		_ = ln.Close()
		_ = os.Remove(s.cfg.SocketPath)
		return fmt.Errorf("chmod %s: %w", s.cfg.SocketPath, err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		cancel()
		_ = ln.Close()
		_ = os.Remove(s.cfg.SocketPath)
		return nil
	}
	s.ln = ln
	s.cancel = cancel
	s.mu.Unlock()
	defer s.shutdown()

	s.log.Info("body uploader listening", "socket", s.cfg.SocketPath)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if runCtx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accept: %w", err)
		}

		select {
		case s.sem <- struct{}{}:
		case <-runCtx.Done():
			_ = conn.Close()
			return nil
		}

		if !s.addConn(conn) {
			<-s.sem
			_ = conn.Close()
			return nil
		}
		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() { <-s.sem }()
			defer s.removeConn(c)
			defer c.Close()
			s.handleConn(runCtx, c)
		}(conn)
	}
}

// Shutdown stops accepting, closes active connections and waits for handlers.
func (s *Server) Shutdown(ctx context.Context) error {
	s.close()
	if ctx == nil {
		ctx = context.Background()
	}
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Server) shutdown() {
	s.close()
	s.wg.Wait()
}

// close stops the listener and active connections exactly once. It is separate
// from shutdown so Shutdown can honor its caller's deadline while the accept
// loop's deferred cleanup still waits for all handlers.
func (s *Server) close() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		ln := s.ln
		cancel := s.cancel
		conns := make([]net.Conn, 0, len(s.conns))
		for c := range s.conns {
			conns = append(conns, c)
		}
		s.mu.Unlock()

		if cancel != nil {
			cancel()
		}
		if ln != nil {
			_ = ln.Close()
		}
		for _, c := range conns {
			_ = c.Close()
		}
		_ = os.Remove(s.cfg.SocketPath)
	})
}

// addConn registers a connection and its handler under the same lock that
// close uses to set closed. This prevents a connection from being added after
// Shutdown has started waiting on the WaitGroup.
func (s *Server) addConn(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[c] = struct{}{}
	s.wg.Add(1)
	return true
}

func (s *Server) removeConn(c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.conns, c)
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	var (
		lastSeq         uint64
		writeSeq        uint64
		session         *bodySession
		sessionDeadline time.Time
		bodyID          string
	)

	cleanup := func() {
		if session != nil {
			abortCtx, abortCancel := context.WithTimeout(context.Background(), 10*time.Second)
			session.Abort(abortCtx)
			abortCancel()
			session = nil
		}
	}
	defer cleanup()

	send := func(t FrameType, id string, payload any) error {
		var data []byte
		if payload != nil {
			var err error
			data, err = marshalPayload(payload)
			if err != nil {
				return err
			}
		}
		writeSeq++
		frame, err := NewFrame(t, writeSeq, id, data)
		if err != nil {
			return err
		}
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return WriteFrame(conn, frame)
	}
	sendAbort := func(id, reason string, cause error) {
		// Best effort: the connection is about to close after a protocol error.
		send(FrameAbort, id, Abort{
			BodyID:    id,
			Reason:    reason,
			Error:     errString(cause),
			Retryable: false,
		})
	}

	for {
		if s.cfg.IdleTimeout > 0 {
			_ = conn.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout))
		}
		frame, err := ReadFrame(conn)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				s.log.Warn("body uploader connection idle timeout")
				return
			}
			s.log.Warn("read body frame", "error", err)
			return
		}

		if lastSeq == 0 {
			if frame.Header.Seq != 1 {
				sendAbort(frame.BodyID, "bad_seq", fmt.Errorf("first frame seq %d, want 1", frame.Header.Seq))
				return
			}
		} else if frame.Header.Seq != lastSeq+1 {
			sendAbort(frame.BodyID, "bad_seq", fmt.Errorf("seq %d, want %d", frame.Header.Seq, lastSeq+1))
			return
		}
		lastSeq = frame.Header.Seq

		switch frame.Header.Type {
		case FrameHello:
			var hello Hello
			if err := unmarshalPayload(frame.Payload, &hello); err != nil {
				sendAbort("", "bad_hello", err)
				return
			}
			if err := hello.Validate(); err != nil {
				sendAbort("", "bad_hello", err)
				return
			}

		case FrameBodyStart:
			if session != nil {
				sendAbort(frame.BodyID, "body_in_progress", nil)
				return
			}
			var meta BodyStart
			if err := unmarshalPayload(frame.Payload, &meta); err != nil {
				sendAbort(frame.BodyID, "bad_body_start", err)
				return
			}
			if err := meta.Validate(); err != nil {
				sendAbort(frame.BodyID, "bad_body_start", err)
				return
			}
			if frame.BodyID != meta.BodyID {
				sendAbort(frame.BodyID, "body_id_mismatch", nil)
				return
			}
			started, err := bodyStartTime(meta.StartedTS)
			if err != nil {
				sendAbort(meta.BodyID, "bad_started_ts", err)
				return
			}
			key, err := BuildObjectKey(meta, started)
			if err != nil {
				sendAbort(meta.BodyID, "bad_object_key", err)
				return
			}
			sessionDeadline = time.Time{}
			if s.cfg.BodyTimeout > 0 {
				sessionDeadline = time.Now().Add(s.cfg.BodyTimeout)
			}
			session = newBodySession(meta, key, s.client, SessionConfig{
				PartSize:       s.cfg.PartSize,
				MaxBodyBytes:   s.cfg.MaxBodyBytes,
				RetentionClass: s.cfg.S3RetentionClass,
			})
			bodyID = meta.BodyID
			s.log.Info("body session start",
				"body_id", meta.BodyID,
				"sensor_id", meta.SensorID,
				"tx_key", meta.TxKey,
				"is_orig", meta.IsOrig,
				"part_seq", meta.PartSeq,
				"key", key,
			)

		case FrameChunk:
			if session == nil || frame.BodyID != bodyID {
				sendAbort(frame.BodyID, "chunk_without_body", nil)
				return
			}
			offset, data, err := DecodeChunk(frame.Payload)
			if err != nil {
				sendAbort(frame.BodyID, "bad_chunk", err)
				return
			}
			writeCtx, cancel := bodyContext(ctx, sessionDeadline)
			err = session.Write(writeCtx, offset, data)
			cancel()
			if err != nil {
				reason := "write_failed"
				if errors.Is(err, errBodyTooLarge) {
					reason = "oversize"
				}
				sendAbort(frame.BodyID, reason, err)
				session.Abort(ctx)
				session = nil
				return
			}

		case FrameBodyEnd:
			if session == nil || frame.BodyID != bodyID {
				sendAbort(frame.BodyID, "body_end_without_start", nil)
				return
			}
			var end BodyEnd
			if err := unmarshalPayload(frame.Payload, &end); err != nil {
				sendAbort(frame.BodyID, "bad_body_end", err)
				return
			}
			if err := end.Validate(); err != nil {
				sendAbort(frame.BodyID, "bad_body_end", err)
				return
			}

			finishCtx, cancel := bodyContext(ctx, sessionDeadline)
			res := session.Finish(finishCtx, end)
			cancel()
			ack := Ack{
				BodyID:         bodyID,
				Status:         res.Status,
				BodyRef:        res.BodyRef,
				BodyBucket:     res.Bucket,
				BodyKey:        res.Key,
				BodyVersion:    res.Version,
				ManifestBucket: res.ManifestBucket,
				ManifestKey:    res.ManifestKey,
				Size:           res.Size,
				SHA256:         res.SHA256,
				ETag:           res.ETag,
				Error:          res.Error,
				Retryable:      res.Retryable,
				Attempts:       res.Attempts,
				UploadTS:       res.UploadTS,
				Encryption:     res.Encryption,
				RetentionClass: res.RetentionClass,
				Warnings:       res.Warnings,
			}
			session = nil
			bodyID = ""
			if err := ack.Validate(); err != nil {
				s.log.Error("body uploader produced an invalid ACK", "body_id", ack.BodyID, "error", err)
				sendAbort(ack.BodyID, "internal_ack_error", err)
				return
			}
			if err := send(FrameAck, ack.BodyID, ack); err != nil {
				return
			}
			s.log.Info("body session finish",
				"body_id", ack.BodyID,
				"status", ack.Status,
				"size", ack.Size,
				"error", ack.Error,
				"retryable", ack.Retryable,
			)

		case FrameAbort:
			var ab Abort
			if err := unmarshalPayload(frame.Payload, &ab); err != nil {
				sendAbort(frame.BodyID, "bad_abort", err)
				return
			}
			if ab.Validate() != nil {
				sendAbort(frame.BodyID, "bad_abort", nil)
				return
			}
			if session != nil && (ab.BodyID == "" || ab.BodyID == bodyID) {
				abortCtx, cancel := bodyContext(ctx, sessionDeadline)
				session.Abort(abortCtx)
				cancel()
				session = nil
				bodyID = ""
			}

		case FrameHeartbeat:
			// M1 heartbeat is informational. Replying to every heartbeat would
			// create a ping-pong loop between the two peers.
			if len(frame.Payload) > 0 {
				var hb Heartbeat
				_ = unmarshalPayload(frame.Payload, &hb)
			}

		case FrameAck:
			sendAbort(frame.BodyID, "unexpected_ack", nil)
			return

		default:
			sendAbort(frame.BodyID, "unsupported_type", nil)
			return
		}
	}
}

func bodyContext(parent context.Context, deadline time.Time) (context.Context, context.CancelFunc) {
	if deadline.IsZero() {
		return parent, func() {}
	}
	return context.WithDeadline(parent, deadline)
}

func bodyStartTime(ts float64) (time.Time, error) {
	if ts <= 0 {
		return time.Time{}, fmt.Errorf("started_ts must be positive")
	}
	sec := int64(ts)
	nsec := int64((ts - float64(sec)) * float64(time.Second))
	if nsec < 0 {
		nsec = 0
	}
	return time.Unix(sec, nsec).UTC(), nil
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func prepareSocketDir(path string) error {
	dir := filepath.Dir(path)
	if dir == "" || dir == "." || dir == "/" {
		return nil
	}
	if err := os.MkdirAll(dir, socketDirMode); err != nil {
		return fmt.Errorf("create socket directory %s: %w", dir, err)
	}
	if err := os.Chmod(dir, socketDirMode); err != nil && !errors.Is(err, os.ErrPermission) {
		// A mounted emptyDir/volume may be owned by root and made group-writable
		// via fsGroup; the uploader cannot chmod it but can still create the
		// socket. The deployment is responsible for the directory mode.
		return fmt.Errorf("chmod socket directory %s: %w", dir, err)
	}
	return nil
}

func removeStaleSocket(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat socket %s: %w", path, err)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("path %s exists and is not a socket", path)
	}
	conn, err := net.DialTimeout("unix", path, 200*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		return fmt.Errorf("socket %s is already in use", path)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove stale socket %s: %w", path, err)
	}
	return nil
}

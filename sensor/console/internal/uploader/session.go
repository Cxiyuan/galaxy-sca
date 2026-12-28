package uploader

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"strconv"
	"time"
)

const (
	manifestPrefix        = "v1/manifests/"
	manifestStatusPending = "pending"
	BodySchemaVersion     = "galaxy-body-m1"
)

var errBodyTooLarge = errors.New("body exceeds max-body bytes")

// SessionConfig bounds one body upload. PartSize must be at least the S3
// minimum for non-final multipart parts (5 MiB).
type SessionConfig struct {
	PartSize       int64
	MaxBodyBytes   int64
	RetentionClass string
}

// UploadResult is the uploader-side outcome for one body. It is converted to
// an ACK frame and is also the source of the body_meta status fields.
type UploadResult struct {
	Status         string
	BodyRef        string
	Bucket         string
	Key            string
	Version        string
	Size           uint64
	SHA256         string
	ETag           string
	Error          string
	Retryable      bool
	Attempts       int
	UploadTS       string
	Encryption     string
	RetentionClass string
	ManifestBucket string
	ManifestKey    string
	Warnings       []string
}

// bodySession owns exactly one in-flight body on one connection. It streams
// fixed-size parts to S3, so memory is bounded by PartSize plus the largest
// CHUNK frame. It never writes body bytes to local disk.
type bodySession struct {
	meta   BodyStart
	key    string
	client *S3Client
	cfg    SessionConfig

	hash hash.Hash
	size int64
	buf  bytes.Buffer

	multipart bool
	uploadID  string
	parts     []CompletedPart
	nextPart  int

	truncated bool
	aborted   bool
	attempts  int
}

func newBodySession(meta BodyStart, key string, client *S3Client, cfg SessionConfig) *bodySession {
	if cfg.PartSize <= 0 {
		cfg.PartSize = defaultPartSize
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = defaultMaxBodyBytes
	}
	return &bodySession{
		meta:     meta,
		key:      key,
		client:   client,
		cfg:      cfg,
		hash:     sha256.New(),
		nextPart: 1,
	}
}

// Write consumes one CHUNK payload. It blocks while a part is uploaded, which
// propagates backpressure to Zeek through the UDS socket. Offset mismatches are
// protocol errors; the caller must abort the body.
func (s *bodySession) Write(ctx context.Context, offset uint64, data []byte) error {
	if s.aborted {
		return fmt.Errorf("body session is aborted")
	}
	if offset != uint64(s.size) {
		return fmt.Errorf("chunk offset %d, want %d", offset, s.size)
	}
	if len(data) == 0 {
		return nil
	}

	remaining := s.cfg.MaxBodyBytes - s.size
	if remaining <= 0 {
		return fmt.Errorf("%w: max %d", errBodyTooLarge, s.cfg.MaxBodyBytes)
	}
	if int64(len(data)) > remaining {
		return fmt.Errorf("%w: max %d, chunk has %d bytes with %d remaining", errBodyTooLarge, s.cfg.MaxBodyBytes, len(data), remaining)
	}

	_, _ = s.hash.Write(data)
	s.size += int64(len(data))

	if s.meta.BodyScope == ScopeNone {
		// The policy says no body object; keep the hash/size for validation
		// but never buffer bytes.
		return nil
	}
	if _, err := s.buf.Write(data); err != nil {
		return fmt.Errorf("buffer body: %w", err)
	}

	for int64(s.buf.Len()) >= s.cfg.PartSize {
		if !s.multipart {
			// S3 metadata is fixed when the multipart upload is created,
			// before the final hash/size are known. The manifest is
			// authoritative for multipart objects.
			uploadID, err := s.client.CreateMultipartUpload(ctx, s.key, s.metadata("", false), s.contentType())
			if err != nil {
				return fmt.Errorf("create multipart upload: %w", err)
			}
			s.multipart = true
			s.uploadID = uploadID
		}
		part := s.buf.Next(int(s.cfg.PartSize))
		etag, err := s.client.UploadPart(ctx, s.key, s.uploadID, s.nextPart, part)
		if err != nil {
			return fmt.Errorf("upload part %d: %w", s.nextPart, err)
		}
		s.parts = append(s.parts, CompletedPart{PartNumber: s.nextPart, ETag: etag})
		s.nextPart++
	}
	return nil
}

// Finish validates the BODY_END contract against the bytes actually received,
// then persists the object and returns the final ACK payload.
func (s *bodySession) Finish(ctx context.Context, end BodyEnd) UploadResult {
	if s.aborted {
		return UploadResult{
			Status:         AckStatusFailed,
			Bucket:         s.client.cfg.Bucket,
			Key:            s.key,
			Size:           uint64(s.size),
			SHA256:         s.sha(),
			Error:          "session_aborted",
			Retryable:      false,
			UploadTS:       time.Now().UTC().Format(time.RFC3339Nano),
			ManifestBucket: s.client.cfg.Bucket,
			ManifestKey:    s.manifestKey(),
		}
	}

	sum := s.sha()
	size := uint64(s.size)

	if end.Offset != size {
		return s.fail(ctx, "offset_mismatch", nil)
	}
	if end.DecodedSize != size {
		return s.fail(ctx, "size_mismatch", nil)
	}
	if end.BodySHA256 != sum {
		return s.fail(ctx, "sha256_mismatch", nil)
	}
	if end.Truncated {
		s.truncated = true
	}

	status := AckStatusStored
	if s.truncated || end.Truncated || !end.Complete || end.Gap > 0 || end.Error != "" {
		status = AckStatusPartial
	}
	if s.meta.BodyScope == ScopeNone {
		s.abortMultipart(ctx)
		return UploadResult{
			Status:         AckStatusDropped,
			Size:           size,
			SHA256:         sum,
			Error:          "body_scope_none",
			Retryable:      false,
			UploadTS:       time.Now().UTC().Format(time.RFC3339Nano),
			ManifestBucket: s.client.cfg.Bucket,
			ManifestKey:    s.manifestKey(),
		}
	}

	existing, err := s.client.HeadObject(ctx, s.key)
	if err != nil {
		return s.failErr(ctx, "head_failed", err)
	}
	if existing.Exists {
		if s.matchesExisting(ctx, existing, sum, size) {
			s.abortMultipart(ctx)
			res := s.result(status, existing.ETag)
			if err := s.ensureFinalManifest(ctx, res, end); err != nil {
				return s.failMeta(ctx, err)
			}
			res.Warnings = append(res.Warnings, "idempotent_replay")
			return res
		}
		s.abortMultipart(ctx)
		return UploadResult{
			Status:         AckStatusFailed,
			Bucket:         s.client.cfg.Bucket,
			Key:            s.key,
			Size:           size,
			SHA256:         sum,
			Error:          "body_id_conflict: existing object has different sha256/size",
			Retryable:      false,
			UploadTS:       time.Now().UTC().Format(time.RFC3339Nano),
			ManifestBucket: s.client.cfg.Bucket,
			ManifestKey:    s.manifestKey(),
		}
	}

	var etag string
	if s.multipart {
		if s.buf.Len() > 0 {
			part := s.buf.Next(s.buf.Len())
			partETag, err := s.client.UploadPart(ctx, s.key, s.uploadID, s.nextPart, part)
			if err != nil {
				return s.failErr(ctx, "upload_final_part_failed", err)
			}
			s.parts = append(s.parts, CompletedPart{PartNumber: s.nextPart, ETag: partETag})
			s.nextPart++
		}
		pending := s.result(manifestStatusPending, "")
		pending.ETag = ""
		if err := s.writeManifest(ctx, pending, end, false); err != nil {
			return s.failMeta(ctx, err)
		}
		etag, err = s.client.CompleteMultipartUpload(ctx, s.key, s.uploadID, s.parts)
		if err != nil {
			return s.recoverComplete(ctx, status, sum, size, end, err)
		}
		s.uploadID = ""
	} else {
		info, err := s.client.PutObject(ctx, s.key, s.buf.Bytes(), s.metadata(status, true), s.contentType())
		if err != nil {
			return s.failErr(ctx, "put_object_failed", err)
		}
		etag = info.ETag
	}
	s.attempts = 1

	res := s.result(status, etag)
	if err := s.writeManifest(ctx, res, end, true); err != nil {
		return s.failMeta(ctx, err)
	}
	if s.truncated || end.Truncated {
		res.Warnings = append(res.Warnings, "truncated")
	}
	if end.Gap > 0 {
		res.Warnings = append(res.Warnings, "gap")
	}
	if !end.Complete {
		res.Warnings = append(res.Warnings, "incomplete")
	}
	return res
}

func (s *bodySession) recoverComplete(ctx context.Context, status, sum string, size uint64, end BodyEnd, cause error) UploadResult {
	existing, err := s.client.HeadObject(ctx, s.key)
	if err == nil && existing.Exists && existing.Size == int64(size) {
		sidecar, manifestErr := s.readManifest(ctx)
		if manifestErr == nil && sidecar.SHA256 == sum && sidecar.Size == size {
			s.uploadID = ""
			res := s.result(status, existing.ETag)
			if err := s.writeManifest(ctx, res, end, true); err != nil {
				return s.failMeta(ctx, err)
			}
			res.Warnings = append(res.Warnings, "complete_recovered")
			return res
		}
	}
	return s.failErr(ctx, "complete_multipart_failed", cause)
}

func (s *bodySession) failMeta(ctx context.Context, cause error) UploadResult {
	res := s.failErr(ctx, "meta_sidecar_failed", cause)
	res.Warnings = append(res.Warnings, "meta_sidecar_failed")
	return res
}

// Abort releases any server-side multipart parts. It is safe to call twice.
func (s *bodySession) Abort(ctx context.Context) {
	s.abortMultipart(ctx)
}

func (s *bodySession) sha() string {
	return hex.EncodeToString(s.hash.Sum(nil))
}

func (s *bodySession) result(status, etag string) UploadResult {
	s.attempts = 1
	return UploadResult{
		Status:         status,
		BodyRef:        "s3://" + s.client.cfg.Bucket + "/" + s.key,
		Bucket:         s.client.cfg.Bucket,
		Key:            s.key,
		Size:           uint64(s.size),
		SHA256:         s.sha(),
		ETag:           etag,
		Attempts:       s.attempts,
		UploadTS:       time.Now().UTC().Format(time.RFC3339Nano),
		Encryption:     s.client.cfg.SSE,
		RetentionClass: s.cfg.RetentionClass,
		ManifestBucket: s.client.cfg.Bucket,
		ManifestKey:    s.manifestKey(),
	}
}

func (s *bodySession) fail(ctx context.Context, code string, cause error) UploadResult {
	s.abortMultipart(ctx)
	return UploadResult{
		Status:         AckStatusFailed,
		Bucket:         s.client.cfg.Bucket,
		Key:            s.key,
		Size:           uint64(s.size),
		SHA256:         s.sha(),
		Error:          code,
		Retryable:      isRetryableS3Error(cause),
		UploadTS:       time.Now().UTC().Format(time.RFC3339Nano),
		ManifestBucket: s.client.cfg.Bucket,
		ManifestKey:    s.manifestKey(),
	}
}

func (s *bodySession) failErr(ctx context.Context, code string, cause error) UploadResult {
	msg := code
	if cause != nil {
		msg += ": " + cause.Error()
	}
	s.abortMultipart(ctx)
	return UploadResult{
		Status:         AckStatusFailed,
		Bucket:         s.client.cfg.Bucket,
		Key:            s.key,
		Size:           uint64(s.size),
		SHA256:         s.sha(),
		Error:          msg,
		Retryable:      isRetryableS3Error(cause),
		UploadTS:       time.Now().UTC().Format(time.RFC3339Nano),
		ManifestBucket: s.client.cfg.Bucket,
		ManifestKey:    s.manifestKey(),
	}
}

func (s *bodySession) abortMultipart(ctx context.Context) {
	if s.uploadID != "" {
		abortCtx := ctx
		var cancel context.CancelFunc
		if abortCtx == nil || abortCtx.Err() != nil {
			abortCtx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
		}
		_ = s.client.AbortMultipartUpload(abortCtx, s.key, s.uploadID)
		s.uploadID = ""
	}
	s.aborted = true
}

func (s *bodySession) matchesExisting(ctx context.Context, existing ObjectInfo, sum string, size uint64) bool {
	if existing.Size != int64(size) {
		return false
	}
	if existing.SHA256 != "" && existing.SHA256 == sum {
		return true
	}
	sidecar, err := s.readManifest(ctx)
	if err != nil {
		return false
	}
	return sidecar.SHA256 == sum && sidecar.Size == size
}

func (s *bodySession) metadata(status string, final bool) map[string]string {
	m := map[string]string{
		"body-id":          s.meta.BodyID,
		"sensor-id":        clampMeta(s.meta.SensorID, 128),
		"tx-key":           clampMeta(s.meta.TxKey, 256),
		"uid":              clampMeta(s.meta.UID, 64),
		"trans-depth":      strconv.FormatUint(uint64(s.meta.TransDepth), 10),
		"is-orig":          strconv.FormatBool(s.meta.IsOrig),
		"part-seq":         strconv.FormatUint(uint64(s.meta.PartSeq), 10),
		"body-scope":       s.meta.BodyScope,
		"content-type":     clampMeta(s.meta.ContentType, 128),
		"content-encoding": clampMeta(s.meta.ContentEncoding, 64),
		"http-version":     clampMeta(s.meta.HTTPVersion, 16),
		"decoded":          strconv.FormatBool(s.meta.Decoded),
	}
	if final {
		m["sha256"] = s.sha()
		m["size"] = strconv.FormatUint(uint64(s.size), 10)
		m["truncated"] = strconv.FormatBool(s.truncated)
		m["status"] = status
	}
	return m
}

func (s *bodySession) contentType() string {
	if s.meta.ContentType != "" {
		return s.meta.ContentType
	}
	return "application/octet-stream"
}

func (s *bodySession) manifestKey() string {
	return manifestPrefix + s.meta.BodyID + ".json"
}

func (s *bodySession) ensureFinalManifest(ctx context.Context, res UploadResult, end BodyEnd) error {
	sidecar, err := s.readManifest(ctx)
	if err == nil && sidecar.Final && sidecar.SHA256 == res.SHA256 && sidecar.Size == res.Size && sidecar.Status == res.Status {
		return nil
	}
	return s.writeManifest(ctx, res, end, true)
}

func (s *bodySession) writeManifest(ctx context.Context, res UploadResult, end BodyEnd, final bool) error {
	sidecar := objectMetaSidecar{
		SchemaVersion:   BodySchemaVersion,
		Final:           final,
		BodyID:          s.meta.BodyID,
		Status:          res.Status,
		SHA256:          res.SHA256,
		Size:            res.Size,
		ETag:            res.ETag,
		BodyRef:         res.BodyRef,
		Bucket:          res.Bucket,
		Key:             res.Key,
		Version:         res.Version,
		ManifestBucket:  res.ManifestBucket,
		ManifestKey:     res.ManifestKey,
		SensorID:        s.meta.SensorID,
		TxKey:           s.meta.TxKey,
		UID:             s.meta.UID,
		TransDepth:      s.meta.TransDepth,
		IsOrig:          s.meta.IsOrig,
		PartSeq:         s.meta.PartSeq,
		HTTPVersion:     s.meta.HTTPVersion,
		ContentType:     s.meta.ContentType,
		ContentEncoding: s.meta.ContentEncoding,
		Charset:         s.meta.Charset,
		BodyScope:       s.meta.BodyScope,
		Complete:        end.Complete,
		Truncated:       end.Truncated || s.truncated,
		Gap:             end.Gap,
		StartedTS:       s.meta.StartedTS,
		UploadTS:        res.UploadTS,
		Encryption:      res.Encryption,
		RetentionClass:  res.RetentionClass,
		Attempts:        res.Attempts,
	}
	data, err := json.Marshal(sidecar)
	if err != nil {
		return err
	}
	_, err = s.client.PutObject(ctx, s.manifestKey(), data, nil, "application/json")
	return err
}

func (s *bodySession) readManifest(ctx context.Context) (objectMetaSidecar, error) {
	data, err := s.client.GetObject(ctx, s.manifestKey(), 64<<10)
	if err != nil {
		return objectMetaSidecar{}, err
	}
	var sidecar objectMetaSidecar
	if err := json.Unmarshal(data, &sidecar); err != nil {
		return objectMetaSidecar{}, err
	}
	return sidecar, nil
}

type objectMetaSidecar struct {
	SchemaVersion   string  `json:"schema_version"`
	Final           bool    `json:"final"`
	BodyID          string  `json:"body_id"`
	Status          string  `json:"status"`
	SHA256          string  `json:"sha256"`
	Size            uint64  `json:"size"`
	ETag            string  `json:"etag,omitempty"`
	BodyRef         string  `json:"body_ref"`
	Bucket          string  `json:"body_bucket"`
	Key             string  `json:"body_key"`
	Version         string  `json:"body_version,omitempty"`
	ManifestBucket  string  `json:"manifest_bucket"`
	ManifestKey     string  `json:"manifest_key"`
	SensorID        string  `json:"sensor_id"`
	TxKey           string  `json:"tx_key"`
	UID             string  `json:"uid"`
	TransDepth      uint32  `json:"trans_depth"`
	IsOrig          bool    `json:"is_orig"`
	PartSeq         uint32  `json:"part_seq"`
	HTTPVersion     string  `json:"http_version"`
	ContentType     string  `json:"content_type"`
	ContentEncoding string  `json:"content_encoding"`
	Charset         string  `json:"charset,omitempty"`
	BodyScope       string  `json:"body_scope"`
	Complete        bool    `json:"complete"`
	Truncated       bool    `json:"truncated"`
	Gap             uint64  `json:"gap"`
	StartedTS       float64 `json:"started_ts"`
	UploadTS        string  `json:"upload_ts"`
	Encryption      string  `json:"encryption,omitempty"`
	RetentionClass  string  `json:"retention_class,omitempty"`
	Attempts        int     `json:"upload_attempts,omitempty"`
}

func isRetryableS3Error(err error) bool {
	if err == nil {
		return false
	}
	var s3err *S3Error
	if errors.As(err, &s3err) {
		return s3err.Retryable
	}
	return true
}

func clampMeta(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

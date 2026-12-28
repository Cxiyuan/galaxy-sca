package uploader

import (
	"encoding/json"
	"fmt"
)

// Body scope values from the BODY_START contract.
const (
	ScopeFull   = "full"
	ScopePrefix = "prefix"
	ScopeNone   = "none"
)

// ACK status values. The uploader must never report stored for a body that
// was not completed as a durable S3 object.
const (
	AckStatusStored  = "stored"
	AckStatusPartial = "partial"
	AckStatusFailed  = "failed"
	AckStatusDropped = "dropped"
)

// Hello is the optional first frame on a connection.
type Hello struct {
	ProtocolVersion int    `json:"protocol_version"`
	SensorID        string `json:"sensor_id"`
	AgentVersion    string `json:"agent_version,omitempty"`
	PID             int    `json:"pid,omitempty"`
	MaxChunkBytes   uint32 `json:"max_chunk_bytes,omitempty"`
	QueueBytes      uint64 `json:"queue_bytes,omitempty"`
}

func (h Hello) Validate() error {
	if h.ProtocolVersion != FrameVersion {
		return fmt.Errorf("protocol_version %d, want %d", h.ProtocolVersion, FrameVersion)
	}
	if h.SensorID == "" {
		return fmt.Errorf("sensor_id is required")
	}
	if h.MaxChunkBytes > MaxPayloadLen-12 {
		return fmt.Errorf("max_chunk_bytes %d exceeds %d", h.MaxChunkBytes, MaxPayloadLen-12)
	}
	return nil
}

// Heartbeat is optional on both directions in M1. It keeps an otherwise idle
// connection observable without introducing a second keepalive protocol.
type Heartbeat struct {
	TS         string `json:"ts,omitempty"`
	Inflight   int    `json:"inflight_bodies,omitempty"`
	QueueBytes uint64 `json:"queue_bytes,omitempty"`
}

// BodyStart describes one HTTP body (or one multipart leaf part). It is the
// JSON payload of a BODY_START frame.
type BodyStart struct {
	BodyID             string  `json:"body_id"`
	TxKey              string  `json:"tx_key"`
	SensorID           string  `json:"sensor_id"`
	UID                string  `json:"uid"`
	TransDepth         uint32  `json:"trans_depth"`
	IsOrig             bool    `json:"is_orig"`
	PartSeq            uint32  `json:"part_seq"`
	StreamID           uint32  `json:"stream_id,omitempty"`
	HTTPVersion        string  `json:"http_version"`
	Method             string  `json:"method"`
	URIRaw             string  `json:"uri_raw"`
	StatusCode         *int    `json:"status_code,omitempty"`
	ContentType        string  `json:"content_type"`
	ContentEncoding    string  `json:"content_encoding"`
	Charset            string  `json:"charset"`
	BodyScope          string  `json:"body_scope"`
	StartedTS          float64 `json:"started_ts"`
	CapturePolicy      string  `json:"capture_policy"`
	DeclaredLen        uint64  `json:"declared_len"`
	DecodedLenExpected uint64  `json:"decoded_len_expected,omitempty"`
	Decoded            bool    `json:"decoded"`
}

func (b BodyStart) Validate() error {
	if !isLowerHex64(b.BodyID) {
		return fmt.Errorf("body_id must be 64 lowercase hex characters")
	}
	if b.TxKey == "" {
		return fmt.Errorf("tx_key is required")
	}
	if b.SensorID == "" {
		return fmt.Errorf("sensor_id is required")
	}
	if b.UID == "" {
		return fmt.Errorf("uid is required")
	}
	orig := "F"
	if b.IsOrig {
		orig = "T"
	}
	wantBodyID := sha256Hex([]byte(fmt.Sprintf("gscb1|%s|%s|%d|%s|%d", b.SensorID, b.UID, b.TransDepth, orig, b.PartSeq)))
	if b.BodyID != wantBodyID {
		return fmt.Errorf("body_id does not match the gscb1 formula")
	}
	switch b.HTTPVersion {
	case "HTTP/1.0", "HTTP/1.1":
	default:
		return fmt.Errorf("http_version %q must be HTTP/1.0 or HTTP/1.1", b.HTTPVersion)
	}
	if b.BodyScope != ScopeFull && b.BodyScope != ScopePrefix && b.BodyScope != ScopeNone {
		return fmt.Errorf("body_scope %q must be full, prefix or none", b.BodyScope)
	}
	if b.StartedTS <= 0 {
		return fmt.Errorf("started_ts must be positive")
	}
	if b.StatusCode != nil && (*b.StatusCode < 100 || *b.StatusCode > 599) {
		return fmt.Errorf("status_code %d is out of range", *b.StatusCode)
	}
	return nil
}

// BodyEnd is the final frame payload from Zeek. The uploader recomputes the
// SHA-256 while receiving and must reject a mismatch.
type BodyEnd struct {
	Offset      uint64 `json:"offset"`
	BodySHA256  string `json:"body_sha256"`
	DecodedSize uint64 `json:"decoded_size"`
	Complete    bool   `json:"complete"`
	Truncated   bool   `json:"truncated"`
	Gap         uint64 `json:"gap"`
	Error       string `json:"error,omitempty"`
}

func (b BodyEnd) Validate() error {
	if !isLowerHex64(b.BodySHA256) {
		return fmt.Errorf("body_sha256 must be 64 lowercase hex characters")
	}
	return nil
}

// Ack is the uploader's final response for one body. It is sent after the
// BODY_END frame has been fully processed, never per chunk.
type Ack struct {
	BodyID         string   `json:"body_id"`
	Status         string   `json:"status"`
	BodyRef        string   `json:"body_ref,omitempty"`
	BodyBucket     string   `json:"body_bucket,omitempty"`
	BodyKey        string   `json:"body_key,omitempty"`
	BodyVersion    string   `json:"body_version,omitempty"`
	ManifestBucket string   `json:"manifest_bucket,omitempty"`
	ManifestKey    string   `json:"manifest_key,omitempty"`
	Size           uint64   `json:"size,omitempty"`
	SHA256         string   `json:"sha256,omitempty"`
	ETag           string   `json:"etag,omitempty"`
	Error          string   `json:"error,omitempty"`
	Retryable      bool     `json:"retryable,omitempty"`
	Attempts       int      `json:"upload_attempts,omitempty"`
	UploadTS       string   `json:"upload_ts,omitempty"`
	Encryption     string   `json:"encryption,omitempty"`
	RetentionClass string   `json:"retention_class,omitempty"`
	Warnings       []string `json:"warnings,omitempty"`
}

func (a Ack) Validate() error {
	switch a.Status {
	case AckStatusStored, AckStatusPartial, AckStatusFailed, AckStatusDropped:
	default:
		return fmt.Errorf("ack status %q is invalid", a.Status)
	}
	if a.Status == AckStatusStored || a.Status == AckStatusPartial {
		if a.BodyRef == "" {
			return fmt.Errorf("body_ref is required for status %s", a.Status)
		}
		if !isLowerHex64(a.SHA256) {
			return fmt.Errorf("sha256 must be 64 lowercase hex characters for status %s", a.Status)
		}
	}
	if (a.Status == AckStatusFailed || a.Status == AckStatusDropped) && a.Error == "" {
		return fmt.Errorf("error is required for status %s", a.Status)
	}
	return nil
}

// Abort is bidirectional: Zeek can abandon a body, and the uploader can reject
// a BODY_START before or during the stream.
type Abort struct {
	BodyID    string `json:"body_id,omitempty"`
	Reason    string `json:"reason"`
	Error     string `json:"error,omitempty"`
	Retryable bool   `json:"retryable,omitempty"`
}

func (a Abort) Validate() error {
	if a.Reason == "" {
		return fmt.Errorf("abort reason is required")
	}
	return nil
}

func marshalPayload(v any) ([]byte, error) {
	return json.Marshal(v)
}

func unmarshalPayload(data []byte, v any) error {
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("invalid JSON payload: %w", err)
	}
	return nil
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

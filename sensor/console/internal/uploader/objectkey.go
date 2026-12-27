package uploader

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"time"
)

const (
	objectKeyPrefix = "v1"
	maxObjectKeyLen = 1024
)

// BuildObjectKey returns the canonical S3 object key:
//
//	v1/date=YYYY-MM-DD/sensor=<sensor>/tx=<tx>/dir=<req|resp>/part=<n>/<body_id>.bin
//
// Dynamic segments are restricted to AWS-unreserved characters so SigV4 path
// canonicalization is unambiguous. A value that cannot be represented safely
// is replaced by a truncated SHA-256 of the original; the original remains in
// body_meta and S3 object metadata. The date partition is the UTC date of the
// body start time, never the upload time.
func BuildObjectKey(meta BodyStart, started time.Time) (string, error) {
	if !isLowerHex64(meta.BodyID) {
		return "", fmt.Errorf("body_id must be 64 lowercase hex characters")
	}
	if meta.SensorID == "" {
		return "", fmt.Errorf("sensor_id is required")
	}
	if meta.TxKey == "" {
		return "", fmt.Errorf("tx_key is required")
	}
	if started.IsZero() {
		return "", fmt.Errorf("body start time is required")
	}

	sensor := safeObjectSegment(meta.SensorID, 64)
	tx := safeObjectSegment(meta.TxKey, 80)
	dir := "resp"
	if meta.IsOrig {
		dir = "req"
	}
	key := fmt.Sprintf(
		"%s/date=%s/sensor=%s/tx=%s/dir=%s/part=%s/%s.bin",
		objectKeyPrefix,
		started.UTC().Format("2006-01-02"),
		sensor,
		tx,
		dir,
		strconv.FormatUint(uint64(meta.PartSeq), 10),
		meta.BodyID,
	)
	if len(key) > maxObjectKeyLen {
		return "", fmt.Errorf("object key length %d exceeds %d", len(key), maxObjectKeyLen)
	}
	return key, nil
}

// safeObjectSegment returns s when every byte is an AWS-unreserved character
// and the segment is not "." or "..". Otherwise it returns "h" plus a
// truncated SHA-256, which is stable and collision-resistant. The max length
// includes the "h" prefix.
func safeObjectSegment(s string, max int) string {
	if s == "" {
		return "_"
	}
	if max < 17 {
		max = 17
	}
	safe := len(s) <= max && s != "." && s != ".."
	if safe {
		for i := 0; i < len(s); i++ {
			c := s[i]
			if (c >= 'a' && c <= 'z') ||
				(c >= 'A' && c <= 'Z') ||
				(c >= '0' && c <= '9') ||
				c == '-' || c == '.' || c == '_' || c == '~' {
				continue
			}
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	sum := sha256.Sum256([]byte(s))
	h := "h" + hex.EncodeToString(sum[:])
	if len(h) > max {
		h = h[:max]
	}
	return h
}

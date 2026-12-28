package uploader

import (
	"strings"
	"testing"
	"time"
)

func validBodyStart() BodyStart {
	return BodyStart{
		BodyID:      sha256Hex([]byte("gscb1|sensor-1|C1|1|T|0")),
		TxKey:       "tx-1",
		SensorID:    "sensor-1",
		UID:         "C1",
		TransDepth:  1,
		IsOrig:      true,
		PartSeq:     0,
		HTTPVersion: "HTTP/1.1",
		Method:      "GET",
		URIRaw:      "/",
		BodyScope:   ScopeFull,
		StartedTS:   1766847845.5,
		DeclaredLen: 5,
		Decoded:     true,
	}
}

func TestBuildObjectKey(t *testing.T) {
	meta := validBodyStart()
	started := time.Date(2026, 12, 27, 15, 4, 5, 0, time.UTC)
	key, err := BuildObjectKey(meta, started)
	if err != nil {
		t.Fatalf("BuildObjectKey: %v", err)
	}
	want := "v1/date=2026-12-27/sensor=sensor-1/tx=tx-1/dir=req/part=0/" + meta.BodyID + ".bin"
	if key != want {
		t.Fatalf("key = %q, want %q", key, want)
	}
}

func TestBuildObjectKeyHashesUnsafeSegments(t *testing.T) {
	meta := validBodyStart()
	meta.TxKey = "uid:1/../../etc"
	key, err := BuildObjectKey(meta, time.Now())
	if err != nil {
		t.Fatalf("BuildObjectKey: %v", err)
	}
	if strings.Contains(key, ":") || strings.Contains(key, "..") {
		t.Fatalf("unsafe key: %q", key)
	}
	if !strings.Contains(key, "/tx=h") {
		t.Fatalf("expected hashed tx segment, got %q", key)
	}
}

func TestBuildObjectKeyRejectsEmptyFields(t *testing.T) {
	meta := validBodyStart()
	meta.SensorID = ""
	if _, err := BuildObjectKey(meta, time.Now()); err == nil {
		t.Fatal("empty sensor_id accepted")
	}
	meta = validBodyStart()
	meta.TxKey = ""
	if _, err := BuildObjectKey(meta, time.Now()); err == nil {
		t.Fatal("empty tx_key accepted")
	}
	meta = validBodyStart()
	meta.BodyID = "short"
	if _, err := BuildObjectKey(meta, time.Now()); err == nil {
		t.Fatal("short body_id accepted")
	}
}

func TestGSCB1BodyIDGolden(t *testing.T) {
	const want = "f5ba20577c72df38b48daad155a36d762cc3b7ab7af3a0c4a33e6877255c1cad"
	if got := sha256Hex([]byte("gscb1|sensor-1|C1|1|T|0")); got != want {
		t.Fatalf("gscb1 vector = %q, want %q", got, want)
	}
}

func TestBodyStartValidate(t *testing.T) {
	if err := validBodyStart().Validate(); err != nil {
		t.Fatalf("valid body start rejected: %v", err)
	}
	meta := validBodyStart()
	meta.BodyID = strings.Repeat("b", 64)
	if err := meta.Validate(); err == nil {
		t.Fatal("body_id mismatch accepted")
	}
	meta = validBodyStart()
	meta.BodyScope = "bogus"
	if err := meta.Validate(); err == nil {
		t.Fatal("invalid body_scope accepted")
	}
	meta = validBodyStart()
	code := 700
	meta.StatusCode = &code
	if err := meta.Validate(); err == nil {
		t.Fatal("invalid status_code accepted")
	}
}

func TestBodyEndValidateAllowsCleanPrefix(t *testing.T) {
	end := BodyEnd{
		Offset:      10,
		BodySHA256:  strings.Repeat("b", 64),
		DecodedSize: 10,
		Complete:    true,
		Truncated:   true,
	}
	if err := end.Validate(); err != nil {
		t.Fatalf("clean prefix rejected: %v", err)
	}
}

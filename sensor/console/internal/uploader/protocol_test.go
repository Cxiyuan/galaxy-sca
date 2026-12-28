package uploader

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	bodyID := strings.Repeat("a", 64)
	payload := []byte(`{"body_id":"` + bodyID + `"}`)
	frame, err := NewFrame(FrameBodyStart, 7, bodyID, payload)
	if err != nil {
		t.Fatalf("NewFrame: %v", err)
	}

	var buf bytes.Buffer
	if err := WriteFrame(&buf, frame); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	if got, want := buf.Len(), FrameHeaderSize+len(bodyID)+len(payload); got != want {
		t.Fatalf("wire length = %d, want %d", got, want)
	}

	got, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if got.Header.Type != FrameBodyStart {
		t.Fatalf("type = %s, want BODY_START", got.Header.Type)
	}
	if got.Header.Seq != 7 {
		t.Fatalf("seq = %d, want 7", got.Header.Seq)
	}
	if got.BodyID != bodyID {
		t.Fatalf("body_id = %q, want %q", got.BodyID, bodyID)
	}
	if !bytes.Equal(got.Payload, payload) {
		t.Fatalf("payload = %q, want %q", got.Payload, payload)
	}
	if got.Header.HeaderLen != FrameHeaderSize+uint16(len(bodyID)) {
		t.Fatalf("header_len = %d", got.Header.HeaderLen)
	}
}

func TestFrameHeaderValidation(t *testing.T) {
	h := FrameHeader{
		Version:    FrameVersion,
		Type:       FrameChunk,
		HeaderLen:  FrameHeaderSize,
		PayloadLen: 12,
		Seq:        1,
	}
	raw, err := h.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	raw[0] = 'X'
	if _, err := ParseFrameHeader(raw); !errors.Is(err, ErrBadMagic) {
		t.Fatalf("bad magic error = %v, want ErrBadMagic", err)
	}

	h2 := h
	h2.HeaderLen = FrameHeaderSize + 1
	if _, err := h2.MarshalBinary(); !errors.Is(err, ErrBadHeader) {
		t.Fatalf("header length error = %v, want ErrBadHeader", err)
	}

	h3 := h
	h3.Reserved = 1
	if _, err := h3.MarshalBinary(); !errors.Is(err, ErrBadHeader) {
		t.Fatalf("reserved field error = %v, want ErrBadHeader", err)
	}
	h4 := h
	h4.Reserved2[0] = 1
	if _, err := h4.MarshalBinary(); !errors.Is(err, ErrBadHeader) {
		t.Fatalf("reserved2 field error = %v, want ErrBadHeader", err)
	}

	raw[0] = 'G'
	raw[24] = 1
	if _, err := ParseFrameHeader(raw); !errors.Is(err, ErrBadHeader) {
		t.Fatalf("parsed reserved field error = %v, want ErrBadHeader", err)
	}
	raw[24] = 0
	raw[26] = 1
	if _, err := ParseFrameHeader(raw); !errors.Is(err, ErrBadHeader) {
		t.Fatalf("parsed reserved2 field error = %v, want ErrBadHeader", err)
	}
}

func TestNewFrameLimits(t *testing.T) {
	if _, err := NewFrame(FrameChunk, 1, strings.Repeat("a", MaxBodyIDLen+1), nil); err == nil {
		t.Fatal("oversized body_id accepted")
	}
	if _, err := NewFrame(FrameChunk, 1, "", make([]byte, MaxPayloadLen+1)); err == nil {
		t.Fatal("oversized payload accepted")
	}
}

func TestChunkRoundTrip(t *testing.T) {
	data := []byte("hello body")
	payload, err := EncodeChunk(42, data)
	if err != nil {
		t.Fatalf("EncodeChunk: %v", err)
	}
	offset, got, err := DecodeChunk(payload)
	if err != nil {
		t.Fatalf("DecodeChunk: %v", err)
	}
	if offset != 42 {
		t.Fatalf("offset = %d, want 42", offset)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("data = %q, want %q", got, data)
	}

	bad := append([]byte(nil), payload...)
	bad[8] = 0xff
	if _, _, err := DecodeChunk(bad); err == nil {
		t.Fatal("mismatched data_len accepted")
	}
}

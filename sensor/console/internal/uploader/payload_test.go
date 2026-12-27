package uploader

import (
	"strings"
	"testing"
)

func TestBodyStartRequiresHTTPVersion(t *testing.T) {
	meta := validBodyStart()
	meta.HTTPVersion = ""
	if err := meta.Validate(); err == nil {
		t.Fatal("empty http_version was accepted")
	}
}

func TestBodyStartHTTPVersionAllowlist(t *testing.T) {
	for _, version := range []string{"HTTP/1.0", "HTTP/1.1"} {
		meta := validBodyStart()
		meta.HTTPVersion = version
		if err := meta.Validate(); err != nil {
			t.Errorf("http_version %q rejected: %v", version, err)
		}
	}
	for _, version := range []string{"HTTP/2.0", "HTTP/0.9", "1.1", "http/1.1"} {
		meta := validBodyStart()
		meta.HTTPVersion = version
		if err := meta.Validate(); err == nil {
			t.Errorf("http_version %q was accepted", version)
		}
	}
}

func TestAckValidate(t *testing.T) {
	sha := strings.Repeat("a", 64)
	tests := []struct {
		name    string
		ack     Ack
		wantErr bool
	}{
		{name: "stored", ack: Ack{Status: AckStatusStored, BodyRef: "s3://b/k", SHA256: sha}},
		{name: "partial", ack: Ack{Status: AckStatusPartial, BodyRef: "s3://b/k", SHA256: sha}},
		{name: "failed with error", ack: Ack{Status: AckStatusFailed, Error: "put_object_failed"}},
		{name: "dropped with error", ack: Ack{Status: AckStatusDropped, Error: "body_scope_none"}},
		{name: "stored without body_ref", ack: Ack{Status: AckStatusStored, SHA256: sha}, wantErr: true},
		{name: "stored with bad sha256", ack: Ack{Status: AckStatusStored, BodyRef: "s3://b/k", SHA256: "short"}, wantErr: true},
		{name: "failed without error", ack: Ack{Status: AckStatusFailed}, wantErr: true},
		{name: "dropped without error", ack: Ack{Status: AckStatusDropped}, wantErr: true},
		{name: "unknown status", ack: Ack{Status: "unknown", Error: "x"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.ack.Validate()
			if tt.wantErr && err == nil {
				t.Fatal("Ack.Validate() = nil, want error")
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("Ack.Validate() = %v, want nil", err)
			}
		})
	}
}

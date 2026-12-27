package uploader

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestAWSEEncode(t *testing.T) {
	cases := map[string]string{
		"a b":   "a%20b",
		"a/b":   "a%2Fb",
		"a=b":   "a%3Db",
		"a~b._": "a~b._",
		"":      "",
	}
	for in, want := range cases {
		if got := awsEncode(in); got != want {
			t.Fatalf("awsEncode(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAWSEEncodePath(t *testing.T) {
	if got, want := awsEncodePath("/bucket/key=1"), "/bucket/key%3D1"; got != want {
		t.Fatalf("awsEncodePath = %q, want %q", got, want)
	}
	if got, want := awsEncodePath(""), "/"; got != want {
		t.Fatalf("awsEncodePath empty = %q, want %q", got, want)
	}
}

func TestCanonicalQuery(t *testing.T) {
	u, err := url.Parse("http://example.com/bucket/key?uploadId=a%2Bb&partNumber=2&uploads=")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := canonicalQuery(u), "partNumber=2&uploadId=a%2Bb&uploads="; got != want {
		t.Fatalf("canonicalQuery = %q, want %q", got, want)
	}
}

func TestSigV4SignerHeaders(t *testing.T) {
	req, err := http.NewRequest(http.MethodPut, "http://minio:9000/bucket/key", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	signer := SigV4Signer{
		Credentials: Credentials{AccessKeyID: "AKID", SecretAccessKey: "SECRET"},
		Region:      "us-east-1",
		Now: func() time.Time {
			return time.Date(2026, 12, 27, 15, 4, 5, 0, time.UTC)
		},
	}
	if err := signer.Sign(req, EmptyPayloadSHA256); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if got, want := req.Header.Get("x-amz-date"), "20261227T150405Z"; got != want {
		t.Fatalf("x-amz-date = %q, want %q", got, want)
	}
	if got := req.Header.Get("x-amz-content-sha256"); got != EmptyPayloadSHA256 {
		t.Fatalf("x-amz-content-sha256 = %q", got)
	}
	auth := req.Header.Get("Authorization")
	wantPrefix := "AWS4-HMAC-SHA256 Credential=AKID/20261227/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="
	if !strings.HasPrefix(auth, wantPrefix) {
		t.Fatalf("Authorization = %q, want prefix %q", auth, wantPrefix)
	}
	if len(auth) != len(wantPrefix)+64 {
		t.Fatalf("Authorization length = %d, want %d", len(auth), len(wantPrefix)+64)
	}
}

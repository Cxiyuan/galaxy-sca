package uploader

import (
	"context"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func testS3Client(t *testing.T, srv *httptest.Server) *S3Client {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse test server URL: %v", err)
	}
	client, err := NewS3Client(S3Config{
		Endpoint:   u,
		Bucket:     "b",
		Region:     "us-east-1",
		PathStyle:  true,
		HTTPClient: srv.Client(),
		Signer: SigV4Signer{
			Credentials: Credentials{AccessKeyID: "AKID", SecretAccessKey: "SECRET"},
			Region:      "us-east-1",
			Now: func() time.Time {
				return time.Date(2026, 12, 27, 15, 4, 5, 0, time.UTC)
			},
		},
	})
	if err != nil {
		t.Fatalf("NewS3Client: %v", err)
	}
	return client
}

func TestPutObject(t *testing.T) {
	var (
		mu      sync.Mutex
		gotBody []byte
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			t.Errorf("method = %s, want PUT", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path != "/b/key=1" {
			t.Errorf("path = %q", r.URL.Path)
		}
		if !strings.Contains(r.RequestURI, "key%3D1") {
			t.Errorf("request URI %q does not encode '='", r.RequestURI)
		}
		if got, want := r.Header.Get("x-amz-meta-sha256"), sha256Hex([]byte("hello")); got != want {
			t.Errorf("metadata sha256 = %q, want %q", got, want)
		}
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotBody = body
		mu.Unlock()
		w.Header().Set("ETag", `"etag-1"`)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	client := testS3Client(t, srv)
	info, err := client.PutObject(context.Background(), "key=1", []byte("hello"), map[string]string{
		"sha256": sha256Hex([]byte("hello")),
		"size":   "5",
	}, "text/plain")
	if err != nil {
		t.Fatalf("PutObject: %v", err)
	}
	mu.Lock()
	stored := string(gotBody)
	mu.Unlock()
	if stored != "hello" {
		t.Fatalf("stored body = %q", stored)
	}
	if info.Size != 5 || info.SHA256 != sha256Hex([]byte("hello")) || info.ETag != `"etag-1"` {
		t.Fatalf("ObjectInfo = %+v", info)
	}
}

func TestPutObjectRetriesServerError(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("ETag", `"retry-ok"`)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	client := testS3Client(t, srv)
	client.cfg.MaxAttempts = 2
	client.cfg.BaseBackoff = time.Millisecond
	info, err := client.PutObject(context.Background(), "key=1", []byte("hello"), nil, "text/plain")
	if err != nil {
		t.Fatalf("PutObject after 5xx: %v", err)
	}
	if attempts != 2 {
		t.Fatalf("attempts = %d, want 2", attempts)
	}
	if info.ETag != `"retry-ok"` {
		t.Fatalf("etag = %q", info.ETag)
	}
}

func TestHeadObjectNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`<Error><Code>NoSuchKey</Code><Message>missing</Message></Error>`))
	}))
	t.Cleanup(srv.Close)

	client := testS3Client(t, srv)
	info, err := client.HeadObject(context.Background(), "missing")
	if err != nil {
		t.Fatalf("HeadObject: %v", err)
	}
	if info.Exists {
		t.Fatal("missing object reported as existing")
	}
}

func TestMultipart(t *testing.T) {
	const uploadID = "u+/="
	var (
		mu           sync.Mutex
		completeBody string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case r.Method == http.MethodPost && hasQueryKey(q, "uploads"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<?xml version="1.0"?><InitiateMultipartUploadResult><UploadId>u+/=</UploadId></InitiateMultipartUploadResult>`))
		case r.Method == http.MethodPut && q.Get("partNumber") != "":
			if got := q.Get("uploadId"); got != uploadID {
				t.Errorf("uploadId = %q, want %q", got, uploadID)
			}
			body, _ := io.ReadAll(r.Body)
			if string(body) != "part-data" {
				t.Errorf("part body = %q", body)
			}
			w.Header().Set("ETag", `"part-1"`)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && q.Get("uploadId") != "":
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			completeBody = string(body)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<CompleteMultipartUploadResult><ETag>"final-etag"</ETag></CompleteMultipartUploadResult>`))
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(srv.Close)

	client := testS3Client(t, srv)
	ctx := context.Background()
	gotUploadID, err := client.CreateMultipartUpload(ctx, "key=1", map[string]string{"sha256": "x"}, "text/plain")
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	if gotUploadID != uploadID {
		t.Fatalf("upload id = %q", gotUploadID)
	}
	etag, err := client.UploadPart(ctx, "key=1", gotUploadID, 1, []byte("part-data"))
	if err != nil {
		t.Fatalf("UploadPart: %v", err)
	}
	if etag != `"part-1"` {
		t.Fatalf("part etag = %q", etag)
	}
	finalETag, err := client.CompleteMultipartUpload(ctx, "key=1", gotUploadID, []CompletedPart{{PartNumber: 1, ETag: etag}})
	if err != nil {
		t.Fatalf("CompleteMultipartUpload: %v", err)
	}
	if finalETag != `"final-etag"` {
		t.Fatalf("final etag = %q", finalETag)
	}
	mu.Lock()
	completed := completeBody
	mu.Unlock()
	var complete struct {
		Parts []struct {
			PartNumber int    `xml:"PartNumber"`
			ETag       string `xml:"ETag"`
		} `xml:"Part"`
	}
	if err := xml.Unmarshal([]byte(completed), &complete); err != nil {
		t.Fatalf("complete XML = %q: %v", completed, err)
	}
	if len(complete.Parts) != 1 || complete.Parts[0].PartNumber != 1 || complete.Parts[0].ETag != `"part-1"` {
		t.Fatalf("complete XML = %q, parsed = %+v", completed, complete)
	}
}

func TestObjectURLEncodesEquals(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	client := testS3Client(t, srv)

	u := client.objectURL("key=1", nil)
	if !strings.Contains(u.String(), "/b/key%3D1") {
		t.Fatalf("object URL = %q, want encoded '='", u.String())
	}
	if got, want := canonicalURI(u), "/b/key%3D1"; got != want {
		t.Fatalf("canonical URI = %q, want %q", got, want)
	}
}

func hasQueryKey(values url.Values, key string) bool {
	_, ok := values[key]
	return ok
}

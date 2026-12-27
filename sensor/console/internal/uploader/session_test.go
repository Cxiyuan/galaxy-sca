package uploader

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
)

type fakeS3 struct {
	mu          sync.Mutex
	objects     map[string][]byte
	partBodies  []string
	completeXML string
	puts        int
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	switch {
	case r.Method == http.MethodHead:
		f.mu.Lock()
		data, ok := f.objects[r.URL.Path]
		f.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`<Error><Code>NoSuchKey</Code></Error>`))
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(http.StatusOK)

	case r.Method == http.MethodPost && hasQueryKey(q, "uploads"):
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<InitiateMultipartUploadResult><UploadId>u1</UploadId></InitiateMultipartUploadResult>`))

	case r.Method == http.MethodPut && q.Get("partNumber") != "":
		data, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.partBodies = append(f.partBodies, string(data))
		f.mu.Unlock()
		w.Header().Set("ETag", fmt.Sprintf(`"part-%s"`, q.Get("partNumber")))
		w.WriteHeader(http.StatusOK)

	case r.Method == http.MethodPost && q.Get("uploadId") != "":
		data, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.completeXML = string(data)
		f.mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<CompleteMultipartUploadResult><ETag>"final"</ETag></CompleteMultipartUploadResult>`))

	case r.Method == http.MethodPut:
		data, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.objects[r.URL.Path] = data
		f.puts++
		f.mu.Unlock()
		w.Header().Set("ETag", `"etag"`)
		w.WriteHeader(http.StatusOK)

	case r.Method == http.MethodGet:
		f.mu.Lock()
		data, ok := f.objects[r.URL.Path]
		f.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(data)

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (f *fakeS3) object(path string) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]byte(nil), f.objects[path]...)
}

func (f *fakeS3) setObject(path string, data []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.objects[path] = append([]byte(nil), data...)
}

func (f *fakeS3) putCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.puts
}

func (f *fakeS3) parts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.partBodies...)
}

func (f *fakeS3) complete() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.completeXML
}

func newFakeS3(t *testing.T) (*S3Client, *fakeS3) {
	t.Helper()
	fake := &fakeS3{objects: map[string][]byte{}}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	return testS3Client(t, srv), fake
}

func newTestSession(t *testing.T, client *S3Client, partSize int64) (*bodySession, string) {
	t.Helper()
	meta := validBodyStart()
	key := "v1/date=2026-12-27/sensor=sensor-1/tx=tx-1/dir=req/part=0/" + meta.BodyID + ".bin"
	return newBodySession(meta, key, client, SessionConfig{
		PartSize:       partSize,
		MaxBodyBytes:   16,
		RetentionClass: "standard",
	}), key
}

func TestSessionSinglePut(t *testing.T) {
	client, fake := newFakeS3(t)
	sess, key := newTestSession(t, client, 8)
	data := []byte("hello")

	if err := sess.Write(context.Background(), 0, data); err != nil {
		t.Fatalf("Write: %v", err)
	}
	res := sess.Finish(context.Background(), BodyEnd{
		Offset:      uint64(len(data)),
		BodySHA256:  sha256Hex(data),
		DecodedSize: uint64(len(data)),
		Complete:    true,
	})
	if res.Status != AckStatusStored {
		t.Fatalf("status = %q, error = %q", res.Status, res.Error)
	}
	if res.Size != uint64(len(data)) || res.SHA256 != sha256Hex(data) {
		t.Fatalf("result = %+v", res)
	}
	if res.BodyRef != "s3://b/"+key {
		t.Fatalf("body_ref = %q", res.BodyRef)
	}
	if res.ManifestKey != "v1/manifests/"+sess.meta.BodyID+".json" {
		t.Fatalf("manifest_key = %q", res.ManifestKey)
	}
	if got := string(fake.object("/b/" + key)); got != "hello" {
		t.Fatalf("stored body = %q", got)
	}
	if len(fake.object("/b/"+res.ManifestKey)) == 0 {
		t.Fatal("manifest was not written")
	}
}

func TestSessionRejectsOversizedBody(t *testing.T) {
	client, fake := newFakeS3(t)
	meta := validBodyStart()
	key := "v1/date=2026-12-27/sensor=sensor-1/tx=tx-1/dir=req/part=0/" + meta.BodyID + ".bin"
	sess := newBodySession(meta, key, client, SessionConfig{
		PartSize:     8,
		MaxBodyBytes: 4,
	})

	err := sess.Write(context.Background(), 0, []byte("hello"))
	if !errors.Is(err, errBodyTooLarge) {
		t.Fatalf("Write() error = %v, want errBodyTooLarge", err)
	}
	if fake.putCount() != 0 {
		t.Fatalf("oversized body wrote %d objects", fake.putCount())
	}
}

func TestSessionMultipart(t *testing.T) {
	client, fake := newFakeS3(t)
	sess, _ := newTestSession(t, client, 5)
	data := []byte("hello world!")

	if err := sess.Write(context.Background(), 0, data); err != nil {
		t.Fatalf("Write: %v", err)
	}
	res := sess.Finish(context.Background(), BodyEnd{
		Offset:      uint64(len(data)),
		BodySHA256:  sha256Hex(data),
		DecodedSize: uint64(len(data)),
		Complete:    true,
	})
	if res.Status != AckStatusStored {
		t.Fatalf("status = %q, error = %q", res.Status, res.Error)
	}
	parts := fake.parts()
	if len(parts) != 3 {
		t.Fatalf("parts = %d, want 3 (%q)", len(parts), parts)
	}
	if parts[0] != "hello" || parts[1] != " worl" || parts[2] != "d!" {
		t.Fatalf("part bodies = %q", parts)
	}
	if fake.complete() == "" {
		t.Fatal("complete multipart was not called")
	}
	if res.ETag != `"final"` {
		t.Fatalf("etag = %q", res.ETag)
	}
}

func TestSessionSHA256Mismatch(t *testing.T) {
	client, fake := newFakeS3(t)
	sess, _ := newTestSession(t, client, 8)
	data := []byte("hello")

	if err := sess.Write(context.Background(), 0, data); err != nil {
		t.Fatalf("Write: %v", err)
	}
	res := sess.Finish(context.Background(), BodyEnd{
		Offset:      uint64(len(data)),
		BodySHA256:  sha256Hex([]byte("world")),
		DecodedSize: uint64(len(data)),
		Complete:    true,
	})
	if res.Status != AckStatusFailed {
		t.Fatalf("status = %q", res.Status)
	}
	if res.Error != "sha256_mismatch" {
		t.Fatalf("error = %q, want sha256_mismatch", res.Error)
	}
	if fake.putCount() != 0 {
		t.Fatalf("unexpected PUTs: %d", fake.putCount())
	}
}

func TestSessionCleanPrefix(t *testing.T) {
	client, fake := newFakeS3(t)
	sess, _ := newTestSession(t, client, 8)
	data := []byte("hello")

	if err := sess.Write(context.Background(), 0, data); err != nil {
		t.Fatalf("Write: %v", err)
	}
	res := sess.Finish(context.Background(), BodyEnd{
		Offset:      uint64(len(data)),
		BodySHA256:  sha256Hex(data),
		DecodedSize: uint64(len(data)),
		Complete:    true,
		Truncated:   true,
	})
	if res.Status != AckStatusPartial {
		t.Fatalf("status = %q, want partial", res.Status)
	}
	if fake.putCount() != 2 {
		t.Fatalf("PUTs = %d, want body+manifest", fake.putCount())
	}
	found := false
	for _, warning := range res.Warnings {
		if warning == "truncated" {
			found = true
		}
	}
	if !found {
		t.Fatalf("warnings = %q", res.Warnings)
	}
}

func TestSessionIdempotentExisting(t *testing.T) {
	client, fake := newFakeS3(t)
	sess, key := newTestSession(t, client, 8)
	data := []byte("hello")
	fake.setObject("/b/"+key, data)

	manifest := objectMetaSidecar{
		BodyID: sess.meta.BodyID,
		SHA256: sha256Hex(data),
		Size:   uint64(len(data)),
		Status: AckStatusStored,
	}
	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	fake.setObject("/b/v1/manifests/"+sess.meta.BodyID+".json", manifestJSON)

	if err := sess.Write(context.Background(), 0, data); err != nil {
		t.Fatalf("Write: %v", err)
	}
	res := sess.Finish(context.Background(), BodyEnd{
		Offset:      uint64(len(data)),
		BodySHA256:  sha256Hex(data),
		DecodedSize: uint64(len(data)),
		Complete:    true,
	})
	if res.Status != AckStatusStored {
		t.Fatalf("status = %q, error = %q", res.Status, res.Error)
	}
	if fake.putCount() != 0 {
		t.Fatalf("idempotent replay wrote %d objects", fake.putCount())
	}
}

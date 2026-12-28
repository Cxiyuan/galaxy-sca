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
	"strings"
	"sync"
	"testing"
)

type fakeS3 struct {
	mu           sync.Mutex
	objects      map[string][]byte
	objectMeta   map[string]http.Header
	uploads      map[string][][]byte
	partBodies   []string
	completeXML  string
	puts         int
	failComplete bool
	failManifest bool
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	switch {
	case r.Method == http.MethodHead:
		f.mu.Lock()
		data, ok := f.objects[r.URL.Path]
		meta := f.objectMeta[r.URL.Path].Clone()
		f.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`<Error><Code>NoSuchKey</Code></Error>`))
			return
		}
		for k, vs := range meta {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(http.StatusOK)

	case r.Method == http.MethodPost && hasQueryKey(q, "uploads"):
		f.mu.Lock()
		f.uploads["u1"] = nil
		f.mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<InitiateMultipartUploadResult><UploadId>u1</UploadId></InitiateMultipartUploadResult>`))

	case r.Method == http.MethodPut && q.Get("partNumber") != "":
		data, _ := io.ReadAll(r.Body)
		uploadID := q.Get("uploadId")
		f.mu.Lock()
		f.partBodies = append(f.partBodies, string(data))
		f.uploads[uploadID] = append(f.uploads[uploadID], data)
		f.mu.Unlock()
		w.Header().Set("ETag", fmt.Sprintf(`"part-%s"`, q.Get("partNumber")))
		w.WriteHeader(http.StatusOK)

	case r.Method == http.MethodPost && q.Get("uploadId") != "":
		uploadID := q.Get("uploadId")
		data, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.completeXML = string(data)
		var completed []byte
		for _, part := range f.uploads[uploadID] {
			completed = append(completed, part...)
		}
		f.objects[r.URL.Path] = completed
		delete(f.uploads, uploadID)
		fail := f.failComplete
		f.failComplete = false
		f.mu.Unlock()
		if fail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<CompleteMultipartUploadResult><ETag>"final"</ETag></CompleteMultipartUploadResult>`))

	case r.Method == http.MethodPut:
		data, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		if f.failManifest && strings.HasPrefix(r.URL.Path, "/b/v1/manifests/") {
			f.mu.Unlock()
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		f.objects[r.URL.Path] = data
		meta := make(http.Header)
		for k, vs := range r.Header {
			if strings.HasPrefix(strings.ToLower(k), "x-amz-meta-") {
				for _, v := range vs {
					meta.Add(k, v)
				}
			}
		}
		f.objectMeta[r.URL.Path] = meta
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
	fake := &fakeS3{
		objects:    map[string][]byte{},
		objectMeta: map[string]http.Header{},
		uploads:    map[string][][]byte{},
	}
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
	var manifest objectMetaSidecar
	if err := json.Unmarshal(fake.object("/b/"+res.ManifestKey), &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if manifest.SchemaVersion != "galaxy-body-m1" {
		t.Fatalf("manifest schema_version = %q, want galaxy-body-m1", manifest.SchemaVersion)
	}
	if !manifest.Final {
		t.Fatal("manifest final = false, want true")
	}
	if manifest.Status != AckStatusStored || manifest.SHA256 != sha256Hex(data) || manifest.Size != uint64(len(data)) {
		t.Fatalf("manifest status/sha/size = %q/%q/%d", manifest.Status, manifest.SHA256, manifest.Size)
	}
	if manifest.Bucket != "b" || manifest.Key != key || manifest.ManifestKey != res.ManifestKey {
		t.Fatalf("manifest body location = %q/%q/%q", manifest.Bucket, manifest.Key, manifest.ManifestKey)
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

func TestSessionMaxBodyExactCap(t *testing.T) {
	client, fake := newFakeS3(t)
	meta := validBodyStart()
	key := "v1/date=2026-12-27/sensor=sensor-1/tx=tx-1/dir=req/part=0/" + meta.BodyID + ".bin"
	sess := newBodySession(meta, key, client, SessionConfig{
		PartSize:       8,
		MaxBodyBytes:   5,
		RetentionClass: "standard",
	})

	if err := sess.Write(context.Background(), 0, []byte("hello")); err != nil {
		t.Fatalf("Write() at exact cap: %v", err)
	}
	res := sess.Finish(context.Background(), BodyEnd{
		Offset:      5,
		BodySHA256:  sha256Hex([]byte("hello")),
		DecodedSize: 5,
		Complete:    true,
	})
	if res.Status != AckStatusStored {
		t.Fatalf("status = %q, error = %q", res.Status, res.Error)
	}
	if got := string(fake.object("/b/" + key)); got != "hello" {
		t.Fatalf("stored body = %q", got)
	}
}

func TestSessionManifestFailureFailsAndReplaySelfHeals(t *testing.T) {
	client, fake := newFakeS3(t)
	client.cfg.MaxAttempts = 1
	sess, key := newTestSession(t, client, 8)
	data := []byte("hello")
	fake.failManifest = true

	if err := sess.Write(context.Background(), 0, data); err != nil {
		t.Fatalf("Write: %v", err)
	}
	res := sess.Finish(context.Background(), BodyEnd{
		Offset:      uint64(len(data)),
		BodySHA256:  sha256Hex(data),
		DecodedSize: uint64(len(data)),
		Complete:    true,
	})
	if res.Status != AckStatusFailed || !strings.Contains(res.Error, "meta_sidecar_failed") {
		t.Fatalf("first Finish result = %+v, want meta_sidecar_failed", res)
	}
	if !res.Retryable {
		t.Fatalf("first Finish retryable = false, want true")
	}

	fake.failManifest = false
	replay := newBodySession(sess.meta, key, client, SessionConfig{
		PartSize:       8,
		MaxBodyBytes:   16,
		RetentionClass: "standard",
	})
	if err := replay.Write(context.Background(), 0, data); err != nil {
		t.Fatalf("replay Write: %v", err)
	}
	res = replay.Finish(context.Background(), BodyEnd{
		Offset:      uint64(len(data)),
		BodySHA256:  sha256Hex(data),
		DecodedSize: uint64(len(data)),
		Complete:    true,
	})
	if res.Status != AckStatusStored {
		t.Fatalf("replay status = %q, error = %q", res.Status, res.Error)
	}
	var manifest objectMetaSidecar
	if err := json.Unmarshal(fake.object("/b/"+res.ManifestKey), &manifest); err != nil {
		t.Fatalf("decode replay manifest: %v", err)
	}
	if !manifest.Final || manifest.Status != AckStatusStored {
		t.Fatalf("replay manifest = final:%v status:%q", manifest.Final, manifest.Status)
	}
}

func TestSessionRecoversLostMultipartComplete(t *testing.T) {
	client, fake := newFakeS3(t)
	client.cfg.MaxAttempts = 1
	sess, _ := newTestSession(t, client, 5)
	data := []byte("hello world!")
	fake.failComplete = true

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
	found := false
	for _, warning := range res.Warnings {
		if warning == "complete_recovered" {
			found = true
		}
	}
	if !found {
		t.Fatalf("warnings = %q, want complete_recovered", res.Warnings)
	}
	var manifest objectMetaSidecar
	if err := json.Unmarshal(fake.object("/b/"+res.ManifestKey), &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if !manifest.Final || manifest.SHA256 != sha256Hex(data) || manifest.Size != uint64(len(data)) {
		t.Fatalf("manifest = final:%v sha:%q size:%d", manifest.Final, manifest.SHA256, manifest.Size)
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
	sess, key := newTestSession(t, client, 8)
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
	if res.Bucket != "b" || res.Key != key {
		t.Fatalf("failed result body location = %q/%q, want b/%s", res.Bucket, res.Key, key)
	}
	if fake.putCount() != 0 {
		t.Fatalf("unexpected PUTs: %d", fake.putCount())
	}
}

func TestSessionBodyIDConflictIncludesBodyLocation(t *testing.T) {
	client, fake := newFakeS3(t)
	sess, key := newTestSession(t, client, 8)
	data := []byte("hello")
	fake.setObject("/b/"+key, []byte("other"))

	if err := sess.Write(context.Background(), 0, data); err != nil {
		t.Fatalf("Write: %v", err)
	}
	res := sess.Finish(context.Background(), BodyEnd{
		Offset:      uint64(len(data)),
		BodySHA256:  sha256Hex(data),
		DecodedSize: uint64(len(data)),
		Complete:    true,
	})
	if res.Status != AckStatusFailed || !strings.Contains(res.Error, "body_id_conflict") {
		t.Fatalf("result = %+v, want body_id_conflict", res)
	}
	if res.Bucket != "b" || res.Key != key {
		t.Fatalf("failed result body location = %q/%q, want b/%s", res.Bucket, res.Key, key)
	}
}

func TestSessionAbortedIncludesBodyLocation(t *testing.T) {
	client, _ := newFakeS3(t)
	sess, key := newTestSession(t, client, 8)
	sess.Abort(context.Background())

	res := sess.Finish(context.Background(), BodyEnd{})
	if res.Status != AckStatusFailed || res.Error != "session_aborted" {
		t.Fatalf("result = %+v, want session_aborted", res)
	}
	if res.Bucket != "b" || res.Key != key {
		t.Fatalf("failed result body location = %q/%q, want b/%s", res.Bucket, res.Key, key)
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
		Final:  true,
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

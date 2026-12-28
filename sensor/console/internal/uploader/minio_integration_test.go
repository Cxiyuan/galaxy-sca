package uploader

// MinIO/S3 integration harness for P2-8.
//
// These tests are opt-in and skip unless a real MinIO/S3 endpoint is
// configured. The normal `go test ./console/...` path therefore stays
// hermetic. Example:
//
//	GALAXY_BODY_TEST_S3_ENDPOINT=https://minio.example:9000 \
//	GALAXY_BODY_TEST_S3_BUCKET=galaxy-bodies-it \
//	GALAXY_BODY_TEST_S3_ACCESS_KEY=... \
//	GALAXY_BODY_TEST_S3_SECRET_KEY=... \
//	GALAXY_BODY_TEST_S3_CA_FILE=/path/minio-ca.pem \
//	go test ./console/internal/uploader -run '^TestMinIOIntegration' -count=1
//
// Optional:
//   GALAXY_BODY_TEST_S3_REGION (default us-east-1)
//   GALAXY_BODY_TEST_S3_PATH_STYLE (default true)
//   GALAXY_BODY_TEST_S3_SSE (AES256/aws:kms; default empty)
//   GALAXY_BODY_TEST_S3_TIMEOUT (default 30s)
//   GALAXY_BODY_TEST_REQUIRE_TLS=1 (fail if endpoint is http)
//   GALAXY_BODY_TEST_REQUIRE_PATH_STYLE=1 (fail if virtual-host style)
//
// The harness never deletes objects; point it at a disposable MinIO bucket.
// Bucket prerequisites: private bucket, lifecycle expiration (e.g. 1 day) and
// abort-incomplete-multipart (e.g. 1 day); no versioning required. Expected
// runtime against a local MinIO is roughly 15-45s (the 17 MiB multipart and
// Complete-loss recovery cases dominate); allow up to 2 minutes in CI.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type integrationEnv struct {
	endpoint  *url.URL
	bucket    string
	region    string
	accessKey string
	secretKey string
	caFile    string
	sse       string
	pathStyle bool
	timeout   time.Duration
}

func loadIntegrationEnv(t *testing.T) integrationEnv {
	t.Helper()
	endpointRaw := strings.TrimSpace(os.Getenv("GALAXY_BODY_TEST_S3_ENDPOINT"))
	bucket := strings.TrimSpace(os.Getenv("GALAXY_BODY_TEST_S3_BUCKET"))
	accessKey := strings.TrimSpace(os.Getenv("GALAXY_BODY_TEST_S3_ACCESS_KEY"))
	secretKey := strings.TrimSpace(os.Getenv("GALAXY_BODY_TEST_S3_SECRET_KEY"))
	if endpointRaw == "" || bucket == "" || accessKey == "" || secretKey == "" {
		t.Skip("set GALAXY_BODY_TEST_S3_ENDPOINT/BUCKET/ACCESS_KEY/SECRET_KEY to run MinIO integration tests")
	}

	endpoint, err := url.Parse(endpointRaw)
	if err != nil {
		t.Fatalf("parse GALAXY_BODY_TEST_S3_ENDPOINT: %v", err)
	}
	if endpoint.Scheme != "http" && endpoint.Scheme != "https" {
		t.Fatalf("integration endpoint scheme must be http or https, got %q", endpoint.Scheme)
	}
	if os.Getenv("GALAXY_BODY_TEST_REQUIRE_TLS") == "1" && endpoint.Scheme != "https" {
		t.Fatalf("GALAXY_BODY_TEST_REQUIRE_TLS=1 requires an https endpoint, got %s", endpoint.Scheme)
	}

	pathStyle := true
	if raw := strings.TrimSpace(os.Getenv("GALAXY_BODY_TEST_S3_PATH_STYLE")); raw != "" {
		pathStyle, err = strconv.ParseBool(raw)
		if err != nil {
			t.Fatalf("GALAXY_BODY_TEST_S3_PATH_STYLE: %v", err)
		}
	}
	if os.Getenv("GALAXY_BODY_TEST_REQUIRE_PATH_STYLE") == "1" && !pathStyle {
		t.Fatal("GALAXY_BODY_TEST_REQUIRE_PATH_STYLE=1 requires path-style addressing")
	}

	timeout := 30 * time.Second
	if raw := strings.TrimSpace(os.Getenv("GALAXY_BODY_TEST_S3_TIMEOUT")); raw != "" {
		timeout, err = time.ParseDuration(raw)
		if err != nil {
			t.Fatalf("GALAXY_BODY_TEST_S3_TIMEOUT: %v", err)
		}
	}

	return integrationEnv{
		endpoint:  endpoint,
		bucket:    bucket,
		region:    integrationEnvOrDefault("GALAXY_BODY_TEST_S3_REGION", "us-east-1"),
		accessKey: accessKey,
		secretKey: secretKey,
		caFile:    strings.TrimSpace(os.Getenv("GALAXY_BODY_TEST_S3_CA_FILE")),
		sse:       strings.TrimSpace(os.Getenv("GALAXY_BODY_TEST_S3_SSE")),
		pathStyle: pathStyle,
		timeout:   timeout,
	}
}

func integrationEnvOrDefault(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func newIntegrationTransport(t *testing.T, env integrationEnv) *http.Transport {
	t.Helper()
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if env.caFile != "" {
		pem, err := os.ReadFile(env.caFile)
		if err != nil {
			t.Fatalf("read integration CA file: %v", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			t.Fatalf("integration CA file %s contains no certificates", env.caFile)
		}
		tlsConfig.RootCAs = pool
	}
	transport := &http.Transport{
		TLSClientConfig:       tlsConfig,
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	return transport
}

func newIntegrationS3Client(t *testing.T, env integrationEnv, transport http.RoundTripper) *S3Client {
	t.Helper()
	client, err := NewS3Client(S3Config{
		Endpoint:   env.endpoint,
		Bucket:     env.bucket,
		Region:     env.region,
		PathStyle:  env.pathStyle,
		SSE:        env.sse,
		HTTPClient: &http.Client{Transport: transport, Timeout: env.timeout},
		Signer: SigV4Signer{
			Credentials: Credentials{AccessKeyID: env.accessKey, SecretAccessKey: env.secretKey},
			Region:      env.region,
		},
		MaxAttempts: 5,
		BaseBackoff: 50 * time.Millisecond,
		MaxBackoff:  500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewS3Client: %v", err)
	}
	return client
}

func newIntegrationClient(t *testing.T) (*S3Client, integrationEnv) {
	t.Helper()
	env := loadIntegrationEnv(t)
	transport := newIntegrationTransport(t, env)
	client := newIntegrationS3Client(t, env, transport)
	t.Logf("MinIO integration endpoint=%s bucket=%s path_style=%v tls=%v",
		env.endpoint.Redacted(), env.bucket, env.pathStyle, env.endpoint.Scheme == "https")
	return client, env
}

func integrationRandomHex(t *testing.T, n int) string {
	t.Helper()
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("random: %v", err)
	}
	return hex.EncodeToString(buf)
}

func integrationPayload(n int) []byte {
	const pattern = "galaxy-body-integration-0123456789abcdef"
	out := make([]byte, n)
	for i := range out {
		out[i] = pattern[i%len(pattern)]
	}
	return out
}

func integrationMeta(t *testing.T, declared int) BodyStart {
	t.Helper()
	sensorID := "it-" + integrationRandomHex(t, 8)
	uid := "CIt" + integrationRandomHex(t, 8)
	transDepth := uint32(1)
	isOrig := true
	partSeq := uint32(0)
	orig := "F"
	if isOrig {
		orig = "T"
	}
	bodyID := sha256Hex([]byte(fmt.Sprintf("gscb1|%s|%s|%d|%s|%d", sensorID, uid, transDepth, orig, partSeq)))
	return BodyStart{
		BodyID:        bodyID,
		TxKey:         fmt.Sprintf("%s:%s:%d", sensorID, uid, transDepth),
		SensorID:      sensorID,
		UID:           uid,
		TransDepth:    transDepth,
		IsOrig:        isOrig,
		PartSeq:       partSeq,
		HTTPVersion:   "HTTP/1.1",
		Method:        "POST",
		URIRaw:        "/integration",
		ContentType:   "application/octet-stream",
		BodyScope:     ScopeFull,
		StartedTS:     float64(time.Now().UnixNano()) / float64(time.Second),
		CapturePolicy: "integration",
		DeclaredLen:   uint64(declared),
		Decoded:       true,
	}
}

func integrationKey(t *testing.T, meta BodyStart) string {
	t.Helper()
	started, err := bodyStartTime(meta.StartedTS)
	if err != nil {
		t.Fatalf("bodyStartTime: %v", err)
	}
	key, err := BuildObjectKey(meta, started)
	if err != nil {
		t.Fatalf("BuildObjectKey: %v", err)
	}
	return key
}

func integrationEnd(payload []byte) BodyEnd {
	return BodyEnd{
		Offset:      uint64(len(payload)),
		BodySHA256:  sha256Hex(payload),
		DecodedSize: uint64(len(payload)),
		Complete:    true,
	}
}

func integrationContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel)
	return ctx
}

func integrationVerifyObject(t *testing.T, ctx context.Context, client *S3Client, key string, payload []byte) {
	t.Helper()
	info, err := client.HeadObject(ctx, key)
	if err != nil {
		t.Fatalf("HeadObject(%s): %v", key, err)
	}
	if !info.Exists || info.Size != int64(len(payload)) {
		t.Fatalf("object %s info = %+v, want size %d", key, info, len(payload))
	}
	data, err := client.GetObject(ctx, key, int64(len(payload))+1)
	if err != nil {
		t.Fatalf("GetObject(%s): %v", key, err)
	}
	if !bytes.Equal(data, payload) {
		t.Fatalf("object %s bytes differ: got %d, want %d", key, len(data), len(payload))
	}
}

func integrationManifest(t *testing.T, ctx context.Context, client *S3Client, meta BodyStart) objectMetaSidecar {
	t.Helper()
	data, err := client.GetObject(ctx, manifestPrefix+meta.BodyID+".json", 64<<10)
	if err != nil {
		t.Fatalf("read manifest for %s: %v", meta.BodyID, err)
	}
	var manifest objectMetaSidecar
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatalf("decode manifest for %s: %v", meta.BodyID, err)
	}
	return manifest
}

func integrationRequireManifestMissing(t *testing.T, ctx context.Context, client *S3Client, meta BodyStart) {
	t.Helper()
	_, err := client.GetObject(ctx, manifestPrefix+meta.BodyID+".json", 64<<10)
	if err == nil {
		t.Fatalf("manifest for %s unexpectedly exists", meta.BodyID)
	}
	var s3err *S3Error
	if !errors.As(err, &s3err) || s3err.StatusCode != http.StatusNotFound {
		t.Fatalf("manifest read error = %v, want 404", err)
	}
}

func requireIntegrationStored(t *testing.T, res UploadResult) {
	t.Helper()
	if res.Status != AckStatusStored {
		t.Fatalf("status = %q, error = %q, warnings = %v", res.Status, res.Error, res.Warnings)
	}
}

func integrationHasWarning(warnings []string, want string) bool {
	for _, warning := range warnings {
		if warning == want {
			return true
		}
	}
	return false
}

func TestMinIOIntegrationSinglePut(t *testing.T) {
	client, env := newIntegrationClient(t)
	ctx := integrationContext(t)

	payload := integrationPayload(256 << 10)
	meta := integrationMeta(t, len(payload))
	key := integrationKey(t, meta)
	sess := newBodySession(meta, key, client, SessionConfig{
		PartSize:       8 << 20,
		MaxBodyBytes:   32 << 20,
		RetentionClass: "integration",
	})
	if err := sess.Write(ctx, 0, payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	res := sess.Finish(ctx, integrationEnd(payload))
	requireIntegrationStored(t, res)
	integrationVerifyObject(t, ctx, client, key, payload)

	manifest := integrationManifest(t, ctx, client, meta)
	if manifest.SchemaVersion != BodySchemaVersion {
		t.Fatalf("schema_version = %q, want %q", manifest.SchemaVersion, BodySchemaVersion)
	}
	if !manifest.Final || manifest.Status != AckStatusStored {
		t.Fatalf("manifest final/status = %v/%q", manifest.Final, manifest.Status)
	}
	if manifest.BodyID != meta.BodyID || manifest.SHA256 != sha256Hex(payload) || manifest.Size != uint64(len(payload)) {
		t.Fatalf("manifest identity/hash/size = %+v", manifest)
	}
	if manifest.Bucket != env.bucket || manifest.Key != key {
		t.Fatalf("manifest body location = %q/%q, want %q/%q", manifest.Bucket, manifest.Key, env.bucket, key)
	}
	if manifest.ManifestKey != manifestPrefix+meta.BodyID+".json" {
		t.Fatalf("manifest key = %q", manifest.ManifestKey)
	}
}

func TestMinIOIntegrationMultipart(t *testing.T) {
	client, _ := newIntegrationClient(t)
	ctx := integrationContext(t)

	payload := integrationPayload(17 << 20)
	meta := integrationMeta(t, len(payload))
	key := integrationKey(t, meta)
	sess := newBodySession(meta, key, client, SessionConfig{
		PartSize:       8 << 20,
		MaxBodyBytes:   32 << 20,
		RetentionClass: "integration",
	})
	if err := sess.Write(ctx, 0, payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	end := integrationEnd(payload)

	pending := sess.result(manifestStatusPending, "")
	if err := sess.writeManifest(ctx, pending, end, false); err != nil {
		t.Fatalf("write pending manifest: %v", err)
	}
	pendingManifest := integrationManifest(t, ctx, client, meta)
	if pendingManifest.Final || pendingManifest.Status != manifestStatusPending {
		t.Fatalf("pending manifest final/status = %v/%q", pendingManifest.Final, pendingManifest.Status)
	}

	res := sess.Finish(ctx, end)
	requireIntegrationStored(t, res)
	integrationVerifyObject(t, ctx, client, key, payload)
	finalManifest := integrationManifest(t, ctx, client, meta)
	if !finalManifest.Final || finalManifest.Status != AckStatusStored {
		t.Fatalf("final manifest final/status = %v/%q", finalManifest.Final, finalManifest.Status)
	}
	if finalManifest.SHA256 != sha256Hex(payload) || finalManifest.Size != uint64(len(payload)) {
		t.Fatalf("final manifest hash/size = %+v", finalManifest)
	}
}

func TestMinIOIntegrationIdempotency(t *testing.T) {
	client, env := newIntegrationClient(t)
	ctx := integrationContext(t)

	payload := integrationPayload(128 << 10)
	meta := integrationMeta(t, len(payload))
	key := integrationKey(t, meta)
	first := newBodySession(meta, key, client, SessionConfig{
		PartSize:       8 << 20,
		MaxBodyBytes:   32 << 20,
		RetentionClass: "integration",
	})
	if err := first.Write(ctx, 0, payload); err != nil {
		t.Fatalf("first Write: %v", err)
	}
	requireIntegrationStored(t, first.Finish(ctx, integrationEnd(payload)))

	// A fresh client simulates an uploader restart; the object and manifest
	// must make the replay idempotent.
	restarted := newIntegrationS3Client(t, env, newIntegrationTransport(t, env))
	replay := newBodySession(meta, key, restarted, SessionConfig{
		PartSize:       8 << 20,
		MaxBodyBytes:   32 << 20,
		RetentionClass: "integration",
	})
	if err := replay.Write(ctx, 0, payload); err != nil {
		t.Fatalf("replay Write: %v", err)
	}
	replayRes := replay.Finish(ctx, integrationEnd(payload))
	requireIntegrationStored(t, replayRes)
	if !integrationHasWarning(replayRes.Warnings, "idempotent_replay") {
		t.Fatalf("replay warnings = %v, want idempotent_replay", replayRes.Warnings)
	}

	conflictPayload := integrationPayload(len(payload))
	conflictPayload[len(conflictPayload)-1] ^= 0xff
	conflict := newBodySession(meta, key, client, SessionConfig{
		PartSize:       8 << 20,
		MaxBodyBytes:   32 << 20,
		RetentionClass: "integration",
	})
	if err := conflict.Write(ctx, 0, conflictPayload); err != nil {
		t.Fatalf("conflict Write: %v", err)
	}
	conflictRes := conflict.Finish(ctx, integrationEnd(conflictPayload))
	if conflictRes.Status != AckStatusFailed || !strings.Contains(conflictRes.Error, "body_id_conflict") {
		t.Fatalf("conflict status/error = %q/%q", conflictRes.Status, conflictRes.Error)
	}
}

type integrationFaultTransport struct {
	base http.RoundTripper

	mu              sync.Mutex
	failHead503     int
	failPutReset    int
	failHeadTimeout int
	dropComplete    bool
	part503         map[string]int
	partReset       map[string]int
	partAlways503   map[string]bool
	failManifest503 int
	abortCalls      int
}

func (f *integrationFaultTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()

	partNumber := req.URL.Query().Get("partNumber")
	if req.Method == http.MethodPut && partNumber != "" {
		if f.partAlways503[partNumber] {
			f.mu.Unlock()
			return integrationS3ErrorResponse(req, http.StatusServiceUnavailable, "SlowDown"), nil
		}
		if f.part503[partNumber] > 0 {
			f.part503[partNumber]--
			f.mu.Unlock()
			return integrationS3ErrorResponse(req, http.StatusServiceUnavailable, "SlowDown"), nil
		}
		if f.partReset[partNumber] > 0 {
			f.partReset[partNumber]--
			f.mu.Unlock()
			return nil, io.ErrUnexpectedEOF
		}
	}
	if req.Method == http.MethodDelete && req.URL.Query().Get("uploadId") != "" {
		f.abortCalls++
		f.mu.Unlock()
		return f.base.RoundTrip(req)
	}
	if req.Method == http.MethodPut && strings.Contains(req.URL.Path, "/v1/manifests/") && f.failManifest503 > 0 {
		f.failManifest503--
		f.mu.Unlock()
		return integrationS3ErrorResponse(req, http.StatusServiceUnavailable, "SlowDown"), nil
	}

	switch {
	case req.Method == http.MethodHead && f.failHead503 > 0:
		f.failHead503--
		f.mu.Unlock()
		return integrationS3ErrorResponse(req, http.StatusServiceUnavailable, "SlowDown"), nil
	case req.Method == http.MethodHead && f.failHeadTimeout > 0:
		f.failHeadTimeout--
		f.mu.Unlock()
		return nil, context.DeadlineExceeded
	case req.Method == http.MethodPut && f.failPutReset > 0:
		f.failPutReset--
		f.mu.Unlock()
		return nil, io.ErrUnexpectedEOF
	case f.dropComplete && req.Method == http.MethodPost && req.URL.Query().Get("uploadId") != "":
		f.mu.Unlock()
		resp, err := f.base.RoundTrip(req)
		if err != nil {
			return nil, err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return nil, io.ErrUnexpectedEOF
	default:
		f.mu.Unlock()
		return f.base.RoundTrip(req)
	}
}

func (f *integrationFaultTransport) pendingFaults() (head503, putReset, headTimeout int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.failHead503, f.failPutReset, f.failHeadTimeout
}

func (f *integrationFaultTransport) pendingPartFaults() (part503, partReset int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, count := range f.part503 {
		part503 += count
	}
	for _, count := range f.partReset {
		partReset += count
	}
	return part503, partReset
}

func (f *integrationFaultTransport) abortCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.abortCalls
}

func (f *integrationFaultTransport) pendingManifestFaults() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.failManifest503
}

func integrationS3ErrorResponse(req *http.Request, status int, code string) *http.Response {
	body := fmt.Sprintf(`<Error><Code>%s</Code><Message>integration fault</Message></Error>`, code)
	return &http.Response{
		StatusCode:    status,
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        make(http.Header),
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}

func TestMinIOIntegrationRetries(t *testing.T) {
	env := loadIntegrationEnv(t)
	ctx := integrationContext(t)

	payload := integrationPayload(128 << 10)
	meta := integrationMeta(t, len(payload))
	key := integrationKey(t, meta)
	fault := &integrationFaultTransport{
		base:         newIntegrationTransport(t, env),
		failHead503:  1,
		failPutReset: 1,
	}
	client := newIntegrationS3Client(t, env, fault)
	sess := newBodySession(meta, key, client, SessionConfig{
		PartSize:       8 << 20,
		MaxBodyBytes:   32 << 20,
		RetentionClass: "integration",
	})
	if err := sess.Write(ctx, 0, payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	requireIntegrationStored(t, sess.Finish(ctx, integrationEnd(payload)))
	integrationVerifyObject(t, ctx, client, key, payload)
	if head503, putReset, headTimeout := fault.pendingFaults(); head503 != 0 || putReset != 0 || headTimeout != 0 {
		t.Fatalf("unconsumed faults: head503=%d putReset=%d headTimeout=%d", head503, putReset, headTimeout)
	}

	timeoutMeta := integrationMeta(t, len(payload))
	timeoutKey := integrationKey(t, timeoutMeta)
	timeoutFault := &integrationFaultTransport{
		base:            newIntegrationTransport(t, env),
		failHeadTimeout: 1,
	}
	timeoutClient := newIntegrationS3Client(t, env, timeoutFault)
	timeoutSession := newBodySession(timeoutMeta, timeoutKey, timeoutClient, SessionConfig{
		PartSize:       8 << 20,
		MaxBodyBytes:   32 << 20,
		RetentionClass: "integration",
	})
	if err := timeoutSession.Write(ctx, 0, payload); err != nil {
		t.Fatalf("timeout Write: %v", err)
	}
	requireIntegrationStored(t, timeoutSession.Finish(ctx, integrationEnd(payload)))
	integrationVerifyObject(t, ctx, timeoutClient, timeoutKey, payload)
	if _, _, headTimeout := timeoutFault.pendingFaults(); headTimeout != 0 {
		t.Fatalf("unconsumed timeout fault: %d", headTimeout)
	}
}

func TestMinIOIntegrationMultipartPartRetry(t *testing.T) {
	env := loadIntegrationEnv(t)
	ctx := integrationContext(t)

	payload := integrationPayload(17 << 20)
	meta := integrationMeta(t, len(payload))
	key := integrationKey(t, meta)
	fault := &integrationFaultTransport{
		base:    newIntegrationTransport(t, env),
		part503: map[string]int{"1": 1},
	}
	client := newIntegrationS3Client(t, env, fault)
	sess := newBodySession(meta, key, client, SessionConfig{
		PartSize:       8 << 20,
		MaxBodyBytes:   32 << 20,
		RetentionClass: "integration",
	})
	if err := sess.Write(ctx, 0, payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	requireIntegrationStored(t, sess.Finish(ctx, integrationEnd(payload)))
	integrationVerifyObject(t, ctx, client, key, payload)
	if part503, partReset := fault.pendingPartFaults(); part503 != 0 || partReset != 0 {
		t.Fatalf("unconsumed part faults: 503=%d reset=%d", part503, partReset)
	}
}

func TestMinIOIntegrationMultipartAbort(t *testing.T) {
	env := loadIntegrationEnv(t)
	ctx := integrationContext(t)

	payload := integrationPayload(9 << 20)
	meta := integrationMeta(t, len(payload))
	key := integrationKey(t, meta)
	fault := &integrationFaultTransport{
		base:          newIntegrationTransport(t, env),
		partAlways503: map[string]bool{"2": true},
	}
	client := newIntegrationS3Client(t, env, fault)
	sess := newBodySession(meta, key, client, SessionConfig{
		PartSize:       8 << 20,
		MaxBodyBytes:   32 << 20,
		RetentionClass: "integration",
	})
	if err := sess.Write(ctx, 0, payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	res := sess.Finish(ctx, integrationEnd(payload))
	if res.Status != AckStatusFailed || !res.Retryable {
		t.Fatalf("status/retryable = %q/%v, error = %q", res.Status, res.Retryable, res.Error)
	}
	if !strings.Contains(res.Error, "upload_final_part_failed") {
		t.Fatalf("error = %q, want upload_final_part_failed", res.Error)
	}
	if fault.abortCount() == 0 {
		t.Fatal("AbortMultipartUpload was not called")
	}
	info, err := client.HeadObject(ctx, key)
	if err != nil {
		t.Fatalf("HeadObject: %v", err)
	}
	if info.Exists {
		t.Fatalf("aborted multipart left object %s", key)
	}
	integrationRequireManifestMissing(t, ctx, client, meta)
}

func TestMinIOIntegrationManifestFailureReplay(t *testing.T) {
	env := loadIntegrationEnv(t)
	ctx := integrationContext(t)

	payload := integrationPayload(128 << 10)
	meta := integrationMeta(t, len(payload))
	key := integrationKey(t, meta)
	fault := &integrationFaultTransport{
		base:            newIntegrationTransport(t, env),
		failManifest503: 5,
	}
	client := newIntegrationS3Client(t, env, fault)
	sess := newBodySession(meta, key, client, SessionConfig{
		PartSize:       8 << 20,
		MaxBodyBytes:   32 << 20,
		RetentionClass: "integration",
	})
	if err := sess.Write(ctx, 0, payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	res := sess.Finish(ctx, integrationEnd(payload))
	if res.Status != AckStatusFailed || !res.Retryable {
		t.Fatalf("status/retryable = %q/%v, error = %q", res.Status, res.Retryable, res.Error)
	}
	if !strings.Contains(res.Error, "meta_sidecar_failed") {
		t.Fatalf("error = %q, want meta_sidecar_failed", res.Error)
	}
	if fault.pendingManifestFaults() != 0 {
		t.Fatalf("unconsumed manifest faults: %d", fault.pendingManifestFaults())
	}
	info, err := client.HeadObject(ctx, key)
	if err != nil {
		t.Fatalf("HeadObject: %v", err)
	}
	if !info.Exists {
		t.Fatal("body object should exist even though the manifest write failed")
	}
	integrationRequireManifestMissing(t, ctx, client, meta)

	cleanClient := newIntegrationS3Client(t, env, newIntegrationTransport(t, env))
	replay := newBodySession(meta, key, cleanClient, SessionConfig{
		PartSize:       8 << 20,
		MaxBodyBytes:   32 << 20,
		RetentionClass: "integration",
	})
	if err := replay.Write(ctx, 0, payload); err != nil {
		t.Fatalf("replay Write: %v", err)
	}
	replayRes := replay.Finish(ctx, integrationEnd(payload))
	requireIntegrationStored(t, replayRes)
	if !integrationHasWarning(replayRes.Warnings, "idempotent_replay") {
		t.Fatalf("replay warnings = %v, want idempotent_replay", replayRes.Warnings)
	}
	finalManifest := integrationManifest(t, ctx, cleanClient, meta)
	if !finalManifest.Final || finalManifest.Status != AckStatusStored {
		t.Fatalf("final manifest final/status = %v/%q", finalManifest.Final, finalManifest.Status)
	}
}

func TestMinIOIntegrationCompleteLossRecovery(t *testing.T) {
	env := loadIntegrationEnv(t)
	ctx := integrationContext(t)

	payload := integrationPayload(9 << 20)
	meta := integrationMeta(t, len(payload))
	key := integrationKey(t, meta)
	fault := &integrationFaultTransport{
		base:         newIntegrationTransport(t, env),
		dropComplete: true,
	}
	client := newIntegrationS3Client(t, env, fault)
	sess := newBodySession(meta, key, client, SessionConfig{
		PartSize:       8 << 20,
		MaxBodyBytes:   32 << 20,
		RetentionClass: "integration",
	})
	if err := sess.Write(ctx, 0, payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	res := sess.Finish(ctx, integrationEnd(payload))
	requireIntegrationStored(t, res)
	if !integrationHasWarning(res.Warnings, "complete_recovered") {
		t.Fatalf("warnings = %v, want complete_recovered", res.Warnings)
	}
	integrationVerifyObject(t, ctx, client, key, payload)
	finalManifest := integrationManifest(t, ctx, client, meta)
	if !finalManifest.Final || finalManifest.Status != AckStatusStored {
		t.Fatalf("final manifest final/status = %v/%q", finalManifest.Final, finalManifest.Status)
	}
}

func integrationWriteFrame(t *testing.T, conn net.Conn, frameType FrameType, seq uint64, bodyID string, payload any) {
	t.Helper()
	var data []byte
	if payload != nil {
		var err error
		data, err = marshalPayload(payload)
		if err != nil {
			t.Fatalf("marshal frame payload: %v", err)
		}
	}
	frame, err := NewFrame(frameType, seq, bodyID, data)
	if err != nil {
		t.Fatalf("NewFrame: %v", err)
	}
	if err := WriteFrame(conn, frame); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
}

func integrationWriteChunk(t *testing.T, conn net.Conn, seq uint64, bodyID string, offset uint64, data []byte) {
	t.Helper()
	payload, err := EncodeChunk(offset, data)
	if err != nil {
		t.Fatalf("EncodeChunk: %v", err)
	}
	// CHUNK is a binary frame; never JSON-marshal its payload.
	frame, err := NewFrame(FrameChunk, seq, bodyID, payload)
	if err != nil {
		t.Fatalf("NewFrame CHUNK: %v", err)
	}
	if err := WriteFrame(conn, frame); err != nil {
		t.Fatalf("WriteFrame CHUNK: %v", err)
	}
}

func integrationReadFrame(t *testing.T, conn net.Conn) Frame {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	frame, err := ReadFrame(conn)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	return frame
}

func integrationDial(t *testing.T, path string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("unix", path, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", path, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func integrationWaitForSocket(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if conn, err := net.DialTimeout("unix", path, 200*time.Millisecond); err == nil {
			_ = conn.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("socket %s was not ready", path)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestMinIOIntegrationServerUDS(t *testing.T) {
	client, _ := newIntegrationClient(t)
	ctx := integrationContext(t)

	socketPath := filepath.Join(t.TempDir(), "body.sock")
	cfg := Config{
		SocketPath:       socketPath,
		MaxConnections:   2,
		PartSize:         8 << 20,
		MaxBodyBytes:     256 << 10,
		BodyTimeout:      time.Minute,
		IdleTimeout:      time.Minute,
		S3RetentionClass: "integration",
	}
	server := NewServer(cfg, client, slog.New(slog.NewTextHandler(io.Discard, nil)))
	serverCtx, serverCancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		serverCancel()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	})
	go func() {
		_ = server.ListenAndServe(serverCtx)
	}()
	integrationWaitForSocket(t, socketPath)

	t.Run("frame injection to S3", func(t *testing.T) {
		payload := integrationPayload(128 << 10)
		meta := integrationMeta(t, len(payload))
		key := integrationKey(t, meta)
		conn := integrationDial(t, socketPath)
		integrationWriteFrame(t, conn, FrameBodyStart, 1, meta.BodyID, meta)
		integrationWriteChunk(t, conn, 2, meta.BodyID, 0, payload)
		integrationWriteFrame(t, conn, FrameBodyEnd, 3, meta.BodyID, integrationEnd(payload))
		ackFrame := integrationReadFrame(t, conn)
		if ackFrame.Header.Type != FrameAck {
			t.Fatalf("frame type = %s, want ACK", ackFrame.Header.Type)
		}
		var ack Ack
		if err := unmarshalPayload(ackFrame.Payload, &ack); err != nil {
			t.Fatalf("decode ACK: %v", err)
		}
		if ack.Status != AckStatusStored {
			t.Fatalf("ACK status = %q, error = %q", ack.Status, ack.Error)
		}
		integrationVerifyObject(t, ctx, client, key, payload)
	})

	t.Run("oversize aborts", func(t *testing.T) {
		payload := integrationPayload((256 << 10) + 1)
		meta := integrationMeta(t, len(payload))
		key := integrationKey(t, meta)
		conn := integrationDial(t, socketPath)
		integrationWriteFrame(t, conn, FrameBodyStart, 1, meta.BodyID, meta)
		integrationWriteChunk(t, conn, 2, meta.BodyID, 0, payload)
		abortFrame := integrationReadFrame(t, conn)
		if abortFrame.Header.Type != FrameAbort {
			t.Fatalf("frame type = %s, want ABORT", abortFrame.Header.Type)
		}
		var abort Abort
		if err := unmarshalPayload(abortFrame.Payload, &abort); err != nil {
			t.Fatalf("decode ABORT: %v", err)
		}
		if abort.Reason != "oversize" {
			t.Fatalf("abort reason = %q, want oversize", abort.Reason)
		}
		info, err := client.HeadObject(ctx, key)
		if err != nil {
			t.Fatalf("HeadObject oversize key: %v", err)
		}
		if info.Exists {
			t.Fatalf("oversize body created object %s", key)
		}
	})

	t.Run("bad body id aborts", func(t *testing.T) {
		meta := integrationMeta(t, 16)
		meta.BodyID = "short"
		conn := integrationDial(t, socketPath)
		integrationWriteFrame(t, conn, FrameBodyStart, 1, meta.BodyID, meta)
		abortFrame := integrationReadFrame(t, conn)
		if abortFrame.Header.Type != FrameAbort {
			t.Fatalf("frame type = %s, want ABORT", abortFrame.Header.Type)
		}
		var abort Abort
		if err := unmarshalPayload(abortFrame.Payload, &abort); err != nil {
			t.Fatalf("decode ABORT: %v", err)
		}
		if abort.Reason != "bad_body_start" {
			t.Fatalf("abort reason = %q, want bad_body_start", abort.Reason)
		}
	})

	t.Run("malformed frame is rejected", func(t *testing.T) {
		conn := integrationDial(t, socketPath)
		frame, err := NewFrame(FrameBodyStart, 1, "", nil)
		if err != nil {
			t.Fatalf("NewFrame: %v", err)
		}
		raw, err := frame.Header.MarshalBinary()
		if err != nil {
			t.Fatalf("MarshalBinary: %v", err)
		}
		raw[0] = 'X'
		if _, err := conn.Write(raw); err != nil {
			t.Fatalf("write malformed frame: %v", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 1)
		if _, err := conn.Read(buf); err == nil {
			t.Fatal("server kept malformed connection open")
		}
	})
}

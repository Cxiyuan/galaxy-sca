package uploader

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testEnv(values map[string]string) func(string) string {
	return func(key string) string {
		return values[key]
	}
}

func baseEnv() map[string]string {
	return map[string]string{
		"GALAXY_BODY_S3_ENDPOINT":         "http://minio:9000",
		"GALAXY_BODY_S3_BUCKET":           "b",
		"GALAXY_BODY_S3_ACCESS_KEY":       "access",
		"GALAXY_BODY_S3_SECRET_KEY":       "secret",
		"GALAXY_BODY_S3_SSE":              "AES256",
		"GALAXY_BODY_ALLOW_INSECURE_HTTP": "true",
		"GALAXY_BODY_ALLOW_UNENCRYPTED":   "false",
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	cfg, err := LoadConfig(nil, testEnv(baseEnv()))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.SocketPath != defaultSocketPath {
		t.Fatalf("socket = %q", cfg.SocketPath)
	}
	if cfg.S3Region != "us-east-1" {
		t.Fatalf("region = %q", cfg.S3Region)
	}
	if cfg.PartSize != defaultPartSize || cfg.MaxBodyBytes != defaultMaxBodyBytes {
		t.Fatalf("sizes = %d/%d", cfg.PartSize, cfg.MaxBodyBytes)
	}
	if !cfg.S3PathStyle {
		t.Fatal("path-style should default to true for MinIO")
	}
	if cfg.S3RetentionClass != "standard" {
		t.Fatalf("retention class = %q", cfg.S3RetentionClass)
	}
}

func TestLoadConfigFlags(t *testing.T) {
	env := baseEnv()
	env["GALAXY_BODY_MAX_CONNECTIONS"] = "4"
	cfg, err := LoadConfig([]string{
		"--socket", "/tmp/body.sock",
		"--bucket", "bucket-2",
		"--max-body", "1048576",
		"--retention-class", "short",
	}, testEnv(env))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.SocketPath != "/tmp/body.sock" || cfg.S3Bucket != "bucket-2" {
		t.Fatalf("config = %+v", cfg)
	}
	if cfg.MaxBodyBytes != 1048576 || cfg.S3RetentionClass != "short" {
		t.Fatalf("max body/retention = %d/%q", cfg.MaxBodyBytes, cfg.S3RetentionClass)
	}
}

func TestLoadConfigVersionSkipsValidation(t *testing.T) {
	cfg, err := LoadConfig([]string{"--version"}, testEnv(map[string]string{}))
	if err != nil {
		t.Fatalf("LoadConfig --version: %v", err)
	}
	if !cfg.ShowVersion {
		t.Fatal("ShowVersion is false")
	}
}

func TestLoadConfigMissingSecret(t *testing.T) {
	env := baseEnv()
	delete(env, "GALAXY_BODY_S3_SECRET_KEY")
	if _, err := LoadConfig(nil, testEnv(env)); err == nil {
		t.Fatal("missing secret accepted")
	}
}

func TestLoadConfigRejectsInsecureHTTP(t *testing.T) {
	env := baseEnv()
	delete(env, "GALAXY_BODY_ALLOW_INSECURE_HTTP")
	if _, err := LoadConfig(nil, testEnv(env)); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("insecure endpoint error = %v, want https requirement", err)
	}
}

func TestLoadConfigRejectsUnencryptedObjects(t *testing.T) {
	env := baseEnv()
	delete(env, "GALAXY_BODY_S3_SSE")
	if _, err := LoadConfig(nil, testEnv(env)); err == nil || !strings.Contains(err.Error(), "sse is required") {
		t.Fatalf("unencrypted object error = %v, want SSE requirement", err)
	}
}

func TestLoadConfigRejectsWorldReadableSecret(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")
	if err := os.WriteFile(path, []byte("from-file\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	env := baseEnv()
	env["GALAXY_BODY_S3_SECRET_KEY_FILE"] = path
	if _, err := LoadConfig(nil, testEnv(env)); err == nil || !strings.Contains(err.Error(), "group/other accessible") {
		t.Fatalf("world-readable secret error = %v, want permission rejection", err)
	}
}

func TestLoadConfigRejectsSmallPartSize(t *testing.T) {
	env := baseEnv()
	env["GALAXY_BODY_PART_SIZE"] = "1024"
	if _, err := LoadConfig(nil, testEnv(env)); err == nil {
		t.Fatal("small part size accepted")
	}
}

func TestLoadConfigSecretFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")
	if err := os.WriteFile(path, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := baseEnv()
	env["GALAXY_BODY_S3_SECRET_KEY_FILE"] = path
	env["GALAXY_BODY_S3_SECRET_KEY"] = "from-env"
	cfg, err := LoadConfig(nil, testEnv(env))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.S3SecretKey != "from-file" {
		t.Fatalf("secret = %q, want file value", cfg.S3SecretKey)
	}
}

func TestNewHTTPClient(t *testing.T) {
	cfg, err := LoadConfig(nil, testEnv(baseEnv()))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	client, err := cfg.NewHTTPClient()
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	if client == nil || client.Transport == nil {
		t.Fatal("empty HTTP client")
	}
}

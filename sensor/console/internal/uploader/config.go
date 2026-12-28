package uploader

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Version is the uploader build version. M1 is the first wire-compatible
// release; bump it when the frame contract changes.
const Version = "0.1.0-m1"

const (
	defaultSocketPath   = "/run/galaxy-sca/body.sock"
	defaultPartSize     = int64(8 << 20)
	defaultMaxBodyBytes = int64(16 << 20)
	defaultMaxConns     = 8
	defaultBodyTimeout  = 10 * time.Minute
	defaultIdleTimeout  = 5 * time.Minute
	defaultS3Timeout    = 2 * time.Minute
	socketDirMode       = os.FileMode(0o750)
	socketFileMode      = os.FileMode(0o660)
)

// Config is the uploader's runtime configuration. It intentionally contains no
// Zeek-side settings: Zeek only knows the UDS path.
type Config struct {
	SocketPath     string
	MaxConnections int
	PartSize       int64
	MaxBodyBytes   int64
	BodyTimeout    time.Duration
	IdleTimeout    time.Duration

	S3Endpoint       *url.URL
	S3Bucket         string
	S3Region         string
	S3AccessKey      string
	S3SecretKey      string
	S3SessionToken   string
	S3PathStyle      bool
	S3CAFile         string
	S3SSE            string
	S3KMSKeyID       string
	S3RetentionClass string
	S3Timeout        time.Duration
	S3MaxAttempts    int

	AllowInsecureHTTP bool
	AllowUnencrypted  bool

	ShowVersion bool
}

// LoadConfig parses flags and environment variables. Flags win over
// environment values. The S3 secret is accepted only from the environment or a
// 0600 file, never as a command-line argument, so it cannot leak through ps.
func LoadConfig(args []string, getenv func(string) string) (Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}

	cfg := Config{
		SocketPath:       envString(getenv, "GALAXY_BODY_SOCKET", defaultSocketPath),
		MaxConnections:   defaultMaxConns,
		PartSize:         defaultPartSize,
		MaxBodyBytes:     defaultMaxBodyBytes,
		BodyTimeout:      defaultBodyTimeout,
		IdleTimeout:      defaultIdleTimeout,
		S3Region:         envString(getenv, "GALAXY_BODY_S3_REGION", "us-east-1"),
		S3Bucket:         envString(getenv, "GALAXY_BODY_S3_BUCKET", ""),
		S3AccessKey:      envString(getenv, "GALAXY_BODY_S3_ACCESS_KEY", ""),
		S3SecretKey:      envString(getenv, "GALAXY_BODY_S3_SECRET_KEY", ""),
		S3SessionToken:   envString(getenv, "GALAXY_BODY_S3_SESSION_TOKEN", ""),
		S3PathStyle:      true,
		S3CAFile:         envString(getenv, "GALAXY_BODY_S3_CA_FILE", ""),
		S3SSE:            envString(getenv, "GALAXY_BODY_S3_SSE", ""),
		S3KMSKeyID:       envString(getenv, "GALAXY_BODY_S3_KMS_KEY_ID", ""),
		S3RetentionClass: envString(getenv, "GALAXY_BODY_S3_RETENTION_CLASS", "standard"),
		S3Timeout:        defaultS3Timeout,
		S3MaxAttempts:    5,
	}

	endpoint := envString(getenv, "GALAXY_BODY_S3_ENDPOINT", "")
	if endpoint != "" {
		u, err := url.Parse(endpoint)
		if err != nil {
			return Config{}, fmt.Errorf("GALAXY_BODY_S3_ENDPOINT: %w", err)
		}
		cfg.S3Endpoint = u
	}

	partSize, err := envInt64(getenv, "GALAXY_BODY_PART_SIZE", cfg.PartSize)
	if err != nil {
		return Config{}, err
	}
	cfg.PartSize = partSize

	maxBody, err := envInt64(getenv, "GALAXY_BODY_MAX_BODY", cfg.MaxBodyBytes)
	if err != nil {
		return Config{}, err
	}
	cfg.MaxBodyBytes = maxBody

	maxConns, err := envInt(getenv, "GALAXY_BODY_MAX_CONNECTIONS", cfg.MaxConnections)
	if err != nil {
		return Config{}, err
	}
	cfg.MaxConnections = maxConns

	bodyTimeout, err := envDuration(getenv, "GALAXY_BODY_BODY_TIMEOUT", cfg.BodyTimeout)
	if err != nil {
		return Config{}, err
	}
	cfg.BodyTimeout = bodyTimeout

	idleTimeout, err := envDuration(getenv, "GALAXY_BODY_IDLE_TIMEOUT", cfg.IdleTimeout)
	if err != nil {
		return Config{}, err
	}
	cfg.IdleTimeout = idleTimeout

	s3Timeout, err := envDuration(getenv, "GALAXY_BODY_S3_TIMEOUT", cfg.S3Timeout)
	if err != nil {
		return Config{}, err
	}
	cfg.S3Timeout = s3Timeout

	pathStyle, err := envBool(getenv, "GALAXY_BODY_S3_PATH_STYLE", cfg.S3PathStyle)
	if err != nil {
		return Config{}, err
	}
	cfg.S3PathStyle = pathStyle

	allowInsecureHTTP, err := envBool(getenv, "GALAXY_BODY_ALLOW_INSECURE_HTTP", false)
	if err != nil {
		return Config{}, err
	}
	cfg.AllowInsecureHTTP = allowInsecureHTTP

	allowUnencrypted, err := envBool(getenv, "GALAXY_BODY_ALLOW_UNENCRYPTED", false)
	if err != nil {
		return Config{}, err
	}
	cfg.AllowUnencrypted = allowUnencrypted

	secretFile := envString(getenv, "GALAXY_BODY_S3_SECRET_KEY_FILE", "")

	fs := flag.NewFlagSet("galaxy-body-uploader", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&cfg.SocketPath, "socket", cfg.SocketPath, "UDS path for the Zeek body stream")
	fs.StringVar(&cfg.S3Bucket, "bucket", cfg.S3Bucket, "S3/MinIO bucket")
	fs.StringVar(&cfg.S3Region, "region", cfg.S3Region, "S3 region")
	fs.StringVar(&cfg.S3AccessKey, "access-key", cfg.S3AccessKey, "S3 access key id")
	fs.StringVar(&cfg.S3SessionToken, "session-token", cfg.S3SessionToken, "S3 session token")
	fs.StringVar(&cfg.S3CAFile, "ca-file", cfg.S3CAFile, "PEM CA bundle for the MinIO endpoint")
	fs.StringVar(&cfg.S3SSE, "sse", cfg.S3SSE, "server-side encryption: AES256 or aws:kms")
	fs.StringVar(&cfg.S3KMSKeyID, "kms-key", cfg.S3KMSKeyID, "KMS key id for SSE aws:kms")
	fs.StringVar(&cfg.S3RetentionClass, "retention-class", cfg.S3RetentionClass, "retention class label written to object metadata")
	fs.BoolVar(&cfg.S3PathStyle, "path-style", cfg.S3PathStyle, "use path-style S3 addressing (MinIO)")
	fs.BoolVar(&cfg.AllowInsecureHTTP, "allow-insecure-http", cfg.AllowInsecureHTTP, "development only: allow an http:// S3 endpoint")
	fs.BoolVar(&cfg.AllowUnencrypted, "allow-unencrypted", cfg.AllowUnencrypted, "development only: allow objects without SSE")
	fs.StringVar(&secretFile, "secret-key-file", secretFile, "file containing the S3 secret key")
	fs.Int64Var(&cfg.PartSize, "part-size", cfg.PartSize, "multipart part size in bytes (>= 5 MiB)")
	fs.Int64Var(&cfg.MaxBodyBytes, "max-body", cfg.MaxBodyBytes, "maximum decoded body bytes per object")
	fs.IntVar(&cfg.MaxConnections, "max-connections", cfg.MaxConnections, "maximum concurrent UDS connections")
	fs.DurationVar(&cfg.BodyTimeout, "body-timeout", cfg.BodyTimeout, "maximum time for one body upload")
	fs.DurationVar(&cfg.IdleTimeout, "idle-timeout", cfg.IdleTimeout, "connection idle timeout")
	fs.DurationVar(&cfg.S3Timeout, "s3-timeout", cfg.S3Timeout, "S3 request timeout")
	fs.IntVar(&cfg.S3MaxAttempts, "s3-max-attempts", cfg.S3MaxAttempts, "S3 request attempts including the first")
	fs.BoolVar(&cfg.ShowVersion, "version", false, "print version and exit")

	var endpointFlag string
	if cfg.S3Endpoint != nil {
		endpointFlag = cfg.S3Endpoint.String()
	}
	fs.StringVar(&endpointFlag, "s3-endpoint", endpointFlag, "S3/MinIO endpoint URL")

	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}
	if cfg.ShowVersion {
		return cfg, nil
	}
	if endpointFlag != "" {
		u, err := url.Parse(endpointFlag)
		if err != nil {
			return Config{}, fmt.Errorf("--s3-endpoint: %w", err)
		}
		cfg.S3Endpoint = u
	}

	if secretFile != "" {
		info, err := os.Stat(secretFile)
		if err != nil {
			return Config{}, fmt.Errorf("stat secret key file: %w", err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			return Config{}, fmt.Errorf("secret key file %s must not be group/other accessible (mode %04o)", secretFile, info.Mode().Perm())
		}
		data, err := os.ReadFile(secretFile)
		if err != nil {
			return Config{}, fmt.Errorf("read secret key file: %w", err)
		}
		secret := strings.TrimSpace(string(data))
		if secret == "" {
			return Config{}, fmt.Errorf("secret key file %s is empty", secretFile)
		}
		cfg.S3SecretKey = secret
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks the settings that would otherwise fail deep inside an S3
// request or, worse, silently weaken the deployment.
func (c Config) Validate() error {
	if c.SocketPath == "" || !strings.HasPrefix(c.SocketPath, "/") {
		return fmt.Errorf("socket path must be absolute")
	}
	if c.MaxConnections < 1 || c.MaxConnections > 256 {
		return fmt.Errorf("max-connections must be between 1 and 256")
	}
	const minPartSize = int64(5 << 20)
	if c.PartSize < minPartSize {
		return fmt.Errorf("part-size must be at least %d bytes", minPartSize)
	}
	if c.PartSize > 64<<20 {
		return fmt.Errorf("part-size must be at most 64 MiB")
	}
	if c.MaxBodyBytes < 1<<20 {
		return fmt.Errorf("max-body must be at least 1 MiB")
	}
	if c.MaxBodyBytes > 5<<30 {
		return fmt.Errorf("max-body must be at most 5 GiB")
	}
	if c.BodyTimeout <= 0 {
		return fmt.Errorf("body-timeout must be positive")
	}
	if c.IdleTimeout <= 0 {
		return fmt.Errorf("idle-timeout must be positive")
	}
	if c.S3Timeout <= 0 {
		return fmt.Errorf("s3-timeout must be positive")
	}
	if c.S3MaxAttempts < 1 || c.S3MaxAttempts > 20 {
		return fmt.Errorf("s3-max-attempts must be between 1 and 20")
	}
	if c.S3Endpoint == nil {
		return fmt.Errorf("S3 endpoint is required")
	}
	if c.S3Endpoint.Scheme != "http" && c.S3Endpoint.Scheme != "https" {
		return fmt.Errorf("S3 endpoint scheme must be http or https")
	}
	if c.S3Endpoint.Scheme == "http" && !c.AllowInsecureHTTP {
		return fmt.Errorf("S3 endpoint must use https (set allow-insecure-http only for development)")
	}
	if c.S3Endpoint.Host == "" {
		return fmt.Errorf("S3 endpoint host is required")
	}
	if c.S3Bucket == "" {
		return fmt.Errorf("S3 bucket is required")
	}
	if c.S3Region == "" {
		return fmt.Errorf("S3 region is required")
	}
	if c.S3AccessKey == "" {
		return fmt.Errorf("S3 access key is required")
	}
	if c.S3SecretKey == "" {
		return fmt.Errorf("S3 secret key is required (GALAXY_BODY_S3_SECRET_KEY or --secret-key-file)")
	}
	switch c.S3SSE {
	case "", "AES256", "aws:kms":
	default:
		return fmt.Errorf("sse must be empty, AES256 or aws:kms")
	}
	if c.S3SSE == "aws:kms" && c.S3KMSKeyID == "" {
		return fmt.Errorf("kms-key is required when sse=aws:kms")
	}
	if c.S3SSE == "" && !c.AllowUnencrypted {
		return fmt.Errorf("sse is required (AES256 or aws:kms); set allow-unencrypted only for development")
	}
	if c.S3CAFile != "" {
		if _, err := os.Stat(c.S3CAFile); err != nil {
			return fmt.Errorf("CA file: %w", err)
		}
	}
	return nil
}

// NewHTTPClient builds an S3 HTTP client with an optional private CA. It does
// not enable insecure TLS: a self-signed MinIO must supply --ca-file.
func (c Config) NewHTTPClient() (*http.Client, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.S3CAFile != "" {
		pem, err := os.ReadFile(c.S3CAFile)
		if err != nil {
			return nil, fmt.Errorf("read CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("CA file %s contains no certificates", c.S3CAFile)
		}
		tlsConfig.RootCAs = pool
	}
	transport := &http.Transport{
		TLSClientConfig:       tlsConfig,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &http.Client{Transport: transport, Timeout: c.S3Timeout}, nil
}

func envString(getenv func(string) string, key, def string) string {
	if v := strings.TrimSpace(getenv(key)); v != "" {
		return v
	}
	return def
}

func envBool(getenv func(string) string, key string, def bool) (bool, error) {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return def, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s: %w", key, err)
	}
	return b, nil
}

func envInt(getenv func(string) string, key string, def int) (int, error) {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return n, nil
}

func envInt64(getenv func(string) string, key string, def int64) (int64, error) {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return n, nil
}

func envDuration(getenv func(string) string, key string, def time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return d, nil
}

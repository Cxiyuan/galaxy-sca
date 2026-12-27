package uploader

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// S3Config configures the uploader's MinIO/S3 connection. M1 is path-style
// only; virtual-host style is available for completeness but not exercised by
// the MinIO deployment.
type S3Config struct {
	Endpoint    *url.URL
	Bucket      string
	Region      string
	PathStyle   bool
	SSE         string // "", "AES256" or "aws:kms"
	SSEKMSKeyID string
	HTTPClient  *http.Client
	Signer      SigV4Signer
	MaxAttempts int
	BaseBackoff time.Duration
	MaxBackoff  time.Duration
}

// S3Client is the minimal S3 surface needed by the body uploader. It uses only
// the standard library; the uploader has no third-party dependencies.
type S3Client struct {
	cfg S3Config
}

func NewS3Client(cfg S3Config) (*S3Client, error) {
	if cfg.Endpoint == nil || cfg.Endpoint.Host == "" {
		return nil, fmt.Errorf("S3 endpoint is required")
	}
	if cfg.Bucket == "" {
		return nil, fmt.Errorf("S3 bucket is required")
	}
	if cfg.Region == "" {
		return nil, fmt.Errorf("S3 region is required")
	}
	if cfg.Signer.Region == "" {
		cfg.Signer.Region = cfg.Region
	}
	if err := cfg.Signer.Credentials.Validate(); err != nil {
		return nil, err
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 2 * time.Minute}
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = 5
	}
	if cfg.BaseBackoff <= 0 {
		cfg.BaseBackoff = 200 * time.Millisecond
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = 5 * time.Second
	}
	return &S3Client{cfg: cfg}, nil
}

// ObjectInfo is the result of a PUT or HEAD.
type ObjectInfo struct {
	Exists bool
	Size   int64
	SHA256 string
	ETag   string
}

// S3Error is a non-2xx response from S3/MinIO.
type S3Error struct {
	StatusCode int
	Code       string
	Message    string
	Retryable  bool
}

func (e *S3Error) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("s3: %d %s: %s", e.StatusCode, e.Code, e.Message)
	}
	return fmt.Sprintf("s3: %d %s", e.StatusCode, e.Code)
}

// PutObject uploads a complete object. Non-ASCII metadata values are
// percent-encoded to keep HTTP header values ASCII; the original values remain
// in body_meta.
func (c *S3Client) PutObject(ctx context.Context, key string, body []byte, metadata map[string]string, contentType string) (ObjectInfo, error) {
	headers := make(http.Header)
	c.applyObjectHeaders(headers, metadata, contentType)
	resp, err := c.do(ctx, http.MethodPut, key, nil, headers, body)
	if err != nil {
		return ObjectInfo{}, err
	}
	etag := resp.Header.Get("ETag")
	_ = resp.Body.Close()
	return ObjectInfo{
		Exists: true,
		Size:   int64(len(body)),
		SHA256: sha256Hex(body),
		ETag:   etag,
	}, nil
}

// GetObject reads a bounded object. It is used only for the small manifest
// object, never for body bytes.
func (c *S3Client) GetObject(ctx context.Context, key string, max int64) ([]byte, error) {
	if max <= 0 {
		max = 1 << 20
	}
	resp, err := c.do(ctx, http.MethodGet, key, nil, nil, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("object %s exceeds %d bytes", key, max)
	}
	return data, nil
}

// HeadObject checks an existing object and its uploader metadata.
func (c *S3Client) HeadObject(ctx context.Context, key string) (ObjectInfo, error) {
	resp, err := c.do(ctx, http.MethodHead, key, nil, nil, nil)
	if err != nil {
		var s3err *S3Error
		if errors.As(err, &s3err) && s3err.StatusCode == http.StatusNotFound {
			return ObjectInfo{Exists: false}, nil
		}
		return ObjectInfo{}, err
	}
	defer resp.Body.Close()
	info := ObjectInfo{
		Exists: true,
		Size:   resp.ContentLength,
		SHA256: resp.Header.Get("x-amz-meta-sha256"),
		ETag:   resp.Header.Get("ETag"),
	}
	return info, nil
}

// CreateMultipartUpload starts a multipart upload and returns its upload id.
func (c *S3Client) CreateMultipartUpload(ctx context.Context, key string, metadata map[string]string, contentType string) (string, error) {
	query := url.Values{"uploads": {""}}
	headers := make(http.Header)
	c.applyObjectHeaders(headers, metadata, contentType)

	resp, err := c.do(ctx, http.MethodPost, key, query, headers, nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	var result struct {
		XMLName  xml.Name `xml:"InitiateMultipartUploadResult"`
		UploadID string   `xml:"UploadId"`
	}
	if err := decodeLimitedXML(resp.Body, &result); err != nil {
		return "", fmt.Errorf("create multipart upload: %w", err)
	}
	if result.UploadID == "" {
		return "", fmt.Errorf("create multipart upload: empty upload id")
	}
	return result.UploadID, nil
}

// UploadPart uploads one part and returns the ETag required by Complete.
func (c *S3Client) UploadPart(ctx context.Context, key, uploadID string, partNumber int, data []byte) (string, error) {
	if uploadID == "" {
		return "", fmt.Errorf("upload id is required")
	}
	if partNumber <= 0 {
		return "", fmt.Errorf("part number must be positive")
	}
	query := url.Values{
		"partNumber": {strconv.Itoa(partNumber)},
		"uploadId":   {uploadID},
	}
	resp, err := c.do(ctx, http.MethodPut, key, query, nil, data)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	etag := resp.Header.Get("ETag")
	if etag == "" {
		return "", fmt.Errorf("upload part %d: missing ETag", partNumber)
	}
	return etag, nil
}

// CompletedPart is one part entry in CompleteMultipartUpload.
type CompletedPart struct {
	PartNumber int
	ETag       string
}

// CompleteMultipartUpload assembles the uploaded parts into the final object.
func (c *S3Client) CompleteMultipartUpload(ctx context.Context, key, uploadID string, parts []CompletedPart) (string, error) {
	if uploadID == "" {
		return "", fmt.Errorf("upload id is required")
	}
	if len(parts) == 0 {
		return "", fmt.Errorf("at least one part is required")
	}

	type partXML struct {
		PartNumber int    `xml:"PartNumber"`
		ETag       string `xml:"ETag"`
	}
	payload := struct {
		XMLName xml.Name  `xml:"CompleteMultipartUpload"`
		Parts   []partXML `xml:"Part"`
	}{}
	for _, p := range parts {
		payload.Parts = append(payload.Parts, partXML{PartNumber: p.PartNumber, ETag: p.ETag})
	}
	body, err := xml.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encode complete multipart upload: %w", err)
	}
	headers := make(http.Header)
	headers.Set("Content-Type", "application/xml")
	query := url.Values{"uploadId": {uploadID}}

	resp, err := c.do(ctx, http.MethodPost, key, query, headers, body)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	var result struct {
		XMLName xml.Name `xml:"CompleteMultipartUploadResult"`
		ETag    string   `xml:"ETag"`
	}
	if err := decodeLimitedXML(resp.Body, &result); err != nil {
		return "", fmt.Errorf("complete multipart upload: %w", err)
	}
	return result.ETag, nil
}

// AbortMultipartUpload releases server-side parts. A missing upload id is not
// an error: the lifecycle rule may already have removed it.
func (c *S3Client) AbortMultipartUpload(ctx context.Context, key, uploadID string) error {
	if uploadID == "" {
		return nil
	}
	query := url.Values{"uploadId": {uploadID}}
	resp, err := c.do(ctx, http.MethodDelete, key, query, nil, nil)
	if err != nil {
		var s3err *S3Error
		if errors.As(err, &s3err) && s3err.StatusCode == http.StatusNotFound {
			return nil
		}
		return err
	}
	_ = resp.Body.Close()
	return nil
}

func (c *S3Client) applyObjectHeaders(headers http.Header, metadata map[string]string, contentType string) {
	if contentType != "" {
		headers.Set("Content-Type", contentType)
	}
	for k, v := range metadata {
		key := sanitizeMetadataKey(k)
		if key == "" || v == "" {
			continue
		}
		headers.Set("x-amz-meta-"+key, metadataHeaderValue(v))
	}
	switch c.cfg.SSE {
	case "AES256":
		headers.Set("x-amz-server-side-encryption", "AES256")
	case "aws:kms":
		headers.Set("x-amz-server-side-encryption", "aws:kms")
		if c.cfg.SSEKMSKeyID != "" {
			headers.Set("x-amz-server-side-encryption-aws-kms-key-id", c.cfg.SSEKMSKeyID)
		}
	}
}

func sanitizeMetadataKey(k string) string {
	if k == "" {
		return ""
	}
	var b strings.Builder
	for i := 0; i < len(k); i++ {
		c := k[i]
		switch {
		case c >= 'a' && c <= 'z':
			b.WriteByte(c)
		case c >= 'A' && c <= 'Z':
			b.WriteByte(c + ('a' - 'A'))
		case c >= '0' && c <= '9':
			b.WriteByte(c)
		case c == '-':
			b.WriteByte(c)
		}
	}
	return b.String()
}

// metadataHeaderValue keeps printable ASCII as-is and percent-encodes the
// rest. AWS user metadata is limited to 2 KB total; avoiding needless
// expansion of the common tx_key/uid values keeps the object headers small.
func metadataHeaderValue(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return awsEncode(s)
		}
	}
	return s
}

func (c *S3Client) objectURL(key string, query url.Values) *url.URL {
	u := *c.cfg.Endpoint
	base := strings.TrimSuffix(u.Path, "/")
	if c.cfg.PathStyle {
		u.Path = base + "/" + c.cfg.Bucket + "/" + key
	} else {
		u.Host = c.cfg.Bucket + "." + u.Host
		u.Path = base + "/" + key
	}
	u.RawPath = awsEncodePath(u.Path)
	u.RawQuery = buildQuery(query)
	return &u
}

// do signs and executes one S3 request, retrying transient failures. A new
// request is built per attempt so the signature timestamp and body reader are
// always fresh.
func (c *S3Client) do(ctx context.Context, method, key string, query url.Values, headers http.Header, body []byte) (*http.Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	payloadHash := sha256Hex(body)
	var lastErr error

	for attempt := 0; attempt < c.cfg.MaxAttempts; attempt++ {
		if attempt > 0 {
			if err := sleepContext(ctx, c.backoff(attempt)); err != nil {
				return nil, err
			}
		}
		u := c.objectURL(key, query)
		var reader io.Reader = http.NoBody
		if len(body) > 0 {
			reader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, u.String(), reader)
		if err != nil {
			return nil, err
		}
		if headers != nil {
			for k, vs := range headers {
				for _, v := range vs {
					req.Header.Add(k, v)
				}
			}
		}
		if err := c.cfg.Signer.Sign(req, payloadHash); err != nil {
			return nil, err
		}
		resp, err := c.cfg.HTTPClient.Do(req)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return resp, nil
		}
		s3err := parseS3Error(resp)
		_ = resp.Body.Close()
		if !s3err.Retryable {
			return nil, s3err
		}
		lastErr = s3err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("S3 request failed")
	}
	return nil, lastErr
}

func (c *S3Client) backoff(attempt int) time.Duration {
	d := c.cfg.BaseBackoff
	for i := 1; i < attempt; i++ {
		d *= 2
		if d >= c.cfg.MaxBackoff {
			return c.cfg.MaxBackoff
		}
	}
	if d > c.cfg.MaxBackoff {
		return c.cfg.MaxBackoff
	}
	return d
}

func parseS3Error(resp *http.Response) *S3Error {
	e := &S3Error{StatusCode: resp.StatusCode}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var body struct {
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	}
	if len(data) > 0 && xml.Unmarshal(data, &body) == nil {
		e.Code = body.Code
		e.Message = body.Message
	}
	if e.Code == "" {
		e.Code = http.StatusText(resp.StatusCode)
	}
	e.Retryable = resp.StatusCode == http.StatusRequestTimeout ||
		resp.StatusCode == http.StatusTooManyRequests ||
		resp.StatusCode >= 500
	return e
}

func decodeLimitedXML(r io.Reader, v any) error {
	return xml.NewDecoder(io.LimitReader(r, 1<<20)).Decode(v)
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

package uploader

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// EmptyPayloadSHA256 is the SHA-256 of the empty string. S3 SigV4 requires a
// payload hash on every request, including requests with no body.
const EmptyPayloadSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

const (
	amzDateFormat   = "20060102T150405Z"
	shortDateFormat = "20060102"
	sigV4Algorithm  = "AWS4-HMAC-SHA256"
	sigV4Service    = "s3"
)

// Credentials are the uploader-only S3 credentials. Zeek never receives them.
type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

func (c Credentials) Validate() error {
	if c.AccessKeyID == "" {
		return fmt.Errorf("S3 access key is required")
	}
	if c.SecretAccessKey == "" {
		return fmt.Errorf("S3 secret key is required")
	}
	return nil
}

// SigV4Signer signs S3 requests. Now is injectable for deterministic tests.
type SigV4Signer struct {
	Credentials Credentials
	Region      string
	Now         func() time.Time
}

// Sign adds x-amz-date, x-amz-content-sha256, optional x-amz-security-token
// and Authorization to req. payloadSHA256 must be the lowercase hex SHA-256 of
// the request body; use EmptyPayloadSHA256 when there is no body.
func (s SigV4Signer) Sign(req *http.Request, payloadSHA256 string) error {
	if s.Region == "" {
		return fmt.Errorf("S3 region is required")
	}
	if err := s.Credentials.Validate(); err != nil {
		return err
	}
	if payloadSHA256 == "" {
		payloadSHA256 = EmptyPayloadSHA256
	}
	if !isLowerHex64(payloadSHA256) {
		return fmt.Errorf("payload SHA-256 must be 64 lowercase hex characters")
	}
	if req.Header == nil {
		req.Header = make(http.Header)
	}

	now := time.Now().UTC()
	if s.Now != nil {
		now = s.Now().UTC()
	}
	amzDate := now.Format(amzDateFormat)
	date := now.Format(shortDateFormat)

	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadSHA256)
	if token := s.Credentials.SessionToken; token != "" {
		req.Header.Set("x-amz-security-token", token)
	}

	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	if host == "" {
		return fmt.Errorf("request host is required")
	}

	// Sign host plus every header we set. S3 expects x-amz-* headers (metadata,
	// SSE, security token) to be covered by the signature; leaving them
	// unsigned is rejected by stricter S3-compatible implementations.
	headers := map[string]string{
		"host":                 canonicalHeaderValue(host),
		"x-amz-content-sha256": payloadSHA256,
		"x-amz-date":           amzDate,
	}
	for k, values := range req.Header {
		name := strings.ToLower(k)
		if name == "authorization" || name == "host" || len(values) == 0 {
			continue
		}
		headers[name] = canonicalHeaderValue(strings.Join(values, ","))
	}
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)

	var canonicalHeaders strings.Builder
	for _, name := range names {
		canonicalHeaders.WriteString(name)
		canonicalHeaders.WriteByte(':')
		canonicalHeaders.WriteString(headers[name])
		canonicalHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(names, ";")

	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI(req.URL),
		canonicalQuery(req.URL),
		canonicalHeaders.String(),
		signedHeaders,
		payloadSHA256,
	}, "\n")

	sum := sha256.Sum256([]byte(canonicalRequest))
	scope := date + "/" + s.Region + "/" + sigV4Service + "/aws4_request"
	stringToSign := sigV4Algorithm + "\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(sum[:])

	key := deriveSigningKey(s.Credentials.SecretAccessKey, date, s.Region, sigV4Service)
	signature := hex.EncodeToString(hmacSHA256(key, []byte(stringToSign)))

	req.Header.Set("Authorization", fmt.Sprintf(
		"%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		sigV4Algorithm, s.Credentials.AccessKeyID, scope, signedHeaders, signature,
	))
	return nil
}

// canonicalURI returns the already-escaped path. The uploader sets RawPath to
// the AWS-encoded form, so EscapedPath is the canonical form and signing
// matches what net/http sends on the wire.
func canonicalURI(u *url.URL) string {
	if u == nil {
		return "/"
	}
	p := u.EscapedPath()
	if p == "" {
		return "/"
	}
	return p
}

// awsEncodePath percent-encodes each path segment according to SigV4 rules and
// preserves '/'. Object keys contain '=' in the partition prefixes
// (date=..., sensor=...), which Go would otherwise leave unescaped; AWS
// canonicalization requires %3D.
func awsEncodePath(p string) string {
	if p == "" {
		return "/"
	}
	segments := strings.Split(p, "/")
	for i, s := range segments {
		segments[i] = awsEncode(s)
	}
	return strings.Join(segments, "/")
}

func canonicalQuery(u *url.URL) string {
	if u == nil || u.RawQuery == "" {
		return ""
	}
	values := u.Query()
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var parts []string
	for _, k := range keys {
		vs := append([]string(nil), values[k]...)
		sort.Strings(vs)
		for _, v := range vs {
			parts = append(parts, awsEncode(k)+"="+awsEncode(v))
		}
	}
	return strings.Join(parts, "&")
}

// canonicalHeaderValue trims and collapses whitespace as SigV4 requires.
func canonicalHeaderValue(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	return strings.Join(strings.Fields(v), " ")
}

// buildQuery encodes query values in SigV4 canonical form and returns a string
// suitable for url.URL.RawQuery.
func buildQuery(values url.Values) string {
	if len(values) == 0 {
		return ""
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var parts []string
	for _, k := range keys {
		vs := append([]string(nil), values[k]...)
		sort.Strings(vs)
		for _, v := range vs {
			parts = append(parts, awsEncode(k)+"="+awsEncode(v))
		}
	}
	return strings.Join(parts, "&")
}

// awsEncode percent-encodes according to the AWS SigV4 rules: every byte other
// than A-Z, a-z, 0-9, '-', '.', '_' and '~' becomes %XX with uppercase hex.
func awsEncode(s string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&0x0f])
	}
	return b.String()
}

func deriveSigningKey(secret, date, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), []byte(date))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

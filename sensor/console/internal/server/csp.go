package server

import (
	"crypto/sha256"
	"encoding/base64"
	"io/fs"
	"regexp"
	"strings"
)

// baseContentSecurityPolicy is the policy for the console. script-src is
// extended per build with hashes for inline scripts found in index.html (the
// theme bootstrap); everything else is same-origin only.
const baseContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"

// inlineScriptPattern matches script elements. The regexp is good enough for
// Vite's generated index.html; inline script bodies never contain a literal
// </script> in practice.
var (
	inlineScriptPattern = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script\s*>`)
	scriptSrcAttribute  = regexp.MustCompile(`(?i)\bsrc\s*=`)
)

// buildContentSecurityPolicy adds a sha256 hash for every inline script in
// the embedded index.html so the theme bootstrap can run without
// 'unsafe-inline'. External module scripts are unaffected by 'self'.
func buildContentSecurityPolicy(webFS fs.FS) string {
	hashes := inlineScriptHashes(webFS)
	if len(hashes) == 0 {
		return baseContentSecurityPolicy
	}

	return strings.Replace(baseContentSecurityPolicy,
		"script-src 'self'",
		"script-src 'self' "+strings.Join(hashes, " "),
		1)
}

func inlineScriptHashes(webFS fs.FS) []string {
	if webFS == nil {
		return nil
	}

	index, err := fs.ReadFile(webFS, "index.html")
	if err != nil {
		return nil
	}

	var hashes []string
	for _, match := range inlineScriptPattern.FindAllSubmatch(index, -1) {
		if scriptSrcAttribute.Match(match[1]) {
			continue
		}
		// HTML tokenization normalizes line endings in raw text elements.
		body := strings.ReplaceAll(string(match[2]), "\r\n", "\n")
		body = strings.ReplaceAll(body, "\r", "\n")
		sum := sha256.Sum256([]byte(body))
		hashes = append(hashes, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'")
	}

	return hashes
}

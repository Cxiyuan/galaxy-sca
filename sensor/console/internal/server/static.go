package server

import (
	"bytes"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"
)

// notBuiltMessage is served when the embedded dist tree has no index.html,
// which happens when the Go binary is built before the frontend.
const notBuiltMessage = `galaxy-console: the web frontend is not built (前端未构建).

Build it with:
  cd sensor/console/web
  npm install
  npm run build
`

// staticContentTypes pins the MIME types Vite emits. The system mime table is
// not guaranteed to know font or module extensions, and nosniff makes a wrong
// type fatal in the browser.
var staticContentTypes = map[string]string{
	".css":   "text/css; charset=utf-8",
	".html":  "text/html; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".mjs":   "text/javascript; charset=utf-8",
	".json":  "application/json; charset=utf-8",
	".map":   "application/json; charset=utf-8",
	".svg":   "image/svg+xml",
	".png":   "image/png",
	".jpg":   "image/jpeg",
	".jpeg":  "image/jpeg",
	".gif":   "image/gif",
	".webp":  "image/webp",
	".ico":   "image/x-icon",
	".woff":  "font/woff",
	".woff2": "font/woff2",
	".ttf":   "font/ttf",
	".otf":   "font/otf",
	".wasm":  "application/wasm",
}

// handleStatic serves the embedded Vite build with SPA history fallback.
// Missing files with an extension are 404s; extensionless paths fall back to
// index.html so client-side routes work. API paths are never served here.
func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	// The root pattern is methodless so it can coexist with the methodless
	// /api/ fallback; only GET and HEAD are served.
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if s.webFS == nil || !s.hasIndex {
		writeNotBuilt(w)
		return
	}

	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if name == "" {
		name = "index.html"
	}

	if name == "api" || strings.HasPrefix(name, "api/") {
		writeError(w, http.StatusNotFound, "not_found", "resource not found", nil)
		return
	}

	if info, err := fs.Stat(s.webFS, name); err == nil && !info.IsDir() {
		s.serveStaticFile(w, r, name, info)
		return
	}

	if name == "index.html" || path.Ext(name) == "" {
		s.serveIndex(w, r)
		return
	}

	http.NotFound(w, r)
}

func (s *Server) serveStaticFile(w http.ResponseWriter, r *http.Request, name string, info fs.FileInfo) {
	data, err := fs.ReadFile(s.webFS, name)
	if err != nil {
		http.Error(w, "failed to read static asset", http.StatusInternalServerError)
		return
	}

	header := w.Header()
	extension := strings.ToLower(path.Ext(name))
	if contentType, ok := staticContentTypes[extension]; ok {
		header.Set("Content-Type", contentType)
	} else if contentType := mime.TypeByExtension(extension); contentType != "" {
		header.Set("Content-Type", contentType)
	}
	setStaticCache(header, name)

	http.ServeContent(w, r, name, info.ModTime(), bytes.NewReader(data))
}

func (s *Server) serveIndex(w http.ResponseWriter, r *http.Request) {
	data, err := fs.ReadFile(s.webFS, "index.html")
	if err != nil {
		writeNotBuilt(w)
		return
	}

	header := w.Header()
	header.Set("Content-Type", "text/html; charset=utf-8")
	header.Set("Cache-Control", "no-cache")

	http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(data))
}

// setStaticCache gives hashed Vite assets a long immutable cache while the
// entry document and unhashed files stay revalidated.
func setStaticCache(header http.Header, name string) {
	if strings.HasPrefix(name, "assets/") {
		header.Set("Cache-Control", "public, max-age=31536000, immutable")
		return
	}

	header.Set("Cache-Control", "no-cache")
}

func writeNotBuilt(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(notBuiltMessage))
}

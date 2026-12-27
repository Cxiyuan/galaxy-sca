// Package server exposes the galaxy-console HTTP API and static frontend.
//
// The server is split from the backend so handlers can be tested with fake
// data sources. Authentication is a single bearer token compared in constant
// time; /healthz, GET /api/v1/health, and the embedded frontend are public.
package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/Cxiyuan/galaxy-sca/sensor/console/internal/backend"
	"github.com/Cxiyuan/galaxy-sca/sensor/console/internal/jobs"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/health"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/runtime"
)

// maxBodyBytes is the request body cap for JSON endpoints (1 MiB).
const maxBodyBytes = 1 << 20

// Backend is the read-only data source used by the API handlers.
type Backend interface {
	Info() backend.Info
	Config() backend.ConfigView
	Validate(yaml string) backend.Validation
	Render(yaml string) backend.RenderResult
	Save(yaml string) (backend.ConfigView, backend.Validation, error)
	Status(ctx context.Context) (health.Report, error)
	Containers(ctx context.Context) ([]runtime.ContainerStatus, error)
	Logs(ctx context.Context, service string, tail int) (string, error)
	Overview(ctx context.Context) backend.Overview
}

// Jobs is the action manager used by the API handlers.
type Jobs interface {
	Start(action string) (jobs.JobSummary, error)
	Cancel(ctx context.Context, id string) (jobs.JobSummary, error)
	List() ([]jobs.JobSummary, *jobs.JobSummary)
	Get(id string) (jobs.Job, bool)
	Running() *jobs.JobSummary
}

// Config configures a Server.
type Config struct {
	Backend  Backend
	Jobs     Jobs
	WebFS    fs.FS // dist subtree of the embedded frontend
	Token    string
	Version  string
	ReadOnly bool
	Logger   *slog.Logger
}

// Server serves the console API and static assets.
type Server struct {
	backend  Backend
	jobs     Jobs
	webFS    fs.FS
	hasIndex bool

	token    string
	version  string
	readOnly bool
	csp      string
	logger   *slog.Logger
	handler  http.Handler
}

// New builds the HTTP handler. The web tree is served under / with SPA
// fallback; a missing index.html yields a clear "frontend not built" page.
func New(cfg Config) *Server {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	s := &Server{
		backend:  cfg.Backend,
		jobs:     cfg.Jobs,
		webFS:    cfg.WebFS,
		token:    cfg.Token,
		version:  cfg.Version,
		readOnly: cfg.ReadOnly,
		logger:   logger,
	}
	if s.webFS != nil {
		if _, err := fs.Stat(s.webFS, "index.html"); err == nil {
			s.hasIndex = true
		}
	}
	s.csp = buildContentSecurityPolicy(s.webFS)

	mux := http.NewServeMux()
	s.routes(mux)
	s.handler = s.withLogging(s.withSecurity(mux))

	return s
}

// Handler returns the root HTTP handler.
func (s *Server) Handler() http.Handler {
	return s.handler
}

func (s *Server) routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /api/v1/health", s.handleHealth)

	mux.Handle("GET /api/v1/session", s.authenticate(http.HandlerFunc(s.handleSession)))
	mux.Handle("GET /api/v1/overview", s.authenticate(http.HandlerFunc(s.handleOverview)))
	mux.Handle("GET /api/v1/status", s.authenticate(http.HandlerFunc(s.handleStatus)))
	mux.Handle("GET /api/v1/containers", s.authenticate(http.HandlerFunc(s.handleContainers)))
	mux.Handle("GET /api/v1/logs", s.authenticate(http.HandlerFunc(s.handleLogs)))

	mux.Handle("GET /api/v1/config", s.authenticate(http.HandlerFunc(s.handleConfig)))
	mux.Handle("PUT /api/v1/config", s.authenticate(http.HandlerFunc(s.handleConfigSave)))
	mux.Handle("POST /api/v1/config/validate", s.authenticate(http.HandlerFunc(s.handleConfigValidate)))
	mux.Handle("POST /api/v1/config/render", s.authenticate(http.HandlerFunc(s.handleConfigRender)))

	mux.Handle("GET /api/v1/jobs", s.authenticate(http.HandlerFunc(s.handleJobsList)))
	mux.Handle("POST /api/v1/jobs", s.authenticate(http.HandlerFunc(s.handleJobsCreate)))
	mux.Handle("GET /api/v1/jobs/{id}", s.authenticate(http.HandlerFunc(s.handleJobGet)))
	mux.Handle("POST /api/v1/jobs/{id}/cancel", s.authenticate(http.HandlerFunc(s.handleJobCancel)))

	// Methodless catch-alls: "/" serves the SPA (method-checked in the
	// handler) and "/api/" guarantees unknown API paths never reach it. A
	// method-specific "GET /" would conflict with the methodless "/api/"
	// under Go's ServeMux specificity rules.
	mux.HandleFunc("/api/", s.handleAPINotFound)
	mux.HandleFunc("/", s.handleStatic)
}

// actionsEnabled reports whether POST /api/v1/jobs can succeed.
func (s *Server) actionsEnabled() bool {
	if s.readOnly {
		return false
	}

	return s.backend.Info().CollectorAvailable
}

// authenticate enforces the bearer token with a constant-time comparison.
func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := bearerToken(r.Header.Get("Authorization"))
		if !ok || s.token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(s.token)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="galaxy-console"`)
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required", nil)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func bearerToken(header string) (string, bool) {
	scheme, value, found := strings.Cut(strings.TrimSpace(header), " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}

	token := strings.TrimSpace(value)
	if token == "" {
		return "", false
	}

	return token, true
}

// withSecurity adds the response headers required for a same-origin console.
func (s *Server) withSecurity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		header.Set("Content-Security-Policy", s.csp)
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("X-Frame-Options", "DENY")
		header.Set("Referrer-Policy", "no-referrer")
		header.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		header.Set("Cross-Origin-Opener-Policy", "same-origin")

		next.ServeHTTP(w, r)
	})
}

// withLogging logs every request and converts handler panics into a 500.
func (s *Server) withLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		recorder := &statusRecorder{ResponseWriter: w, status: http.StatusOK}

		defer func() {
			if recovered := recover(); recovered != nil {
				s.logger.Error("panic serving request",
					"method", r.Method, "path", r.URL.Path, "panic", recovered)
				if !recorder.wrote {
					writeError(recorder, http.StatusInternalServerError, "internal", "internal server error", nil)
				}
			}

			s.logger.Info("request",
				"method", r.Method,
				"path", r.URL.Path,
				"status", recorder.status,
				"duration_ms", time.Since(start).Milliseconds(),
				"remote", r.RemoteAddr,
			)
		}()

		next.ServeHTTP(recorder, r)
	})
}

// statusRecorder remembers the status code for request logging.
type statusRecorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.wrote {
		return
	}
	r.wrote = true
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(p []byte) (int, error) {
	if !r.wrote {
		r.WriteHeader(http.StatusOK)
	}

	return r.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

func (s *Server) decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Body == nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is required", nil)
		return false
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)

	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "request_too_large",
				fmt.Sprintf("request body exceeds %d bytes", maxBodyBytes), nil)
			return false
		}
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body: "+err.Error(), nil)
		return false
	}

	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body must contain a single JSON object", nil)
		return false
	}

	return true
}

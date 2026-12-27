package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Cxiyuan/galaxy-sca/sensor/console/internal/backend"
	"github.com/Cxiyuan/galaxy-sca/sensor/console/internal/jobs"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/health"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/runtime"
)

const (
	defaultLogTail = 200
	maxLogTail     = 10000
)

// logServices is the frozen set of Compose services accepted by /logs.
var logServices = map[string]bool{
	"zeek":       true,
	"suricata":   true,
	"rules-sync": true,
}

// errorBody is the unified API error payload.
type errorBody struct {
	Code    string   `json:"code"`
	Message string   `json:"message"`
	Details []string `json:"details,omitempty"`
}

type errorEnvelope struct {
	Error errorBody `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	body, err := json.Marshal(value)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	header := w.Header()
	header.Set("Content-Type", "application/json; charset=utf-8")
	header.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func writeError(w http.ResponseWriter, status int, code, message string, details []string) {
	writeJSON(w, status, errorEnvelope{Error: errorBody{
		Code:    code,
		Message: message,
		Details: details,
	}})
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

type healthResponse struct {
	Status  string `json:"status"`
	Version string `json:"version"`
	Time    string `json:"time"`
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, healthResponse{
		Status:  "ok",
		Version: s.version,
		Time:    time.Now().UTC().Format(time.RFC3339),
	})
}

type sessionResponse struct {
	Authenticated      bool   `json:"authenticated"`
	Version            string `json:"version"`
	ReadOnly           bool   `json:"read_only"`
	ActionsEnabled     bool   `json:"actions_enabled"`
	CollectorBin       string `json:"collector_bin"`
	CollectorAvailable bool   `json:"collector_available"`
	ConfigPath         string `json:"config_path"`
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	info := s.backend.Info()
	writeJSON(w, http.StatusOK, sessionResponse{
		Authenticated:      true,
		Version:            s.version,
		ReadOnly:           s.readOnly,
		ActionsEnabled:     s.actionsEnabled(),
		CollectorBin:       info.CollectorBin,
		CollectorAvailable: info.CollectorAvailable,
		ConfigPath:         info.ConfigPath,
	})
}

type overviewResponse struct {
	Version         string                    `json:"version"`
	Timestamp       time.Time                 `json:"timestamp"`
	ConfigPath      string                    `json:"config_path"`
	ConfigValid     bool                      `json:"config_valid"`
	ConfigError     string                    `json:"config_error"`
	ConfigSummary   *backend.ConfigSummary    `json:"config_summary"`
	Status          *health.Report            `json:"status"`
	StatusError     string                    `json:"status_error"`
	Containers      []runtime.ContainerStatus `json:"containers"`
	ContainersError string                    `json:"containers_error"`
	ActionsEnabled  bool                      `json:"actions_enabled"`
	ReadOnly        bool                      `json:"read_only"`
	RunningJob      *jobs.JobSummary          `json:"running_job"`
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	overview := s.backend.Overview(r.Context())
	writeJSON(w, http.StatusOK, overviewResponse{
		Version:         s.version,
		Timestamp:       overview.Timestamp,
		ConfigPath:      overview.ConfigPath,
		ConfigValid:     overview.ConfigValid,
		ConfigError:     overview.ConfigError,
		ConfigSummary:   overview.ConfigSummary,
		Status:          overview.Status,
		StatusError:     overview.StatusError,
		Containers:      overview.Containers,
		ContainersError: overview.ContainersError,
		ActionsEnabled:  s.actionsEnabled(),
		ReadOnly:        s.readOnly,
		RunningJob:      s.jobs.Running(),
	})
}

type statusResponse struct {
	Report *health.Report `json:"report"`
	Error  string         `json:"error"`
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	report, err := s.backend.Status(r.Context())
	if err != nil {
		// Health endpoints report dependency failures in-band so the UI can
		// render the rest of the page.
		writeJSON(w, http.StatusOK, statusResponse{Error: err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, statusResponse{Report: &report})
}

type containersResponse struct {
	Containers []runtime.ContainerStatus `json:"containers"`
	Error      string                    `json:"error"`
}

func (s *Server) handleContainers(w http.ResponseWriter, r *http.Request) {
	containers, err := s.backend.Containers(r.Context())
	if err != nil {
		writeJSON(w, http.StatusOK, containersResponse{Error: err.Error()})
		return
	}
	if containers == nil {
		containers = []runtime.ContainerStatus{}
	}

	writeJSON(w, http.StatusOK, containersResponse{Containers: containers})
}

type logsResponse struct {
	Service string `json:"service"`
	Tail    int    `json:"tail"`
	Content string `json:"content"`
	Error   string `json:"error"`
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()

	service := query.Get("service")
	if !logServices[service] {
		writeError(w, http.StatusBadRequest, "invalid_parameter",
			fmt.Sprintf("service must be one of zeek, suricata, or rules-sync; got %q", service), nil)
		return
	}

	tail := defaultLogTail
	if raw := query.Get("tail"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > maxLogTail {
			writeError(w, http.StatusBadRequest, "invalid_parameter",
				fmt.Sprintf("tail must be an integer between 1 and %d; got %q", maxLogTail, raw), nil)
			return
		}
		tail = parsed
	}

	content, err := s.backend.Logs(r.Context(), service, tail)
	if err != nil {
		writeJSON(w, http.StatusOK, logsResponse{Service: service, Tail: tail, Error: err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, logsResponse{Service: service, Tail: tail, Content: content})
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.backend.Config())
}

type yamlRequest struct {
	YAML string `json:"yaml"`
}

type validateResponse struct {
	Valid   bool     `json:"valid"`
	Error   string   `json:"error"`
	Details []string `json:"details"`
}

func (s *Server) handleConfigValidate(w http.ResponseWriter, r *http.Request) {
	var body yamlRequest
	if !s.decodeJSON(w, r, &body) {
		return
	}

	validation := s.backend.Validate(body.YAML)
	details := validation.Details
	if details == nil {
		details = []string{}
	}

	writeJSON(w, http.StatusOK, validateResponse{
		Valid:   validation.Valid,
		Error:   validation.Error,
		Details: details,
	})
}

func (s *Server) handleConfigRender(w http.ResponseWriter, r *http.Request) {
	var body yamlRequest
	if !s.decodeJSON(w, r, &body) {
		return
	}

	result := s.backend.Render(body.YAML)
	if result.Artifacts == nil {
		result.Artifacts = []backend.ArtifactView{}
	}

	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleConfigSave(w http.ResponseWriter, r *http.Request) {
	if s.readOnly {
		writeError(w, http.StatusForbidden, "read_only", "server is running in read-only mode", nil)
		return
	}

	var body yamlRequest
	if !s.decodeJSON(w, r, &body) {
		return
	}

	view, validation, err := s.backend.Save(body.YAML)
	if err != nil {
		s.logger.Error("save configuration", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "failed to save configuration", nil)
		return
	}
	if !validation.Valid {
		message := validation.Error
		if message == "" {
			message = "configuration is invalid"
		}
		details := validation.Details
		if details == nil {
			details = []string{}
		}
		writeError(w, http.StatusUnprocessableEntity, "invalid_config", message, details)
		return
	}

	writeJSON(w, http.StatusOK, view)
}

type jobsListResponse struct {
	Jobs    []jobs.JobSummary `json:"jobs"`
	Running *jobs.JobSummary  `json:"running"`
}

type jobSummaryResponse struct {
	Job jobs.JobSummary `json:"job"`
}

type jobResponse struct {
	Job jobs.Job `json:"job"`
}

type actionRequest struct {
	Action string `json:"action"`
}

func (s *Server) handleJobsList(w http.ResponseWriter, r *http.Request) {
	list, running := s.jobs.List()
	if list == nil {
		list = []jobs.JobSummary{}
	}

	writeJSON(w, http.StatusOK, jobsListResponse{Jobs: list, Running: running})
}

func (s *Server) handleJobsCreate(w http.ResponseWriter, r *http.Request) {
	if s.readOnly {
		writeError(w, http.StatusForbidden, "read_only", "server is running in read-only mode", nil)
		return
	}

	var body actionRequest
	if !s.decodeJSON(w, r, &body) {
		return
	}
	action := strings.TrimSpace(body.Action)
	if action == "" {
		writeError(w, http.StatusBadRequest, "invalid_action", "action is required", nil)
		return
	}

	summary, err := s.jobs.Start(action)
	if err != nil {
		s.writeJobStartError(w, action, err)
		return
	}

	writeJSON(w, http.StatusAccepted, jobSummaryResponse{Job: summary})
}

func (s *Server) writeJobStartError(w http.ResponseWriter, action string, err error) {
	switch {
	case errors.Is(err, jobs.ErrUnknownAction):
		writeError(w, http.StatusBadRequest, "invalid_action",
			fmt.Sprintf("unknown action %q; want check, prepare, render, rules, up, down, or restart", action), nil)
	case errors.Is(err, jobs.ErrUnavailable):
		writeError(w, http.StatusServiceUnavailable, "actions_unavailable",
			"galaxy-collector binary is not available", nil)
	case errors.Is(err, jobs.ErrBusy):
		writeError(w, http.StatusConflict, "conflict", "another job is already running", nil)
	default:
		s.logger.Error("start job", "action", action, "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "failed to start job", nil)
	}
}

func (s *Server) handleJobGet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	job, ok := s.jobs.Get(id)
	if !ok {
		writeError(w, http.StatusNotFound, "job_not_found", "job not found", nil)
		return
	}

	writeJSON(w, http.StatusOK, jobResponse{Job: job})
}

func (s *Server) handleJobCancel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	summary, err := s.jobs.Cancel(r.Context(), id)
	if err != nil {
		switch {
		case errors.Is(err, jobs.ErrNotFound):
			writeError(w, http.StatusNotFound, "job_not_found", "job not found", nil)
		case errors.Is(err, jobs.ErrNotRunning):
			writeError(w, http.StatusConflict, "conflict", "job is not running", nil)
		default:
			s.logger.Error("cancel job", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal", "failed to cancel job", nil)
		}
		return
	}

	writeJSON(w, http.StatusOK, jobSummaryResponse{Job: summary})
}

func (s *Server) handleAPINotFound(w http.ResponseWriter, r *http.Request) {
	writeError(w, http.StatusNotFound, "not_found", "resource not found", nil)
}

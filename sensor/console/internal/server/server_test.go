package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Cxiyuan/galaxy-sca/sensor/console/internal/backend"
	"github.com/Cxiyuan/galaxy-sca/sensor/console/internal/jobs"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/health"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/runtime"
)

const testToken = "test-token"

type fakeBackend struct {
	info backend.Info

	config     backend.ConfigView
	validation backend.Validation
	render     backend.RenderResult

	saveView       backend.ConfigView
	saveValidation backend.Validation
	saveErr        error
	saveCalls      int
	savedYAML      string

	status        health.Report
	statusErr     error
	containers    []runtime.ContainerStatus
	containersErr error
	logsContent   string
	logsErr       error

	overview backend.Overview
}

func (f *fakeBackend) Info() backend.Info {
	return f.info
}

func (f *fakeBackend) Config() backend.ConfigView {
	return f.config
}

func (f *fakeBackend) Validate(yamlText string) backend.Validation {
	return f.validation
}

func (f *fakeBackend) Render(yamlText string) backend.RenderResult {
	return f.render
}

func (f *fakeBackend) Save(yamlText string) (backend.ConfigView, backend.Validation, error) {
	f.saveCalls++
	f.savedYAML = yamlText

	return f.saveView, f.saveValidation, f.saveErr
}

func (f *fakeBackend) Status(ctx context.Context) (health.Report, error) {
	return f.status, f.statusErr
}

func (f *fakeBackend) Containers(ctx context.Context) ([]runtime.ContainerStatus, error) {
	return f.containers, f.containersErr
}

func (f *fakeBackend) Logs(ctx context.Context, service string, tail int) (string, error) {
	return f.logsContent, f.logsErr
}

func (f *fakeBackend) Overview(ctx context.Context) backend.Overview {
	return f.overview
}

type fakeJobs struct {
	startSummary jobs.JobSummary
	startErr     error
	startCalls   int
	startAction  string

	cancelSummary jobs.JobSummary
	cancelErr     error
	cancelCalls   int
	cancelID      string

	list    []jobs.JobSummary
	running *jobs.JobSummary

	job   jobs.Job
	jobOK bool
}

func (f *fakeJobs) Start(action string) (jobs.JobSummary, error) {
	f.startCalls++
	f.startAction = action

	return f.startSummary, f.startErr
}

func (f *fakeJobs) Cancel(ctx context.Context, id string) (jobs.JobSummary, error) {
	f.cancelCalls++
	f.cancelID = id

	return f.cancelSummary, f.cancelErr
}

func (f *fakeJobs) List() ([]jobs.JobSummary, *jobs.JobSummary) {
	return f.list, f.running
}

func (f *fakeJobs) Get(id string) (jobs.Job, bool) {
	return f.job, f.jobOK
}

func (f *fakeJobs) Running() *jobs.JobSummary {
	return f.running
}

type testEnv struct {
	server  *httptest.Server
	backend *fakeBackend
	jobs    *fakeJobs
}

func newTestEnv(t *testing.T, be *fakeBackend, jb *fakeJobs, webFS fs.FS, readOnly bool) *testEnv {
	t.Helper()

	if be == nil {
		be = &fakeBackend{}
	}
	if jb == nil {
		jb = &fakeJobs{}
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := New(Config{
		Backend:  be,
		Jobs:     jb,
		WebFS:    webFS,
		Token:    testToken,
		Version:  "test-version",
		ReadOnly: readOnly,
		Logger:   logger,
	}).Handler()

	httpServer := httptest.NewServer(handler)
	t.Cleanup(httpServer.Close)

	return &testEnv{server: httpServer, backend: be, jobs: jb}
}

func (e *testEnv) request(t *testing.T, method, path, body, token string) *http.Response {
	t.Helper()

	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}

	req, err := http.NewRequest(method, e.server.URL+path, reader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := e.server.Client().Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })

	return resp
}

func (e *testEnv) authRequest(t *testing.T, method, path, body string) *http.Response {
	t.Helper()

	return e.request(t, method, path, body, testToken)
}

func decodeJSON[T any](t *testing.T, resp *http.Response) T {
	t.Helper()

	var value T
	if err := json.NewDecoder(resp.Body).Decode(&value); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	return value
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}

	return string(data)
}

func TestPublicHealthEndpoints(t *testing.T) {
	env := newTestEnv(t, nil, nil, nil, false)

	resp := env.request(t, http.MethodGet, "/healthz", "", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", resp.StatusCode)
	}
	if body := readBody(t, resp); body != "ok" {
		t.Fatalf("/healthz body = %q, want ok", body)
	}

	resp = env.request(t, http.MethodGet, "/api/v1/health", "", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/api/v1/health status = %d, want 200", resp.StatusCode)
	}
	healthBody := decodeJSON[healthResponse](t, resp)
	if healthBody.Status != "ok" || healthBody.Version != "test-version" || healthBody.Time == "" {
		t.Fatalf("unexpected health payload: %+v", healthBody)
	}
}

func TestAuthentication(t *testing.T) {
	be := &fakeBackend{
		info: backend.Info{
			ConfigPath:         "/etc/galaxy-sca/collector.yaml",
			CollectorBin:       "/usr/local/bin/galaxy-collector",
			CollectorAvailable: true,
		},
	}
	env := newTestEnv(t, be, nil, nil, false)

	resp := env.request(t, http.MethodGet, "/api/v1/session", "", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", resp.StatusCode)
	}
	if resp.Header.Get("WWW-Authenticate") == "" {
		t.Fatal("missing WWW-Authenticate header")
	}
	unauthorized := decodeJSON[errorEnvelope](t, resp)
	if unauthorized.Error.Code != "unauthorized" {
		t.Fatalf("error code = %q, want unauthorized", unauthorized.Error.Code)
	}

	resp = env.request(t, http.MethodGet, "/api/v1/session", "", "wrong-token")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", resp.StatusCode)
	}
	_ = readBody(t, resp)

	resp = env.request(t, http.MethodGet, "/api/v1/session", "", testToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid token status = %d, want 200", resp.StatusCode)
	}
	session := decodeJSON[sessionResponse](t, resp)
	if !session.Authenticated {
		t.Fatal("session not authenticated")
	}
	if session.Version != "test-version" || !session.ActionsEnabled {
		t.Fatalf("unexpected session payload: %+v", session)
	}
	if session.ConfigPath != "/etc/galaxy-sca/collector.yaml" || !session.CollectorAvailable {
		t.Fatalf("unexpected collector info: %+v", session)
	}
}

func TestReadOnlySessionDisablesActions(t *testing.T) {
	be := &fakeBackend{info: backend.Info{CollectorAvailable: true}}
	env := newTestEnv(t, be, nil, nil, true)

	resp := env.authRequest(t, http.MethodGet, "/api/v1/session", "")
	session := decodeJSON[sessionResponse](t, resp)
	if !session.ReadOnly || session.ActionsEnabled {
		t.Fatalf("read-only session = %+v", session)
	}
}

func TestStaticServingAndSPAFallback(t *testing.T) {
	webFS := fstest.MapFS{
		"index.html": &fstest.MapFile{
			Data: []byte(`<html><script>theme()</script>console index</html>`),
		},
		"assets/app-abc123.js": &fstest.MapFile{
			Data: []byte("console.log('asset')"),
		},
	}
	env := newTestEnv(t, nil, nil, webFS, false)

	resp := env.request(t, http.MethodGet, "/", "", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("root status = %d, want 200", resp.StatusCode)
	}
	if body := readBody(t, resp); !strings.Contains(body, "console index") {
		t.Fatalf("root body = %q", body)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("index cache-control = %q, want no-cache", got)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("nosniff header = %q", got)
	}
	if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("frame header = %q", got)
	}
	if got := resp.Header.Get("Content-Security-Policy"); !strings.Contains(got, "default-src 'self'") || !strings.Contains(got, "'sha256-") {
		t.Fatalf("CSP header = %q", got)
	}

	resp = env.request(t, http.MethodGet, "/runtime", "", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SPA route status = %d, want 200", resp.StatusCode)
	}
	if body := readBody(t, resp); !strings.Contains(body, "console index") {
		t.Fatalf("SPA fallback body = %q", body)
	}

	resp = env.request(t, http.MethodGet, "/assets/app-abc123.js", "", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("asset status = %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Get("Cache-Control"); !strings.Contains(got, "immutable") {
		t.Fatalf("asset cache-control = %q, want immutable", got)
	}
	if body := readBody(t, resp); !strings.Contains(body, "console.log") {
		t.Fatalf("asset body = %q", body)
	}

	resp = env.request(t, http.MethodGet, "/assets/missing.js", "", "")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing asset status = %d, want 404", resp.StatusCode)
	}
	_ = readBody(t, resp)

	resp = env.request(t, http.MethodPost, "/runtime", "", "")
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST static status = %d, want 405", resp.StatusCode)
	}
	if got := resp.Header.Get("Allow"); !strings.Contains(got, "GET") {
		t.Fatalf("Allow header = %q, want GET", got)
	}
	_ = readBody(t, resp)

	resp = env.request(t, http.MethodGet, "/api/v1/does-not-exist", "", "")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown API status = %d, want 404", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Type"); !strings.Contains(got, "application/json") {
		t.Fatalf("unknown API content-type = %q", got)
	}
	if body := readBody(t, resp); strings.Contains(body, "console index") || !strings.Contains(body, "not_found") {
		t.Fatalf("API fallback leaked the SPA: %q", body)
	}
}

func TestStaticNotBuiltMessage(t *testing.T) {
	env := newTestEnv(t, nil, nil, fstest.MapFS{}, false)

	for _, path := range []string{"/", "/runtime"} {
		resp := env.request(t, http.MethodGet, path, "", "")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s status = %d, want 200", path, resp.StatusCode)
		}
		if body := readBody(t, resp); !strings.Contains(body, "not built") {
			t.Fatalf("%s body = %q, want not-built message", path, body)
		}
	}
}

func TestCSPHashesInlineScriptsOnly(t *testing.T) {
	inline := []byte("console.log('theme')")
	indexHTML := `<html><script>` + string(inline) +
		`</script><script src="/assets/app.js"></script></html>`
	webFS := fstest.MapFS{
		"index.html": &fstest.MapFile{Data: []byte(indexHTML)},
	}

	hashes := inlineScriptHashes(webFS)
	if len(hashes) != 1 {
		t.Fatalf("hashes = %v, want exactly one inline hash", hashes)
	}

	sum := sha256.Sum256(inline)
	want := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	if hashes[0] != want {
		t.Fatalf("hash = %q, want %q", hashes[0], want)
	}

	csp := buildContentSecurityPolicy(webFS)
	if !strings.Contains(csp, want) {
		t.Fatalf("CSP = %q, missing inline script hash", csp)
	}
	if strings.Contains(csp, "script-src 'self' 'unsafe-inline'") {
		t.Fatalf("CSP weakened unexpectedly: %q", csp)
	}

	if got := buildContentSecurityPolicy(fstest.MapFS{}); got != baseContentSecurityPolicy {
		t.Fatalf("empty frontend CSP = %q, want base policy", got)
	}
}

func TestConfigEndpoints(t *testing.T) {
	be := &fakeBackend{
		config: backend.ConfigView{
			Path:            "/etc/galaxy-sca/collector.yaml",
			YAML:            "version: 1\n",
			Valid:           false,
			Error:           "configuration is invalid: sensor.mtu: bad",
			BackupAvailable: true,
		},
	}
	env := newTestEnv(t, be, nil, nil, false)

	resp := env.authRequest(t, http.MethodGet, "/api/v1/config", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET config status = %d, want 200", resp.StatusCode)
	}
	view := decodeJSON[backend.ConfigView](t, resp)
	if view.Valid || view.Config != nil || view.Error == "" || !view.BackupAvailable {
		t.Fatalf("unexpected config view: %+v", view)
	}

	be.validation = backend.Validation{
		Valid:   false,
		Error:   "configuration is invalid",
		Details: []string{"sensor.mtu: must be between 1500 and 65535"},
	}
	resp = env.authRequest(t, http.MethodPost, "/api/v1/config/validate", `{"yaml":"version: 1"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("validate status = %d, want 200", resp.StatusCode)
	}
	validation := decodeJSON[validateResponse](t, resp)
	if validation.Valid || len(validation.Details) != 1 {
		t.Fatalf("unexpected validation payload: %+v", validation)
	}

	resp = env.authRequest(t, http.MethodPost, "/api/v1/config/validate", `{"yaml":"x","extra":1}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown field status = %d, want 400", resp.StatusCode)
	}
	_ = readBody(t, resp)

	resp = env.authRequest(t, http.MethodPost, "/api/v1/config/validate", `{"yaml":`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed body status = %d, want 400", resp.StatusCode)
	}
	_ = readBody(t, resp)

	be.render = backend.RenderResult{
		Valid: true,
		Artifacts: []backend.ArtifactView{
			{Path: "zeek/node.cfg", Mode: 0o644, Content: "interface=mon0\n"},
		},
		Compose: "services:\n  zeek: {}\n",
	}
	resp = env.authRequest(t, http.MethodPost, "/api/v1/config/render", `{"yaml":"version: 1"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("render status = %d, want 200", resp.StatusCode)
	}
	rendered := decodeJSON[backend.RenderResult](t, resp)
	if !rendered.Valid || len(rendered.Artifacts) != 1 || rendered.Compose == "" {
		t.Fatalf("unexpected render payload: %+v", rendered)
	}

	be.saveView = backend.ConfigView{Path: "/etc/galaxy-sca/collector.yaml", Valid: true}
	be.saveValidation = backend.Validation{Valid: true}
	resp = env.authRequest(t, http.MethodPut, "/api/v1/config", `{"yaml":"version: 1"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("save status = %d, want 200", resp.StatusCode)
	}
	_ = readBody(t, resp)
	if be.saveCalls != 1 || be.savedYAML != "version: 1" {
		t.Fatalf("save calls = %d, saved yaml = %q", be.saveCalls, be.savedYAML)
	}

	be.saveValidation = backend.Validation{
		Valid:   false,
		Error:   "configuration is invalid",
		Details: []string{"version: must be 1"},
	}
	resp = env.authRequest(t, http.MethodPut, "/api/v1/config", `{"yaml":"version: 2"}`)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("invalid save status = %d, want 422", resp.StatusCode)
	}
	apiError := decodeJSON[errorEnvelope](t, resp)
	if apiError.Error.Code != "invalid_config" || len(apiError.Error.Details) != 1 {
		t.Fatalf("unexpected save error: %+v", apiError)
	}

	be.saveErr = errors.New("disk full")
	resp = env.authRequest(t, http.MethodPut, "/api/v1/config", `{"yaml":"version: 1"}`)
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("save failure status = %d, want 500", resp.StatusCode)
	}
	_ = readBody(t, resp)
}

func TestConfigReadOnlyRejectsSave(t *testing.T) {
	be := &fakeBackend{}
	env := newTestEnv(t, be, nil, nil, true)

	resp := env.authRequest(t, http.MethodPut, "/api/v1/config", `{"yaml":"version: 1"}`)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	apiError := decodeJSON[errorEnvelope](t, resp)
	if apiError.Error.Code != "read_only" {
		t.Fatalf("error code = %q, want read_only", apiError.Error.Code)
	}
	if be.saveCalls != 0 {
		t.Fatalf("read-only server called Save %d times", be.saveCalls)
	}
}

func TestRequestBodyLimit(t *testing.T) {
	env := newTestEnv(t, &fakeBackend{}, nil, nil, false)

	body := `{"yaml":"` + strings.Repeat("a", maxBodyBytes) + `"}`
	resp := env.authRequest(t, http.MethodPost, "/api/v1/config/validate", body)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", resp.StatusCode)
	}
	apiError := decodeJSON[errorEnvelope](t, resp)
	if apiError.Error.Code != "request_too_large" {
		t.Fatalf("error code = %q, want request_too_large", apiError.Error.Code)
	}
}

func TestJobsEndpoints(t *testing.T) {
	started := time.Now().UTC().Truncate(time.Second)
	running := jobs.JobSummary{
		ID:        "20261227T153000Z-a1b2c3",
		Action:    jobs.ActionRestart,
		Status:    jobs.StatusRunning,
		StartedAt: started,
	}
	be := &fakeBackend{info: backend.Info{CollectorAvailable: true}}
	jb := &fakeJobs{startSummary: running}
	env := newTestEnv(t, be, jb, nil, false)

	resp := env.authRequest(t, http.MethodPost, "/api/v1/jobs", `{"action":"restart"}`)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("start status = %d, want 202", resp.StatusCode)
	}
	created := decodeJSON[jobSummaryResponse](t, resp)
	if created.Job.ID != running.ID || created.Job.Status != jobs.StatusRunning {
		t.Fatalf("unexpected job: %+v", created.Job)
	}
	if jb.startAction != jobs.ActionRestart {
		t.Fatalf("start action = %q", jb.startAction)
	}

	jb.list = []jobs.JobSummary{running}
	jb.running = &running
	resp = env.authRequest(t, http.MethodGet, "/api/v1/jobs", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list status = %d, want 200", resp.StatusCode)
	}
	list := decodeJSON[jobsListResponse](t, resp)
	if len(list.Jobs) != 1 || list.Running == nil || list.Running.ID != running.ID {
		t.Fatalf("unexpected list: %+v", list)
	}

	jb.job = jobs.Job{JobSummary: running, Output: "collector output"}
	jb.jobOK = true
	resp = env.authRequest(t, http.MethodGet, "/api/v1/jobs/"+running.ID, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get status = %d, want 200", resp.StatusCode)
	}
	detail := decodeJSON[jobResponse](t, resp)
	if detail.Job.ID != running.ID || detail.Job.Output != "collector output" {
		t.Fatalf("unexpected job detail: %+v", detail.Job)
	}

	jb.jobOK = false
	resp = env.authRequest(t, http.MethodGet, "/api/v1/jobs/missing", "")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing job status = %d, want 404", resp.StatusCode)
	}
	_ = readBody(t, resp)

	finished := running
	finished.Status = jobs.StatusCanceled
	jb.cancelSummary = finished
	resp = env.authRequest(t, http.MethodPost, "/api/v1/jobs/"+running.ID+"/cancel", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cancel status = %d, want 200", resp.StatusCode)
	}
	canceled := decodeJSON[jobSummaryResponse](t, resp)
	if canceled.Job.Status != jobs.StatusCanceled || jb.cancelID != running.ID {
		t.Fatalf("unexpected cancel result: %+v (id %q)", canceled, jb.cancelID)
	}

	jb.cancelErr = jobs.ErrNotFound
	resp = env.authRequest(t, http.MethodPost, "/api/v1/jobs/missing/cancel", "")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cancel missing status = %d, want 404", resp.StatusCode)
	}
	_ = readBody(t, resp)

	jb.cancelErr = jobs.ErrNotRunning
	resp = env.authRequest(t, http.MethodPost, "/api/v1/jobs/"+running.ID+"/cancel", "")
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("cancel finished status = %d, want 409", resp.StatusCode)
	}
	_ = readBody(t, resp)
}

func TestJobStartErrors(t *testing.T) {
	cases := []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{name: "unknown action", err: jobs.ErrUnknownAction, status: http.StatusBadRequest, code: "invalid_action"},
		{name: "unavailable", err: jobs.ErrUnavailable, status: http.StatusServiceUnavailable, code: "actions_unavailable"},
		{name: "busy", err: jobs.ErrBusy, status: http.StatusConflict, code: "conflict"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			jb := &fakeJobs{startErr: tc.err}
			env := newTestEnv(t, &fakeBackend{}, jb, nil, false)

			resp := env.authRequest(t, http.MethodPost, "/api/v1/jobs", `{"action":"restart"}`)
			if resp.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.status)
			}
			apiError := decodeJSON[errorEnvelope](t, resp)
			if apiError.Error.Code != tc.code {
				t.Fatalf("code = %q, want %q", apiError.Error.Code, tc.code)
			}
		})
	}
}

func TestJobsReadOnlyAndEmptyAction(t *testing.T) {
	jb := &fakeJobs{}
	readOnlyEnv := newTestEnv(t, &fakeBackend{}, jb, nil, true)

	resp := readOnlyEnv.authRequest(t, http.MethodPost, "/api/v1/jobs", `{"action":"up"}`)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("read-only start status = %d, want 403", resp.StatusCode)
	}
	_ = readBody(t, resp)
	if jb.startCalls != 0 {
		t.Fatalf("read-only server started %d jobs", jb.startCalls)
	}

	env := newTestEnv(t, &fakeBackend{}, jb, nil, false)
	resp = env.authRequest(t, http.MethodPost, "/api/v1/jobs", `{"action":"  "}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty action status = %d, want 400", resp.StatusCode)
	}
	apiError := decodeJSON[errorEnvelope](t, resp)
	if apiError.Error.Code != "invalid_action" {
		t.Fatalf("code = %q, want invalid_action", apiError.Error.Code)
	}
}

func TestStatusContainersAndLogs(t *testing.T) {
	be := &fakeBackend{
		status: health.Report{
			Timestamp: time.Now().UTC(),
			Healthy:   true,
			Problems:  []string{},
			Errors:    []string{},
		},
		containers: []runtime.ContainerStatus{
			{Service: "zeek", Name: "galaxy-sca-zeek-1", State: "running", Health: "healthy"},
		},
		logsContent: "line one\nline two\n",
	}
	env := newTestEnv(t, be, nil, nil, false)

	resp := env.authRequest(t, http.MethodGet, "/api/v1/status", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status code = %d, want 200", resp.StatusCode)
	}
	status := decodeJSON[statusResponse](t, resp)
	if status.Report == nil || !status.Report.Healthy || status.Error != "" {
		t.Fatalf("unexpected status payload: %+v", status)
	}

	resp = env.authRequest(t, http.MethodGet, "/api/v1/containers", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("containers code = %d, want 200", resp.StatusCode)
	}
	containers := decodeJSON[containersResponse](t, resp)
	if len(containers.Containers) != 1 || containers.Containers[0].Service != "zeek" || containers.Error != "" {
		t.Fatalf("unexpected containers payload: %+v", containers)
	}

	resp = env.authRequest(t, http.MethodGet, "/api/v1/logs?service=zeek&tail=50", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logs code = %d, want 200", resp.StatusCode)
	}
	logs := decodeJSON[logsResponse](t, resp)
	if logs.Service != "zeek" || logs.Tail != 50 || !strings.Contains(logs.Content, "line one") {
		t.Fatalf("unexpected logs payload: %+v", logs)
	}

	for _, query := range []string{"?service=bad", "?service=zeek&tail=0", "?service=zeek&tail=10001", "?service=zeek&tail=abc", ""} {
		resp = env.authRequest(t, http.MethodGet, "/api/v1/logs"+query, "")
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("logs%s code = %d, want 400", query, resp.StatusCode)
		}
		_ = readBody(t, resp)
	}

	be.statusErr = errors.New("health unavailable")
	be.containersErr = errors.New("docker unavailable")
	be.logsErr = errors.New("logs unavailable")

	resp = env.authRequest(t, http.MethodGet, "/api/v1/status", "")
	status = decodeJSON[statusResponse](t, resp)
	if resp.StatusCode != http.StatusOK || status.Report != nil || status.Error == "" {
		t.Fatalf("degraded status payload: %+v (code %d)", status, resp.StatusCode)
	}

	resp = env.authRequest(t, http.MethodGet, "/api/v1/containers", "")
	containers = decodeJSON[containersResponse](t, resp)
	if resp.StatusCode != http.StatusOK || containers.Containers != nil || containers.Error == "" {
		t.Fatalf("degraded containers payload: %+v (code %d)", containers, resp.StatusCode)
	}

	resp = env.authRequest(t, http.MethodGet, "/api/v1/logs?service=zeek", "")
	logs = decodeJSON[logsResponse](t, resp)
	if resp.StatusCode != http.StatusOK || logs.Content != "" || logs.Error == "" {
		t.Fatalf("degraded logs payload: %+v (code %d)", logs, resp.StatusCode)
	}
}

func TestOverviewPartialFailure(t *testing.T) {
	be := &fakeBackend{
		info: backend.Info{CollectorAvailable: true},
		overview: backend.Overview{
			Timestamp:       time.Now().UTC().Truncate(time.Second),
			ConfigPath:      "/etc/galaxy-sca/collector.yaml",
			ConfigValid:     false,
			ConfigError:     "configuration is invalid: boom",
			StatusError:     "configuration is invalid: boom",
			ContainersError: "configuration is invalid: boom",
		},
	}
	env := newTestEnv(t, be, nil, nil, false)

	resp := env.authRequest(t, http.MethodGet, "/api/v1/overview", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("overview code = %d, want 200", resp.StatusCode)
	}
	overview := decodeJSON[overviewResponse](t, resp)
	if overview.ConfigValid || overview.ConfigSummary != nil || overview.Status != nil || overview.Containers != nil {
		t.Fatalf("unexpected overview payload: %+v", overview)
	}
	if overview.ConfigError == "" || overview.StatusError == "" || overview.ContainersError == "" {
		t.Fatalf("missing overview errors: %+v", overview)
	}
	if overview.RunningJob != nil || overview.ReadOnly || !overview.ActionsEnabled {
		t.Fatalf("unexpected overview flags: %+v", overview)
	}
}

func TestOverviewCollectsRunningJob(t *testing.T) {
	running := jobs.JobSummary{
		ID:        "20261227T153000Z-a1b2c3",
		Action:    jobs.ActionUp,
		Status:    jobs.StatusRunning,
		StartedAt: time.Now().UTC().Truncate(time.Second),
	}
	report := health.Report{Timestamp: time.Now().UTC(), Healthy: true}
	be := &fakeBackend{
		info: backend.Info{CollectorAvailable: true},
		overview: backend.Overview{
			Timestamp:     time.Now().UTC().Truncate(time.Second),
			ConfigPath:    "/etc/galaxy-sca/collector.yaml",
			ConfigValid:   true,
			ConfigSummary: &backend.ConfigSummary{SensorName: "edge-01", MonitorInterface: "mon0"},
			Status:        &report,
			Containers:    []runtime.ContainerStatus{},
		},
	}
	jb := &fakeJobs{running: &running}
	env := newTestEnv(t, be, jb, nil, false)

	resp := env.authRequest(t, http.MethodGet, "/api/v1/overview", "")
	overview := decodeJSON[overviewResponse](t, resp)
	if !overview.ConfigValid || overview.ConfigSummary == nil || overview.ConfigSummary.SensorName != "edge-01" {
		t.Fatalf("unexpected overview: %+v", overview)
	}
	if overview.Status == nil || !overview.Status.Healthy {
		t.Fatalf("status missing: %+v", overview)
	}
	if overview.Containers == nil || len(overview.Containers) != 0 {
		t.Fatalf("containers = %#v, want empty array", overview.Containers)
	}
	if overview.RunningJob == nil || overview.RunningJob.ID != running.ID {
		t.Fatalf("running job = %+v", overview.RunningJob)
	}
	if !overview.ActionsEnabled || overview.ReadOnly {
		t.Fatalf("unexpected flags: %+v", overview)
	}
}

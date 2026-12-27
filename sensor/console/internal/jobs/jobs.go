// Package jobs runs galaxy-collector actions on behalf of the console.
//
// Jobs are serialized: the collector mutates host state (NICs, sysctls,
// containers), so at most one action may run at a time. Each job is executed
// through a fresh galaxy-collector subprocess with a fixed per-action timeout;
// merged stdout/stderr is capped at 1 MiB. All state transitions are guarded
// by a mutex, and the manager keeps the most recent 50 jobs.
package jobs

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// MaxOutputBytes is the merged stdout/stderr cap per job.
	MaxOutputBytes = 1 << 20

	// maxHistory is the number of job summaries retained for listing.
	maxHistory = 50

	// waitDelay bounds how long Wait waits for inherited output pipes to close
	// after the collector process exits, so cancellation cannot hang forever.
	waitDelay = 5 * time.Second

	truncatedMarker = "\n[output truncated]\n"
)

// Action names accepted by the collector CLI.
const (
	ActionCheck   = "check"
	ActionPrepare = "prepare"
	ActionRender  = "render"
	ActionRules   = "rules"
	ActionUp      = "up"
	ActionDown    = "down"
	ActionRestart = "restart"
)

// Status is a job lifecycle state.
type Status string

// Job states exposed by the API.
const (
	StatusRunning   Status = "running"
	StatusSucceeded Status = "succeeded"
	StatusFailed    Status = "failed"
	StatusCanceled  Status = "canceled"
)

// Errors returned by Manager methods; the HTTP layer maps them to status
// codes.
var (
	ErrUnknownAction = errors.New("jobs: unknown action")
	ErrUnavailable   = errors.New("jobs: collector binary is not available")
	ErrBusy          = errors.New("jobs: another job is already running")
	ErrNotFound      = errors.New("jobs: job not found")
	ErrNotRunning    = errors.New("jobs: job is not running")
)

var actionTimeouts = map[string]time.Duration{
	ActionCheck:   2 * time.Minute,
	ActionPrepare: 5 * time.Minute,
	ActionRender:  2 * time.Minute,
	ActionRules:   10 * time.Minute,
	ActionUp:      10 * time.Minute,
	ActionDown:    3 * time.Minute,
	ActionRestart: 10 * time.Minute,
}

// JobSummary is the list view of a job. FinishedAt and ExitCode are nil while
// the job is running.
type JobSummary struct {
	ID         string     `json:"id"`
	Action     string     `json:"action"`
	Status     Status     `json:"status"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at"`
	ExitCode   *int       `json:"exit_code"`
	Error      string     `json:"error"`
}

// Job is the detail view returned by GET /api/v1/jobs/{id}. It embeds the
// summary fields and adds the captured merged output.
type Job struct {
	JobSummary
	Output string `json:"output"`
}

// Manager runs at most one collector action at a time and records recent
// jobs.
type Manager struct {
	baseCtx    context.Context
	collector  string
	configPath string

	mu      sync.Mutex
	jobs    map[string]*entry
	order   []*entry // newest first
	running *entry
}

type entry struct {
	summary  JobSummary
	output   *outputBuffer
	cancel   context.CancelFunc
	done     chan struct{}
	timeout  time.Duration
	finished bool
	final    string
}

var idCounter uint64

// New returns a Manager. ctx bounds every collector process: cancelling it
// (for example during shutdown) cancels all running jobs.
func New(ctx context.Context, collectorBin, configPath string) *Manager {
	if ctx == nil {
		ctx = context.Background()
	}

	return &Manager{
		baseCtx:    ctx,
		collector:  collectorBin,
		configPath: configPath,
		jobs:       make(map[string]*entry),
	}
}

// ValidAction reports whether action is in the frozen CLI whitelist.
func ValidAction(action string) bool {
	_, ok := actionTimeouts[action]

	return ok
}

// Start launches action and returns its running summary. It returns
// ErrUnknownAction, ErrUnavailable, or ErrBusy without starting anything.
func (m *Manager) Start(action string) (JobSummary, error) {
	timeout, ok := actionTimeouts[action]
	if !ok {
		return JobSummary{}, ErrUnknownAction
	}
	if m.collector == "" {
		return JobSummary{}, ErrUnavailable
	}

	m.mu.Lock()
	if m.running != nil {
		m.mu.Unlock()
		return JobSummary{}, ErrBusy
	}

	started := time.Now().UTC().Truncate(time.Second)
	job := &entry{
		summary: JobSummary{
			ID:        m.newIDLocked(started),
			Action:    action,
			Status:    StatusRunning,
			StartedAt: started,
		},
		// Reserve room for the truncation marker so Final never exceeds the
		// advertised cap.
		output:  newOutputBuffer(MaxOutputBytes - len(truncatedMarker)),
		done:    make(chan struct{}),
		timeout: timeout,
	}

	ctx, cancel := context.WithTimeout(m.baseCtx, timeout)
	job.cancel = cancel

	m.jobs[job.summary.ID] = job
	m.order = append([]*entry{job}, m.order...)
	m.running = job
	m.trimLocked()

	summary := job.summary
	m.mu.Unlock()

	go m.run(ctx, cancel, job)

	return summary, nil
}

// Cancel stops a running job and waits for its final state. If ctx is
// cancelled first, the job is still stopped but the current summary is
// returned.
func (m *Manager) Cancel(ctx context.Context, id string) (JobSummary, error) {
	m.mu.Lock()
	job, ok := m.jobs[id]
	if !ok {
		m.mu.Unlock()
		return JobSummary{}, ErrNotFound
	}
	if job.summary.Status != StatusRunning {
		m.mu.Unlock()
		return JobSummary{}, ErrNotRunning
	}
	job.cancel()
	done := job.done
	m.mu.Unlock()

	select {
	case <-done:
	case <-ctx.Done():
	}

	return m.summary(id), nil
}

// List returns up to the latest 50 summaries, newest first, plus the running
// job when one exists.
func (m *Manager) List() ([]JobSummary, *JobSummary) {
	m.mu.Lock()
	defer m.mu.Unlock()

	summaries := make([]JobSummary, 0, len(m.order))
	for _, job := range m.order {
		summaries = append(summaries, job.summary)
	}

	var running *JobSummary
	if m.running != nil {
		summary := m.running.summary
		running = &summary
	}

	return summaries, running
}

// Running returns the running job summary, or nil.
func (m *Manager) Running() *JobSummary {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.running == nil {
		return nil
	}
	summary := m.running.summary

	return &summary
}

// Get returns a job with its captured output.
func (m *Manager) Get(id string) (Job, bool) {
	m.mu.Lock()
	job, ok := m.jobs[id]
	if !ok {
		m.mu.Unlock()
		return Job{}, false
	}
	summary := job.summary
	finished := job.finished
	final := job.final
	buffer := job.output
	m.mu.Unlock()

	output := final
	if !finished && buffer != nil {
		output = buffer.String()
	}

	return Job{JobSummary: summary, Output: output}, true
}

func (m *Manager) summary(id string) JobSummary {
	m.mu.Lock()
	defer m.mu.Unlock()

	if job, ok := m.jobs[id]; ok {
		return job.summary
	}

	return JobSummary{}
}

func (m *Manager) run(ctx context.Context, cancel context.CancelFunc, job *entry) {
	defer cancel()
	defer close(job.done)

	cmd := exec.CommandContext(ctx, m.collector, job.summary.Action, "--config", m.configPath)
	cmd.Stdout = job.output
	cmd.Stderr = job.output
	cmd.WaitDelay = waitDelay

	err := cmd.Run()

	status := StatusSucceeded
	message := ""
	switch {
	case err == nil:
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		status = StatusFailed
		message = fmt.Sprintf("timed out after %s", job.timeout)
	case errors.Is(ctx.Err(), context.Canceled):
		status = StatusCanceled
		message = "canceled by request"
	default:
		status = StatusFailed
		message = err.Error()
	}

	var exitCode *int
	if cmd.ProcessState != nil {
		code := cmd.ProcessState.ExitCode()
		exitCode = &code
	}

	finished := time.Now().UTC().Truncate(time.Second)
	final := job.output.Final()

	m.mu.Lock()
	job.summary.Status = status
	job.summary.FinishedAt = &finished
	job.summary.ExitCode = exitCode
	job.summary.Error = message
	job.final = final
	job.finished = true
	// The buffer is only needed while the job runs; Get serves finished jobs
	// from final, so release the duplicate copy.
	job.output = nil
	if m.running == job {
		m.running = nil
	}
	m.mu.Unlock()
}

// newIDLocked returns "<UTC timestamp>-<6 hex chars>", retrying on the
// vanishingly unlikely collision. The caller must hold m.mu.
func (m *Manager) newIDLocked(now time.Time) string {
	prefix := now.Format("20060102T150405Z")
	for i := 0; i < 10; i++ {
		id := prefix + "-" + randomSuffix()
		if _, exists := m.jobs[id]; !exists {
			return id
		}
	}

	return fmt.Sprintf("%s-%06x", prefix, atomic.AddUint64(&idCounter, 1)&0xffffff)
}

func randomSuffix() string {
	var b [3]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%06x", atomic.AddUint64(&idCounter, 1)&0xffffff)
	}

	return hex.EncodeToString(b[:])
}

// trimLocked drops the oldest finished jobs beyond maxHistory. The running
// job is always the newest entry and is never trimmed.
func (m *Manager) trimLocked() {
	for len(m.order) > maxHistory {
		oldest := m.order[len(m.order)-1]
		if oldest == m.running {
			return
		}
		delete(m.jobs, oldest.summary.ID)
		m.order = m.order[:len(m.order)-1]
	}
}

// outputBuffer is an io.Writer that merges stdout and stderr and stops storing
// data after limit bytes. It is safe for concurrent Write (the exec package
// may copy stdout and stderr concurrently) and String calls.
type outputBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func newOutputBuffer(limit int) *outputBuffer {
	if limit < 0 {
		limit = 0
	}

	return &outputBuffer{limit: limit}
}

// Write implements io.Writer. It always reports success: the child process
// must not fail because the console stopped recording output.
func (w *outputBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	room := w.limit - w.buf.Len()
	if room > 0 {
		if len(p) <= room {
			_, _ = w.buf.Write(p)
		} else {
			_, _ = w.buf.Write(p[:room])
			w.truncated = true
		}
	} else if len(p) > 0 {
		w.truncated = true
	}

	return len(p), nil
}

// String returns the output captured so far.
func (w *outputBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()

	return w.buf.String()
}

// Final returns the output with the truncation marker appended when data was
// dropped. Start reserves the marker out of the buffer limit, so a real job's
// result never exceeds MaxOutputBytes.
func (w *outputBuffer) Final() string {
	w.mu.Lock()
	defer w.mu.Unlock()

	if !w.truncated {
		return w.buf.String()
	}

	return w.buf.String() + truncatedMarker
}

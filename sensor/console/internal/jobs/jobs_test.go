package jobs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeCollector(t *testing.T, body string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "collector.sh")
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatalf("write fake collector: %v", err)
	}
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatalf("chmod fake collector: %v", err)
	}

	return path
}

func waitForStatus(t *testing.T, manager *Manager, id string, want Status) Job {
	t.Helper()

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		job, ok := manager.Get(id)
		if !ok {
			t.Fatalf("job %s disappeared", id)
		}
		if job.Status == want {
			return job
		}
		if job.Status != StatusRunning {
			t.Fatalf("job finished as %s (%s), want %s", job.Status, job.Error, want)
		}
		time.Sleep(10 * time.Millisecond)
	}

	t.Fatalf("timed out waiting for job %s to reach %s", id, want)

	return Job{}
}

func TestRunSuccessRecordsOutputAndExitCode(t *testing.T) {
	collector := writeCollector(t, "#!/bin/sh\necho \"action=$1\"\nexit 0\n")
	manager := New(context.Background(), collector, "/etc/galaxy-sca/collector.yaml")

	summary, err := manager.Start(ActionCheck)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if summary.Status != StatusRunning {
		t.Fatalf("initial status = %s, want running", summary.Status)
	}
	if summary.ExitCode != nil || summary.FinishedAt != nil {
		t.Fatalf("running job has exit code or finish time: %+v", summary)
	}
	if summary.ID == "" || !strings.HasSuffix(summary.ID, "Z") && !strings.Contains(summary.ID, "-") {
		t.Fatalf("unexpected job id %q", summary.ID)
	}

	job := waitForStatus(t, manager, summary.ID, StatusSucceeded)
	if job.ExitCode == nil || *job.ExitCode != 0 {
		t.Fatalf("exit code = %v, want 0", job.ExitCode)
	}
	if job.FinishedAt == nil {
		t.Fatal("succeeded job has no finished_at")
	}
	if !strings.Contains(job.Output, "action=check") {
		t.Fatalf("output %q does not include the action", job.Output)
	}

	list, running := manager.List()
	if len(list) != 1 || list[0].ID != summary.ID {
		t.Fatalf("unexpected list: %+v", list)
	}
	if running != nil {
		t.Fatalf("running job reported after completion: %+v", running)
	}
}

func TestRunFailureReportsExitCodeAndStderr(t *testing.T) {
	collector := writeCollector(t, "#!/bin/sh\necho boom >&2\nexit 3\n")
	manager := New(context.Background(), collector, "/etc/test.yaml")

	summary, err := manager.Start(ActionRender)
	if err != nil {
		t.Fatalf("start: %v", err)
	}

	job := waitForStatus(t, manager, summary.ID, StatusFailed)
	if job.ExitCode == nil || *job.ExitCode != 3 {
		t.Fatalf("exit code = %v, want 3", job.ExitCode)
	}
	if job.Error == "" {
		t.Fatal("failed job has empty error")
	}
	if !strings.Contains(job.Output, "boom") {
		t.Fatalf("stderr was not captured: %q", job.Output)
	}
}

func TestDeadlineExceededMarksJobFailed(t *testing.T) {
	collector := writeCollector(t, "#!/bin/sh\nexec sleep 30\n")
	base, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	manager := New(base, collector, "/etc/test.yaml")
	summary, err := manager.Start(ActionCheck)
	if err != nil {
		t.Fatalf("start: %v", err)
	}

	job := waitForStatus(t, manager, summary.ID, StatusFailed)
	if !strings.Contains(job.Error, "timed out") {
		t.Fatalf("error = %q, want timeout", job.Error)
	}
	if job.ExitCode != nil && *job.ExitCode != -1 {
		t.Fatalf("exit code = %v, want -1 for a killed process", job.ExitCode)
	}
}

func TestCancelStopsRunningJob(t *testing.T) {
	collector := writeCollector(t, "#!/bin/sh\necho started\nexec sleep 30\n")
	manager := New(context.Background(), collector, "/etc/test.yaml")

	summary, err := manager.Start(ActionRestart)
	if err != nil {
		t.Fatalf("start: %v", err)
	}

	// Wait until the process is actually running and has produced output.
	deadline := time.Now().Add(5 * time.Second)
	for {
		job, ok := manager.Get(summary.ID)
		if !ok {
			t.Fatalf("job %s disappeared", summary.ID)
		}
		if strings.Contains(job.Output, "started") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("fake collector did not start; output %q", job.Output)
		}
		time.Sleep(10 * time.Millisecond)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	canceled, err := manager.Cancel(ctx, summary.ID)
	if err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if canceled.Status != StatusCanceled {
		t.Fatalf("status after cancel = %s, want canceled", canceled.Status)
	}
	if canceled.FinishedAt == nil {
		t.Fatal("canceled job has no finished_at")
	}
	if manager.Running() != nil {
		t.Fatal("manager still reports a running job")
	}
	if _, err := manager.Cancel(ctx, summary.ID); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("second cancel error = %v, want ErrNotRunning", err)
	}
}

func TestStartRejectsConcurrentJobs(t *testing.T) {
	collector := writeCollector(t, "#!/bin/sh\nexec sleep 30\n")
	manager := New(context.Background(), collector, "/etc/test.yaml")

	summary, err := manager.Start(ActionUp)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := manager.Cancel(ctx, summary.ID); err != nil && !errors.Is(err, ErrNotRunning) {
			t.Errorf("cleanup cancel: %v", err)
		}
	}()

	if _, err := manager.Start(ActionDown); !errors.Is(err, ErrBusy) {
		t.Fatalf("second start error = %v, want ErrBusy", err)
	}
	if running := manager.Running(); running == nil || running.ID != summary.ID {
		t.Fatalf("running job = %+v, want %s", running, summary.ID)
	}
}

func TestStartRejectsUnknownActionAndUnavailableBinary(t *testing.T) {
	manager := New(context.Background(), "/bin/true", "/etc/test.yaml")
	if _, err := manager.Start("explode"); !errors.Is(err, ErrUnknownAction) {
		t.Fatalf("unknown action error = %v, want ErrUnknownAction", err)
	}

	unavailable := New(context.Background(), "", "/etc/test.yaml")
	if _, err := unavailable.Start(ActionCheck); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unavailable collector error = %v, want ErrUnavailable", err)
	}
}

func TestCancelUnknownJob(t *testing.T) {
	manager := New(context.Background(), "/bin/true", "/etc/test.yaml")
	if _, err := manager.Cancel(context.Background(), "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("error = %v, want ErrNotFound", err)
	}
}

func TestOutputBufferCapsAndMarksTruncation(t *testing.T) {
	buffer := newOutputBuffer(16)

	if n, err := buffer.Write([]byte("0123456789abcdefEXTRA")); err != nil || n != 21 {
		t.Fatalf("Write = (%d, %v), want (21, nil)", n, err)
	}
	got := buffer.Final()
	if !strings.HasPrefix(got, "0123456789abcdef") {
		t.Fatalf("output prefix = %q", got)
	}
	if !strings.HasSuffix(got, truncatedMarker) {
		t.Fatalf("missing truncation marker: %q", got)
	}
	if len(got) > 16+len(truncatedMarker) {
		t.Fatalf("output exceeds cap: %d bytes", len(got))
	}
}

func TestTrimKeepsNewestJobs(t *testing.T) {
	manager := &Manager{jobs: make(map[string]*entry)}

	for i := 0; i < maxHistory+5; i++ {
		job := &entry{summary: JobSummary{ID: fmt.Sprintf("job-%02d", i), Status: StatusSucceeded}}
		manager.jobs[job.summary.ID] = job
		manager.order = append(manager.order, job)
	}
	manager.trimLocked()

	if len(manager.order) != maxHistory {
		t.Fatalf("history length = %d, want %d", len(manager.order), maxHistory)
	}
	if manager.order[0].summary.ID != "job-00" {
		t.Fatalf("newest job = %s, want job-00", manager.order[0].summary.ID)
	}
	if _, ok := manager.jobs["job-54"]; ok {
		t.Fatal("oldest job was not trimmed")
	}
}

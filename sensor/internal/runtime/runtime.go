// Package runtime renders the Docker Compose definition for the Zeek and
// Suricata capture engines and orchestrates their lifecycle through the
// docker CLI.
//
// The package is part of the collector control plane: it never captures
// packets, never talks to the Docker API directly, and never mounts the Docker
// socket into a container. Every command goes through execx.Runner so tests do
// not need root, Docker, or network access.
package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Cxiyuan/galaxy-sca/sensor/internal/execx"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/model"
)

const (
	composeBinary = "docker"

	engineZeek     = "zeek"
	engineSuricata = "suricata"

	rulesSyncService = "rules-sync"

	defaultUpTimeout      = 60 * time.Second
	defaultUpPollInterval = 2 * time.Second

	defaultLogTail = 200
	maxLogTail     = 10000
)

var (
	errNilConfig = errors.New("runtime: nil configuration")
	errNilRunner = errors.New("runtime: nil command runner")

	engineServices = []string{engineZeek, engineSuricata}
)

// ContainerStatus is one row of `docker compose ps`. Health is empty when the
// container has no healthcheck or the runtime does not report it.
type ContainerStatus struct {
	Service  string `json:"service"`
	Name     string `json:"name"`
	State    string `json:"state"`
	Health   string `json:"health"`
	ExitCode int    `json:"exit_code"`
}

// Manager owns the rendered Compose file and runs docker compose commands.
type Manager struct {
	cfg     *model.Config
	runner  execx.Runner
	compose []byte

	// upTimeout bounds how long Up and Restart wait for both engines to become
	// healthy. A non-positive value disables the wait; tests use that to stay
	// fast.
	upTimeout      time.Duration
	upPollInterval time.Duration
}

// New renders the Compose file into memory. It does not touch the filesystem;
// call WriteCompose to persist it. New cannot fail: a nil configuration yields
// an empty rendering and later operations report errNilConfig.
func New(cfg *model.Config, r execx.Runner) *Manager {
	compose, _ := ComposeYAML(cfg)

	return &Manager{
		cfg:            cfg,
		runner:         r,
		compose:        compose,
		upTimeout:      defaultUpTimeout,
		upPollInterval: defaultUpPollInterval,
	}
}

// ComposePath returns the path of the rendered Compose file. The path is
// derived from cfg.Logs.State and does not depend on Docker.
func (m *Manager) ComposePath() string {
	if m == nil || m.cfg == nil {
		return ""
	}

	return filepath.Join(m.cfg.Logs.State, renderedSubdir, composeFileName)
}

// WriteCompose atomically writes the rendered Compose file beneath
// <state>/rendered, creating directories as needed. The bytes are re-rendered
// through ComposeYAML so the file always matches the current configuration.
func (m *Manager) WriteCompose() error {
	if err := m.checkConfig(); err != nil {
		return err
	}

	compose, err := ComposeYAML(m.cfg)
	if err != nil {
		return err
	}

	path := m.ComposePath()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("runtime: create rendered directory %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".docker-compose-*.tmp")
	if err != nil {
		return fmt.Errorf("runtime: create compose temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // No-op after a successful rename.

	if _, err := tmp.Write(compose); err != nil {
		tmp.Close()
		return fmt.Errorf("runtime: write compose file: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return fmt.Errorf("runtime: chmod compose file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("runtime: sync compose file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("runtime: close compose file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("runtime: replace compose file %s: %w", path, err)
	}

	return nil
}

// Check performs read-only readiness checks: the Compose file renders, the
// body uploader env file exists, the docker CLI is on PATH, and the compose
// plugin is installed. It never writes files or touches containers, volumes,
// or networks.
//
// The rules volume is intentionally not required here: first-time deployments
// run check before rules sync, so a missing volume must not fail the check.
// Suricata's startup guard and the rules command report missing rules when
// they matter.
func (m *Manager) Check(ctx context.Context) error {
	if err := m.check(); err != nil {
		return err
	}
	if len(m.compose) == 0 {
		return errors.New("runtime: compose rendering produced no output")
	}
	if err := m.checkUploaderEnvFile(); err != nil {
		return err
	}

	if _, err := m.runner.Run(ctx, composeBinary, "--version"); err != nil {
		return fmt.Errorf("runtime: docker CLI is not available: %w", err)
	}
	if _, err := m.runner.Run(ctx, composeBinary, "compose", "version"); err != nil {
		return fmt.Errorf("runtime: docker compose plugin is not available: %w", err)
	}

	return nil
}

// RulesSync refreshes the shared Suricata rules volume by running the one-shot
// rules-sync service. It writes the Compose file first so the command always
// matches the current configuration.
func (m *Manager) RulesSync(ctx context.Context) error {
	if err := m.check(); err != nil {
		return err
	}
	if err := m.WriteCompose(); err != nil {
		return err
	}

	if _, err := m.runCompose(ctx, "run", "--rm", rulesSyncService); err != nil {
		return fmt.Errorf("runtime: sync suricata rules: %w", err)
	}

	return nil
}

// Up starts zeek and suricata and waits up to the configured timeout for both
// containers to report running and healthy.
func (m *Manager) Up(ctx context.Context) error {
	if err := m.check(); err != nil {
		return err
	}
	if err := m.checkUploaderEnvFile(); err != nil {
		return err
	}
	if err := m.WriteCompose(); err != nil {
		return err
	}

	if _, err := m.runCompose(ctx, "up", "-d", engineZeek, engineSuricata); err != nil {
		return fmt.Errorf("runtime: start engines: %w", err)
	}

	return m.waitForEngines(ctx)
}

// Restart restarts zeek and suricata, then waits up to the configured timeout
// for both containers to report running and healthy. A missing Compose file is
// written first so the command always targets an existing Compose project;
// an existing file is left untouched.
func (m *Manager) Restart(ctx context.Context) error {
	if err := m.check(); err != nil {
		return err
	}
	if err := m.checkUploaderEnvFile(); err != nil {
		return err
	}
	if err := m.ensureComposeFile(); err != nil {
		return err
	}

	if _, err := m.runCompose(ctx, "restart", engineZeek, engineSuricata); err != nil {
		return fmt.Errorf("runtime: restart engines: %w", err)
	}

	return m.waitForEngines(ctx)
}

// Down stops and removes the Compose-managed containers. If the rendered file
// is missing it is written first so compose has a project to operate on.
func (m *Manager) Down(ctx context.Context) error {
	if err := m.check(); err != nil {
		return err
	}
	if err := m.ensureComposeFile(); err != nil {
		return err
	}

	if _, err := m.runCompose(ctx, "down"); err != nil {
		return fmt.Errorf("runtime: stop engines: %w", err)
	}

	return nil
}

// Status returns the containers known to the Compose project. docker compose
// has emitted both a JSON array and newline-delimited JSON over its lifetime;
// both forms are accepted.
func (m *Manager) Status(ctx context.Context) ([]ContainerStatus, error) {
	if err := m.check(); err != nil {
		return nil, err
	}

	out, err := m.runCompose(ctx, "ps", "--format", "json")
	if err != nil {
		return nil, fmt.Errorf("runtime: query container status: %w", err)
	}

	statuses, err := parseStatus(out)
	if err != nil {
		return nil, err
	}

	return statuses, nil
}

// Logs returns the tail of one service's Compose logs. service must be one of
// zeek, suricata, or rules-sync. A non-positive tail selects defaultLogTail;
// tails above maxLogTail are rejected instead of being clamped.
func (m *Manager) Logs(ctx context.Context, service string, tail int) ([]byte, error) {
	if err := m.check(); err != nil {
		return nil, err
	}
	if !isLogService(service) {
		return nil, fmt.Errorf("runtime: unsupported log service %q (want zeek, suricata or rules-sync)", service)
	}
	if tail <= 0 {
		tail = defaultLogTail
	}
	if tail > maxLogTail {
		return nil, fmt.Errorf("runtime: log tail %d exceeds maximum %d", tail, maxLogTail)
	}

	out, err := m.runCompose(ctx, "logs", "--no-color", "--tail", strconv.Itoa(tail), service)
	if err != nil {
		return nil, fmt.Errorf("runtime: read %s logs: %w", service, err)
	}

	return out, nil
}

func (m *Manager) waitForEngines(ctx context.Context) error {
	if m.upTimeout <= 0 {
		return nil
	}

	pollInterval := m.upPollInterval
	if pollInterval <= 0 {
		pollInterval = defaultUpPollInterval
	}
	deadline := time.Now().Add(m.upTimeout)

	var (
		last    []ContainerStatus
		lastErr error
	)

	for {
		statuses, err := m.Status(ctx)
		if err != nil {
			lastErr = err
		} else {
			last = statuses
			lastErr = nil

			if enginesReady(statuses) {
				return nil
			}
			if stopped := stoppedEngine(statuses); stopped != "" {
				return fmt.Errorf("runtime: engine stopped during startup: %s", stopped)
			}
		}

		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}

		wait := pollInterval
		if wait > remaining {
			wait = remaining
		}
		if err := sleepContext(ctx, wait); err != nil {
			return fmt.Errorf("runtime: wait for engines: %w", err)
		}
	}

	summary := summarizeEngines(last)
	if lastErr != nil {
		if summary != "" {
			summary += "; "
		}
		summary += "status error: " + lastErr.Error()
	}

	return fmt.Errorf("runtime: engines not healthy within %s: %s", m.upTimeout, summary)
}

func (m *Manager) ensureComposeFile() error {
	path := m.ComposePath()
	_, err := os.Stat(path)
	if err == nil {
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("runtime: stat compose file %s: %w", path, err)
	}

	return m.WriteCompose()
}

func (m *Manager) checkUploaderEnvFile() error {
	if err := m.checkConfig(); err != nil {
		return err
	}
	path := m.cfg.Engines.BodyUploader.EnvFile
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("runtime: body uploader env file %s: %w", path, err)
	}
	return nil
}

func (m *Manager) check() error {
	if err := m.checkConfig(); err != nil {
		return err
	}
	if m.runner == nil {
		return errNilRunner
	}

	return nil
}

func (m *Manager) checkConfig() error {
	if m == nil || m.cfg == nil {
		return errNilConfig
	}

	return nil
}

func (m *Manager) runCompose(ctx context.Context, args ...string) ([]byte, error) {
	full := make([]string, 0, len(args)+3)
	full = append(full, "compose", "-f", m.ComposePath())
	full = append(full, args...)

	return m.runner.Run(ctx, composeBinary, full...)
}

// psContainer mirrors the subset of `docker compose ps --format json` fields
// the collector needs. encoding/json matches keys case-insensitively, which
// keeps this working across compose releases.
type psContainer struct {
	ID       string `json:"ID"`
	Name     string `json:"Name"`
	Service  string `json:"Service"`
	State    string `json:"State"`
	Health   string `json:"Health"`
	ExitCode int    `json:"ExitCode"`
}

func parseStatus(out []byte) ([]ContainerStatus, error) {
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) == 0 {
		return nil, nil
	}

	var containers []psContainer
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &containers); err != nil {
			return nil, statusParseError(out, err)
		}
	} else {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		for {
			var container psContainer
			err := dec.Decode(&container)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, statusParseError(out, err)
			}
			containers = append(containers, container)
		}
	}

	statuses := make([]ContainerStatus, 0, len(containers))
	for _, container := range containers {
		statuses = append(statuses, ContainerStatus{
			Service:  container.Service,
			Name:     container.Name,
			State:    container.State,
			Health:   container.Health,
			ExitCode: container.ExitCode,
		})
	}

	return statuses, nil
}

func statusParseError(out []byte, err error) error {
	return fmt.Errorf("runtime: parse docker compose ps output: %w (raw output: %s)",
		err, strings.TrimSpace(string(out)))
}

func enginesReady(statuses []ContainerStatus) bool {
	byService := indexByService(statuses)
	for _, service := range engineServices {
		status, ok := byService[service]
		if !ok {
			return false
		}
		if !strings.EqualFold(status.State, "running") {
			return false
		}
		switch strings.ToLower(status.Health) {
		case "", "none", "healthy":
		default:
			return false
		}
	}

	return true
}

func stoppedEngine(statuses []ContainerStatus) string {
	for _, status := range statuses {
		if !isEngine(status.Service) {
			continue
		}
		state := strings.ToLower(status.State)
		if state == "exited" || state == "dead" {
			return fmt.Sprintf("%s (%s, exit code %d)", status.Service, state, status.ExitCode)
		}
	}

	return ""
}

func summarizeEngines(statuses []ContainerStatus) string {
	byService := indexByService(statuses)

	parts := make([]string, 0, len(engineServices))
	for _, service := range engineServices {
		status, ok := byService[service]
		if !ok {
			parts = append(parts, service+"=missing")
			continue
		}

		part := service + " state=" + status.State
		if status.Health != "" {
			part += " health=" + status.Health
		}
		parts = append(parts, part)
	}

	return strings.Join(parts, ", ")
}

func indexByService(statuses []ContainerStatus) map[string]ContainerStatus {
	byService := make(map[string]ContainerStatus, len(statuses))
	for _, status := range statuses {
		byService[status.Service] = status
	}

	return byService
}

func isEngine(service string) bool {
	for _, engine := range engineServices {
		if service == engine {
			return true
		}
	}

	return false
}

func isLogService(service string) bool {
	return isEngine(service) || service == rulesSyncService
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

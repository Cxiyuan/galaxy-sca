package backend

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Cxiyuan/galaxy-sca/sensor/internal/config"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/model"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/render"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/runtime"
)

// ConfigView is the GET /api/v1/config payload. Config is nil when the file
// cannot be read or does not pass validation; Error then carries the reason.
type ConfigView struct {
	Path            string        `json:"path"`
	YAML            string        `json:"yaml"`
	Config          *model.Config `json:"config"`
	Valid           bool          `json:"valid"`
	Error           string        `json:"error"`
	UpdatedAt       *time.Time    `json:"updated_at"`
	BackupAvailable bool          `json:"backup_available"`
}

// Validation is the outcome of the full configuration check: strict YAML
// parsing, config.Validate, render.EngineArtifacts, and runtime.ComposeYAML.
// The parsed values are not serialized directly; handlers expose only the
// fields the API contract defines.
type Validation struct {
	Valid     bool             `json:"valid"`
	Error     string           `json:"error"`
	Details   []string         `json:"details"`
	Config    *model.Config    `json:"-"`
	Artifacts []model.Artifact `json:"-"`
	Compose   []byte           `json:"-"`
}

// Message renders the validation failure as a single human-readable string.
func (v Validation) Message() string {
	if v.Valid {
		return ""
	}
	details := make([]string, 0, len(v.Details))
	for _, detail := range v.Details {
		if detail = strings.TrimSpace(detail); detail != "" {
			details = append(details, detail)
		}
	}
	if len(details) == 0 {
		return v.Error
	}
	if v.Error == "" {
		return strings.Join(details, "; ")
	}

	return v.Error + ": " + strings.Join(details, "; ")
}

// ArtifactView is one rendered engine file in the render API response.
type ArtifactView struct {
	Path    string      `json:"path"`
	Mode    fs.FileMode `json:"mode"`
	Content string      `json:"content"`
}

// RenderResult is the POST /api/v1/config/render payload.
type RenderResult struct {
	Valid     bool           `json:"valid"`
	Error     string         `json:"error"`
	Artifacts []ArtifactView `json:"artifacts"`
	Compose   string         `json:"compose"`
}

// Config returns the on-disk configuration and its validation state. Read and
// validation failures are reported in the view rather than as errors: the
// endpoint always answers 200 so the UI can show the broken file.
func (b *Backend) Config() ConfigView {
	view := ConfigView{
		Path:            b.configPath,
		BackupAvailable: backupAvailable(b.configPath + ".bak"),
	}

	data, err := os.ReadFile(b.configPath)
	if err != nil {
		view.Error = fmt.Sprintf("read configuration: %v", err)
		return view
	}
	view.YAML = string(data)

	if info, err := os.Stat(b.configPath); err == nil {
		updated := info.ModTime().UTC().Truncate(time.Second)
		view.UpdatedAt = &updated
	}

	validation := b.check(view.YAML)
	if !validation.Valid {
		view.Error = validation.Message()
		return view
	}

	view.Config = validation.Config
	view.Valid = true

	return view
}

// Validate runs the full configuration check without touching the configured
// file.
func (b *Backend) Validate(yamlText string) Validation {
	return b.check(yamlText)
}

// Render validates yamlText and returns every engine artifact plus the
// rendered Compose file. It never writes to disk.
func (b *Backend) Render(yamlText string) RenderResult {
	validation := b.check(yamlText)
	if !validation.Valid {
		return RenderResult{Valid: false, Error: validation.Message()}
	}

	artifacts := make([]ArtifactView, 0, len(validation.Artifacts))
	for _, artifact := range validation.Artifacts {
		artifacts = append(artifacts, ArtifactView{
			Path:    artifact.Path,
			Mode:    artifact.Mode,
			Content: string(artifact.Content),
		})
	}

	return RenderResult{
		Valid:     true,
		Artifacts: artifacts,
		Compose:   string(validation.Compose),
	}
}

// Save validates yamlText and, when it is valid, backs up the current
// configuration to <config>.bak and atomically replaces the file. The
// returned Validation reports why a save was refused; a non-nil error means
// the backup or write failed.
func (b *Backend) Save(yamlText string) (ConfigView, Validation, error) {
	validation := b.check(yamlText)
	if !validation.Valid {
		return ConfigView{Path: b.configPath, Error: validation.Message()}, validation, nil
	}

	b.saveMu.Lock()
	defer b.saveMu.Unlock()

	if err := b.writeConfig([]byte(yamlText)); err != nil {
		return ConfigView{Path: b.configPath}, validation, err
	}

	return b.Config(), validation, nil
}

// check parses and validates yamlText through a strict, mode-0600 temporary
// file (config.Load only accepts a path) and then exercises both renderers.
// Temporary paths in decoder errors are rewritten to "config" so the API
// never leaks server-side paths.
func (b *Backend) check(yamlText string) Validation {
	cfg, err := parseStrict([]byte(yamlText))
	if err != nil {
		return invalid("configuration could not be parsed", []string{err.Error()})
	}

	if err := config.Validate(cfg); err != nil {
		return invalid("configuration is invalid", splitLines(err))
	}
	if err := checkFinite(cfg); err != nil {
		return invalid("configuration is invalid", []string{err.Error()})
	}

	artifacts, err := render.EngineArtifacts(cfg)
	if err != nil {
		return invalid("configuration could not be rendered", []string{err.Error()})
	}

	compose, err := runtime.ComposeYAML(cfg)
	if err != nil {
		return invalid("configuration could not be composed", []string{err.Error()})
	}

	return Validation{
		Valid:     true,
		Config:    cfg,
		Artifacts: artifacts,
		Compose:   compose,
	}
}

func invalid(message string, details []string) Validation {
	return Validation{
		Valid:   false,
		Error:   message,
		Details: details,
	}
}

// checkFinite rejects non-finite floats that config.Validate lets through
// (for example health.capture_loss_crit_pct: .inf). They would otherwise make
// the config JSON unencodable and turn GET /config into a 500.
func checkFinite(cfg *model.Config) error {
	values := []struct {
		field string
		value float64
	}{
		{"capture.memory_budget_pct", cfg.Capture.MemoryBudgetPct},
		{"health.capture_loss_warn_pct", cfg.Health.CaptureLossWarnPct},
		{"health.capture_loss_crit_pct", cfg.Health.CaptureLossCritPct},
	}
	for _, candidate := range values {
		if math.IsNaN(candidate.value) || math.IsInf(candidate.value, 0) {
			return fmt.Errorf("%s: must be a finite number, got %v", candidate.field, candidate.value)
		}
	}

	return nil
}

func splitLines(err error) []string {
	parts := strings.Split(err.Error(), "\n")
	details := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			details = append(details, part)
		}
	}

	return details
}

// parseStrict writes data to a 0600 temporary file and parses it with
// config.Load. Writing a temporary file is the documented way to reuse the
// collector's strict loader without duplicating its schema.
func parseStrict(data []byte) (*model.Config, error) {
	tmp, err := os.CreateTemp("", "galaxy-console-config-*.yaml")
	if err != nil {
		return nil, fmt.Errorf("create temporary configuration: %w", err)
	}
	path := tmp.Name()
	defer os.Remove(path)

	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("secure temporary configuration: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("write temporary configuration: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("close temporary configuration: %w", err)
	}

	cfg, err := config.Load(path)
	if err != nil {
		// config.Load embeds the path in its message; replace the random
		// temporary name so the API reports "config" instead. Drop the
		// package's own "config: " prefix first so the result reads
		// "config: ..." rather than "config: config: ...".
		message := strings.TrimPrefix(err.Error(), "config: ")
		message = strings.ReplaceAll(message, path, "config")
		return nil, errors.New(message)
	}

	return cfg, nil
}

// writeConfig backs up the current file and atomically replaces it while
// preserving the original permission bits.
func (b *Backend) writeConfig(data []byte) error {
	mode := fs.FileMode(0o600)

	info, err := os.Stat(b.configPath)
	switch {
	case err == nil:
		if info.IsDir() {
			return fmt.Errorf("configuration path %s is a directory", b.configPath)
		}
		mode = info.Mode().Perm()

		old, err := os.ReadFile(b.configPath)
		if err != nil {
			return fmt.Errorf("read current configuration for backup: %w", err)
		}
		if err := atomicWriteFile(b.configPath+".bak", old, mode); err != nil {
			return fmt.Errorf("write configuration backup: %w", err)
		}
	case errors.Is(err, fs.ErrNotExist):
		// First save: there is nothing to back up.
	default:
		return fmt.Errorf("stat configuration %s: %w", b.configPath, err)
	}

	if err := atomicWriteFile(b.configPath, data, mode); err != nil {
		return fmt.Errorf("write configuration: %w", err)
	}

	return nil
}

// atomicWriteFile writes data to a same-directory temporary file, fsyncs and
// renames it over path, then fsyncs the directory so the replacement survives
// a crash.
func atomicWriteFile(path string, data []byte, mode fs.FileMode) error {
	dir := filepath.Dir(path)

	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // No-op after a successful rename.

	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod temporary file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write temporary file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync temporary file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename temporary file over %s: %w", path, err)
	}
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("sync directory %s: %w", dir, err)
	}

	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}

	return closeErr
}

func backupAvailable(path string) bool {
	info, err := os.Stat(path)

	return err == nil && !info.IsDir()
}

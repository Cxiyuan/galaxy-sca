package backend

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Cxiyuan/galaxy-sca/sensor/internal/config"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/health"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/model"
)

func defaultYAML(t *testing.T) string {
	t.Helper()

	return marshalConfig(t, config.Default())
}

func marshalConfig(t *testing.T, cfg *model.Config) string {
	t.Helper()

	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}

	return string(data)
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()

	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	// os.WriteFile honors umask; force the requested bits for mode checks.
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	return string(data)
}

func TestValidateValidConfiguration(t *testing.T) {
	be := New(Options{ConfigPath: filepath.Join(t.TempDir(), "collector.yaml")})

	validation := be.Validate(defaultYAML(t))
	if !validation.Valid {
		t.Fatalf("expected valid configuration, got %v", validation.Details)
	}
	if validation.Config == nil {
		t.Fatal("valid configuration has nil parsed config")
	}
	if len(validation.Artifacts) != 4 {
		t.Fatalf("got %d artifacts, want 4", len(validation.Artifacts))
	}
	if !strings.Contains(string(validation.Compose), "services:") {
		t.Fatalf("compose output missing services stanza: %q", validation.Compose)
	}
}

func TestValidateRejectsUnknownFieldWithoutLeakingTempPath(t *testing.T) {
	be := New(Options{ConfigPath: filepath.Join(t.TempDir(), "collector.yaml")})

	validation := be.Validate("version: 1\nunknown_field: true\n")
	if validation.Valid {
		t.Fatal("unknown field was accepted")
	}
	if !strings.Contains(validation.Message(), "unknown_field") {
		t.Fatalf("message does not name the unknown field: %q", validation.Message())
	}
	if strings.Contains(validation.Message(), "galaxy-console-config-") {
		t.Fatalf("temporary path leaked into message: %q", validation.Message())
	}
}

func TestValidateReportsSchemaErrors(t *testing.T) {
	be := New(Options{ConfigPath: filepath.Join(t.TempDir(), "collector.yaml")})

	badMTU := config.Default()
	badMTU.Sensor.MTU = 100
	validation := be.Validate(marshalConfig(t, badMTU))
	if validation.Valid {
		t.Fatal("invalid MTU was accepted")
	}
	if !strings.Contains(validation.Message(), "sensor.mtu") {
		t.Fatalf("message does not name sensor.mtu: %q", validation.Message())
	}

	badInterface := config.Default()
	badInterface.Sensor.MonitorInterface = "mon0\ninjected"
	validation = be.Validate(marshalConfig(t, badInterface))
	if validation.Valid {
		t.Fatal("multi-line monitor interface was accepted")
	}
	if validation.Error != "configuration is invalid" {
		t.Fatalf("error = %q, want schema error", validation.Error)
	}
	if !strings.Contains(validation.Message(), "sensor.monitor_interface") {
		t.Fatalf("message does not name sensor.monitor_interface: %q", validation.Message())
	}

	infinite := config.Default()
	infinite.Health.CaptureLossCritPct = math.Inf(1)
	validation = be.Validate(marshalConfig(t, infinite))
	if validation.Valid {
		t.Fatal("infinite capture-loss threshold was accepted")
	}
	if !strings.Contains(validation.Message(), "finite") {
		t.Fatalf("message = %q, want finite-number error", validation.Message())
	}
}

func TestValidateReportsRenderErrors(t *testing.T) {
	be := New(Options{ConfigPath: filepath.Join(t.TempDir(), "collector.yaml")})

	badBPF := config.Default()
	badBPF.Capture.BPF = "tcp\nport 80"
	validation := be.Validate(marshalConfig(t, badBPF))
	if validation.Valid {
		t.Fatal("multi-line BPF was accepted")
	}
	if validation.Error != "configuration could not be rendered" {
		t.Fatalf("error = %q, want render error", validation.Error)
	}
	if !strings.Contains(validation.Message(), "capture.bpf") {
		t.Fatalf("message does not name capture.bpf: %q", validation.Message())
	}
}

func TestRenderReturnsArtifactsAndCompose(t *testing.T) {
	be := New(Options{ConfigPath: filepath.Join(t.TempDir(), "collector.yaml")})

	result := be.Render(defaultYAML(t))
	if !result.Valid {
		t.Fatalf("render failed: %s", result.Error)
	}
	if len(result.Artifacts) != 4 {
		t.Fatalf("got %d artifacts, want 4", len(result.Artifacts))
	}
	if !strings.Contains(result.Compose, "services:") {
		t.Fatalf("compose output missing services stanza: %q", result.Compose)
	}

	modes := make(map[string]os.FileMode, len(result.Artifacts))
	for _, artifact := range result.Artifacts {
		modes[artifact.Path] = artifact.Mode
	}
	if modes["suricata/run-suricata.sh"] != 0o755 {
		t.Fatalf("run-suricata.sh mode = %o, want 755", modes["suricata/run-suricata.sh"])
	}
}

func TestConfigReportsInvalidFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "collector.yaml")
	writeFile(t, path, "version: [not-valid\n", 0o600)

	be := New(Options{ConfigPath: path})
	view := be.Config()

	if view.Valid {
		t.Fatal("malformed file reported as valid")
	}
	if view.Config != nil {
		t.Fatal("invalid file produced a parsed config")
	}
	if view.Error == "" {
		t.Fatal("invalid file has empty error")
	}
	if view.UpdatedAt == nil {
		t.Fatal("existing file has nil updated_at")
	}
	if !strings.Contains(view.Error, "config") {
		t.Fatalf("error does not mention config: %q", view.Error)
	}
}

func TestSaveBacksUpAndPreservesPermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "collector.yaml")
	backupPath := path + ".bak"

	oldCfg := config.Default()
	oldCfg.Sensor.Name = "old-sensor"
	oldYAML := marshalConfig(t, oldCfg)
	writeFile(t, path, oldYAML, 0o640)

	newCfg := config.Default()
	newCfg.Sensor.Name = "new-sensor"
	newYAML := marshalConfig(t, newCfg)

	be := New(Options{ConfigPath: path})
	view, validation, err := be.Save(newYAML)
	if err != nil {
		t.Fatalf("save: %v", err)
	}
	if !validation.Valid {
		t.Fatalf("save validation failed: %v", validation.Details)
	}
	if !view.Valid {
		t.Fatalf("saved view is invalid: %s", view.Error)
	}
	if view.Config == nil || view.Config.Sensor.Name != "new-sensor" {
		t.Fatalf("saved config name = %v, want new-sensor", view.Config)
	}
	if !view.BackupAvailable {
		t.Fatal("backup_available is false after save")
	}

	if got := readFile(t, path); got != newYAML {
		t.Fatalf("config content was not replaced:\n%s", got)
	}
	if got := readFile(t, backupPath); got != oldYAML {
		t.Fatalf("backup content mismatch:\n%s", got)
	}

	for _, candidate := range []string{path, backupPath} {
		info, err := os.Stat(candidate)
		if err != nil {
			t.Fatalf("stat %s: %v", candidate, err)
		}
		if info.Mode().Perm() != 0o640 {
			t.Fatalf("%s mode = %o, want 640", candidate, info.Mode().Perm())
		}
	}
}

func TestSaveRejectsInvalidConfiguration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "collector.yaml")
	original := defaultYAML(t)
	writeFile(t, path, original, 0o600)

	be := New(Options{ConfigPath: path})
	view, validation, err := be.Save("version: 1\nunknown_field: true\n")
	if err != nil {
		t.Fatalf("save returned error for invalid config: %v", err)
	}
	if validation.Valid {
		t.Fatal("invalid config passed save validation")
	}
	if view.Valid {
		t.Fatal("invalid save produced a valid view")
	}
	if got := readFile(t, path); got != original {
		t.Fatal("invalid save modified the configuration file")
	}
	if _, err := os.Stat(path + ".bak"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid save created a backup: %v", err)
	}
}

func TestSaveCreatesNewFileWithSecureMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "collector.yaml")
	be := New(Options{ConfigPath: path})

	view, validation, err := be.Save(defaultYAML(t))
	if err != nil {
		t.Fatalf("save: %v", err)
	}
	if !validation.Valid || !view.Valid {
		t.Fatalf("new config not valid: %s", view.Error)
	}
	if view.BackupAvailable {
		t.Fatal("backup reported for a first save")
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat config: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("new config mode = %o, want 600", info.Mode().Perm())
	}
}

type runnerFunc func(ctx context.Context, name string, args ...string) ([]byte, error)

func (f runnerFunc) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return f(ctx, name, args...)
}

func TestOverviewCollectsPartialFailure(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Logs.Root = dir
	cfg.Logs.Zeek = filepath.Join(dir, "zeek")
	cfg.Logs.Suricata = filepath.Join(dir, "suricata")
	cfg.Logs.State = filepath.Join(dir, "state")
	path := filepath.Join(dir, "collector.yaml")
	writeFile(t, path, marshalConfig(t, cfg), 0o600)

	runner := runnerFunc(func(ctx context.Context, name string, args ...string) ([]byte, error) {
		for _, arg := range args {
			if arg == "ps" {
				return nil, errors.New("docker unavailable")
			}
		}
		return nil, errors.New("command unavailable")
	})
	be := New(Options{ConfigPath: path, Runner: runner})

	overview := be.Overview(context.Background())
	if !overview.ConfigValid {
		t.Fatalf("config reported invalid: %s", overview.ConfigError)
	}
	if overview.ConfigSummary == nil || overview.ConfigSummary.SensorName != cfg.Sensor.Name {
		t.Fatalf("unexpected config summary: %+v", overview.ConfigSummary)
	}
	if overview.Status == nil {
		t.Fatalf("health report missing; status error: %s", overview.StatusError)
	}
	if overview.Containers != nil {
		t.Fatalf("containers should be nil on failure, got %+v", overview.Containers)
	}
	if !strings.Contains(overview.ContainersError, "docker unavailable") {
		t.Fatalf("containers error = %q, want docker failure", overview.ContainersError)
	}
}

func TestOverviewInvalidConfigurationSkipsCollection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "collector.yaml")
	writeFile(t, path, "version: 1\nunknown_field: true\n", 0o600)

	be := New(Options{ConfigPath: path})
	overview := be.Overview(context.Background())

	if overview.ConfigValid {
		t.Fatal("invalid config reported as valid")
	}
	if overview.ConfigSummary != nil {
		t.Fatalf("invalid config has summary: %+v", overview.ConfigSummary)
	}
	if overview.Status != nil || overview.Containers != nil {
		t.Fatal("collection ran with an invalid config")
	}
	if overview.StatusError == "" || overview.ContainersError == "" {
		t.Fatal("missing in-band errors for skipped collection")
	}
}

func TestDataSourcesRequireValidConfiguration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "collector.yaml")
	writeFile(t, path, "version: 1\nunknown_field: true\n", 0o600)

	be := New(Options{ConfigPath: path})
	ctx := context.Background()

	if _, err := be.Status(ctx); err == nil {
		t.Fatal("Status accepted an invalid configuration")
	}
	if _, err := be.Containers(ctx); err == nil {
		t.Fatal("Containers accepted an invalid configuration")
	}
	if _, err := be.Logs(ctx, "zeek", 200); err == nil {
		t.Fatal("Logs accepted an invalid configuration")
	}
}

func TestSanitizeReportHandlesNonFinitePercentLost(t *testing.T) {
	report := health.Report{
		Healthy: true,
		Zeek:    health.ZeekReport{PercentLost: math.NaN()},
	}

	sanitized := sanitizeReport(report)
	if sanitized.Healthy {
		t.Fatal("non-finite percent_lost left the report healthy")
	}
	if sanitized.Zeek.PercentLost != 0 {
		t.Fatalf("percent_lost = %v, want 0", sanitized.Zeek.PercentLost)
	}
	if len(sanitized.Errors) != 1 || len(sanitized.Problems) != 1 {
		t.Fatalf("unexpected diagnostics: errors=%v problems=%v", sanitized.Errors, sanitized.Problems)
	}
}

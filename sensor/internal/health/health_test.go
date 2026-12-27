package health

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Cxiyuan/galaxy-sca/sensor/internal/execx"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/model"
)

type healthCall struct {
	name string
	args []string
}

type healthFakeRunner struct {
	calls   []healthCall
	handler func(name string, args []string) ([]byte, error)
}

var _ execx.Runner = (*healthFakeRunner)(nil)

func (f *healthFakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, healthCall{name: name, args: append([]string(nil), args...)})
	if f.handler == nil {
		return nil, errors.New("unexpected command: " + name)
	}

	return f.handler(name, args)
}

func healthFixture(t *testing.T, name string) []byte {
	t.Helper()

	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}

	return data
}

func healthZeekDir(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	path := filepath.Join(dir, "capture_loss.log")
	if err := os.WriteFile(path, healthFixture(t, "health_capture_loss.log"), 0o644); err != nil {
		t.Fatalf("write capture_loss fixture: %v", err)
	}

	return dir
}

func healthTestConfig(zeekDir, stateDir string) *model.Config {
	return &model.Config{
		Sensor: model.SensorConfig{MonitorInterface: "mon0"},
		Logs: model.LogsConfig{
			Zeek:  zeekDir,
			State: stateDir,
		},
		Health: model.HealthConfig{
			CaptureLossWarnPct: 0.01,
			CaptureLossCritPct: 0.1,
		},
	}
}

func healthFixedHandler(dockerOutput, ethtoolOutput []byte) func(string, []string) ([]byte, error) {
	return func(name string, _ []string) ([]byte, error) {
		switch name {
		case "docker":
			return dockerOutput, nil
		case "ethtool":
			return ethtoolOutput, nil
		default:
			return nil, errors.New("unexpected command: " + name)
		}
	}
}

func collectHealthWithConfig(t *testing.T, cfg *model.Config, dockerOutput, ethtoolOutput []byte) Report {
	t.Helper()

	runner := &healthFakeRunner{handler: healthFixedHandler(dockerOutput, ethtoolOutput)}
	report, err := New(cfg, runner).Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}

	return report
}

func collectHealthWithFixtures(t *testing.T, dockerOutput, ethtoolOutput []byte) Report {
	t.Helper()

	return collectHealthWithConfig(t, healthTestConfig(healthZeekDir(t), t.TempDir()), dockerOutput, ethtoolOutput)
}

func writeHealthZeekLog(t *testing.T, path string, gaps, acks int64, percentLost float64) {
	t.Helper()

	content := fmt.Sprintf("#separator \\x09\n#fields\tts\tts_delta\tpeer\tgaps\tacks\tpercent_lost\n1766793600.000000\t1.000000\tzeek\t%d\t%d\t%s\n",
		gaps, acks, strconv.FormatFloat(percentLost, 'f', -1, 64))
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write capture_loss log: %v", err)
	}
}

func assertHealthInt64(t *testing.T, label string, got, want int64) {
	t.Helper()

	if got != want {
		t.Errorf("%s = %d, want %d", label, got, want)
	}
}

func assertHealthSuricataCounters(t *testing.T, got SuricataReport, packets, drops, errs, trunc, gaps int64) {
	t.Helper()

	if !got.Available {
		t.Fatalf("Suricata.Available = false, err = %q", got.Err)
	}
	assertHealthInt64(t, "Suricata.KernelPackets", got.KernelPackets, packets)
	assertHealthInt64(t, "Suricata.KernelDrops", got.KernelDrops, drops)
	assertHealthInt64(t, "Suricata.Errors", got.Errors, errs)
	assertHealthInt64(t, "Suricata.TruncPkt", got.TruncPkt, trunc)
	assertHealthInt64(t, "Suricata.ReassemblyGaps", got.ReassemblyGaps, gaps)
	if got.Err != "" {
		t.Errorf("Suricata.Err = %q, want empty", got.Err)
	}
}

func requireHealthJSONKeys(t *testing.T, object map[string]any, keys ...string) {
	t.Helper()

	for _, key := range keys {
		if _, ok := object[key]; !ok {
			t.Errorf("JSON object is missing key %q", key)
		}
	}
}

func TestHealthCollectNormal(t *testing.T) {
	zeekDir := healthZeekDir(t)
	stateDir := t.TempDir()
	cfg := healthTestConfig(zeekDir, stateDir)
	runner := &healthFakeRunner{handler: healthFixedHandler(
		healthFixture(t, "health_suricata_counters.json"),
		healthFixture(t, "health_ethtool_stats.txt"),
	)}

	report, err := New(cfg, runner).Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}

	if report.Timestamp.IsZero() {
		t.Error("Timestamp is zero")
	}
	if delta := time.Since(report.Timestamp); delta > time.Minute || delta < -time.Minute {
		t.Errorf("Timestamp = %v, want within one minute of now", report.Timestamp)
	}
	if !report.Healthy {
		t.Errorf("Healthy = false, problems = %v", report.Problems)
	}
	if len(report.Problems) != 0 {
		t.Errorf("Problems = %v, want empty", report.Problems)
	}
	if len(report.Errors) != 0 {
		t.Errorf("Errors = %v, want empty", report.Errors)
	}

	if !report.Zeek.Available {
		t.Fatalf("Zeek.Available = false, err = %q", report.Zeek.Err)
	}
	if report.Zeek.PercentLost != 0.004 {
		t.Errorf("Zeek.PercentLost = %v, want 0.004", report.Zeek.PercentLost)
	}
	assertHealthInt64(t, "Zeek.Gaps", report.Zeek.Gaps, 2)
	assertHealthInt64(t, "Zeek.Acks", report.Zeek.Acks, 49998)
	if want := filepath.Join(zeekDir, "capture_loss.log"); report.Zeek.Source != want {
		t.Errorf("Zeek.Source = %q, want %q", report.Zeek.Source, want)
	}
	if report.Zeek.Err != "" {
		t.Errorf("Zeek.Err = %q, want empty", report.Zeek.Err)
	}

	assertHealthSuricataCounters(t, report.Suricata, 1000000, 0, 2, 4, 5)

	if report.NIC.Interface != "mon0" {
		t.Errorf("NIC.Interface = %q, want mon0", report.NIC.Interface)
	}
	if report.NIC.Err != "" {
		t.Errorf("NIC.Err = %q, want empty", report.NIC.Err)
	}
	if len(report.NIC.Drops) != 7 {
		t.Errorf("len(NIC.Drops) = %d, want 7 (%v)", len(report.NIC.Drops), report.NIC.Drops)
	}
	assertHealthInt64(t, "NIC.Drops[rx_dropped]", report.NIC.Drops["rx_dropped"], 2)
	assertHealthInt64(t, "NIC.Drops[rx_missed_errors]", report.NIC.Drops["rx_missed_errors"], 3)
	assertHealthInt64(t, "NIC.Drops[rx_no_buffer_count]", report.NIC.Drops["rx_no_buffer_count"], 4)
	assertHealthInt64(t, "NIC.Drops[rx_nobuf_count]", report.NIC.Drops["rx_nobuf_count"], 5)
	assertHealthInt64(t, "NIC.Drops[rx_fifo_errors]", report.NIC.Drops["rx_fifo_errors"], 6)
	assertHealthInt64(t, "NIC.Drops[rx_over_errors]", report.NIC.Drops["rx_over_errors"], 7)
	assertHealthInt64(t, "NIC.Drops[tx_errors]", report.NIC.Drops["tx_errors"], 8)

	if len(runner.calls) != 2 {
		t.Fatalf("len(calls) = %d, want 2: %+v", len(runner.calls), runner.calls)
	}

	dockerCall := runner.calls[0]
	if dockerCall.name != "docker" {
		t.Errorf("first command = %q, want docker", dockerCall.name)
	}
	wantDockerArgs := []string{
		"compose", "-f", filepath.Join(stateDir, "rendered", "docker-compose.yaml"),
		"exec", "-T", "suricata", "suricatasc", "-c", "dump-counters",
	}
	if !reflect.DeepEqual(dockerCall.args, wantDockerArgs) {
		t.Errorf("docker args = %v, want %v", dockerCall.args, wantDockerArgs)
	}

	ethtoolCall := runner.calls[1]
	if ethtoolCall.name != "ethtool" {
		t.Errorf("second command = %q, want ethtool", ethtoolCall.name)
	}
	if want := []string{"-S", "mon0"}; !reflect.DeepEqual(ethtoolCall.args, want) {
		t.Errorf("ethtool args = %v, want %v", ethtoolCall.args, want)
	}
}

func TestHealthCollectZeekMissingLog(t *testing.T) {
	cfg := healthTestConfig(t.TempDir(), t.TempDir())
	runner := &healthFakeRunner{handler: healthFixedHandler(
		healthFixture(t, "health_suricata_counters.json"),
		healthFixture(t, "health_ethtool_stats.txt"),
	)}

	report, err := New(cfg, runner).Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}

	if report.Zeek.Available {
		t.Error("Zeek.Available = true, want false")
	}
	if report.Zeek.Source != "" {
		t.Errorf("Zeek.Source = %q, want empty", report.Zeek.Source)
	}
	if report.Zeek.Err == "" {
		t.Error("Zeek.Err is empty, want a source error")
	}
	if !strings.Contains(strings.Join(report.Errors, "\n"), "capture_loss") {
		t.Errorf("Errors = %v, want a capture_loss entry", report.Errors)
	}
	if !report.Suricata.Available {
		t.Error("Suricata.Available = false; a Zeek failure must not stop other sources")
	}
	if report.Healthy {
		t.Error("Healthy = true, want false when Zeek data is unavailable")
	}
	if len(report.NIC.Drops) != 7 {
		t.Errorf("len(NIC.Drops) = %d, want 7; a Zeek failure must not stop NIC collection", len(report.NIC.Drops))
	}
}

func TestHealthCollectZeekFallbackToNewestRotatedLog(t *testing.T) {
	dir := t.TempDir()
	oldPath := filepath.Join(dir, "capture_loss.2026-12-26-00-00-00.log")
	newPath := filepath.Join(dir, "capture_loss.2026-12-27-00-00-00.log")
	writeHealthZeekLog(t, oldPath, 7, 700, 0.007)
	writeHealthZeekLog(t, newPath, 3, 300, 0.03)

	oldTime := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	newTime := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(oldPath, oldTime, oldTime); err != nil {
		t.Fatalf("set old mtime: %v", err)
	}
	if err := os.Chtimes(newPath, newTime, newTime); err != nil {
		t.Fatalf("set new mtime: %v", err)
	}

	cfg := healthTestConfig(dir, t.TempDir())
	report := collectHealthWithConfig(t, cfg,
		healthFixture(t, "health_suricata_counters.json"),
		healthFixture(t, "health_ethtool_stats.txt"),
	)

	if !report.Zeek.Available {
		t.Fatalf("Zeek.Available = false, err = %q", report.Zeek.Err)
	}
	if report.Zeek.Source != newPath {
		t.Errorf("Zeek.Source = %q, want newest rotated log %q", report.Zeek.Source, newPath)
	}
	if report.Zeek.PercentLost != 0.03 {
		t.Errorf("Zeek.PercentLost = %v, want 0.03", report.Zeek.PercentLost)
	}
	assertHealthInt64(t, "Zeek.Gaps", report.Zeek.Gaps, 3)
	assertHealthInt64(t, "Zeek.Acks", report.Zeek.Acks, 300)
}

func TestHealthCollectZeekFindsSpoolLogger(t *testing.T) {
	state := t.TempDir()
	spoolDir := filepath.Join(state, "zeek", "spool", "logger-1")
	if err := os.MkdirAll(spoolDir, 0o755); err != nil {
		t.Fatalf("mkdir spool: %v", err)
	}
	path := filepath.Join(spoolDir, "capture_loss.log")
	writeHealthZeekLog(t, path, 2, 200, 0.02)

	cfg := healthTestConfig(t.TempDir(), state)
	report := collectHealthWithConfig(t, cfg,
		healthFixture(t, "health_suricata_counters.json"),
		healthFixture(t, "health_ethtool_stats.txt"),
	)

	if !report.Zeek.Available {
		t.Fatalf("Zeek.Available = false, err = %q", report.Zeek.Err)
	}
	if report.Zeek.Source != path {
		t.Errorf("Zeek.Source = %q, want spool logger path %q", report.Zeek.Source, path)
	}
	if report.Zeek.PercentLost != 0.02 {
		t.Errorf("Zeek.PercentLost = %v, want 0.02", report.Zeek.PercentLost)
	}
}

func TestHealthCollectZeekSkipsBrokenCurrentSymlink(t *testing.T) {
	logDir := t.TempDir()
	state := t.TempDir()
	spoolDir := filepath.Join(state, "zeek", "spool", "logger-1")
	if err := os.MkdirAll(spoolDir, 0o755); err != nil {
		t.Fatalf("mkdir spool: %v", err)
	}
	path := filepath.Join(spoolDir, "capture_loss.log")
	writeHealthZeekLog(t, path, 6, 600, 0.06)
	if err := os.Symlink("/var/lib/zeek/spool/logger-1", filepath.Join(logDir, "current")); err != nil {
		t.Fatalf("create current symlink: %v", err)
	}

	cfg := healthTestConfig(logDir, state)
	report := collectHealthWithConfig(t, cfg,
		healthFixture(t, "health_suricata_counters.json"),
		healthFixture(t, "health_ethtool_stats.txt"),
	)

	if !report.Zeek.Available {
		t.Fatalf("Zeek.Available = false, err = %q", report.Zeek.Err)
	}
	if report.Zeek.Source != path {
		t.Errorf("Zeek.Source = %q, want %q (broken current link must be skipped)", report.Zeek.Source, path)
	}
}

func TestHealthCollectZeekReadsGzipArchive(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "capture_loss.2026-12-27-00-00-00.log.gz")

	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	if _, err := zw.Write([]byte("#separator \\x09\n#fields\tts\tts_delta\tpeer\tgaps\tacks\tpercent_lost\n1766793600.000000\t1.000000\tzeek\t4\t400\t0.04\n")); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	if err := os.WriteFile(path, compressed.Bytes(), 0o644); err != nil {
		t.Fatalf("write gzip log: %v", err)
	}

	cfg := healthTestConfig(dir, t.TempDir())
	report := collectHealthWithConfig(t, cfg,
		healthFixture(t, "health_suricata_counters.json"),
		healthFixture(t, "health_ethtool_stats.txt"),
	)

	if !report.Zeek.Available {
		t.Fatalf("Zeek.Available = false, err = %q", report.Zeek.Err)
	}
	if report.Zeek.Source != path {
		t.Errorf("Zeek.Source = %q, want %q", report.Zeek.Source, path)
	}
	if report.Zeek.PercentLost != 0.04 {
		t.Errorf("Zeek.PercentLost = %v, want 0.04", report.Zeek.PercentLost)
	}
}

func TestHealthCollectZeekBadLogs(t *testing.T) {
	t.Run("empty file", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "capture_loss.log")
		if err := os.WriteFile(path, nil, 0o644); err != nil {
			t.Fatalf("write empty log: %v", err)
		}

		report := collectHealthWithConfig(t, healthTestConfig(dir, t.TempDir()),
			healthFixture(t, "health_suricata_counters.json"),
			healthFixture(t, "health_ethtool_stats.txt"),
		)

		if report.Zeek.Available {
			t.Error("Zeek.Available = true, want false")
		}
		if !strings.Contains(report.Zeek.Err, "missing #fields") {
			t.Errorf("Zeek.Err = %q, want missing #fields", report.Zeek.Err)
		}
		if len(report.Errors) == 0 {
			t.Error("Errors is empty, want a zeek entry")
		}
	})

	t.Run("malformed rows keep last valid record", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "capture_loss.log")
		if err := os.WriteFile(path, healthFixture(t, "health_capture_loss_malformed.log"), 0o644); err != nil {
			t.Fatalf("write malformed log: %v", err)
		}

		report := collectHealthWithConfig(t, healthTestConfig(dir, t.TempDir()),
			healthFixture(t, "health_suricata_counters.json"),
			healthFixture(t, "health_ethtool_stats.txt"),
		)

		if !report.Zeek.Available {
			t.Fatalf("Zeek.Available = false, err = %q", report.Zeek.Err)
		}
		if report.Zeek.PercentLost != 0.1 {
			t.Errorf("Zeek.PercentLost = %v, want 0.1", report.Zeek.PercentLost)
		}
		assertHealthInt64(t, "Zeek.Gaps", report.Zeek.Gaps, 2)
		assertHealthInt64(t, "Zeek.Acks", report.Zeek.Acks, 2000)
		if report.Zeek.Err == "" {
			t.Error("Zeek.Err is empty, want row warnings")
		}
		if len(report.Errors) == 0 {
			t.Error("Errors is empty, want row warnings")
		}
	})

	t.Run("missing required fields", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "capture_loss.log")
		if err := os.WriteFile(path, healthFixture(t, "health_capture_loss_missing_fields.log"), 0o644); err != nil {
			t.Fatalf("write log: %v", err)
		}

		report := collectHealthWithConfig(t, healthTestConfig(dir, t.TempDir()),
			healthFixture(t, "health_suricata_counters.json"),
			healthFixture(t, "health_ethtool_stats.txt"),
		)

		if report.Zeek.Available {
			t.Error("Zeek.Available = true, want false")
		}
		if !strings.Contains(report.Zeek.Err, "percent_lost") {
			t.Errorf("Zeek.Err = %q, want a percent_lost field error", report.Zeek.Err)
		}
	})
}

func TestHealthCollectZeekNonFinitePercentLost(t *testing.T) {
	tests := []struct {
		name        string
		percentLost float64
		value       string
	}{
		{name: "NaN", percentLost: math.NaN(), value: "NaN"},
		{name: "positive infinity", percentLost: math.Inf(1), value: "+Inf"},
		{name: "negative infinity", percentLost: math.Inf(-1), value: "-Inf"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeHealthZeekLog(t, filepath.Join(dir, "capture_loss.log"), 1, 10000, tt.percentLost)

			report := collectHealthWithConfig(t, healthTestConfig(dir, t.TempDir()),
				healthFixture(t, "health_suricata_counters.json"),
				healthFixture(t, "health_ethtool_stats.txt"),
			)

			if report.Zeek.Available {
				t.Error("Zeek.Available = true, want false")
			}
			if !strings.Contains(report.Zeek.Err, "not finite") {
				t.Errorf("Zeek.Err = %q, want a not-finite error", report.Zeek.Err)
			}
			if !strings.Contains(report.Zeek.Err, tt.value) {
				t.Errorf("Zeek.Err = %q, want the offending value %q", report.Zeek.Err, tt.value)
			}
			combined := strings.Join(report.Errors, "\n")
			if !strings.Contains(combined, "zeek: ") || !strings.Contains(combined, "not finite") {
				t.Errorf("Errors = %v, want a zeek not-finite entry", report.Errors)
			}
			if report.Healthy {
				t.Error("Healthy = true, want false for a non-finite percent_lost")
			}
			if !report.Suricata.Available {
				t.Error("Suricata.Available = false; a Zeek failure must not stop other sources")
			}
			if len(report.NIC.Drops) != 7 || report.NIC.Err != "" {
				t.Errorf("NIC = %+v, want counters collected without an error", report.NIC)
			}
		})
	}
}

func TestHealthCollectSuricataCounterShapes(t *testing.T) {
	t.Run("message envelope", func(t *testing.T) {
		report := collectHealthWithFixtures(t,
			healthFixture(t, "health_suricata_counters.json"),
			healthFixture(t, "health_ethtool_stats.txt"),
		)

		assertHealthSuricataCounters(t, report.Suricata, 1000000, 0, 2, 4, 5)
		if len(report.Errors) != 0 {
			t.Errorf("Errors = %v, want empty", report.Errors)
		}
	})

	t.Run("nested maps", func(t *testing.T) {
		report := collectHealthWithFixtures(t,
			healthFixture(t, "health_suricata_counters_nested.json"),
			healthFixture(t, "health_ethtool_stats.txt"),
		)

		assertHealthSuricataCounters(t, report.Suricata, 2000, 0, 1, 6, 7)
		if len(report.Errors) != 0 {
			t.Errorf("Errors = %v, want empty", report.Errors)
		}
	})

	t.Run("flat map", func(t *testing.T) {
		report := collectHealthWithFixtures(t,
			healthFixture(t, "health_suricata_counters_flat.json"),
			healthFixture(t, "health_ethtool_stats.txt"),
		)

		assertHealthSuricataCounters(t, report.Suricata, 3000, 0, 0, 8, 9)
		if len(report.Errors) != 0 {
			t.Errorf("Errors = %v, want empty", report.Errors)
		}
	})

	t.Run("diagnostic prefix", func(t *testing.T) {
		prefixed := append([]byte("Success:\n"), healthFixture(t, "health_suricata_counters.json")...)
		report := collectHealthWithFixtures(t, prefixed, healthFixture(t, "health_ethtool_stats.txt"))

		assertHealthSuricataCounters(t, report.Suricata, 1000000, 0, 2, 4, 5)
	})

	t.Run("missing counters", func(t *testing.T) {
		report := collectHealthWithFixtures(t,
			healthFixture(t, "health_suricata_counters_partial.json"),
			healthFixture(t, "health_ethtool_stats.txt"),
		)

		if !report.Suricata.Available {
			t.Fatalf("Suricata.Available = false, err = %q", report.Suricata.Err)
		}
		assertHealthSuricataCounters(t, report.Suricata, 42, 0, 0, 0, 0)
		if len(report.Errors) != 3 {
			t.Fatalf("Errors = %v, want three missing-counter entries", report.Errors)
		}
		if report.Healthy {
			t.Error("Healthy = true, want false when counters are missing")
		}
		combined := strings.Join(report.Errors, "\n")
		for _, key := range []string{"capture.errors", "decoder.afpacket.trunc_pkt", "tcp.reassembly_gap"} {
			if !strings.Contains(combined, key) {
				t.Errorf("Errors = %v, want an entry for %s", report.Errors, key)
			}
		}
	})

	t.Run("error envelope", func(t *testing.T) {
		report := collectHealthWithFixtures(t,
			[]byte(`{"return": "NOK", "message": "socket unavailable"}`),
			healthFixture(t, "health_ethtool_stats.txt"),
		)

		if report.Suricata.Available {
			t.Error("Suricata.Available = true, want false")
		}
		if !strings.Contains(report.Suricata.Err, "NOK") {
			t.Errorf("Suricata.Err = %q, want return=NOK", report.Suricata.Err)
		}
	})
}

func TestHealthCollectSuricataBadJSON(t *testing.T) {
	report := collectHealthWithFixtures(t,
		healthFixture(t, "health_suricata_bad.json"),
		healthFixture(t, "health_ethtool_stats.txt"),
	)

	if report.Suricata.Available {
		t.Error("Suricata.Available = true, want false")
	}
	if report.Suricata.Err == "" {
		t.Error("Suricata.Err is empty, want a parse error")
	}
	if !strings.Contains(strings.Join(report.Errors, "\n"), "suricata") {
		t.Errorf("Errors = %v, want a suricata entry", report.Errors)
	}
	if !report.Zeek.Available {
		t.Error("Zeek.Available = false; a Suricata failure must not stop other sources")
	}
	if report.Healthy {
		t.Error("Healthy = true, want false when Suricata counters are unavailable")
	}
	if len(report.NIC.Drops) != 7 {
		t.Errorf("len(NIC.Drops) = %d, want 7; a Suricata failure must not stop NIC collection", len(report.NIC.Drops))
	}
}

func TestHealthCollectSuricataCommandFailure(t *testing.T) {
	cfg := healthTestConfig(healthZeekDir(t), t.TempDir())
	runner := &healthFakeRunner{handler: func(name string, _ []string) ([]byte, error) {
		switch name {
		case "docker":
			return nil, errors.New("exit status 1: cannot connect to the Docker daemon")
		case "ethtool":
			return healthFixture(t, "health_ethtool_stats.txt"), nil
		default:
			return nil, errors.New("unexpected command: " + name)
		}
	}}

	report, err := New(cfg, runner).Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}

	if report.Suricata.Available {
		t.Error("Suricata.Available = true, want false")
	}
	if !strings.Contains(report.Suricata.Err, "Docker daemon") {
		t.Errorf("Suricata.Err = %q, want the docker error", report.Suricata.Err)
	}
	if !report.Zeek.Available {
		t.Error("Zeek.Available = false; a Suricata failure must not stop other sources")
	}
	if report.Healthy {
		t.Error("Healthy = true, want false when Suricata counters are unavailable")
	}
	if len(report.NIC.Drops) != 7 {
		t.Errorf("len(NIC.Drops) = %d, want 7; collection must continue after a docker failure", len(report.NIC.Drops))
	}
	if len(runner.calls) != 2 {
		t.Errorf("len(calls) = %d, want 2: %+v", len(runner.calls), runner.calls)
	}
}

func TestHealthCollectNIC(t *testing.T) {
	t.Run("no matching counters", func(t *testing.T) {
		report := collectHealthWithFixtures(t,
			healthFixture(t, "health_suricata_counters.json"),
			healthFixture(t, "health_ethtool_no_match.txt"),
		)

		if report.NIC.Interface != "mon0" {
			t.Errorf("NIC.Interface = %q, want mon0", report.NIC.Interface)
		}
		if report.NIC.Drops == nil {
			t.Fatal("NIC.Drops is nil, want an empty map")
		}
		if len(report.NIC.Drops) != 0 {
			t.Errorf("NIC.Drops = %v, want empty", report.NIC.Drops)
		}
		if !strings.Contains(report.NIC.Err, "no drop/miss/error counters found") {
			t.Errorf("NIC.Err = %q, want the missing-counters issue", report.NIC.Err)
		}
		combined := strings.Join(report.Errors, "\n")
		if !strings.Contains(combined, "nic: ") || !strings.Contains(combined, "no drop/miss/error counters found") {
			t.Errorf("Errors = %v, want a nic missing-counters entry", report.Errors)
		}
		if report.Healthy {
			t.Error("Healthy = true, want false when ethtool exposes no drop counters")
		}
	})

	t.Run("empty ethtool output", func(t *testing.T) {
		report := collectHealthWithFixtures(t,
			healthFixture(t, "health_suricata_counters.json"),
			nil,
		)

		if report.NIC.Drops == nil || len(report.NIC.Drops) != 0 {
			t.Errorf("NIC.Drops = %v, want an empty non-nil map", report.NIC.Drops)
		}
		if !strings.Contains(report.NIC.Err, "no drop/miss/error counters found") {
			t.Errorf("NIC.Err = %q, want the missing-counters issue", report.NIC.Err)
		}
		if len(report.Errors) == 0 {
			t.Error("Errors is empty, want a nic entry")
		}
		if report.Healthy {
			t.Error("Healthy = true, want false for empty ethtool output")
		}
	})

	t.Run("counters present", func(t *testing.T) {
		report := collectHealthWithFixtures(t,
			healthFixture(t, "health_suricata_counters.json"),
			healthFixture(t, "health_ethtool_stats.txt"),
		)

		if report.NIC.Err != "" {
			t.Errorf("NIC.Err = %q, want empty", report.NIC.Err)
		}
		if len(report.NIC.Drops) != 7 {
			t.Errorf("len(NIC.Drops) = %d, want 7 (%v)", len(report.NIC.Drops), report.NIC.Drops)
		}
		if len(report.Errors) != 0 {
			t.Errorf("Errors = %v, want empty", report.Errors)
		}
		if !report.Healthy {
			t.Errorf("Healthy = false, problems = %v", report.Problems)
		}
	})

	t.Run("bad counter value", func(t *testing.T) {
		report := collectHealthWithFixtures(t,
			healthFixture(t, "health_suricata_counters.json"),
			healthFixture(t, "health_ethtool_bad_value.txt"),
		)

		assertHealthInt64(t, "NIC.Drops[rx_dropped]", report.NIC.Drops["rx_dropped"], 2)
		assertHealthInt64(t, "NIC.Drops[rx_over_errors]", report.NIC.Drops["rx_over_errors"], 16)
		if len(report.NIC.Drops) != 2 {
			t.Errorf("NIC.Drops = %v, want only the parsable counters", report.NIC.Drops)
		}
		if !strings.Contains(report.NIC.Err, "rx_missed_errors") {
			t.Errorf("NIC.Err = %q, want the bad counter name", report.NIC.Err)
		}
		if !strings.Contains(strings.Join(report.Errors, "\n"), "nic") {
			t.Errorf("Errors = %v, want a nic entry", report.Errors)
		}
	})

	t.Run("command failure", func(t *testing.T) {
		cfg := healthTestConfig(healthZeekDir(t), t.TempDir())
		runner := &healthFakeRunner{handler: func(name string, _ []string) ([]byte, error) {
			switch name {
			case "docker":
				return healthFixture(t, "health_suricata_counters.json"), nil
			case "ethtool":
				return nil, errors.New("ethtool: operation not permitted")
			default:
				return nil, errors.New("unexpected command: " + name)
			}
		}}

		report, err := New(cfg, runner).Collect(context.Background())
		if err != nil {
			t.Fatalf("Collect: %v", err)
		}

		if !strings.Contains(report.NIC.Err, "operation not permitted") {
			t.Errorf("NIC.Err = %q, want the ethtool error", report.NIC.Err)
		}
		if report.NIC.Drops == nil || len(report.NIC.Drops) != 0 {
			t.Errorf("NIC.Drops = %v, want an empty non-nil map", report.NIC.Drops)
		}
		if !report.Suricata.Available {
			t.Error("Suricata.Available = false; a NIC failure must not stop other sources")
		}
	})
}

func TestHealthCollectThresholds(t *testing.T) {
	tests := []struct {
		name        string
		percentLost float64
		kernelDrops int64
		healthy     bool
		problems    int
	}{
		{name: "below warn", percentLost: 0.009, kernelDrops: 0, healthy: true, problems: 0},
		{name: "at warn", percentLost: 0.01, kernelDrops: 0, healthy: true, problems: 0},
		{name: "above warn", percentLost: 0.02, kernelDrops: 0, healthy: true, problems: 1},
		{name: "at crit", percentLost: 0.1, kernelDrops: 0, healthy: true, problems: 1},
		{name: "above crit", percentLost: 0.11, kernelDrops: 0, healthy: false, problems: 1},
		{name: "kernel drop", percentLost: 0, kernelDrops: 1, healthy: false, problems: 1},
		{name: "crit and drop", percentLost: 0.2, kernelDrops: 5, healthy: false, problems: 2},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			zeekDir := t.TempDir()
			writeHealthZeekLog(t, filepath.Join(zeekDir, "capture_loss.log"), 1, 10000, tt.percentLost)

			dockerOutput := []byte(fmt.Sprintf(`{"capture.kernel_packets":1000,"capture.kernel_drops":%d,"capture.errors":0,"decoder.afpacket.trunc_pkt":0,"tcp.reassembly_gap":0}`, tt.kernelDrops))

			cfg := healthTestConfig(zeekDir, t.TempDir())
			report := collectHealthWithConfig(t, cfg, dockerOutput, healthFixture(t, "health_ethtool_stats.txt"))

			if report.Healthy != tt.healthy {
				t.Errorf("Healthy = %t, want %t (problems: %v)", report.Healthy, tt.healthy, report.Problems)
			}
			if len(report.Problems) != tt.problems {
				t.Errorf("len(Problems) = %d, want %d (%v)", len(report.Problems), tt.problems, report.Problems)
			}
			if !report.Healthy && len(report.Problems) == 0 {
				t.Error("Healthy is false but Problems is empty")
			}
		})
	}
}

func TestHealthCollectCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	runner := &healthFakeRunner{handler: func(string, []string) ([]byte, error) {
		t.Error("runner must not be called with a cancelled context")
		return nil, nil
	}}

	report, err := New(healthTestConfig(healthZeekDir(t), t.TempDir()), runner).Collect(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Collect error = %v, want context.Canceled", err)
	}
	if len(runner.calls) != 0 {
		t.Errorf("len(calls) = %d, want 0", len(runner.calls))
	}
	if report.Timestamp.IsZero() {
		t.Error("Timestamp is zero in the partial report")
	}
}

func TestHealthCollectRunnerContextError(t *testing.T) {
	runner := &healthFakeRunner{handler: func(string, []string) ([]byte, error) {
		return nil, context.Canceled
	}}

	report, err := New(healthTestConfig(healthZeekDir(t), t.TempDir()), runner).Collect(context.Background())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Collect error = %v, want context.Canceled", err)
	}
	if len(runner.calls) != 1 {
		t.Errorf("len(calls) = %d, want 1 (collection must stop on context cancellation)", len(runner.calls))
	}
	if !report.Zeek.Available {
		t.Error("Zeek.Available = false, want the already collected Zeek data in the partial report")
	}
}

func TestHealthCollectNilConfig(t *testing.T) {
	report, err := New(nil, nil).Collect(context.Background())
	if err == nil {
		t.Fatal("Collect error = nil, want a configuration error")
	}
	if report.Timestamp.IsZero() {
		t.Error("Timestamp is zero in the partial report")
	}
}

func TestHealthReportJSONShape(t *testing.T) {
	report := collectHealthWithFixtures(t,
		healthFixture(t, "health_suricata_counters.json"),
		healthFixture(t, "health_ethtool_stats.txt"),
	)

	data, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}

	requireHealthJSONKeys(t, decoded, "timestamp", "zeek", "suricata", "nic", "healthy", "problems", "errors")

	zeek, ok := decoded["zeek"].(map[string]any)
	if !ok {
		t.Fatalf("zeek = %T, want object", decoded["zeek"])
	}
	requireHealthJSONKeys(t, zeek, "available", "percent_lost", "gaps", "acks", "source", "err")

	suricata, ok := decoded["suricata"].(map[string]any)
	if !ok {
		t.Fatalf("suricata = %T, want object", decoded["suricata"])
	}
	requireHealthJSONKeys(t, suricata, "available", "kernel_packets", "kernel_drops", "errors", "trunc_pkt", "reassembly_gaps", "err")

	nic, ok := decoded["nic"].(map[string]any)
	if !ok {
		t.Fatalf("nic = %T, want object", decoded["nic"])
	}
	requireHealthJSONKeys(t, nic, "interface", "drops", "err")
	if _, ok := nic["drops"].(map[string]any); !ok {
		t.Errorf("nic.drops = %T, want object", nic["drops"])
	}

	if _, ok := decoded["problems"].([]any); !ok {
		t.Errorf("problems = %T, want array", decoded["problems"])
	}
	if _, ok := decoded["errors"].([]any); !ok {
		t.Errorf("errors = %T, want array", decoded["errors"])
	}
}

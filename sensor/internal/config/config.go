// Package config loads, validates, and supplies defaults for the Galaxy SCA
// collector configuration.
package config

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/Cxiyuan/galaxy-sca/sensor/internal/model"
)

const (
	configVersion = 1
	minMTU        = 1500
	maxMTU        = 65535
	minSnaplen    = 64
	maxBPFLen     = 4096
	minBlockSize  = 4096
)

// Load reads a YAML configuration from path.
//
// Parsing is strict: unknown fields, empty files, malformed YAML, and
// multiple YAML documents are rejected. Returned errors carry the file path
// and, for schema errors, the offending field reported by the YAML decoder.
func Load(path string) (*model.Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("config: open %s: %w", path, err)
	}
	defer f.Close()

	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)

	cfg := &model.Config{}
	if err := dec.Decode(cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("config: %s: empty config file", path)
		}
		return nil, fmt.Errorf("config: %s: %w", path, err)
	}

	var extra yaml.Node
	if err := dec.Decode(&extra); err == nil {
		return nil, fmt.Errorf("config: %s: multiple YAML documents are not supported", path)
	} else if !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("config: %s: %w", path, err)
	}

	return cfg, nil
}

// Default returns the reference configuration that
// deploy/collector.yaml.example documents. Each call returns a fresh copy.
func Default() *model.Config {
	fanout := model.FanoutConfig{
		ZeekID:     2301,
		SuricataID: 5902,
	}
	cpu := model.CPUConfig{
		Management: []int{0, 1},
		Zeek:       []int{2, 4, 6, 8},
		Suricata:   []int{3, 5, 7, 9},
	}
	sensor := model.SensorConfig{
		ID:                  "edge-01",
		Name:                "edge-01",
		MonitorInterface:    "mon0",
		ManagementInterface: "mgmt0",
		MTU:                 9000,
		Promisc:             true,
		DisableOffloads:     true,
	}
	capture := model.CaptureConfig{
		Workers:         4,
		MemoryBudgetPct: 50,
		BPF:             "",
		Snaplen:         0,
		CommunityID:     true,
		CommunityIDSeed: 0,
		Defrag:          true,
		Fanout:          fanout,
		CPU:             cpu,
		IRQCPUs:         []int{0, 1},
	}
	zeek := model.ZeekConfig{
		Image:      "ghcr.io/cxiyuan/sensor-zeek:latest",
		BufferSize: 134217728,
	}
	suricata := model.SuricataConfig{
		Image:          "ghcr.io/cxiyuan/sensor-suricata:latest",
		RulesImage:     "ghcr.io/cxiyuan/sensor-suricata-rules:latest",
		RingSize:       65536,
		BlockSize:      32768,
		BufferSize:     32768,
		ChecksumChecks: "kernel",
	}
	bodyUploader := model.BodyUploaderConfig{
		Image:   "ghcr.io/cxiyuan/galaxy-sca/galaxy-body-uploader:latest",
		EnvFile: "/etc/galaxy-sca/body-uploader.env",
	}
	engines := model.EnginesConfig{
		Zeek:         zeek,
		Suricata:     suricata,
		BodyUploader: bodyUploader,
	}
	logs := model.LogsConfig{
		Root:     "/var/log/galaxy-sca",
		Zeek:     "/var/log/galaxy-sca/zeek",
		Suricata: "/var/log/galaxy-sca/suricata",
		State:    "/var/lib/galaxy-sca",
	}
	runtimeCfg := model.RuntimeConfig{
		Engine:      "docker",
		ProjectName: "galaxy-sca",
	}
	health := model.HealthConfig{
		CaptureLossWarnPct: 0.01,
		CaptureLossCritPct: 0.1,
	}

	return &model.Config{
		Version: 1,
		Sensor:  sensor,
		Capture: capture,
		Engines: engines,
		Logs:    logs,
		Runtime: runtimeCfg,
		Health:  health,
	}
}

// Validate checks cfg for internal consistency. All detected problems are
// aggregated into a single error; each message starts with the offending
// field path, for example "sensor.mtu: must be between 1500 and 65535".
func Validate(cfg *model.Config) error {
	if cfg == nil {
		return errors.New("config: nil configuration")
	}

	var problems []error
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Errorf(format, args...))
	}

	if cfg.Version != configVersion {
		add("version: must be %d, got %d", configVersion, cfg.Version)
	}

	if isBlank(cfg.Sensor.Name) {
		add("sensor.name: must not be empty")
	}
	if isBlank(cfg.Sensor.ID) {
		add("sensor.id: must not be empty")
	} else {
		if hasControl(cfg.Sensor.ID) {
			add("sensor.id: must not contain control characters")
		}
		if strings.ContainsAny(cfg.Sensor.ID, "|:") {
			add("sensor.id: must not contain ':' or '|' (body_id/tx_key separators)")
		}
		if len(cfg.Sensor.ID) > 128 {
			add("sensor.id: must be at most 128 bytes, got %d", len(cfg.Sensor.ID))
		}
	}
	if isBlank(cfg.Sensor.MonitorInterface) {
		add("sensor.monitor_interface: must not be empty")
	}
	if isBlank(cfg.Sensor.ManagementInterface) {
		add("sensor.management_interface: must not be empty")
	}
	if !isBlank(cfg.Sensor.MonitorInterface) && hasControl(cfg.Sensor.MonitorInterface) {
		add("sensor.monitor_interface: must not contain control characters")
	}
	if !isBlank(cfg.Sensor.ManagementInterface) && hasControl(cfg.Sensor.ManagementInterface) {
		add("sensor.management_interface: must not contain control characters")
	}
	if !isBlank(cfg.Sensor.MonitorInterface) && cfg.Sensor.MonitorInterface == cfg.Sensor.ManagementInterface {
		add("sensor.management_interface: must differ from sensor.monitor_interface (%q)", cfg.Sensor.ManagementInterface)
	}
	if cfg.Sensor.MTU < minMTU || cfg.Sensor.MTU > maxMTU {
		add("sensor.mtu: must be between %d and %d, got %d", minMTU, maxMTU, cfg.Sensor.MTU)
	}

	if cfg.Capture.Workers < 1 {
		add("capture.workers: must be at least 1, got %d", cfg.Capture.Workers)
	}
	pct := cfg.Capture.MemoryBudgetPct
	if math.IsNaN(pct) {
		add("capture.memory_budget_pct: must be a number, got %v", pct)
	} else if pct < 1 || pct > 100 {
		add("capture.memory_budget_pct: must be between 1 and 100, got %v", pct)
	}
	if cfg.Capture.Snaplen != 0 && cfg.Capture.Snaplen < minSnaplen {
		add("capture.snaplen: must be 0 or at least %d, got %d", minSnaplen, cfg.Capture.Snaplen)
	}
	// Community ID seed is a 16-bit unsigned integer hashed big-endian by both
	// engines. Zeek silently truncates out-of-range values and Suricata refuses
	// to start, so the collector rejects them before rendering either side.
	if cfg.Capture.CommunityIDSeed < 0 || cfg.Capture.CommunityIDSeed > 65535 {
		add("capture.community_id_seed: must be between 0 and 65535, got %d", cfg.Capture.CommunityIDSeed)
	}
	if len(cfg.Capture.CPU.Zeek) != cfg.Capture.Workers {
		add("capture.cpu.zeek: must contain %d CPU IDs (capture.workers), got %d", cfg.Capture.Workers, len(cfg.Capture.CPU.Zeek))
	}
	if len(cfg.Capture.CPU.Suricata) != cfg.Capture.Workers {
		add("capture.cpu.suricata: must contain %d CPU IDs (capture.workers), got %d", cfg.Capture.Workers, len(cfg.Capture.CPU.Suricata))
	}
	if len(cfg.Capture.CPU.Management) < 1 {
		add("capture.cpu.management: must contain at least one CPU ID")
	}

	cpuOwner := make(map[int]string, len(cfg.Capture.CPU.Management)+len(cfg.Capture.CPU.Zeek)+len(cfg.Capture.CPU.Suricata))
	checkCPUGroup("capture.cpu.management", cfg.Capture.CPU.Management, cpuOwner, &problems)
	checkCPUGroup("capture.cpu.zeek", cfg.Capture.CPU.Zeek, cpuOwner, &problems)
	checkCPUGroup("capture.cpu.suricata", cfg.Capture.CPU.Suricata, cpuOwner, &problems)

	if cfg.Capture.Fanout.ZeekID < 1 || cfg.Capture.Fanout.ZeekID > 65535 {
		add("capture.fanout.zeek_id: must be between 1 and 65535, got %d", cfg.Capture.Fanout.ZeekID)
	}
	if cfg.Capture.Fanout.SuricataID < 1 || cfg.Capture.Fanout.SuricataID > 65535 {
		add("capture.fanout.suricata_id: must be between 1 and 65535, got %d", cfg.Capture.Fanout.SuricataID)
	}
	if cfg.Capture.Fanout.ZeekID == cfg.Capture.Fanout.SuricataID {
		add("capture.fanout.suricata_id: must differ from capture.fanout.zeek_id (both %d)", cfg.Capture.Fanout.SuricataID)
	}

	if len(cfg.Capture.BPF) > maxBPFLen {
		add("capture.bpf: length %d exceeds maximum of %d bytes", len(cfg.Capture.BPF), maxBPFLen)
	}

	if isBlank(cfg.Engines.Zeek.Image) {
		add("engines.zeek.image: must not be empty")
	}
	if cfg.Engines.Zeek.BufferSize <= 0 {
		add("engines.zeek.buffer_size: must be greater than 0, got %d", cfg.Engines.Zeek.BufferSize)
	}

	if isBlank(cfg.Engines.Suricata.Image) {
		add("engines.suricata.image: must not be empty")
	}
	if isBlank(cfg.Engines.Suricata.RulesImage) {
		add("engines.suricata.rules_image: must not be empty")
	}
	if isBlank(cfg.Engines.BodyUploader.Image) {
		add("engines.body_uploader.image: must not be empty")
	}
	if isBlank(cfg.Engines.BodyUploader.EnvFile) {
		add("engines.body_uploader.env_file: must not be empty")
	} else if !filepath.IsAbs(cfg.Engines.BodyUploader.EnvFile) {
		add("engines.body_uploader.env_file: must be an absolute path, got %q", cfg.Engines.BodyUploader.EnvFile)
	}
	if cfg.Engines.Suricata.RingSize <= 0 {
		add("engines.suricata.ring_size: must be greater than 0, got %d", cfg.Engines.Suricata.RingSize)
	}
	blockSize := cfg.Engines.Suricata.BlockSize
	if blockSize <= 0 {
		add("engines.suricata.block_size: must be greater than 0, got %d", blockSize)
	} else if blockSize < minBlockSize || blockSize&(blockSize-1) != 0 {
		add("engines.suricata.block_size: must be a power of two of at least %d, got %d", minBlockSize, blockSize)
	}
	if cfg.Engines.Suricata.BufferSize <= 0 {
		add("engines.suricata.buffer_size: must be greater than 0, got %d", cfg.Engines.Suricata.BufferSize)
	}
	switch cfg.Engines.Suricata.ChecksumChecks {
	case "kernel", "yes", "no", "auto":
	default:
		add("engines.suricata.checksum_checks: must be one of kernel, yes, no, or auto, got %q", cfg.Engines.Suricata.ChecksumChecks)
	}

	if isBlank(cfg.Logs.Root) {
		add("logs.root: must not be empty")
	} else if !filepath.IsAbs(cfg.Logs.Root) {
		add("logs.root: must be an absolute path, got %q", cfg.Logs.Root)
	}
	if !filepath.IsAbs(cfg.Logs.Zeek) {
		add("logs.zeek: must be an absolute path, got %q", cfg.Logs.Zeek)
	}
	if !filepath.IsAbs(cfg.Logs.Suricata) {
		add("logs.suricata: must be an absolute path, got %q", cfg.Logs.Suricata)
	}
	if !filepath.IsAbs(cfg.Logs.State) {
		add("logs.state: must be an absolute path, got %q", cfg.Logs.State)
	}

	switch cfg.Runtime.Engine {
	case "docker":
	default:
		add("runtime.engine: must be docker in v1, got %q", cfg.Runtime.Engine)
	}
	if isBlank(cfg.Runtime.ProjectName) {
		add("runtime.project_name: must not be empty")
	}

	warn := cfg.Health.CaptureLossWarnPct
	crit := cfg.Health.CaptureLossCritPct
	if math.IsNaN(warn) || math.IsInf(warn, 0) || warn < 0 {
		add("health.capture_loss_warn_pct: must be a finite number greater than or equal to 0, got %v", warn)
	}
	if math.IsNaN(crit) || math.IsInf(crit, 0) {
		add("health.capture_loss_crit_pct: must be a finite number, got %v", crit)
	} else if !math.IsNaN(warn) && !math.IsInf(warn, 0) && crit <= warn {
		add("health.capture_loss_crit_pct: must be greater than health.capture_loss_warn_pct (%v), got %v", warn, crit)
	}

	return errors.Join(problems...)
}

// checkCPUGroup reports negative or duplicate CPU IDs within cpus and
// cross-group overlaps via owner, which maps a CPU ID to the group that
// claimed it first.
func checkCPUGroup(field string, cpus []int, owner map[int]string, problems *[]error) {
	seen := make(map[int]bool, len(cpus))
	for i, cpu := range cpus {
		elem := fmt.Sprintf("%s[%d]", field, i)
		if cpu < 0 {
			*problems = append(*problems, fmt.Errorf("%s: CPU ID must be non-negative, got %d", elem, cpu))
		}
		if seen[cpu] {
			*problems = append(*problems, fmt.Errorf("%s: duplicate CPU ID %d within %s", elem, cpu, field))
			continue
		}
		seen[cpu] = true
		if cpu < 0 {
			continue
		}
		if other, ok := owner[cpu]; ok {
			*problems = append(*problems, fmt.Errorf("%s: CPU ID %d is already assigned to %s", elem, cpu, other))
			continue
		}
		owner[cpu] = field
	}
}

func isBlank(s string) bool {
	return strings.TrimSpace(s) == ""
}

// hasControl reports whether s contains a Unicode control character. Interface
// names are interpolated into shell commands and sysctl keys, so newlines,
// NULs, and other controls must be rejected before they reach the host layer.
func hasControl(s string) bool {
	return strings.ContainsFunc(s, unicode.IsControl)
}

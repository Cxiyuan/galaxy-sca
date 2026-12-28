// Package model contains the frozen configuration and artifact types shared by
// the Galaxy SCA collector control plane.
//
// The collector never captures packets: it renders engine configuration and
// orchestrates Zeek/Suricata containers. Keep this package free of I/O.
package model

import "io/fs"

// Config is the root collector configuration. Field names are part of the
// on-disk contract; see doc/开发/2026-12-27-采集器代码任务与验收标准.md.
type Config struct {
	Version int           `yaml:"version" json:"version"`
	Sensor  SensorConfig  `yaml:"sensor" json:"sensor"`
	Capture CaptureConfig `yaml:"capture" json:"capture"`
	Engines EnginesConfig `yaml:"engines" json:"engines"`
	Logs    LogsConfig    `yaml:"logs" json:"logs"`
	Runtime RuntimeConfig `yaml:"runtime" json:"runtime"`
	Health  HealthConfig  `yaml:"health" json:"health"`
}

// SensorConfig identifies the two NICs and their link-level settings.
type SensorConfig struct {
	// ID is the stable sensor identity injected into Zeek as
	// GALAXY_SENSOR_ID. Name is a human-readable label and may change.
	ID                  string `yaml:"id" json:"id"`
	Name                string `yaml:"name" json:"name"`
	MonitorInterface    string `yaml:"monitor_interface" json:"monitor_interface"`
	ManagementInterface string `yaml:"management_interface" json:"management_interface"`
	MTU                 int    `yaml:"mtu" json:"mtu"`
	Promisc             bool   `yaml:"promisc" json:"promisc"`
	DisableOffloads     bool   `yaml:"disable_offloads" json:"disable_offloads"`
}

// CaptureConfig describes the shared AF_PACKET capture contract. Both engines
// must agree on BPF, snaplen, defrag, and the timestamp/offload policy.
type CaptureConfig struct {
	Workers         int          `yaml:"workers" json:"workers"`
	MemoryBudgetPct float64      `yaml:"memory_budget_pct" json:"memory_budget_pct"`
	BPF             string       `yaml:"bpf" json:"bpf"`
	Snaplen         int          `yaml:"snaplen" json:"snaplen"`
	CommunityID     bool         `yaml:"community_id" json:"community_id"`
	CommunityIDSeed int          `yaml:"community_id_seed" json:"community_id_seed"`
	Defrag          bool         `yaml:"defrag" json:"defrag"`
	Fanout          FanoutConfig `yaml:"fanout" json:"fanout"`
	CPU             CPUConfig    `yaml:"cpu" json:"cpu"`
	IRQCPUs         []int        `yaml:"irq_cpus" json:"irq_cpus"`
}

// FanoutConfig holds the two independent AF_PACKET group IDs. They must differ:
// different group IDs receive independent full copies of the monitored traffic.
type FanoutConfig struct {
	ZeekID     int `yaml:"zeek_id" json:"zeek_id"`
	SuricataID int `yaml:"suricata_id" json:"suricata_id"`
}

// CPUConfig holds disjoint CPU sets for the management plane and each engine.
type CPUConfig struct {
	Management []int `yaml:"management" json:"management"`
	Zeek       []int `yaml:"zeek" json:"zeek"`
	Suricata   []int `yaml:"suricata" json:"suricata"`
}

// EnginesConfig holds image references and per-engine buffer settings.
type EnginesConfig struct {
	Zeek         ZeekConfig         `yaml:"zeek" json:"zeek"`
	Suricata     SuricataConfig     `yaml:"suricata" json:"suricata"`
	BodyUploader BodyUploaderConfig `yaml:"body_uploader" json:"body_uploader"`
}

// BodyUploaderConfig describes the Zeek body uploader sidecar. EnvFile is the
// host path mounted as the container's env_file and must contain the S3
// credentials; it is deliberately not represented as inline configuration.
type BodyUploaderConfig struct {
	Image   string `yaml:"image" json:"image"`
	EnvFile string `yaml:"env_file" json:"env_file"`
}

// ZeekConfig describes the Zeek sensor image.
type ZeekConfig struct {
	Image      string `yaml:"image" json:"image"`
	BufferSize int    `yaml:"buffer_size" json:"buffer_size"`
}

// SuricataConfig describes the Suricata sensor and rules images.
type SuricataConfig struct {
	Image          string `yaml:"image" json:"image"`
	RulesImage     string `yaml:"rules_image" json:"rules_image"`
	RingSize       int    `yaml:"ring_size" json:"ring_size"`
	BlockSize      int    `yaml:"block_size" json:"block_size"`
	BufferSize     int    `yaml:"buffer_size" json:"buffer_size"`
	ChecksumChecks string `yaml:"checksum_checks" json:"checksum_checks"`
}

// LogsConfig holds host paths for engine logs and collector state.
type LogsConfig struct {
	Root     string `yaml:"root" json:"root"`
	Zeek     string `yaml:"zeek" json:"zeek"`
	Suricata string `yaml:"suricata" json:"suricata"`
	State    string `yaml:"state" json:"state"`
}

// RuntimeConfig selects the container runtime and Compose project name.
type RuntimeConfig struct {
	Engine      string `yaml:"engine" json:"engine"`
	ProjectName string `yaml:"project_name" json:"project_name"`
}

// HealthConfig holds capture-loss thresholds in percent (0.01 means 0.01%).
type HealthConfig struct {
	CaptureLossWarnPct float64 `yaml:"capture_loss_warn_pct" json:"capture_loss_warn_pct"`
	CaptureLossCritPct float64 `yaml:"capture_loss_crit_pct" json:"capture_loss_crit_pct"`
}

// Artifact is a rendered file. Path is relative to the collector's rendered
// directory; the CLI writes it atomically and applies Mode.
type Artifact struct {
	Path    string      `json:"path"`
	Content []byte      `json:"-"`
	Mode    fs.FileMode `json:"mode"`
}

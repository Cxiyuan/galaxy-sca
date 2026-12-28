package config

import (
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Cxiyuan/galaxy-sca/sensor/internal/model"
)

var exampleConfigPath = filepath.Join("..", "..", "interface", "deploy", "collector.yaml.example")

func TestLoadExample(t *testing.T) {
	cfg, err := Load(exampleConfigPath)
	if err != nil {
		t.Fatalf("Load(%q) = %v, want nil", exampleConfigPath, err)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate(example) = %v, want nil", err)
	}
}

func TestExampleMatchesDefault(t *testing.T) {
	cfg, err := Load(exampleConfigPath)
	if err != nil {
		t.Fatalf("Load(%q) = %v, want nil", exampleConfigPath, err)
	}
	want := Default()
	if !reflect.DeepEqual(cfg, want) {
		gotYAML, _ := yaml.Marshal(cfg)
		wantYAML, _ := yaml.Marshal(want)
		t.Errorf("deploy/collector.yaml.example does not match Default():\nexample:\n%s\ndefault:\n%s", gotYAML, wantYAML)
	}
}

func TestDefaultValues(t *testing.T) {
	cfg := Default()
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate(Default()) = %v, want nil", err)
	}

	checks := []struct {
		field string
		got   any
		want  any
	}{
		{"version", cfg.Version, 1},
		{"sensor.id", cfg.Sensor.ID, "edge-01"},
		{"sensor.name", cfg.Sensor.Name, "edge-01"},
		{"sensor.monitor_interface", cfg.Sensor.MonitorInterface, "mon0"},
		{"sensor.management_interface", cfg.Sensor.ManagementInterface, "mgmt0"},
		{"sensor.mtu", cfg.Sensor.MTU, 9000},
		{"sensor.promisc", cfg.Sensor.Promisc, true},
		{"sensor.disable_offloads", cfg.Sensor.DisableOffloads, true},
		{"capture.workers", cfg.Capture.Workers, 4},
		{"capture.memory_budget_pct", cfg.Capture.MemoryBudgetPct, 50.0},
		{"len(capture.cpu.zeek)", len(cfg.Capture.CPU.Zeek), 4},
		{"len(capture.cpu.suricata)", len(cfg.Capture.CPU.Suricata), 4},
		{"capture.fanout.zeek_id", cfg.Capture.Fanout.ZeekID, 2301},
		{"capture.fanout.suricata_id", cfg.Capture.Fanout.SuricataID, 5902},
		{"capture.community_id", cfg.Capture.CommunityID, true},
		{"capture.community_id_seed", cfg.Capture.CommunityIDSeed, 0},
		{"capture.defrag", cfg.Capture.Defrag, true},
		{"engines.zeek.image", cfg.Engines.Zeek.Image, "ghcr.io/cxiyuan/sensor-zeek:latest"},
		{"engines.suricata.image", cfg.Engines.Suricata.Image, "ghcr.io/cxiyuan/sensor-suricata:latest"},
		{"engines.suricata.rules_image", cfg.Engines.Suricata.RulesImage, "ghcr.io/cxiyuan/sensor-suricata-rules:latest"},
		{"engines.body_uploader.image", cfg.Engines.BodyUploader.Image, "ghcr.io/cxiyuan/galaxy-sca/galaxy-body-uploader:latest"},
		{"engines.body_uploader.env_file", cfg.Engines.BodyUploader.EnvFile, "/etc/galaxy-sca/body-uploader.env"},
		{"logs.root", cfg.Logs.Root, "/var/log/galaxy-sca"},
		{"logs.zeek", cfg.Logs.Zeek, "/var/log/galaxy-sca/zeek"},
		{"logs.suricata", cfg.Logs.Suricata, "/var/log/galaxy-sca/suricata"},
		{"logs.state", cfg.Logs.State, "/var/lib/galaxy-sca"},
		{"runtime.engine", cfg.Runtime.Engine, "docker"},
		{"runtime.project_name", cfg.Runtime.ProjectName, "galaxy-sca"},
		{"health.capture_loss_warn_pct", cfg.Health.CaptureLossWarnPct, 0.01},
		{"health.capture_loss_crit_pct", cfg.Health.CaptureLossCritPct, 0.1},
	}
	for _, check := range checks {
		if !reflect.DeepEqual(check.got, check.want) {
			t.Errorf("%s = %#v, want %#v", check.field, check.got, check.want)
		}
	}
}

func TestDefaultReturnsFreshCopy(t *testing.T) {
	first := Default()
	first.Capture.CPU.Zeek[0] = 99
	first.Capture.CPU.Management = append(first.Capture.CPU.Management, 42)
	first.Logs.Root = "/mutated"

	second := Default()
	if second.Capture.CPU.Zeek[0] != 2 {
		t.Errorf("Default() reused the Zeek CPU slice: got %d, want 2", second.Capture.CPU.Zeek[0])
	}
	if len(second.Capture.CPU.Management) != 2 {
		t.Errorf("Default() reused the management CPU slice: got length %d, want 2", len(second.Capture.CPU.Management))
	}
	if second.Logs.Root != "/var/log/galaxy-sca" {
		t.Errorf("Default() reused shared state: logs.root = %q", second.Logs.Root)
	}
}

func TestLoadMissingCommunityIDSeedIsZero(t *testing.T) {
	path := filepath.Join(t.TempDir(), "collector.yaml")
	const content = "version: 1\ncapture:\n  community_id: true\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load(%q) = %v, want nil", path, err)
	}
	if cfg.Capture.CommunityIDSeed != 0 {
		t.Errorf("capture.community_id_seed = %d, want 0 when omitted", cfg.Capture.CommunityIDSeed)
	}
}

func TestValidateNil(t *testing.T) {
	if err := Validate(nil); err == nil {
		t.Fatal("Validate(nil) = nil, want error")
	}
}

func TestLoadErrors(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		wantSub []string
	}{
		{name: "unknown field", path: filepath.Join("testdata", "unknown_field.yaml"), wantSub: []string{"bogus_field", "testdata"}},
		{name: "empty file", path: filepath.Join("testdata", "empty.yaml"), wantSub: []string{"empty config file", "testdata"}},
		{name: "syntax error", path: filepath.Join("testdata", "malformed.yaml"), wantSub: []string{"yaml", "testdata"}},
		{name: "multiple documents", path: filepath.Join("testdata", "multiple_documents.yaml"), wantSub: []string{"multiple YAML documents", "testdata"}},
		{name: "missing file", path: filepath.Join("testdata", "does_not_exist.yaml"), wantSub: []string{"does_not_exist.yaml"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := Load(tt.path)
			if err == nil {
				t.Fatalf("Load(%q) = %+v, want error", tt.path, cfg)
			}
			for _, sub := range tt.wantSub {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("Load(%q) error = %q, want substring %q", tt.path, err, sub)
				}
			}
		})
	}
}

func mutateAggregate(c *model.Config) {
	c.Version = 2
	c.Sensor.Name = ""
	c.Sensor.ManagementInterface = c.Sensor.MonitorInterface
	c.Sensor.MTU = 0
	c.Engines.Zeek.Image = ""
	c.Health.CaptureLossWarnPct = 1
	c.Health.CaptureLossCritPct = 0
}

func mutateNoCommunityIDOrDefrag(c *model.Config) {
	c.Capture.CommunityID = false
	c.Capture.Defrag = false
}

func mutateWarnAboveCrit(c *model.Config) {
	c.Health.CaptureLossWarnPct = 0.2
	c.Health.CaptureLossCritPct = 0.1
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(*model.Config)
		wantFields []string
	}{
		{name: "default is valid"},
		{name: "snaplen zero is valid", mutate: func(c *model.Config) { c.Capture.Snaplen = 0 }},
		{name: "snaplen 64 is valid", mutate: func(c *model.Config) { c.Capture.Snaplen = 64 }},
		{name: "memory budget minimum is valid", mutate: func(c *model.Config) { c.Capture.MemoryBudgetPct = 1 }},
		{name: "memory budget maximum is valid", mutate: func(c *model.Config) { c.Capture.MemoryBudgetPct = 100 }},
		{name: "community_id and defrag may both be false", mutate: mutateNoCommunityIDOrDefrag},
		{name: "community id seed minimum is valid", mutate: func(c *model.Config) { c.Capture.CommunityIDSeed = 0 }},
		{name: "community id seed maximum is valid", mutate: func(c *model.Config) { c.Capture.CommunityIDSeed = 65535 }},
		{name: "bpf at limit is valid", mutate: func(c *model.Config) { c.Capture.BPF = strings.Repeat("a", 4096) }},
		{name: "minimum block size is valid", mutate: func(c *model.Config) { c.Engines.Suricata.BlockSize = 4096 }},
		{name: "checksum mode yes is valid", mutate: func(c *model.Config) { c.Engines.Suricata.ChecksumChecks = "yes" }},
		{name: "checksum mode no is valid", mutate: func(c *model.Config) { c.Engines.Suricata.ChecksumChecks = "no" }},
		{name: "checksum mode auto is valid", mutate: func(c *model.Config) { c.Engines.Suricata.ChecksumChecks = "auto" }},
		{name: "zero warn threshold is valid", mutate: func(c *model.Config) { c.Health.CaptureLossWarnPct = 0 }},
		{name: "CJK interface name is valid", mutate: func(c *model.Config) { c.Sensor.MonitorInterface = "监控0" }},
		{name: "sensor id with punctuation is valid", mutate: func(c *model.Config) { c.Sensor.ID = "edge-01.site_a" }},
		{name: "wrong version", mutate: func(c *model.Config) { c.Version = 2 }, wantFields: []string{"version"}},
		{name: "empty sensor id", mutate: func(c *model.Config) { c.Sensor.ID = " " }, wantFields: []string{"sensor.id"}},
		{name: "sensor id pipe", mutate: func(c *model.Config) { c.Sensor.ID = "edge|01" }, wantFields: []string{"sensor.id", "|"}},
		{name: "sensor id colon", mutate: func(c *model.Config) { c.Sensor.ID = "edge:01" }, wantFields: []string{"sensor.id", ":"}},
		{name: "sensor id control", mutate: func(c *model.Config) { c.Sensor.ID = "edge\n01" }, wantFields: []string{"sensor.id", "control characters"}},
		{name: "empty sensor name", mutate: func(c *model.Config) { c.Sensor.Name = "  " }, wantFields: []string{"sensor.name"}},
		{name: "empty monitor interface", mutate: func(c *model.Config) { c.Sensor.MonitorInterface = "" }, wantFields: []string{"sensor.monitor_interface"}},
		{name: "empty management interface", mutate: func(c *model.Config) { c.Sensor.ManagementInterface = "" }, wantFields: []string{"sensor.management_interface"}},
		{name: "newline in monitor interface", mutate: func(c *model.Config) { c.Sensor.MonitorInterface = "mon0\nnet.ipv4.conf.all.rp_filter=0" }, wantFields: []string{"sensor.monitor_interface", "control characters"}},
		{name: "nul in management interface", mutate: func(c *model.Config) { c.Sensor.ManagementInterface = "mgmt0\x00" }, wantFields: []string{"sensor.management_interface", "control characters"}},
		{name: "tab in monitor interface", mutate: func(c *model.Config) { c.Sensor.MonitorInterface = "mon0\tinjected" }, wantFields: []string{"sensor.monitor_interface", "control characters"}},
		{name: "DEL in management interface", mutate: func(c *model.Config) { c.Sensor.ManagementInterface = "mgmt0\x7f" }, wantFields: []string{"sensor.management_interface", "control characters"}},
		{name: "C1 control in monitor interface", mutate: func(c *model.Config) { c.Sensor.MonitorInterface = "mon0\u0085injected" }, wantFields: []string{"sensor.monitor_interface", "control characters"}},
		{name: "same interfaces", mutate: func(c *model.Config) { c.Sensor.ManagementInterface = c.Sensor.MonitorInterface }, wantFields: []string{"sensor.management_interface"}},
		{name: "mtu below minimum", mutate: func(c *model.Config) { c.Sensor.MTU = 1499 }, wantFields: []string{"sensor.mtu"}},
		{name: "mtu above maximum", mutate: func(c *model.Config) { c.Sensor.MTU = 65536 }, wantFields: []string{"sensor.mtu"}},
		{name: "snaplen between 1 and 63", mutate: func(c *model.Config) { c.Capture.Snaplen = 63 }, wantFields: []string{"capture.snaplen"}},
		{name: "memory budget below minimum", mutate: func(c *model.Config) { c.Capture.MemoryBudgetPct = 0.5 }, wantFields: []string{"capture.memory_budget_pct"}},
		{name: "memory budget above maximum", mutate: func(c *model.Config) { c.Capture.MemoryBudgetPct = 100.5 }, wantFields: []string{"capture.memory_budget_pct"}},
		{name: "nan memory budget", mutate: func(c *model.Config) { c.Capture.MemoryBudgetPct = math.NaN() }, wantFields: []string{"capture.memory_budget_pct"}},
		{name: "community id seed negative", mutate: func(c *model.Config) { c.Capture.CommunityIDSeed = -1 }, wantFields: []string{"capture.community_id_seed"}},
		{name: "community id seed above maximum", mutate: func(c *model.Config) { c.Capture.CommunityIDSeed = 65536 }, wantFields: []string{"capture.community_id_seed"}},
		{name: "no workers", mutate: func(c *model.Config) { c.Capture.Workers = 0 }, wantFields: []string{"capture.workers", "capture.cpu.zeek", "capture.cpu.suricata"}},
		{name: "zeek cpu count mismatch", mutate: func(c *model.Config) { c.Capture.CPU.Zeek = c.Capture.CPU.Zeek[:3] }, wantFields: []string{"capture.cpu.zeek"}},
		{name: "suricata cpu count mismatch", mutate: func(c *model.Config) { c.Capture.CPU.Suricata = c.Capture.CPU.Suricata[:3] }, wantFields: []string{"capture.cpu.suricata"}},
		{name: "empty management cpu set", mutate: func(c *model.Config) { c.Capture.CPU.Management = nil }, wantFields: []string{"capture.cpu.management"}},
		{name: "duplicate cpu in group", mutate: func(c *model.Config) { c.Capture.CPU.Zeek[1] = c.Capture.CPU.Zeek[0] }, wantFields: []string{"capture.cpu.zeek[1]", "duplicate"}},
		{name: "negative cpu", mutate: func(c *model.Config) { c.Capture.CPU.Zeek[0] = -1 }, wantFields: []string{"capture.cpu.zeek[0]", "non-negative"}},
		{name: "cpu groups overlap", mutate: func(c *model.Config) { c.Capture.CPU.Zeek[0] = c.Capture.CPU.Management[0] }, wantFields: []string{"capture.cpu.zeek[0]", "already assigned"}},
		{name: "suricata cpus overlap zeek", mutate: func(c *model.Config) { c.Capture.CPU.Suricata[0] = c.Capture.CPU.Zeek[0] }, wantFields: []string{"capture.cpu.suricata[0]"}},
		{name: "fanout id out of range", mutate: func(c *model.Config) { c.Capture.Fanout.ZeekID = 0 }, wantFields: []string{"capture.fanout.zeek_id"}},
		{name: "fanout id too large", mutate: func(c *model.Config) { c.Capture.Fanout.SuricataID = 65536 }, wantFields: []string{"capture.fanout.suricata_id"}},
		{name: "fanout ids equal", mutate: func(c *model.Config) { c.Capture.Fanout.SuricataID = c.Capture.Fanout.ZeekID }, wantFields: []string{"capture.fanout.suricata_id", "must differ"}},
		{name: "bpf too long", mutate: func(c *model.Config) { c.Capture.BPF = strings.Repeat("a", 4097) }, wantFields: []string{"capture.bpf"}},
		{name: "empty zeek image", mutate: func(c *model.Config) { c.Engines.Zeek.Image = "" }, wantFields: []string{"engines.zeek.image"}},
		{name: "empty suricata image", mutate: func(c *model.Config) { c.Engines.Suricata.Image = " " }, wantFields: []string{"engines.suricata.image"}},
		{name: "empty rules image", mutate: func(c *model.Config) { c.Engines.Suricata.RulesImage = "" }, wantFields: []string{"engines.suricata.rules_image"}},
		{name: "empty uploader image", mutate: func(c *model.Config) { c.Engines.BodyUploader.Image = "" }, wantFields: []string{"engines.body_uploader.image"}},
		{name: "empty uploader env file", mutate: func(c *model.Config) { c.Engines.BodyUploader.EnvFile = "" }, wantFields: []string{"engines.body_uploader.env_file"}},
		{name: "relative uploader env file", mutate: func(c *model.Config) { c.Engines.BodyUploader.EnvFile = "body.env" }, wantFields: []string{"engines.body_uploader.env_file"}},
		{name: "invalid zeek buffer size", mutate: func(c *model.Config) { c.Engines.Zeek.BufferSize = 0 }, wantFields: []string{"engines.zeek.buffer_size"}},
		{name: "invalid ring size", mutate: func(c *model.Config) { c.Engines.Suricata.RingSize = -1 }, wantFields: []string{"engines.suricata.ring_size"}},
		{name: "zero block size", mutate: func(c *model.Config) { c.Engines.Suricata.BlockSize = 0 }, wantFields: []string{"engines.suricata.block_size"}},
		{name: "block size below minimum", mutate: func(c *model.Config) { c.Engines.Suricata.BlockSize = 2048 }, wantFields: []string{"engines.suricata.block_size"}},
		{name: "block size not a power of two", mutate: func(c *model.Config) { c.Engines.Suricata.BlockSize = 5000 }, wantFields: []string{"engines.suricata.block_size"}},
		{name: "invalid suricata buffer size", mutate: func(c *model.Config) { c.Engines.Suricata.BufferSize = 0 }, wantFields: []string{"engines.suricata.buffer_size"}},
		{name: "invalid checksum mode", mutate: func(c *model.Config) { c.Engines.Suricata.ChecksumChecks = "off" }, wantFields: []string{"engines.suricata.checksum_checks"}},
		{name: "empty logs root", mutate: func(c *model.Config) { c.Logs.Root = "" }, wantFields: []string{"logs.root"}},
		{name: "relative logs root", mutate: func(c *model.Config) { c.Logs.Root = "logs" }, wantFields: []string{"logs.root"}},
		{name: "relative zeek log path", mutate: func(c *model.Config) { c.Logs.Zeek = "zeek" }, wantFields: []string{"logs.zeek"}},
		{name: "relative suricata log path", mutate: func(c *model.Config) { c.Logs.Suricata = "logs/suricata" }, wantFields: []string{"logs.suricata"}},
		{name: "relative state path", mutate: func(c *model.Config) { c.Logs.State = "state" }, wantFields: []string{"logs.state"}},
		{name: "unsupported runtime", mutate: func(c *model.Config) { c.Runtime.Engine = "containerd" }, wantFields: []string{"runtime.engine"}},
		{name: "podman runtime is rejected in v1", mutate: func(c *model.Config) { c.Runtime.Engine = "podman" }, wantFields: []string{"runtime.engine"}},
		{name: "empty project name", mutate: func(c *model.Config) { c.Runtime.ProjectName = "" }, wantFields: []string{"runtime.project_name"}},
		{name: "negative warn threshold", mutate: func(c *model.Config) { c.Health.CaptureLossWarnPct = -0.01 }, wantFields: []string{"health.capture_loss_warn_pct"}},
		{name: "warn equals crit", mutate: func(c *model.Config) { c.Health.CaptureLossCritPct = c.Health.CaptureLossWarnPct }, wantFields: []string{"health.capture_loss_crit_pct"}},
		{name: "warn above crit", mutate: mutateWarnAboveCrit, wantFields: []string{"health.capture_loss_crit_pct"}},
		{name: "nan warn threshold", mutate: func(c *model.Config) { c.Health.CaptureLossWarnPct = math.NaN() }, wantFields: []string{"health.capture_loss_warn_pct"}},
		{name: "positive inf warn threshold", mutate: func(c *model.Config) { c.Health.CaptureLossWarnPct = math.Inf(1) }, wantFields: []string{"health.capture_loss_warn_pct"}},
		{name: "negative inf warn threshold", mutate: func(c *model.Config) { c.Health.CaptureLossWarnPct = math.Inf(-1) }, wantFields: []string{"health.capture_loss_warn_pct"}},
		{name: "positive inf crit threshold", mutate: func(c *model.Config) { c.Health.CaptureLossCritPct = math.Inf(1) }, wantFields: []string{"health.capture_loss_crit_pct"}},
		{name: "negative inf crit threshold", mutate: func(c *model.Config) { c.Health.CaptureLossCritPct = math.Inf(-1) }, wantFields: []string{"health.capture_loss_crit_pct"}},
		{name: "aggregates multiple field errors", mutate: mutateAggregate, wantFields: []string{"version", "sensor.name", "sensor.management_interface", "sensor.mtu", "engines.zeek.image", "health.capture_loss_crit_pct"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Default()
			if tt.mutate != nil {
				tt.mutate(cfg)
			}
			err := Validate(cfg)
			if len(tt.wantFields) == 0 {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Validate() = nil, want error containing %v", tt.wantFields)
			}
			for _, field := range tt.wantFields {
				if !strings.Contains(err.Error(), field) {
					t.Errorf("Validate() error = %q, want it to contain %q", err, field)
				}
			}
		})
	}
}

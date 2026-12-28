package runtime

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cxiyuan/galaxy-sca/sensor/internal/config"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/model"
)

var updateGoldenFiles = flag.Bool("update", false, "rewrite golden files")

func TestRenderComposeGolden(t *testing.T) {
	tests := []struct {
		name string
		cfg  *model.Config
	}{
		{name: "default", cfg: defaultTestConfig()},
		{name: "custom", cfg: customTestConfig()},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := renderCompose(tt.cfg)

			path := filepath.Join("testdata", "golden", tt.name+"-compose.yaml")
			if *updateGoldenFiles {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatalf("create golden directory: %v", err)
				}
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatalf("write golden file: %v", err)
				}

				return
			}

			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read golden file: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("compose output does not match %s\n--- got ---\n%s\n--- want ---\n%s",
					path, got, want)
			}
		})
	}
}

func TestRenderComposeContract(t *testing.T) {
	out := string(renderCompose(defaultTestConfig()))

	wants := []string{
		`name: "galaxy-sca"`,
		`image: "ghcr.io/cxiyuan/sensor-zeek:latest"`,
		`image: "ghcr.io/cxiyuan/sensor-suricata:latest"`,
		`image: "ghcr.io/cxiyuan/sensor-suricata-rules:latest"`,
		`image: "ghcr.io/cxiyuan/galaxy-sca/galaxy-body-uploader:latest"`,
		`image: "busybox:1.36"`,
		`network_mode: "host"`,
		`- "ALL"`,
		`- "NET_RAW"`,
		`- "NET_ADMIN"`,
		`- "no-new-privileges:true"`,
		`read_only: true`,
		`restart: "unless-stopped"`,
		`restart: "no"`,
		`stop_grace_period: "20s"`,
		`cpuset: "2,4,6,8"`,
		`cpuset: "3,5,7,9"`,
		`ZEEK_CONFIG_DIR: "/etc/galaxy-sca/zeek"`,
		`GALAXY_SENSOR_ID: "edge-01"`,
		`group_add:`,
		`- "65532"`,
		`user: "65532:65532"`,
		`command: ["--socket", "/run/galaxy-sca/body.sock"]`,
		`path: "/etc/galaxy-sca/body-uploader.env"`,
		`required: false`,
		`"body-sock:/run/galaxy-sca"`,
		`SURICATA_RUN_SCRIPT: "/etc/galaxy-sca/suricata/run-suricata.sh"`,
		`"/var/lib/galaxy-sca/rendered/zeek:/etc/galaxy-sca/zeek:ro"`,
		`"/var/log/galaxy-sca/zeek:/var/log/zeek"`,
		`"/var/lib/galaxy-sca/zeek:/var/lib/zeek"`,
		`"/var/lib/galaxy-sca/rendered/suricata/run-suricata.sh:/etc/galaxy-sca/suricata/run-suricata.sh:ro"`,
		`"/var/log/galaxy-sca/suricata:/var/log/suricata"`,
		`"suricata-rules:/var/lib/suricata/rules"`,
		`"/var/lib/galaxy-sca/run/suricata:/var/run/suricata"`,
		`"suricata-rules:/rules"`,
		`condition: "service_completed_successfully"`,
		`condition: "service_healthy"`,
		`test: ["CMD", "/usr/local/bin/zeek-healthcheck.sh"]`,
		`test: ["CMD-SHELL", "suricatasc -c uptime || suricatasc -c dump-counters"]`,
		`test: ["CMD", "/usr/local/bin/galaxy-body-uploader", "--version"]`,
		`name: "galaxy-sca-suricata-rules"`,
		`name: "galaxy-sca-body-sock"`,
	}
	for _, want := range wants {
		if !strings.Contains(out, want) {
			t.Errorf("compose output missing %q", want)
		}
	}

	for _, banned := range []string{"docker.sock", "privileged", "bridge"} {
		if strings.Contains(out, banned) {
			t.Errorf("compose output must not contain %q", banned)
		}
	}

	if got, want := strings.Count(out, `network_mode: "host"`), 3; got != want {
		t.Errorf("network_mode: host count = %d, want %d", got, want)
	}
}

func TestRenderComposeCustomConfig(t *testing.T) {
	out := string(renderCompose(customTestConfig()))

	wants := []string{
		`name: "edge-01"`,
		`image: "ghcr.io/example/sensor-zeek:8.0.0"`,
		`image: "ghcr.io/example/sensor-suricata:7.0.0"`,
		`image: "ghcr.io/example/sensor-suricata-rules:2026.12.27"`,
		`image: "ghcr.io/example/galaxy-body-uploader:2.0.0"`,
		`GALAXY_SENSOR_ID: "edge-02"`,
		`path: "/srv/galaxy/body-uploader.env"`,
		`cpuset: "10,12"`,
		`cpuset: "11,13"`,
		`"/srv/galaxy/state/rendered/zeek:/etc/galaxy-sca/zeek:ro"`,
		`"/srv/galaxy/logs/zeek:/var/log/zeek"`,
		`"/srv/galaxy/state/zeek:/var/lib/zeek"`,
		`"/srv/galaxy/state/rendered/suricata/run-suricata.sh:/etc/galaxy-sca/suricata/run-suricata.sh:ro"`,
		`"/srv/galaxy/logs/suricata:/var/log/suricata"`,
		`"/srv/galaxy/state/run/suricata:/var/run/suricata"`,
		`name: "edge-01-suricata-rules"`,
		`name: "edge-01-body-sock"`,
	}
	for _, want := range wants {
		if !strings.Contains(out, want) {
			t.Errorf("compose output missing %q", want)
		}
	}
}

func TestRenderComposeDeterministic(t *testing.T) {
	cfg := defaultTestConfig()

	if first, second := renderCompose(cfg), renderCompose(cfg); !bytes.Equal(first, second) {
		t.Fatal("renderCompose is not deterministic for the same configuration")
	}
}

func TestRenderComposeNilConfig(t *testing.T) {
	if got := renderCompose(nil); got != nil {
		t.Errorf("renderCompose(nil) = %q, want nil", got)
	}
}

func TestComposeYAMLMatchesRenderCompose(t *testing.T) {
	tests := []struct {
		name string
		cfg  *model.Config
	}{
		{name: "default", cfg: defaultTestConfig()},
		{name: "custom", cfg: customTestConfig()},
		{name: "config-default", cfg: config.Default()},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ComposeYAML(tt.cfg)
			if err != nil {
				t.Fatalf("ComposeYAML: %v", err)
			}
			if want := renderCompose(tt.cfg); !bytes.Equal(got, want) {
				t.Errorf("ComposeYAML output differs from renderCompose\n--- ComposeYAML ---\n%s\n--- renderCompose ---\n%s",
					got, want)
			}
		})
	}
}

func TestComposeYAMLNilConfig(t *testing.T) {
	out, err := ComposeYAML(nil)
	if !errors.Is(err, errNilConfig) {
		t.Fatalf("ComposeYAML(nil) error = %v, want %v", err, errNilConfig)
	}
	if out != nil {
		t.Errorf("ComposeYAML(nil) output = %q, want nil", out)
	}
}

func TestComposeYAMLDeterministic(t *testing.T) {
	first, err := ComposeYAML(config.Default())
	if err != nil {
		t.Fatalf("first ComposeYAML: %v", err)
	}

	second, err := ComposeYAML(config.Default())
	if err != nil {
		t.Fatalf("second ComposeYAML: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Error("ComposeYAML is not deterministic across equal configurations")
	}

	cfg := config.Default()
	again, err := ComposeYAML(cfg)
	if err != nil {
		t.Fatalf("third ComposeYAML: %v", err)
	}
	if !bytes.Equal(first, again) {
		t.Error("ComposeYAML is not deterministic for the same configuration")
	}
}

// TestDeployComposeMatchesDefaultConfig keeps the checked-in reference Compose
// file in lockstep with the renderer used by render/up. Regenerate the deploy
// file from runtime.ComposeYAML(config.Default()) when this fails.
func TestDeployComposeMatchesDefaultConfig(t *testing.T) {
	rendered, err := ComposeYAML(config.Default())
	if err != nil {
		t.Fatalf("ComposeYAML(config.Default()): %v", err)
	}

	path := filepath.Join("..", "..", "interface", "deploy", "docker-compose.yaml")
	deploy, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	if !bytes.Equal(deploy, rendered) {
		t.Errorf("%s must be byte-identical to runtime.ComposeYAML(config.Default())\n--- deploy ---\n%s\n--- rendered ---\n%s",
			path, deploy, rendered)
	}
}

func defaultTestConfig() *model.Config {
	return &model.Config{
		Version: 1,
		Sensor: model.SensorConfig{
			ID:                  "edge-01",
			Name:                "edge-01",
			MonitorInterface:    "mon0",
			ManagementInterface: "mgmt0",
			MTU:                 9000,
			Promisc:             true,
			DisableOffloads:     true,
		},
		Capture: model.CaptureConfig{
			Workers:     4,
			BPF:         "",
			Snaplen:     262144,
			CommunityID: true,
			Defrag:      true,
			Fanout: model.FanoutConfig{
				ZeekID:     2301,
				SuricataID: 5902,
			},
			CPU: model.CPUConfig{
				Management: []int{0, 1},
				Zeek:       []int{2, 4, 6, 8},
				Suricata:   []int{3, 5, 7, 9},
			},
			IRQCPUs: []int{0, 1},
		},
		Engines: model.EnginesConfig{
			Zeek: model.ZeekConfig{
				Image:      "ghcr.io/cxiyuan/sensor-zeek:latest",
				BufferSize: 134217728,
			},
			Suricata: model.SuricataConfig{
				Image:          "ghcr.io/cxiyuan/sensor-suricata:latest",
				RulesImage:     "ghcr.io/cxiyuan/sensor-suricata-rules:latest",
				RingSize:       65536,
				BlockSize:      32768,
				BufferSize:     32768,
				ChecksumChecks: "kernel",
			},
			BodyUploader: model.BodyUploaderConfig{
				Image:   "ghcr.io/cxiyuan/galaxy-sca/galaxy-body-uploader:latest",
				EnvFile: "/etc/galaxy-sca/body-uploader.env",
			},
		},
		Logs: model.LogsConfig{
			Root:     "/var/log/galaxy-sca",
			Zeek:     "/var/log/galaxy-sca/zeek",
			Suricata: "/var/log/galaxy-sca/suricata",
			State:    "/var/lib/galaxy-sca",
		},
		Runtime: model.RuntimeConfig{
			Engine:      "docker",
			ProjectName: "galaxy-sca",
		},
		Health: model.HealthConfig{
			CaptureLossWarnPct: 0.01,
			CaptureLossCritPct: 0.1,
		},
	}
}

func customTestConfig() *model.Config {
	cfg := defaultTestConfig()
	cfg.Capture.Workers = 2
	cfg.Capture.Fanout = model.FanoutConfig{ZeekID: 3101, SuricataID: 4102}
	cfg.Capture.CPU = model.CPUConfig{
		Management: []int{0, 1},
		Zeek:       []int{10, 12},
		Suricata:   []int{11, 13},
	}
	cfg.Sensor.ID = "edge-02"
	cfg.Engines.Zeek.Image = "ghcr.io/example/sensor-zeek:8.0.0"
	cfg.Engines.Suricata.Image = "ghcr.io/example/sensor-suricata:7.0.0"
	cfg.Engines.Suricata.RulesImage = "ghcr.io/example/sensor-suricata-rules:2026.12.27"
	cfg.Engines.BodyUploader.Image = "ghcr.io/example/galaxy-body-uploader:2.0.0"
	cfg.Engines.BodyUploader.EnvFile = "/srv/galaxy/body-uploader.env"
	cfg.Logs.Root = "/srv/galaxy/logs"
	cfg.Logs.Zeek = "/srv/galaxy/logs/zeek"
	cfg.Logs.Suricata = "/srv/galaxy/logs/suricata"
	cfg.Logs.State = "/srv/galaxy/state"
	cfg.Runtime.ProjectName = "edge-01"

	return cfg
}

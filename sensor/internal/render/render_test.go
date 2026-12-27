package render

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Cxiyuan/galaxy-sca/sensor/internal/config"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/model"
)

func defaultConfig(t *testing.T) *model.Config {
	t.Helper()

	cfg := config.Default()
	if err := config.Validate(cfg); err != nil {
		t.Fatalf("config.Default() is invalid: %v", err)
	}

	return cfg
}

func mustArtifacts(t *testing.T, cfg *model.Config) []model.Artifact {
	t.Helper()

	arts, err := EngineArtifacts(cfg)
	if err != nil {
		t.Fatalf("EngineArtifacts: %v", err)
	}

	return arts
}

func artifactContent(t *testing.T, arts []model.Artifact, artifactPath string) string {
	t.Helper()

	for _, a := range arts {
		if a.Path == artifactPath {
			return string(a.Content)
		}
	}

	t.Fatalf("artifact %q not found", artifactPath)
	return ""
}

func TestEngineArtifactsGolden(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*model.Config)
	}{
		{name: "default"},
		{
			name: "workers-ids",
			mutate: func(c *model.Config) {
				c.Capture.Workers = 8
				c.Capture.CPU.Zeek = []int{2, 4, 6, 8, 10, 12, 14, 16}
				c.Capture.CPU.Suricata = []int{3, 5, 7, 9, 11, 13, 15, 17}
				c.Capture.Fanout.ZeekID = 3101
				c.Capture.Fanout.SuricataID = 6101
			},
		},
		{
			name: "community-id-off",
			mutate: func(c *model.Config) {
				c.Capture.CommunityID = false
				c.Capture.Defrag = false
			},
		},
		{
			name: "mtu-bpf",
			mutate: func(c *model.Config) {
				c.Sensor.MTU = 1500
				c.Capture.BPF = "tcp port 80 or udp port 53"
			},
		},
	}

	wantPaths := []string{nodeCfgPath, zeekctlCfgPath, localZeekPath, suricataScriptPath}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := defaultConfig(t)
			if tt.mutate != nil {
				tt.mutate(cfg)
			}
			if err := config.Validate(cfg); err != nil {
				t.Fatalf("scenario config is invalid: %v", err)
			}

			arts := mustArtifacts(t, cfg)
			if len(arts) != len(wantPaths) {
				t.Fatalf("got %d artifacts, want %d", len(arts), len(wantPaths))
			}

			for i, wantPath := range wantPaths {
				a := arts[i]
				if a.Path != wantPath {
					t.Errorf("artifact %d path = %q, want %q", i, a.Path, wantPath)
				}
				if a.Path == suricataScriptPath {
					if a.Mode != 0o755 {
						t.Errorf("%s mode = %#o, want 0755", a.Path, a.Mode)
					}
				} else if a.Mode != 0o644 {
					t.Errorf("%s mode = %#o, want 0644", a.Path, a.Mode)
				}

				goldenPath := filepath.Join("testdata", "golden", tt.name, filepath.FromSlash(a.Path))
				want, err := os.ReadFile(goldenPath)
				if err != nil {
					t.Fatalf("read golden %s: %v", goldenPath, err)
				}
				if !bytes.Equal(a.Content, want) {
					t.Errorf("%s does not match %s\n--- want ---\n%s\n--- got ---\n%s",
						a.Path, goldenPath, want, a.Content)
				}
			}
		})
	}
}

func TestEngineArtifactsDeterministic(t *testing.T) {
	cfg := defaultConfig(t)

	first := mustArtifacts(t, cfg)
	second := mustArtifacts(t, cfg)

	if len(first) != len(second) {
		t.Fatalf("artifact counts differ: %d vs %d", len(first), len(second))
	}
	for i := range first {
		if first[i].Path != second[i].Path ||
			first[i].Mode != second[i].Mode ||
			!bytes.Equal(first[i].Content, second[i].Content) {
			t.Errorf("artifact %d (%s) differs between identical renders", i, first[i].Path)
		}
	}
}

func TestWorkerCountsAndFanoutIDs(t *testing.T) {
	cfg := defaultConfig(t)
	arts := mustArtifacts(t, cfg)
	node := artifactContent(t, arts, nodeCfgPath)
	script := artifactContent(t, arts, suricataScriptPath)

	workers := strconv.Itoa(cfg.Capture.Workers)
	if got := iniValue(node, "lb_procs"); got != workers {
		t.Errorf("node.cfg lb_procs = %q, want %q", got, workers)
	}
	if got := iniValue(node, "pin_cpus"); got != joinInts(cfg.Capture.CPU.Zeek) {
		t.Errorf("node.cfg pin_cpus = %q, want %q", got, joinInts(cfg.Capture.CPU.Zeek))
	}
	if got := iniValue(node, "interface"); got != "af_packet::"+cfg.Sensor.MonitorInterface {
		t.Errorf("node.cfg interface = %q, want %q", got, "af_packet::"+cfg.Sensor.MonitorInterface)
	}
	if got := iniValue(node, "af_packet_fanout_mode"); got != "AF_Packet::FANOUT_HASH" {
		t.Errorf("node.cfg af_packet_fanout_mode = %q, want AF_Packet::FANOUT_HASH", got)
	}
	if got := setValue(script, "af-packet.0.threads"); got != workers {
		t.Errorf("suricata threads = %q, want %q", got, workers)
	}

	zeekID := iniValue(node, "af_packet_fanout_id")
	suricataID := setValue(script, "af-packet.0.cluster-id")
	if zeekID == "" || suricataID == "" {
		t.Fatalf("missing fanout IDs: zeek=%q suricata=%q", zeekID, suricataID)
	}
	if zeekID == suricataID {
		t.Errorf("fanout IDs must differ, both are %s", zeekID)
	}
	if want := strconv.Itoa(cfg.Capture.Fanout.ZeekID); zeekID != want {
		t.Errorf("node.cfg fanout ID = %q, want %q", zeekID, want)
	}
	if want := strconv.Itoa(cfg.Capture.Fanout.SuricataID); suricataID != want {
		t.Errorf("suricata cluster-id = %q, want %q", suricataID, want)
	}
}

func TestZeekClusterTopology(t *testing.T) {
	cfg := defaultConfig(t)
	arts := mustArtifacts(t, cfg)
	node := artifactContent(t, arts, nodeCfgPath)
	zeekctl := artifactContent(t, arts, zeekctlCfgPath)

	// zeekctl rejects non-standalone clusters without a proxy node, so the
	// rendered topology must always include one.
	for _, want := range []string{
		"[manager]\ntype=manager\n",
		"[logger]\ntype=logger\n",
		"[proxy-1]\ntype=proxy\n",
		"[worker-1]\ntype=worker\n",
	} {
		if !strings.Contains(node, want) {
			t.Errorf("node.cfg is missing %q", want)
		}
	}

	// zeekctl.cfg uses the "Key = value" spelling (with spaces), unlike
	// node.cfg, so match the rendered line directly.
	wantStop := "StopTimeout = " + strconv.Itoa(zeekStopTimeout) + "\n"
	if !strings.Contains(zeekctl, wantStop) {
		t.Errorf("zeekctl.cfg does not contain %q", wantStop)
	}
	// Compose uses stop_grace_period 30s; zeekctl must give up earlier.
	if zeekStopTimeout >= 30 {
		t.Errorf("zeekStopTimeout = %d, must be < 30s Compose stop_grace_period", zeekStopTimeout)
	}
}

func TestCommunityIDAndDefragToggles(t *testing.T) {
	onCfg := defaultConfig(t)
	on := mustArtifacts(t, onCfg)
	onLocal := artifactContent(t, on, localZeekPath)
	onScript := artifactContent(t, on, suricataScriptPath)

	for _, want := range []string{
		"@load misc/capture-loss",
		"@load policy/protocols/conn/community-id-logging",
		"redef CommunityID::seed = 0;",
		"redef CommunityID::do_base64 = T;",
		"redef AF_Packet::enable_defrag = T;",
	} {
		if !strings.Contains(onLocal, want) {
			t.Errorf("local.zeek is missing %q", want)
		}
	}
	for _, want := range []string{
		"--set 'outputs.0.eve-log.community-id=yes'",
		"--set 'outputs.0.eve-log.community-id-seed=0'",
		"--set 'af-packet.0.defrag=yes'",
	} {
		if !strings.Contains(onScript, want) {
			t.Errorf("run-suricata.sh is missing %q", want)
		}
	}

	offCfg := defaultConfig(t)
	offCfg.Capture.CommunityID = false
	offCfg.Capture.CommunityIDSeed = 7
	offCfg.Capture.Defrag = false
	off := mustArtifacts(t, offCfg)
	offLocal := artifactContent(t, off, localZeekPath)
	offScript := artifactContent(t, off, suricataScriptPath)

	if !strings.Contains(offLocal, "@load misc/capture-loss") {
		t.Error("local.zeek no longer loads capture-loss; health checks would fail")
	}
	if strings.Contains(offLocal, "community-id-logging") {
		t.Error("local.zeek still loads community-id with community_id=false")
	}
	if strings.Contains(offLocal, "CommunityID::seed") {
		t.Error("local.zeek still redefines CommunityID::seed with community_id=false")
	}
	if strings.Contains(offLocal, "CommunityID::do_base64") {
		t.Error("local.zeek still redefines CommunityID::do_base64 with community_id=false")
	}
	if strings.Contains(offLocal, "enable_defrag") {
		t.Error("local.zeek still enables defrag with defrag=false")
	}
	if strings.Contains(offScript, "community-id") {
		t.Error("run-suricata.sh still enables EVE community-id with community_id=false")
	}
	if strings.Contains(offScript, "community-id-seed") {
		t.Error("run-suricata.sh still sets the EVE community-id seed with community_id=false")
	}
	if !strings.Contains(offScript, "--set 'af-packet.0.defrag=no'") {
		t.Error("run-suricata.sh does not disable defrag with defrag=false")
	}
}

func TestCommunityIDSeedRendering(t *testing.T) {
	for _, seed := range []int{0, 7, 65535} {
		t.Run(strconv.Itoa(seed), func(t *testing.T) {
			cfg := defaultConfig(t)
			cfg.Capture.CommunityIDSeed = seed
			arts := mustArtifacts(t, cfg)
			local := artifactContent(t, arts, localZeekPath)
			script := artifactContent(t, arts, suricataScriptPath)

			loadLine := "@load policy/protocols/conn/community-id-logging\n"
			seedLine := "redef CommunityID::seed = " + strconv.Itoa(seed) + ";\n"
			base64Line := "redef CommunityID::do_base64 = T;\n"
			loadIdx := strings.Index(local, loadLine)
			seedIdx := strings.Index(local, seedLine)
			base64Idx := strings.Index(local, base64Line)
			if loadIdx < 0 || seedIdx < 0 || base64Idx < 0 {
				t.Fatalf("local.zeek is missing community-id lines: load=%d seed=%d base64=%d\n%s",
					loadIdx, seedIdx, base64Idx, local)
			}
			// The seed redef must follow the script load and precede do_base64.
			if !(loadIdx < seedIdx && seedIdx < base64Idx) {
				t.Errorf("local.zeek community-id lines are out of order:\n%s", local)
			}

			// These lines may be followed by a continuation backslash, so match
			// without the newline terminator.
			communitySet := "--set 'outputs.0.eve-log.community-id=yes'"
			seedSet := "--set 'outputs.0.eve-log.community-id-seed=" + strconv.Itoa(seed) + "'"
			communityIdx := strings.Index(script, communitySet)
			seedSetIdx := strings.Index(script, seedSet)
			if communityIdx < 0 || seedSetIdx < 0 {
				t.Fatalf("run-suricata.sh is missing community-id seed lines: community=%d seed=%d\n%s",
					communityIdx, seedSetIdx, script)
			}
			if communityIdx > seedSetIdx {
				t.Errorf("run-suricata.sh community-id seed does not follow community-id=yes:\n%s", script)
			}
		})
	}
}

func TestDefaultPacketSizeCoversMTU(t *testing.T) {
	if defaultPacketSizeOverhead < 18 {
		t.Fatalf("defaultPacketSizeOverhead = %d, want >= 18", defaultPacketSizeOverhead)
	}

	for _, mtu := range []int{1500, 9000} {
		cfg := defaultConfig(t)
		cfg.Sensor.MTU = mtu
		script := artifactContent(t, mustArtifacts(t, cfg), suricataScriptPath)

		want := "--set 'default-packet-size=" + strconv.Itoa(mtu+defaultPacketSizeOverhead) + "'"
		if !strings.Contains(script, want) {
			t.Errorf("MTU %d: script does not contain %q", mtu, want)
		}
	}
}

func TestBPFRendering(t *testing.T) {
	const bpf = "tcp port 80 or udp port 53"

	cfg := defaultConfig(t)
	cfg.Capture.BPF = bpf
	arts := mustArtifacts(t, cfg)
	local := artifactContent(t, arts, localZeekPath)
	script := artifactContent(t, arts, suricataScriptPath)

	wantLocal := `redef PacketFilter::default_capture_filter = "` + bpf + `";`
	if !strings.Contains(local, wantLocal) {
		t.Errorf("local.zeek is missing %q", wantLocal)
	}
	wantSet := "--set 'af-packet.0.bpf-filter=" + bpf + "'"
	if !strings.Contains(script, wantSet) {
		t.Errorf("run-suricata.sh is missing %q", wantSet)
	}

	cfg.Capture.BPF = ""
	arts = mustArtifacts(t, cfg)
	local = artifactContent(t, arts, localZeekPath)
	script = artifactContent(t, arts, suricataScriptPath)

	if strings.Contains(local, "default_capture_filter") {
		t.Error("local.zeek has a BPF filter although capture.bpf is empty")
	}
	if strings.Contains(script, "bpf-filter") {
		t.Error("run-suricata.sh has a BPF filter although capture.bpf is empty")
	}
}

func TestSuricataScriptShellSafety(t *testing.T) {
	cfg := defaultConfig(t)
	cfg.Capture.BPF = "tcp port 80 or udp port 53"
	script := artifactContent(t, mustArtifacts(t, cfg), suricataScriptPath)

	if !strings.HasPrefix(script, "#!/bin/sh\n") {
		t.Error("script does not start with #!/bin/sh")
	}
	if !strings.Contains(script, "\nset -eu\n") {
		t.Error("script does not set -eu")
	}
	if !strings.Contains(script, "\nexec suricata -c "+suricataConfigPath+" -l "+suricataLogDir+" \\\n") {
		t.Error("script does not exec suricata with the fixed config and log paths")
	}
	if strings.Contains(script, "$") {
		t.Error("script contains a shell variable expansion; all values must be literals")
	}
	if strings.Contains(script, " -i ") {
		t.Error("script uses -i; AF_PACKET must be selected with --af-packet")
	}
	if !strings.Contains(script, "--af-packet='"+cfg.Sensor.MonitorInterface+"'") {
		t.Errorf("script does not contain --af-packet=%q", cfg.Sensor.MonitorInterface)
	}

	for _, line := range strings.Split(script, "\n") {
		if !strings.Contains(line, "--set ") {
			continue
		}
		arg := strings.TrimSpace(line)
		arg = strings.TrimSuffix(arg, `\`)
		arg = strings.TrimSpace(arg)
		if !strings.HasPrefix(arg, "--set '") || !strings.HasSuffix(arg, "'") {
			t.Errorf("--set argument is not single-quoted: %q", line)
		}
	}

	iface := cfg.Sensor.MonitorInterface
	required := []string{
		"runmode=workers",
		"af-packet.0.interface=" + iface,
		"af-packet.0.threads=" + strconv.Itoa(cfg.Capture.Workers),
		"af-packet.0.cluster-id=" + strconv.Itoa(cfg.Capture.Fanout.SuricataID),
		"af-packet.0.cluster-type=cluster_flow",
		"af-packet.0.defrag=yes",
		"af-packet.0.tpacket-v3=yes",
		"af-packet.0.ring-size=" + strconv.Itoa(cfg.Engines.Suricata.RingSize),
		"af-packet.0.block-size=" + strconv.Itoa(cfg.Engines.Suricata.BlockSize),
		"af-packet.0.buffer-size=" + strconv.Itoa(cfg.Engines.Suricata.BufferSize),
		"af-packet.0.checksum-checks=" + cfg.Engines.Suricata.ChecksumChecks,
		"af-packet.0.disable-promisc=no",
		"capture.disable-offloading=no",
		"default-packet-size=" + strconv.Itoa(cfg.Sensor.MTU+defaultPacketSizeOverhead),
		"af-packet.0.bpf-filter=" + cfg.Capture.BPF,
		"outputs.0.eve-log.community-id=yes",
		"outputs.0.eve-log.community-id-seed=" + strconv.Itoa(cfg.Capture.CommunityIDSeed),
	}
	for _, want := range required {
		if !strings.Contains(script, "--set '"+want+"'") {
			t.Errorf("script does not contain --set %q", want)
		}
	}

	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Logf("sh not found; skipping shell syntax check: %v", err)
		return
	}
	path := filepath.Join(t.TempDir(), "run-suricata.sh")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatalf("write script: %v", err)
	}
	if out, err := exec.Command(sh, "-n", path).CombinedOutput(); err != nil {
		t.Fatalf("sh -n rejected rendered script: %v\n%s", err, out)
	}
}

func TestQuoteHelpers(t *testing.T) {
	if got, want := shellQuote("a'b"), `'a'\''b'`; got != want {
		t.Errorf("shellQuote(%q) = %q, want %q", "a'b", got, want)
	}
	if got, want := zeekStringLiteral(`a\b"c`), `"a\\b\"c"`; got != want {
		t.Errorf("zeekStringLiteral = %q, want %q", got, want)
	}
}

func TestContainerPaths(t *testing.T) {
	cfg := defaultConfig(t)
	arts := mustArtifacts(t, cfg)

	zeekctl := artifactContent(t, arts, zeekctlCfgPath)
	if !strings.Contains(zeekctl, "LogDir = "+zeekLogDir+"\n") {
		t.Errorf("zeekctl.cfg does not set LogDir = %s", zeekLogDir)
	}
	if !strings.Contains(zeekctl, "SpoolDir = "+zeekSpoolDir+"\n") {
		t.Errorf("zeekctl.cfg does not set SpoolDir = %s", zeekSpoolDir)
	}
	if strings.Contains(zeekctl, cfg.Logs.Zeek) {
		t.Errorf("zeekctl.cfg leaks the host log path %q into the container", cfg.Logs.Zeek)
	}
	if strings.Contains(zeekctl, cfg.Logs.State) {
		t.Errorf("zeekctl.cfg leaks the host state path %q into the container", cfg.Logs.State)
	}

	script := artifactContent(t, arts, suricataScriptPath)
	if !strings.Contains(script, "-c "+suricataConfigPath) {
		t.Errorf("run-suricata.sh does not pass -c %s", suricataConfigPath)
	}
	if !strings.Contains(script, "-l "+suricataLogDir) {
		t.Errorf("run-suricata.sh does not pass -l %s", suricataLogDir)
	}
}

func TestEngineArtifactsErrors(t *testing.T) {
	if _, err := EngineArtifacts(nil); err == nil {
		t.Fatal("EngineArtifacts(nil): want error")
	}

	tests := []struct {
		name   string
		mutate func(*model.Config)
		want   string
	}{
		{
			name:   "same fanout ids",
			mutate: func(c *model.Config) { c.Capture.Fanout.SuricataID = c.Capture.Fanout.ZeekID },
			want:   "must differ",
		},
		{
			name:   "zeek id out of range",
			mutate: func(c *model.Config) { c.Capture.Fanout.ZeekID = 0 },
			want:   "zeek_id",
		},
		{
			name:   "suricata id out of range",
			mutate: func(c *model.Config) { c.Capture.Fanout.SuricataID = 65536 },
			want:   "suricata_id",
		},
		{
			name:   "zero workers",
			mutate: func(c *model.Config) { c.Capture.Workers = 0 },
			want:   "workers",
		},
		{
			name:   "empty interface",
			mutate: func(c *model.Config) { c.Sensor.MonitorInterface = "" },
			want:   "monitor_interface",
		},
		{
			name:   "zero mtu",
			mutate: func(c *model.Config) { c.Sensor.MTU = 0 },
			want:   "mtu",
		},
		{
			name:   "invalid checksum mode",
			mutate: func(c *model.Config) { c.Engines.Suricata.ChecksumChecks = "maybe" },
			want:   "checksum_checks",
		},
		{
			name:   "bpf newline",
			mutate: func(c *model.Config) { c.Capture.BPF = "tcp\nport 80" },
			want:   "capture.bpf",
		},
		{
			name:   "community id seed negative",
			mutate: func(c *model.Config) { c.Capture.CommunityIDSeed = -1 },
			want:   "community_id_seed",
		},
		{
			name:   "community id seed above maximum",
			mutate: func(c *model.Config) { c.Capture.CommunityIDSeed = 65536 },
			want:   "community_id_seed",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := defaultConfig(t)
			tt.mutate(cfg)

			_, err := EngineArtifacts(cfg)
			if err == nil {
				t.Fatal("EngineArtifacts: want error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %v does not mention %q", err, tt.want)
			}
		})
	}
}

func iniValue(content, key string) string {
	prefix := key + "="
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimPrefix(line, prefix)
		}
	}

	return ""
}

func setValue(script, key string) string {
	prefix := "--set '" + key + "="
	for _, line := range strings.Split(script, "\n") {
		line = strings.TrimSpace(line)
		line = strings.TrimSuffix(line, `\`)
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) && strings.HasSuffix(line, "'") {
			return strings.TrimSuffix(strings.TrimPrefix(line, prefix), "'")
		}
	}

	return ""
}

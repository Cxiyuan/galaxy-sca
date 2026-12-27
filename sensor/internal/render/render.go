// Package render generates the Zeek and Suricata configuration artifacts for
// the Galaxy SCA collector control plane.
//
// EngineArtifacts is a pure, deterministic function: the same configuration
// always produces byte-identical artifacts. There are no timestamps, random
// values, or filesystem reads. Returned Artifact paths are relative to the
// collector's rendered directory (see T2 in
// doc/开发/2026-12-27-采集器代码任务与验收标准.md); this package never writes
// files and does not generate the compose file.
package render

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/Cxiyuan/galaxy-sca/sensor/internal/model"
)

const (
	nodeCfgPath        = "zeek/node.cfg"
	zeekctlCfgPath     = "zeek/zeekctl.cfg"
	localZeekPath      = "zeek/local.zeek"
	suricataScriptPath = "suricata/run-suricata.sh"

	// Container paths fixed by the engine image and compose contract. The
	// zeekctl LogDir/SpoolDir are not host paths: the directories are
	// writable bind mounts inside the container, and the image entrypoint
	// uses the same ZEEK_LOG_DIR/ZEEK_SPOOL_DIR locations.
	zeekLogDir   = "/var/log/zeek"
	zeekSpoolDir = "/var/lib/zeek/spool"

	suricataConfigPath = "/etc/suricata/suricata.yaml"
	suricataLogDir     = "/var/log/suricata"

	// defaultPacketSizeOverhead covers the largest on-wire frame header for
	// an Ethernet link with one 802.1Q VLAN tag (14-byte Ethernet header +
	// 4-byte tag). Suricata uses default-packet-size as the AF_PACKET
	// TPACKET snaplen, so it must cover MTU + 18.
	defaultPacketSizeOverhead = 18

	// zeekPort is the Zeek cluster/Broker listen port (zeekctl.cfg ZeekPort).
	// In a cluster, zeekctl assigns subsequent ports to the other nodes.
	zeekPort = 27760

	// zeekctl's default StopTimeout is 60s, which exceeds the Compose
	// stop_grace_period (30s). Stopping nodes within 20s lets zeekctl finish
	// before Docker sends SIGKILL.
	zeekStopTimeout = 20
)

// EngineArtifacts renders the four engine configuration artifacts. It returns
// only relative paths; the CLI is responsible for writing them atomically and
// applying Artifact.Mode.
//
// The two fanout IDs must differ: they identify independent AF_PACKET groups,
// each of which receives a full copy of the monitored traffic.
//
// Capture.Snaplen is intentionally not rendered: it only applies to pcap
// sources. In AF_PACKET mode Suricata's snaplen is default-packet-size (kept
// at MTU+18 here), while Zeek's AF_PACKET source receives full frames and has
// no snaplen knob.
//
// zeekctl.cfg and the Suricata run script use the fixed container paths agreed
// with the engine images and Compose mounts; host paths under cfg.Logs are not
// rendered into the engines.
func EngineArtifacts(cfg *model.Config) ([]model.Artifact, error) {
	if err := validate(cfg); err != nil {
		return nil, err
	}

	return []model.Artifact{
		{
			Path:    nodeCfgPath,
			Content: []byte(renderNodeCfg(cfg)),
			Mode:    0o644,
		},
		{
			Path:    zeekctlCfgPath,
			Content: []byte(renderZeekctlCfg()),
			Mode:    0o644,
		},
		{
			Path:    localZeekPath,
			Content: []byte(renderLocalZeek(cfg)),
			Mode:    0o644,
		},
		{
			Path:    suricataScriptPath,
			Content: []byte(renderSuricataScript(cfg)),
			Mode:    0o755,
		},
	}, nil
}

func validate(cfg *model.Config) error {
	if cfg == nil {
		return fmt.Errorf("render: nil config")
	}
	if err := requireValue("sensor.monitor_interface", cfg.Sensor.MonitorInterface); err != nil {
		return err
	}
	if cfg.Capture.Workers < 1 {
		return fmt.Errorf("render: capture.workers must be >= 1, got %d", cfg.Capture.Workers)
	}
	if err := validateFanoutID("capture.fanout.zeek_id", cfg.Capture.Fanout.ZeekID); err != nil {
		return err
	}
	if err := validateFanoutID("capture.fanout.suricata_id", cfg.Capture.Fanout.SuricataID); err != nil {
		return err
	}
	if cfg.Capture.Fanout.ZeekID == cfg.Capture.Fanout.SuricataID {
		return fmt.Errorf("render: capture.fanout.zeek_id and capture.fanout.suricata_id must differ, both are %d", cfg.Capture.Fanout.ZeekID)
	}
	if cfg.Sensor.MTU < 1 {
		return fmt.Errorf("render: sensor.mtu must be >= 1, got %d", cfg.Sensor.MTU)
	}
	switch cfg.Engines.Suricata.ChecksumChecks {
	case "kernel", "yes", "no", "auto":
	default:
		return fmt.Errorf("render: engines.suricata.checksum_checks must be one of kernel, yes, no, auto, got %q", cfg.Engines.Suricata.ChecksumChecks)
	}
	if cfg.Capture.BPF != "" && strings.ContainsAny(cfg.Capture.BPF, "\r\n\x00") {
		return fmt.Errorf("render: capture.bpf must not contain newlines or NUL bytes")
	}
	// Re-check the seed here so EngineArtifacts stays safe when called without
	// config.Validate: Zeek truncates values above 65535 and Suricata fails to
	// start.
	if cfg.Capture.CommunityIDSeed < 0 || cfg.Capture.CommunityIDSeed > 65535 {
		return fmt.Errorf("render: capture.community_id_seed must be in 0..65535, got %d", cfg.Capture.CommunityIDSeed)
	}
	return nil
}

func validateFanoutID(field string, id int) error {
	if id < 1 || id > 65535 {
		return fmt.Errorf("render: %s must be in 1..65535, got %d", field, id)
	}
	return nil
}

// requireValue rejects empty or multi-line values that would corrupt a
// single-line config directive.
func requireValue(field, value string) error {
	if value == "" {
		return fmt.Errorf("render: %s is empty", field)
	}
	if strings.ContainsAny(value, "\r\n\x00") {
		return fmt.Errorf("render: %s must not contain newlines or NUL bytes", field)
	}
	return nil
}

// renderNodeCfg renders the zeekctl cluster with one worker group. zeekctl
// requires a proxy node for any non-standalone cluster ("no proxy defined in
// node config"), even though the proxy carries no capture traffic here.
// BPF is intentionally not a node.cfg option: zeekctl has no node key for it,
// so the shared filter is applied in local.zeek via the PacketFilter framework.
func renderNodeCfg(cfg *model.Config) string {
	var b strings.Builder
	b.WriteString("# Generated by galaxy-collector. Do not edit.\n")
	b.WriteString("[manager]\n")
	b.WriteString("type=manager\n")
	b.WriteString("host=localhost\n")
	b.WriteString("\n")
	b.WriteString("[logger]\n")
	b.WriteString("type=logger\n")
	b.WriteString("host=localhost\n")
	b.WriteString("\n")
	b.WriteString("[proxy-1]\n")
	b.WriteString("type=proxy\n")
	b.WriteString("host=localhost\n")
	b.WriteString("\n")
	b.WriteString("[worker-1]\n")
	b.WriteString("type=worker\n")
	b.WriteString("host=localhost\n")
	fmt.Fprintf(&b, "interface=af_packet::%s\n", cfg.Sensor.MonitorInterface)
	b.WriteString("lb_method=custom\n")
	fmt.Fprintf(&b, "lb_procs=%d\n", cfg.Capture.Workers)
	fmt.Fprintf(&b, "pin_cpus=%s\n", joinInts(cfg.Capture.CPU.Zeek))
	fmt.Fprintf(&b, "af_packet_fanout_id=%d\n", cfg.Capture.Fanout.ZeekID)
	b.WriteString("af_packet_fanout_mode=AF_Packet::FANOUT_HASH\n")
	fmt.Fprintf(&b, "af_packet_buffer_size=%d\n", cfg.Engines.Zeek.BufferSize)
	return b.String()
}

// renderZeekctlCfg renders the minimal zeekctl configuration. LogDir and
// SpoolDir are the fixed container paths (writable bind mounts), not host
// paths from cfg.Logs; ZeekPort makes the cluster/Broker listen port explicit
// (Zeek's current default, pinned here on purpose). StopTimeout keeps
// `zeekctl stop` inside Compose's 30s stop_grace_period.
func renderZeekctlCfg() string {
	var b strings.Builder
	b.WriteString("# Generated by galaxy-collector. Do not edit.\n")
	fmt.Fprintf(&b, "LogDir = %s\n", zeekLogDir)
	fmt.Fprintf(&b, "SpoolDir = %s\n", zeekSpoolDir)
	b.WriteString("# Zeek cluster/Broker listen port.\n")
	fmt.Fprintf(&b, "ZeekPort = %d\n", zeekPort)
	b.WriteString("# Stop nodes before Compose's stop_grace_period (30s).\n")
	fmt.Fprintf(&b, "StopTimeout = %d\n", zeekStopTimeout)
	return b.String()
}

// renderLocalZeek renders the shared site policy. capture-loss keeps the
// collector's Zeek health source (capture_loss.log) available; community-id,
// its seed, and defrag are script-level redefs supported by Zeek 9; BPF uses
// the official PacketFilter default filter, which every cluster node (including
// each worker) loads.
func renderLocalZeek(cfg *model.Config) string {
	var b strings.Builder
	b.WriteString("# Generated by galaxy-collector. Do not edit.\n")
	b.WriteString("@load sensor\n")
	// Zeek's stock site/local.zeek is replaced by this file; without this load
	// no CaptureLoss::LOG stream is created and health.status cannot read
	// capture_loss.log.
	b.WriteString("@load misc/capture-loss\n")
	if cfg.Capture.CommunityID {
		b.WriteString("@load policy/protocols/conn/community-id-logging\n")
		// Render the seed explicitly, even when it is the Zeek default of 0, so
		// both engines provably hash with the same seed.
		b.WriteString("redef CommunityID::seed = " + strconv.Itoa(cfg.Capture.CommunityIDSeed) + ";\n")
		b.WriteString("redef CommunityID::do_base64 = T;\n")
	}
	if cfg.Capture.BPF != "" {
		fmt.Fprintf(&b, "redef PacketFilter::default_capture_filter = %s;\n", zeekStringLiteral(cfg.Capture.BPF))
	}
	if cfg.Capture.Defrag {
		b.WriteString("redef AF_Packet::enable_defrag = T;\n")
	}
	return b.String()
}

// renderSuricataScript renders a complete, self-contained AF_PACKET command.
// All values are literals wrapped in single quotes so the script has no shell
// variable expansions and is safe for `sh -n`; the image executes it directly.
func renderSuricataScript(cfg *model.Config) string {
	iface := cfg.Sensor.MonitorInterface
	args := []string{
		"--af-packet=" + shellQuote(iface),
		suricataSet("runmode", "workers"),
		suricataSet("af-packet.0.interface", iface),
		suricataSet("af-packet.0.threads", strconv.Itoa(cfg.Capture.Workers)),
		suricataSet("af-packet.0.cluster-id", strconv.Itoa(cfg.Capture.Fanout.SuricataID)),
		suricataSet("af-packet.0.cluster-type", "cluster_flow"),
		suricataSet("af-packet.0.defrag", yesNo(cfg.Capture.Defrag)),
		suricataSet("af-packet.0.tpacket-v3", "yes"),
		suricataSet("af-packet.0.ring-size", strconv.Itoa(cfg.Engines.Suricata.RingSize)),
		suricataSet("af-packet.0.block-size", strconv.Itoa(cfg.Engines.Suricata.BlockSize)),
		suricataSet("af-packet.0.buffer-size", strconv.Itoa(cfg.Engines.Suricata.BufferSize)),
		suricataSet("af-packet.0.checksum-checks", cfg.Engines.Suricata.ChecksumChecks),
		suricataSet("af-packet.0.disable-promisc", "no"),
		suricataSet("capture.disable-offloading", "no"),
		suricataSet("default-packet-size", strconv.Itoa(cfg.Sensor.MTU+defaultPacketSizeOverhead)),
	}
	if cfg.Capture.BPF != "" {
		args = append(args, suricataSet("af-packet.0.bpf-filter", cfg.Capture.BPF))
	}
	if cfg.Capture.CommunityID {
		args = append(args,
			suricataSet("outputs.0.eve-log.community-id", "yes"),
			suricataSet("outputs.0.eve-log.community-id-seed", strconv.Itoa(cfg.Capture.CommunityIDSeed)),
		)
	}

	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString("# Generated by galaxy-collector. Do not edit.\n")
	b.WriteString("set -eu\n")
	b.WriteString("\n")
	fmt.Fprintf(&b, "exec suricata -c %s -l %s \\\n", suricataConfigPath, suricataLogDir)
	for i, arg := range args {
		b.WriteString("  ")
		b.WriteString(arg)
		if i < len(args)-1 {
			b.WriteString(" \\")
		}
		b.WriteString("\n")
	}
	return b.String()
}

// suricataSet renders one --set argument. Quoting key=value as a single shell
// word keeps values with spaces (for example BPF filters) intact.
func suricataSet(key, value string) string {
	return "--set " + shellQuote(key+"="+value)
}

func joinInts(values []int) string {
	parts := make([]string, len(values))
	for i, v := range values {
		parts[i] = strconv.Itoa(v)
	}
	return strings.Join(parts, ",")
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

// shellQuote wraps s in single quotes and escapes embedded single quotes, so
// the result is one safe POSIX shell word.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// zeekStringLiteral quotes s as a Zeek string literal.
func zeekStringLiteral(s string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + replacer.Replace(s) + `"`
}

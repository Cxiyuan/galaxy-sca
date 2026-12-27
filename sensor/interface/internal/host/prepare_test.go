package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cxiyuan/galaxy-sca/sensor/internal/model"
)

func fullPrepareCommands(dropIn string) []string {
	commands := []string{
		"sh -c command -v ip",
		"sh -c command -v ethtool",
		"sh -c command -v sysctl",
		"sh -c command -v systemctl",
		"ip link set dev mon0 up",
		"ip link set dev mon0 promisc on",
		"ip link set dev mon0 mtu 9000",
		"ethtool -k mon0",
	}
	for _, feature := range []string{"rx", "tx", "sg", "tso", "ufo", "gso", "gro", "lro", "rxvlan", "txvlan"} {
		commands = append(commands, "ethtool -K mon0 "+feature+" off")
	}
	commands = append(commands,
		"ethtool -g mon0",
		"ethtool -G mon0 rx 4096 tx 4096",
		"ethtool -g mon0",
		"ethtool -l mon0",
		"ethtool -L mon0 combined 1",
		"ethtool -l mon0",
		"systemctl is-active irqbalance",
		"systemctl disable --now irqbalance",
		"systemctl is-active irqbalance",
		commandKey("sh", "-c", irqAffinityCommand(40, "0,1")),
		commandKey("sh", "-c", irqAffinityCommand(41, "0,1")),
		"sysctl -p "+dropIn,
	)
	return commands
}

func TestPrepareCreatesDirsAndRunsCommands(t *testing.T) {
	cfg := testConfig(t)
	f, dropIn := prepareRunner(t, cfg, readTestdata(t, "ethtool_k_all_settable_off.txt"))

	if err := Prepare(context.Background(), cfg, f); err != nil {
		t.Fatalf("Prepare() error = %v, want nil; calls:\n%s", err, strings.Join(f.calls, "\n"))
	}
	assertCalls(t, f, fullPrepareCommands(dropIn)...)

	wantDirs := []string{
		cfg.Logs.Root,
		cfg.Logs.Zeek,
		cfg.Logs.Suricata,
		cfg.Logs.State,
		filepath.Join(cfg.Logs.State, "zeek"),
		filepath.Join(cfg.Logs.State, "run", "suricata"),
	}
	for _, dir := range wantDirs {
		info, err := os.Stat(dir)
		if err != nil {
			t.Errorf("directory %s was not created: %v", dir, err)
			continue
		}
		if !info.IsDir() {
			t.Errorf("%s is not a directory", dir)
		}
	}
	if !callsContain(f, "ip link set dev mon0 up") {
		t.Error("Prepare() did not bring the monitor interface up")
	}
	for _, call := range f.calls {
		if strings.Contains(call, "mgmt0") {
			t.Errorf("Prepare() touched the management interface: %q", call)
		}
		if strings.Contains(call, " down") {
			t.Errorf("Prepare() brought an interface down: %q", call)
		}
	}
}

func TestApplyReportsResult(t *testing.T) {
	cfg := testConfig(t)
	f, dropIn := prepareRunner(t, cfg, readTestdata(t, "ethtool_k_all_settable_off.txt"))

	res, err := Apply(context.Background(), cfg, f)
	if err != nil {
		t.Fatalf("Apply() error = %v, want nil; calls:\n%s", err, strings.Join(f.calls, "\n"))
	}
	if res.OSFamily != "debian" {
		t.Errorf("Result.OSFamily = %q, want debian", res.OSFamily)
	}
	if res.OSName != "Debian GNU/Linux 12 (bookworm)" {
		t.Errorf("Result.OSName = %q, want the PRETTY_NAME value", res.OSName)
	}
	wantApplied := []string{
		"created log/state directories",
		"configured link mon0 (up, promisc=true, mtu=9000)",
		"offloads disabled on mon0",
		"ring rx=4096 tx=4096 on mon0",
		"disabled irqbalance",
		"IRQ 40 affinity set to 0,1",
		"IRQ 41 affinity set to 0,1",
		"wrote " + dropIn,
	}
	for _, want := range wantApplied {
		if !containsString(res.Applied, want) {
			t.Errorf("Result.Applied missing %q:\n%s", want, strings.Join(res.Applied, "\n"))
		}
	}
}

func TestPrepareIdempotent(t *testing.T) {
	cfg := testConfig(t)
	f, dropIn := prepareRunner(t, cfg, readTestdata(t, "ethtool_k_all_settable_off.txt"))

	if err := Prepare(context.Background(), cfg, f); err != nil {
		t.Fatalf("first Prepare() error = %v", err)
	}
	f.resetCalls()

	if err := Prepare(context.Background(), cfg, f); err != nil {
		t.Fatalf("second Prepare() error = %v; calls:\n%s", err, strings.Join(f.calls, "\n"))
	}
	if callsContain(f, "ethtool -G mon0 rx 4096 tx 4096") {
		t.Error("second Prepare() resized the ring although the target was already satisfied")
	}
	if callsContain(f, "ethtool -L mon0 combined 1") {
		t.Error("second Prepare() resized channels although the target was already satisfied")
	}
	if callsContain(f, "systemctl disable --now irqbalance") {
		t.Error("second Prepare() disabled irqbalance although it was already inactive")
	}
	if !callsContain(f, "ethtool -g mon0") || !callsContain(f, "ethtool -l mon0") {
		t.Error("second Prepare() did not read back the current ring/channel state")
	}
	if !callsContain(f, "sysctl -p "+dropIn) {
		t.Error("second Prepare() did not reapply the sysctl drop-in")
	}
}

func TestPrepareRingAndChannelProbeFailuresAreWarnings(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.DisableOffloads = false
	f, dropIn := baseApplyRunner(t, cfg)
	f.fail("ethtool -g mon0", errors.New("Operation not supported"))
	f.fail("ethtool -l mon0", errors.New("Operation not supported"))

	res, err := Apply(context.Background(), cfg, f)
	if err != nil {
		t.Fatalf("Apply() error = %v, want nil; ring/channel read failures are warnings", err)
	}
	for _, want := range []string{"ring tuning skipped", "channel tuning skipped"} {
		if !containsSubstring(res.Warnings, want) {
			t.Errorf("Result.Warnings missing %q:\n%s", want, strings.Join(res.Warnings, "\n"))
		}
	}
	if !callsContain(f, "sysctl -p "+dropIn) {
		t.Error("Apply() stopped after advisory ethtool read failures")
	}
}

func TestPrepareReportsOffloadFailureAndContinues(t *testing.T) {
	cfg := testConfig(t)
	f, dropIn := prepareRunner(t, cfg, readTestdata(t, "ethtool_k_all_settable_off.txt"))
	f.fail("ethtool -K mon0 sg off", errors.New("Cannot set device feature"))

	err := Prepare(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Prepare() = nil, want error for ethtool -K failure")
	}
	msg := err.Error()
	for _, want := range []string{"ethtool -K mon0 sg off", "Cannot set device feature"} {
		if !strings.Contains(msg, want) {
			t.Errorf("Prepare() error missing %q:\n%s", want, msg)
		}
	}
	if !callsContain(f, "sysctl -p "+dropIn) {
		t.Error("Prepare() stopped after an offload failure instead of continuing")
	}
}

func TestPrepareSkipsMissingAndFixedFeatures(t *testing.T) {
	cfg := testConfig(t)
	f, dropIn := prepareRunner(t, cfg, readTestdata(t, "ethtool_k_partial.txt"))

	if err := Prepare(context.Background(), cfg, f); err != nil {
		t.Fatalf("Prepare() error = %v, want nil", err)
	}
	assertCalls(t, f,
		"sh -c command -v ip",
		"sh -c command -v ethtool",
		"sh -c command -v sysctl",
		"sh -c command -v systemctl",
		"ip link set dev mon0 up",
		"ip link set dev mon0 promisc on",
		"ip link set dev mon0 mtu 9000",
		"ethtool -k mon0",
		"ethtool -K mon0 rx off",
		"ethtool -K mon0 sg off",
		"ethtool -g mon0",
		"ethtool -G mon0 rx 4096 tx 4096",
		"ethtool -g mon0",
		"ethtool -l mon0",
		"ethtool -L mon0 combined 1",
		"ethtool -l mon0",
		"systemctl is-active irqbalance",
		"systemctl disable --now irqbalance",
		"systemctl is-active irqbalance",
		commandKey("sh", "-c", irqAffinityCommand(40, "0,1")),
		commandKey("sh", "-c", irqAffinityCommand(41, "0,1")),
		"sysctl -p "+dropIn,
	)
	for _, call := range f.calls {
		if strings.Contains(call, "ethtool -K mon0 tx") || strings.Contains(call, "ethtool -K mon0 lro") {
			t.Errorf("Prepare() tried to change a fixed/missing feature: %q", call)
		}
	}
}

func TestPrepareFixedOnFeatureFails(t *testing.T) {
	cfg := testConfig(t)
	f, _ := prepareRunner(t, cfg, readTestdata(t, "ethtool_k_all_settable_off.txt"))
	f.ok("ethtool -k mon0", "Features for mon0:\nlarge-receive-offload: on [fixed]\n")

	err := Prepare(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Prepare() = nil, want error for a fixed-enabled offload")
	}
	msg := err.Error()
	for _, want := range []string{"large-receive-offload", "[fixed]"} {
		if !strings.Contains(msg, want) {
			t.Errorf("Prepare() error missing %q:\n%s", want, msg)
		}
	}
	if callsContain(f, "ethtool -K mon0 lro off") {
		t.Error("Prepare() tried to change a [fixed] feature")
	}
}

func TestPrepareEthtoolProbeFailureContinues(t *testing.T) {
	cfg := testConfig(t)
	f, dropIn := prepareRunner(t, cfg, readTestdata(t, "ethtool_k_all_settable_off.txt"))
	f.fail("ethtool -k mon0", errors.New("no such device"))

	err := Prepare(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Prepare() = nil, want error for ethtool -k failure")
	}
	if !strings.Contains(err.Error(), "ethtool -k mon0") {
		t.Errorf("Prepare() error = %q, want the failed probe command", err.Error())
	}
	for _, call := range f.calls {
		if strings.HasPrefix(call, "ethtool -K ") {
			t.Errorf("Prepare() ran an offload change without probe data: %q", call)
		}
	}
	if !callsContain(f, "ethtool -G mon0 rx 4096 tx 4096") || !callsContain(f, "sysctl -p "+dropIn) {
		t.Error("Prepare() stopped after the ethtool -k probe failed")
	}
}

func TestPrepareSysctlPTFailure(t *testing.T) {
	cfg := testConfig(t)
	f, dropIn := prepareRunner(t, cfg, readTestdata(t, "ethtool_k_all_settable_off.txt"))
	f.fail("sysctl -p "+dropIn, errors.New("permission denied"))

	err := Prepare(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Prepare() = nil, want error for sysctl -p failure")
	}
	if !strings.Contains(err.Error(), "sysctl -p "+dropIn) {
		t.Errorf("Prepare() error = %q, want the failed sysctl -p command", err.Error())
	}

	info, statErr := os.Stat(dropIn)
	if statErr != nil {
		t.Fatalf("sysctl drop-in %s was not written: %v", dropIn, statErr)
	}
	if mode := info.Mode().Perm(); mode != 0o644 {
		t.Errorf("sysctl drop-in mode = %04o, want 0644", mode)
	}
	content, readErr := os.ReadFile(dropIn)
	if readErr != nil {
		t.Fatalf("read sysctl drop-in: %v", readErr)
	}
	wantContent := "net.ipv4.ip_forward=0\n" +
		"net.ipv6.conf.all.forwarding=0\n" +
		"net.ipv4.conf.mon0.rp_filter=0\n" +
		"net.ipv4.conf.mon0.accept_ra=0\n" +
		"net.ipv6.conf.mon0.disable_ipv6=1\n" +
		"net.core.netdev_max_backlog=65536\n"
	if string(content) != wantContent {
		t.Errorf("sysctl drop-in content =\n%s\nwant:\n%s", content, wantContent)
	}
}

func TestPrepareSkipsPromiscAndOffloadsWhenDisabled(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.Promisc = false
	cfg.Sensor.DisableOffloads = false
	f, dropIn := prepareRunner(t, cfg, readTestdata(t, "ethtool_k_all_settable_off.txt"))

	if err := Prepare(context.Background(), cfg, f); err != nil {
		t.Fatalf("Prepare() error = %v, want nil", err)
	}

	for _, call := range f.calls {
		if strings.Contains(call, "promisc") {
			t.Errorf("Prepare() enabled promiscuous mode while sensor.promisc=false: %q", call)
		}
		if strings.HasPrefix(call, "ethtool -k ") || strings.HasPrefix(call, "ethtool -K ") {
			t.Errorf("Prepare() touched offloads while sensor.disable_offloads=false: %q", call)
		}
	}
	if !callsContain(f, "ip link set dev mon0 up") {
		t.Error("Prepare() did not bring the monitor interface up")
	}
	if !callsContain(f, "sysctl -p "+dropIn) {
		t.Error("Prepare() skipped sysctls when optional features were disabled")
	}
}

func TestPrepareRejectsManagementTarget(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*model.Config)
		want   string
	}{
		{
			name:   "empty monitor",
			mutate: func(cfg *model.Config) { cfg.Sensor.MonitorInterface = "" },
			want:   "monitor_interface",
		},
		{
			name:   "monitor equals management",
			mutate: func(cfg *model.Config) { cfg.Sensor.ManagementInterface = cfg.Sensor.MonitorInterface },
			want:   "refusing to modify the management interface",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig(t)
			tt.mutate(cfg)
			f := newFakeRunner()

			err := Prepare(context.Background(), cfg, f)
			if err == nil {
				t.Fatal("Prepare() = nil, want a safety error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Prepare() error = %q, want %q", err.Error(), tt.want)
			}
			if len(f.calls) != 0 {
				t.Errorf("Prepare() ran commands with an unsafe interface target: %v", f.calls)
			}
			if _, statErr := os.Stat(cfg.Logs.Root); !os.IsNotExist(statErr) {
				t.Errorf("Prepare() created directories before rejecting the target: stat %s = %v", cfg.Logs.Root, statErr)
			}
		})
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func containsSubstring(values []string, want string) bool {
	for _, value := range values {
		if strings.Contains(value, want) {
			return true
		}
	}
	return false
}

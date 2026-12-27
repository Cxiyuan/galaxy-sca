package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cxiyuan/galaxy-sca/sensor/interface/internal/model"
)

func prepareRunner(t *testing.T, ethtoolOutput string) *fakeRunner {
	t.Helper()
	f := newFakeRunner()
	f.ok("ip link set dev mon0 up", "")
	f.ok("ip link set dev mon0 promisc on", "")
	f.ok("ip link set dev mon0 mtu 9000", "")
	f.ok("ethtool -k mon0", ethtoolOutput)
	for _, feature := range []string{"rx", "tx", "sg", "tso", "ufo", "gso", "gro", "lro", "rxvlan", "txvlan"} {
		f.ok("ethtool -K mon0 "+feature+" off", "")
	}
	f.ok("ethtool -G mon0 rx 4096 tx 4096", "")
	f.ok("ethtool -L mon0 combined 1", "")
	for _, setting := range []string{
		"net.ipv4.ip_forward=0",
		"net.ipv6.conf.all.forwarding=0",
		"net.ipv4.conf.mon0.rp_filter=0",
		"net.ipv4.conf.mon0.accept_ra=0",
		"net.ipv6.conf.mon0.disable_ipv6=1",
		"net.core.netdev_max_backlog=65536",
	} {
		f.ok("sysctl -w "+setting, "")
	}
	return f
}

func fullPrepareCommands() []string {
	commands := []string{
		"ip link set dev mon0 up",
		"ip link set dev mon0 promisc on",
		"ip link set dev mon0 mtu 9000",
		"ethtool -k mon0",
	}
	for _, feature := range []string{"rx", "tx", "sg", "tso", "ufo", "gso", "gro", "lro", "rxvlan", "txvlan"} {
		commands = append(commands, "ethtool -K mon0 "+feature+" off")
	}
	commands = append(commands,
		"ethtool -G mon0 rx 4096 tx 4096",
		"ethtool -L mon0 combined 1",
		"sysctl -w net.ipv4.ip_forward=0",
		"sysctl -w net.ipv6.conf.all.forwarding=0",
		"sysctl -w net.ipv4.conf.mon0.rp_filter=0",
		"sysctl -w net.ipv4.conf.mon0.accept_ra=0",
		"sysctl -w net.ipv6.conf.mon0.disable_ipv6=1",
		"sysctl -w net.core.netdev_max_backlog=65536",
	)
	return commands
}

func TestPrepareCreatesDirsAndRunsCommands(t *testing.T) {
	cfg := testConfig(t)
	f := prepareRunner(t, readTestdata(t, "ethtool_k_all_settable_off.txt"))

	if err := Prepare(context.Background(), cfg, f); err != nil {
		t.Fatalf("Prepare() error = %v, want nil; calls:\n%s", err, strings.Join(f.calls, "\n"))
	}
	assertCalls(t, f, fullPrepareCommands()...)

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
		if strings.Contains(call, "down") {
			t.Errorf("Prepare() brought an interface down: %q", call)
		}
	}
}

func TestPrepareIdempotent(t *testing.T) {
	cfg := testConfig(t)
	f := prepareRunner(t, readTestdata(t, "ethtool_k_all_settable_off.txt"))

	if err := Prepare(context.Background(), cfg, f); err != nil {
		t.Fatalf("first Prepare() error = %v", err)
	}
	first := append([]string(nil), f.calls...)
	f.resetCalls()

	if err := Prepare(context.Background(), cfg, f); err != nil {
		t.Fatalf("second Prepare() error = %v", err)
	}
	assertCalls(t, f, first...)
}

func TestPrepareIgnoresRingAndChannelFailures(t *testing.T) {
	cfg := testConfig(t)
	f := prepareRunner(t, readTestdata(t, "ethtool_k_all_settable_off.txt"))
	f.fail("ethtool -G mon0 rx 4096 tx 4096", errors.New("Operation not supported"))
	f.fail("ethtool -L mon0 combined 1", errors.New("Operation not supported"))

	if err := Prepare(context.Background(), cfg, f); err != nil {
		t.Fatalf("Prepare() error = %v, want nil; ring/channel failures are warnings", err)
	}
	if !callsContain(f, "sysctl -w net.core.netdev_max_backlog=65536") {
		t.Error("Prepare() stopped after advisory ethtool failures")
	}
}

func TestPrepareReportsOffloadFailureAndContinues(t *testing.T) {
	cfg := testConfig(t)
	f := prepareRunner(t, readTestdata(t, "ethtool_k_all_settable_off.txt"))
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
	if !callsContain(f, "sysctl -w net.core.netdev_max_backlog=65536") {
		t.Error("Prepare() stopped after an offload failure instead of continuing")
	}
}

func TestPrepareSkipsMissingAndFixedFeatures(t *testing.T) {
	cfg := testConfig(t)
	f := prepareRunner(t, readTestdata(t, "ethtool_k_partial.txt"))

	if err := Prepare(context.Background(), cfg, f); err != nil {
		t.Fatalf("Prepare() error = %v, want nil", err)
	}
	assertCalls(t, f,
		"ip link set dev mon0 up",
		"ip link set dev mon0 promisc on",
		"ip link set dev mon0 mtu 9000",
		"ethtool -k mon0",
		"ethtool -K mon0 rx off",
		"ethtool -K mon0 sg off",
		"ethtool -G mon0 rx 4096 tx 4096",
		"ethtool -L mon0 combined 1",
		"sysctl -w net.ipv4.ip_forward=0",
		"sysctl -w net.ipv6.conf.all.forwarding=0",
		"sysctl -w net.ipv4.conf.mon0.rp_filter=0",
		"sysctl -w net.ipv4.conf.mon0.accept_ra=0",
		"sysctl -w net.ipv6.conf.mon0.disable_ipv6=1",
		"sysctl -w net.core.netdev_max_backlog=65536",
	)
	for _, call := range f.calls {
		if strings.Contains(call, "ethtool -K mon0 tx") || strings.Contains(call, "ethtool -K mon0 lro") {
			t.Errorf("Prepare() tried to change a fixed/missing feature: %q", call)
		}
	}
}

func TestPrepareFixedOnFeatureFails(t *testing.T) {
	cfg := testConfig(t)
	f := prepareRunner(t, readTestdata(t, "ethtool_k_all_settable_off.txt"))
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
	f := prepareRunner(t, readTestdata(t, "ethtool_k_all_settable_off.txt"))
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
	if !callsContain(f, "ethtool -G mon0 rx 4096 tx 4096") || !callsContain(f, "sysctl -w net.core.netdev_max_backlog=65536") {
		t.Error("Prepare() stopped after the ethtool -k probe failed")
	}
}

func TestPrepareSysctlFailureAggregated(t *testing.T) {
	cfg := testConfig(t)
	f := prepareRunner(t, readTestdata(t, "ethtool_k_all_settable_off.txt"))
	f.fail("sysctl -w net.ipv4.conf.mon0.rp_filter=0", errors.New("permission denied"))

	err := Prepare(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Prepare() = nil, want error for sysctl failure")
	}
	if !strings.Contains(err.Error(), "net.ipv4.conf.mon0.rp_filter=0") {
		t.Errorf("Prepare() error = %q, want the failed sysctl key", err.Error())
	}
	if !callsContain(f, "sysctl -w net.core.netdev_max_backlog=65536") {
		t.Error("Prepare() stopped after one sysctl failure")
	}
}

func TestPrepareSkipsPromiscAndOffloadsWhenDisabled(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.Promisc = false
	cfg.Sensor.DisableOffloads = false
	f := prepareRunner(t, readTestdata(t, "ethtool_k_all_settable_off.txt"))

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
	if !callsContain(f, "sysctl -w net.core.netdev_max_backlog=65536") {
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

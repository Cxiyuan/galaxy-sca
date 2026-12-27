package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPreflightSuccess(t *testing.T) {
	cfg := testConfig(t)
	f := successRunner(t, cfg)

	if err := Preflight(context.Background(), cfg, f); err != nil {
		t.Fatalf("Preflight() error = %v, want nil; calls:\n%s", err, strings.Join(f.calls, "\n"))
	}
	for _, want := range []string{
		"ip -j link show dev mon0",
		"ip -j addr show dev mon0",
		"ip -j route show default",
		"ethtool -k mon0",
	} {
		if !callsContain(f, want) {
			t.Errorf("Preflight() did not run %q", want)
		}
	}
	if _, err := os.Stat(cfg.Logs.Root); !os.IsNotExist(err) {
		t.Errorf("Preflight() created %s (stat error %v); it must be read-only", cfg.Logs.Root, err)
	}
	for _, call := range f.calls {
		if strings.HasPrefix(call, "ethtool -K ") || strings.HasPrefix(call, "ethtool -G ") || strings.HasPrefix(call, "ethtool -L ") || strings.HasPrefix(call, "ip link set ") || strings.HasPrefix(call, "sysctl ") {
			t.Errorf("Preflight() ran a mutating command: %q", call)
		}
	}
}

func TestPreflightEmptyInterfaceNames(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.MonitorInterface = ""
	cfg.Sensor.ManagementInterface = ""
	f := newFakeRunner()
	registerCPUs(f, cfg)

	err := Preflight(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Preflight() = nil, want errors for empty interface names")
	}
	msg := err.Error()
	for _, want := range []string{
		"sensor.monitor_interface: must not be empty",
		"sensor.management_interface: must not be empty",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("Preflight() error missing %q:\n%s", want, msg)
		}
	}
	for _, call := range f.calls {
		if strings.HasPrefix(call, "ip ") || strings.HasPrefix(call, "ethtool ") {
			t.Errorf("Preflight() ran an interface command with an empty name: %q", call)
		}
	}
}

func TestPreflightSkipsPromiscAndOffloadsWhenDisabled(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.Promisc = false
	cfg.Sensor.DisableOffloads = false

	f := newFakeRunner()
	f.ok("ip -j link show dev mon0",
		`[{"ifname":"mon0","mtu":9000,"operstate":"UP","flags":["UP","BROADCAST"]}]`)
	f.ok("ip -j addr show dev mon0", "[]")
	f.ok("ip -j route show default", "[]")
	f.ok("ethtool -k mon0", `Features for mon0:
rx-checksumming: on
`)
	registerCPUs(f, cfg)

	if err := Preflight(context.Background(), cfg, f); err != nil {
		t.Fatalf("Preflight() error = %v, want nil", err)
	}
	for _, call := range f.calls {
		if strings.HasPrefix(call, "ethtool -k ") {
			t.Errorf("Preflight() read offloads while sensor.disable_offloads=false: %q", call)
		}
	}
}

func TestPreflightRejectsIRQOverlapWithWorker(t *testing.T) {
	cfg := testConfig(t)
	cfg.Capture.IRQCPUs = []int{2} // capture.cpu.zeek owns CPU 2.
	f := successRunner(t, cfg)

	err := Preflight(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Preflight() = nil, want an IRQ/worker overlap error")
	}
	for _, want := range []string{"capture.irq_cpus", "capture.cpu.zeek"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Preflight() error missing %q:\n%s", want, err)
		}
	}
}

func TestPreflightMissingOffloadFeaturesSkipped(t *testing.T) {
	cfg := testConfig(t)
	f := successRunner(t, cfg)
	f.ok("ethtool -k mon0", "Features for mon0:\nrx-checksumming: off\n")

	if err := Preflight(context.Background(), cfg, f); err != nil {
		t.Fatalf("Preflight() error = %v, want nil; missing features must be skipped", err)
	}
}

func TestPreflightReportsMultipleProblems(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.ManagementInterface = cfg.Sensor.MonitorInterface
	cfg.Capture.Workers = 3
	cfg.Capture.CPU.Management = []int{0, 1, 9}
	cfg.Capture.CPU.Zeek = []int{1, 2}
	cfg.Capture.CPU.Suricata = []int{2, 4}
	cfg.Capture.IRQCPUs = []int{6}

	f := newFakeRunner()
	f.ok("ip -j link show dev mon0", readTestdata(t, "ip_link_bad.json"))
	f.ok("ip -j addr show dev mon0", readTestdata(t, "ip_addr_with_l3.json"))
	f.ok("ip -j route show default", readTestdata(t, "ip_route_default_mon.json"))
	f.ok("ethtool -k mon0", readTestdata(t, "ethtool_k_mixed.txt"))
	for _, id := range []int{0, 1, 2, 4, 6} {
		f.ok(fmt.Sprintf("test -d /sys/devices/system/cpu/cpu%d", id), "")
	}
	f.fail("test -d /sys/devices/system/cpu/cpu9", errors.New("exit status 1"))

	// No configured directory exists, and the nearest existing ancestor (the
	// temporary root) has no write bit, so every directory is uncreatable.
	parent := filepath.Dir(cfg.Logs.Root)
	if err := os.Chmod(parent, 0o555); err != nil {
		t.Fatalf("chmod %s: %v", parent, err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0o755) })

	err := Preflight(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Preflight() = nil, want an aggregated error")
	}
	msg := err.Error()
	for _, want := range []string{
		"sensor.monitor_interface",
		"sensor.management_interface",
		"mtu is 1500",
		"promiscuous",
		"operstate",
		"192.0.2.10/24",
		"fe80::1/64",
		"default route",
		"offload feature rx",
		"CPU 9 does not exist",
		"capture.cpu.zeek: has 2 CPUs",
		"capture.cpu.suricata: has 2 CPUs",
		"multiple CPU groups",
		"logs.root",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("Preflight() error missing %q:\n%s", want, msg)
		}
	}
	if n := strings.Count(msg, "\n- "); n < 10 {
		t.Errorf("Preflight() reported %d problems, want at least 10:\n%s", n, msg)
	}
}

func TestPreflightLinkMissing(t *testing.T) {
	cfg := testConfig(t)
	f := newFakeRunner()
	f.fail("ip -j link show dev mon0", errors.New(`Device "mon0" does not exist.`))
	f.ok("ip -j route show default", "[]")
	registerCPUs(f, cfg)

	err := Preflight(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Preflight() = nil, want error for missing monitor interface")
	}
	if msg := err.Error(); !strings.Contains(msg, `monitor interface "mon0"`) || !strings.Contains(msg, "cannot read link state") {
		t.Errorf("Preflight() error = %q, want a missing-monitor message", msg)
	}
	if callsContain(f, "ip -j addr show dev mon0") {
		t.Error("Preflight() queried addresses after the link could not be read")
	}
	if callsContain(f, "ethtool -k mon0") {
		t.Error("Preflight() queried offloads after the link could not be read")
	}
}

func TestPreflightOffloadProbeFailure(t *testing.T) {
	cfg := testConfig(t)
	f := successRunner(t, cfg)
	f.fail("ethtool -k mon0", errors.New("ethtool: command not found"))

	err := Preflight(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Preflight() = nil, want error when ethtool -k fails")
	}
	if msg := err.Error(); !strings.Contains(msg, "cannot read offload features") || !strings.Contains(msg, "ethtool -k mon0") {
		t.Errorf("Preflight() error = %q, want an ethtool -k failure", msg)
	}
}

func TestCheckDirWritable(t *testing.T) {
	root := t.TempDir()

	if err := checkDirWritable(root); err != nil {
		t.Errorf("checkDirWritable(existing writable dir) = %v, want nil", err)
	}
	if err := checkDirWritable(filepath.Join(root, "a", "b")); err != nil {
		t.Errorf("checkDirWritable(missing under writable ancestor) = %v, want nil", err)
	}

	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatalf("write %s: %v", file, err)
	}
	if err := checkDirWritable(file); err == nil {
		t.Error("checkDirWritable(regular file) = nil, want error")
	}

	readOnly := filepath.Join(root, "readonly")
	if err := os.Mkdir(readOnly, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", readOnly, err)
	}
	if err := os.Chmod(readOnly, 0o555); err != nil {
		t.Fatalf("chmod %s: %v", readOnly, err)
	}
	t.Cleanup(func() { _ = os.Chmod(readOnly, 0o755) })

	if err := checkDirWritable(readOnly); err == nil {
		t.Error("checkDirWritable(read-only dir) = nil, want error")
	}
	if err := checkDirWritable(filepath.Join(readOnly, "child")); err == nil {
		t.Error("checkDirWritable(missing under read-only ancestor) = nil, want error")
	}
}

func TestLinkInfoPromiscuous(t *testing.T) {
	tests := []struct {
		name string
		link linkInfo
		want bool
	}{
		{name: "promisc flag", link: linkInfo{Flags: []string{"UP", "PROMISC"}}, want: true},
		{name: "promiscuity counter", link: linkInfo{Promiscuity: 1}, want: true},
		{name: "off", link: linkInfo{Flags: []string{"UP"}}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.link.promiscuous(); got != tt.want {
				t.Errorf("promiscuous() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestParseEthtoolFeatures(t *testing.T) {
	out := []byte("Features for mon0:\n" +
		"\trx-checksumming: off [fixed]\n" +
		"\ttx-checksumming:   on\n" +
		"rx-vlan-offload: off\n")

	states := parseEthtoolFeatures(out)

	if got := states["rx-checksumming"]; got.value != "off" || !got.fixed {
		t.Errorf("rx-checksumming = %+v, want off/fixed", got)
	}
	if got := states["tx-checksumming"]; got.value != "on" || got.fixed {
		t.Errorf("tx-checksumming = %+v, want on/not fixed", got)
	}
	if got := states["rx-vlan-offload"]; got.value != "off" || got.fixed {
		t.Errorf("rx-vlan-offload = %+v, want off/not fixed", got)
	}
	if _, ok := states["Features for mon0"]; ok {
		t.Error("parser kept the ethtool header as a feature")
	}
}

func TestDecodeIPJSON(t *testing.T) {
	var links []linkInfo
	if err := decodeIPJSON([]byte(`{"ifname":"mon0","mtu":9000}`), &links); err != nil {
		t.Fatalf("decodeIPJSON(single object) error = %v", err)
	}
	if len(links) != 1 || links[0].IfName != "mon0" || links[0].MTU != 9000 {
		t.Errorf("decodeIPJSON(single object) = %+v, want one mon0 link", links)
	}
	if err := decodeIPJSON([]byte(""), &links); err == nil {
		t.Error("decodeIPJSON(empty) = nil, want error")
	}
}

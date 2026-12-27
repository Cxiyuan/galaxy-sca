package host

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cxiyuan/galaxy-sca/sensor/interface/internal/model"
)

type fakeResponse struct {
	out string
	err error
}

type fakeRunner struct {
	calls     []string
	responses map[string]fakeResponse
}

func newFakeRunner() *fakeRunner {
	return &fakeRunner{responses: make(map[string]fakeResponse)}
}

func commandKey(name string, args ...string) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, name)
	parts = append(parts, args...)
	return strings.Join(parts, " ")
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	key := commandKey(name, args...)
	f.calls = append(f.calls, key)
	response, ok := f.responses[key]
	if !ok {
		return nil, fmt.Errorf("fake runner: unexpected command %q", key)
	}
	if response.err != nil {
		return []byte(response.out), response.err
	}
	return []byte(response.out), nil
}

func (f *fakeRunner) ok(key, out string) *fakeRunner {
	f.responses[key] = fakeResponse{out: out}
	return f
}

func (f *fakeRunner) fail(key string, err error) *fakeRunner {
	f.responses[key] = fakeResponse{err: err}
	return f
}

func (f *fakeRunner) resetCalls() {
	f.calls = nil
}

func readTestdata(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read testdata %s: %v", name, err)
	}
	return string(data)
}

func testConfig(t *testing.T) *model.Config {
	t.Helper()
	root := t.TempDir()
	return &model.Config{
		Version: 1,
		Sensor: model.SensorConfig{
			Name:                "edge-01",
			MonitorInterface:    "mon0",
			ManagementInterface: "mgmt0",
			MTU:                 9000,
			Promisc:             true,
			DisableOffloads:     true,
		},
		Capture: model.CaptureConfig{
			Workers: 2,
			CPU: model.CPUConfig{
				Management: []int{0, 1},
				Zeek:       []int{2, 3},
				Suricata:   []int{4, 5},
			},
			IRQCPUs: []int{0, 1},
		},
		Logs: model.LogsConfig{
			Root:     filepath.Join(root, "logs"),
			Zeek:     filepath.Join(root, "logs", "zeek"),
			Suricata: filepath.Join(root, "logs", "suricata"),
			State:    filepath.Join(root, "state"),
		},
		Runtime: model.RuntimeConfig{Engine: "docker", ProjectName: "galaxy-sca"},
	}
}

func registerCPUs(f *fakeRunner, cfg *model.Config) {
	lists := [][]int{
		cfg.Capture.CPU.Management,
		cfg.Capture.CPU.Zeek,
		cfg.Capture.CPU.Suricata,
		cfg.Capture.IRQCPUs,
	}
	seen := make(map[int]bool)
	for _, ids := range lists {
		for _, id := range ids {
			if seen[id] {
				continue
			}
			seen[id] = true
			f.ok(fmt.Sprintf("test -d /sys/devices/system/cpu/cpu%d", id), "")
		}
	}
}

func successRunner(t *testing.T, cfg *model.Config) *fakeRunner {
	t.Helper()
	f := newFakeRunner()
	f.ok("ip -j link show dev mon0", readTestdata(t, "ip_link_mon0.json"))
	f.ok("ip -j addr show dev mon0", readTestdata(t, "ip_addr_empty.json"))
	f.ok("ip -j route show default", readTestdata(t, "ip_route_default_mgmt.json"))
	f.ok("ethtool -k mon0", readTestdata(t, "ethtool_k_all_off.txt"))
	registerCPUs(f, cfg)
	return f
}

func assertCalls(t *testing.T, f *fakeRunner, want ...string) {
	t.Helper()
	if len(f.calls) != len(want) {
		t.Fatalf("got %d commands:\n%s\nwant %d commands:\n%s",
			len(f.calls), strings.Join(f.calls, "\n"),
			len(want), strings.Join(want, "\n"))
	}
	for i := range want {
		if f.calls[i] != want[i] {
			t.Errorf("command %d = %q, want %q", i, f.calls[i], want[i])
		}
	}
}

func callsContain(f *fakeRunner, want string) bool {
	for _, call := range f.calls {
		if call == want {
			return true
		}
	}
	return false
}

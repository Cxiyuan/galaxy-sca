package host

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Cxiyuan/galaxy-sca/sensor/internal/model"
)

// testHostCPUs is the size of the synthetic CPU topology used by most tests.
// The reference test config needs six physical cores; eight keeps a margin.
const testHostCPUs = 8

type fakeResponse struct {
	out string
	err error
}

type fakeRunner struct {
	calls     []string
	responses map[string]fakeResponse
	queues    map[string][]fakeResponse
	queuePos  map[string]int
}

func newFakeRunner() *fakeRunner {
	return &fakeRunner{
		responses: make(map[string]fakeResponse),
		queues:    make(map[string][]fakeResponse),
		queuePos:  make(map[string]int),
	}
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

	if queue, ok := f.queues[key]; ok {
		position := f.queuePos[key]
		if position >= len(queue) {
			position = len(queue) - 1
		}
		f.queuePos[key] = position + 1
		response := queue[position]
		return []byte(response.out), response.err
	}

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

// sequence registers a queue of responses for key. The last response repeats,
// which models a host whose state changes after a tuning command.
func (f *fakeRunner) sequence(key string, responses ...fakeResponse) *fakeRunner {
	f.queues[key] = responses
	delete(f.responses, key)
	return f
}

func (f *fakeRunner) resetCalls() {
	f.calls = nil
}

type fakeFS struct {
	files    map[string]string
	fileErrs map[string]error
	dirs     map[string][]string
	dirErrs  map[string]error
}

func newFakeFS() *fakeFS {
	return &fakeFS{
		files:    make(map[string]string),
		fileErrs: make(map[string]error),
		dirs:     make(map[string][]string),
		dirErrs:  make(map[string]error),
	}
}

func (f *fakeFS) readFile(path string) ([]byte, error) {
	if err, ok := f.fileErrs[path]; ok {
		return nil, err
	}
	data, ok := f.files[path]
	if !ok {
		return nil, fmt.Errorf("fake fs: %s does not exist", path)
	}
	return []byte(data), nil
}

func (f *fakeFS) readDir(path string) ([]string, error) {
	if err, ok := f.dirErrs[path]; ok {
		return nil, err
	}
	names, ok := f.dirs[path]
	if !ok {
		return nil, fmt.Errorf("fake fs: %s is not a directory", path)
	}
	return names, nil
}

func installFakeFS(t *testing.T, fsys *fakeFS) {
	t.Helper()
	oldReadFile, oldReadDir := readFile, readDirNames
	readFile, readDirNames = fsys.readFile, fsys.readDir
	t.Cleanup(func() {
		readFile = oldReadFile
		readDirNames = oldReadDir
	})
}

func installSysctlDropIn(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "99-galaxy-sca.conf")
	old := sysctlDropInPath
	sysctlDropInPath = path
	t.Cleanup(func() { sysctlDropInPath = old })
	return path
}

func cpuDirEntries(count int) []string {
	names := make([]string, 0, count+2)
	names = append(names, "cpufreq", "cpuidle")
	for id := 0; id < count; id++ {
		names = append(names, "cpu"+strconv.Itoa(id))
	}
	return names
}

func setCPUTopology(t *testing.T, fsys *fakeFS, cpu, packageID, coreID int, siblings string) {
	t.Helper()
	base := fmt.Sprintf("/sys/devices/system/cpu/cpu%d/topology", cpu)
	fsys.files[base+"/core_id"] = strconv.Itoa(coreID)
	fsys.files[base+"/physical_package_id"] = strconv.Itoa(packageID)
	fsys.files[base+"/thread_siblings_list"] = siblings
}

// defaultFakeFS is a supported Debian host with eight single-threaded CPUs in
// one NUMA node, plenty of memory for the test config, and two monitor IRQs
// whose affinity read-back uses both range and comma notation.
func defaultFakeFS(t *testing.T) *fakeFS {
	t.Helper()
	fsys := newFakeFS()
	fsys.files["/etc/os-release"] = readTestdata(t, "os_release_debian")
	fsys.files["/proc/meminfo"] = readTestdata(t, "meminfo_8g")
	fsys.files["/proc/interrupts"] = readTestdata(t, "proc_interrupts_mon0")

	fsys.dirs["/sys/devices/system/cpu"] = cpuDirEntries(testHostCPUs)
	for id := 0; id < testHostCPUs; id++ {
		setCPUTopology(t, fsys, id, 0, id, strconv.Itoa(id))
	}
	fsys.dirs["/sys/devices/system/node"] = []string{"node0"}
	fsys.files["/sys/devices/system/node/node0/cpulist"] = "0-7"

	fsys.dirs["/sys/class/net/mon0/device/msi_irqs"] = []string{"40", "41"}
	fsys.files["/proc/irq/40/smp_affinity_list"] = "0-1"
	fsys.files["/proc/irq/41/smp_affinity_list"] = "0,1"
	return fsys
}

func registerOSCommands(f *fakeRunner) {
	for _, tool := range []string{"ip", "ethtool", "sysctl", "systemctl"} {
		f.ok(commandKey("sh", "-c", "command -v "+tool), "/usr/bin/"+tool+"\n")
	}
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
			Workers:         2,
			MemoryBudgetPct: 50,
			CPU: model.CPUConfig{
				Management: []int{0, 1},
				Zeek:       []int{2, 3},
				Suricata:   []int{4, 5},
			},
			IRQCPUs: []int{0, 1},
		},
		Engines: model.EnginesConfig{
			Zeek: model.ZeekConfig{
				Image:      "ghcr.io/cxiyuan/sensor-zeek:test",
				BufferSize: 134217728,
			},
			Suricata: model.SuricataConfig{
				Image:      "ghcr.io/cxiyuan/sensor-suricata:test",
				RulesImage: "ghcr.io/cxiyuan/sensor-suricata-rules:test",
				RingSize:   65536,
				BlockSize:  32768,
				BufferSize: 32768,
			},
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

// successRunnerWithFS registers the commands a passing Inspect runs against
// fsys.
func successRunnerWithFS(t *testing.T, fsys *fakeFS) *fakeRunner {
	t.Helper()
	installFakeFS(t, fsys)
	f := newFakeRunner()
	registerOSCommands(f)
	f.ok("ip -j link show dev mon0", readTestdata(t, "ip_link_mon0.json"))
	f.ok("ip -j addr show dev mon0", readTestdata(t, "ip_addr_empty.json"))
	f.ok("ip -j route show default", readTestdata(t, "ip_route_default_mgmt.json"))
	f.ok("ethtool -k mon0", readTestdata(t, "ethtool_k_all_off.txt"))
	return f
}

func successRunner(t *testing.T, cfg *model.Config) *fakeRunner {
	t.Helper()
	return successRunnerWithFS(t, defaultFakeFS(t))
}

// baseApplyRunner installs the fake filesystem and registers the commands that
// a passing Apply runs before ring/channel and offload configuration.
func baseApplyRunner(t *testing.T, cfg *model.Config) (*fakeRunner, string) {
	t.Helper()
	return baseApplyRunnerWithFS(t, cfg, defaultFakeFS(t))
}

func baseApplyRunnerWithFS(t *testing.T, cfg *model.Config, fsys *fakeFS) (*fakeRunner, string) {
	t.Helper()
	installFakeFS(t, fsys)
	dropIn := installSysctlDropIn(t)

	f := newFakeRunner()
	registerOSCommands(f)

	monitor := cfg.Sensor.MonitorInterface
	f.ok("ip link set dev "+monitor+" up", "")
	if cfg.Sensor.Promisc {
		f.ok("ip link set dev "+monitor+" promisc on", "")
	}
	if cfg.Sensor.MTU > 0 {
		f.ok(fmt.Sprintf("ip link set dev %s mtu %d", monitor, cfg.Sensor.MTU), "")
	}

	f.sequence("systemctl is-active irqbalance",
		fakeResponse{out: "active\n"},
		fakeResponse{out: "inactive\n"})
	f.ok("systemctl disable --now irqbalance", "")

	cpus := formatCPUList(cfg.Capture.IRQCPUs)
	for _, irq := range []int{40, 41} {
		f.ok(commandKey("sh", "-c", irqAffinityCommand(irq, cpus)), "")
	}
	f.ok("sysctl -p "+dropIn, "")
	return f, dropIn
}

// satisfiedApplyRunner is baseApplyRunner with the monitor already at the
// target ring/channel settings, so Apply performs no ethtool -G/-L writes.
func satisfiedApplyRunner(t *testing.T, cfg *model.Config) (*fakeRunner, string) {
	t.Helper()
	f, dropIn := baseApplyRunner(t, cfg)
	monitor := cfg.Sensor.MonitorInterface
	f.ok("ethtool -g "+monitor, readTestdata(t, "ethtool_g_max.txt"))
	f.ok("ethtool -l "+monitor, readTestdata(t, "ethtool_l_one.txt"))
	return f, dropIn
}

func registerOffloadCommands(f *fakeRunner, monitor, output string) {
	f.ok("ethtool -k "+monitor, output)
	for _, feature := range []string{"rx", "tx", "sg", "tso", "ufo", "gso", "gro", "lro", "rxvlan", "txvlan"} {
		f.ok("ethtool -K "+monitor+" "+feature+" off", "")
	}
}

func registerRingCommands(t *testing.T, f *fakeRunner, monitor, initialRing, finalRing, initialChannels, finalChannels string) {
	t.Helper()
	f.sequence("ethtool -g "+monitor,
		fakeResponse{out: initialRing},
		fakeResponse{out: finalRing})
	f.ok("ethtool -G "+monitor+" rx 4096 tx 4096", "")
	f.sequence("ethtool -l "+monitor,
		fakeResponse{out: initialChannels},
		fakeResponse{out: finalChannels})
	f.ok("ethtool -L "+monitor+" combined 1", "")
}

func prepareRunner(t *testing.T, cfg *model.Config, ethtoolOutput string) (*fakeRunner, string) {
	t.Helper()
	f, dropIn := baseApplyRunner(t, cfg)
	registerOffloadCommands(f, cfg.Sensor.MonitorInterface, ethtoolOutput)
	registerRingCommands(t, f, cfg.Sensor.MonitorInterface,
		readTestdata(t, "ethtool_g_small.txt"),
		readTestdata(t, "ethtool_g_max.txt"),
		readTestdata(t, "ethtool_l_small.txt"),
		readTestdata(t, "ethtool_l_one.txt"))
	return f, dropIn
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

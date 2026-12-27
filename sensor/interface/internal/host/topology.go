package host

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Cxiyuan/galaxy-sca/sensor/internal/model"
)

const (
	cpuRoot               = "/sys/devices/system/cpu"
	numaNodeRoot          = "/sys/devices/system/node"
	memInfoPath           = "/proc/meminfo"
	suricataFrameOverhead = 274
)

var (
	cpuEntryPattern = regexp.MustCompile(`^cpu([0-9]+)$`)
	numaNodePattern = regexp.MustCompile(`^node([0-9]+)$`)
)

// cpuTopologyInfo is the subset of /sys/devices/system/cpu/cpuN/topology the
// collector uses.
type cpuTopologyInfo struct {
	coreID    int
	packageID int
	siblings  []int
}

// inspectResources runs the read-only capacity and memory checks shared by
// Inspect and the Apply pre-check gate.
func inspectResources(cfg *model.Config, rep *report) {
	cpus := enumerateCPUs(rep)
	checkCPUConfig(cfg, cpus, rep)
	if cpus != nil {
		if info := loadCPUTopology(cpus, rep); info != nil {
			checkPhysicalCores(cfg, info, rep)
			checkHTWarnings(cfg, info, rep)
			if nodes := loadNUMANodes(rep); nodes != nil {
				checkNUMAWarnings(cfg, nodes, rep)
			}
		}
	}
	checkMemoryBudget(cfg, rep)
}

// enumerateCPUs lists the online CPUs exposed in /sys/devices/system/cpu.
// An unreadable or empty topology directory is a warning: capacity checks are
// skipped rather than guessed from the configured CPU IDs.
func enumerateCPUs(rep *report) []int {
	names, err := readDirNames(cpuRoot)
	if err != nil {
		rep.warnf("cannot read CPU topology from %s: %v; skipping physical core capacity and HT/NUMA checks", cpuRoot, err)
		return nil
	}

	var cpus []int
	for _, name := range names {
		match := cpuEntryPattern.FindStringSubmatch(name)
		if match == nil {
			continue
		}
		id, err := strconv.Atoi(match[1])
		if err != nil {
			continue
		}
		cpus = append(cpus, id)
	}
	if len(cpus) == 0 {
		rep.warnf("no cpuN entries in %s; skipping physical core capacity and HT/NUMA checks", cpuRoot)
		return nil
	}

	sort.Ints(cpus)
	return cpus
}

// loadCPUTopology reads core_id, physical_package_id, and thread_siblings_list
// for every enumerated CPU. Any unreadable or unparsable entry disables the
// capacity/HT checks with a warning rather than producing a partial view.
func loadCPUTopology(cpus []int, rep *report) map[int]cpuTopologyInfo {
	info := make(map[int]cpuTopologyInfo, len(cpus))
	for _, id := range cpus {
		base := fmt.Sprintf("%s/cpu%d/topology", cpuRoot, id)
		coreID, err := readIntFile(base + "/core_id")
		if err != nil {
			rep.warnf("cannot read CPU topology for cpu%d (%s/core_id): %v; skipping physical core capacity and HT/NUMA checks", id, base, err)
			return nil
		}
		packageID, err := readIntFile(base + "/physical_package_id")
		if err != nil {
			rep.warnf("cannot read CPU topology for cpu%d (%s/physical_package_id): %v; skipping physical core capacity and HT/NUMA checks", id, base, err)
			return nil
		}
		siblingText, err := readFile(base + "/thread_siblings_list")
		if err != nil {
			rep.warnf("cannot read CPU topology for cpu%d (%s/thread_siblings_list): %v; skipping physical core capacity and HT/NUMA checks", id, base, err)
			return nil
		}
		siblings, err := parseCPUList(string(siblingText))
		if err != nil {
			rep.warnf("cannot parse cpu%d thread_siblings_list %q: %v; skipping physical core capacity and HT/NUMA checks", id, strings.TrimSpace(string(siblingText)), err)
			return nil
		}
		info[id] = cpuTopologyInfo{coreID: coreID, packageID: packageID, siblings: siblings}
	}
	return info
}

func readIntFile(path string) (int, error) {
	data, err := readFile(path)
	if err != nil {
		return 0, err
	}
	value := strings.TrimSpace(string(data))
	number, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("parse %q: %w", value, err)
	}
	return number, nil
}

// checkPhysicalCores enforces the hardware budget: every worker needs a
// dedicated physical core for each engine, plus the management reservation.
func checkPhysicalCores(cfg *model.Config, info map[int]cpuTopologyInfo, rep *report) {
	type coreKey struct {
		pkg  int
		core int
	}
	cores := make(map[coreKey]bool)
	for _, cpu := range info {
		cores[coreKey{pkg: cpu.packageID, core: cpu.coreID}] = true
	}

	required := 2*cfg.Capture.Workers + len(cfg.Capture.CPU.Management)
	if required > len(cores) {
		rep.failf("CPU capacity: 2*capture.workers + len(capture.cpu.management) = %d physical cores required, host has %d", required, len(cores))
	}
}

func checkHTWarnings(cfg *model.Config, info map[int]cpuTopologyInfo, rep *report) {
	checkGroupHTSiblings("capture.cpu.zeek", cfg.Capture.CPU.Zeek, info, rep)
	checkGroupHTSiblings("capture.cpu.suricata", cfg.Capture.CPU.Suricata, info, rep)
}

// checkGroupHTSiblings warns when one engine's worker CPUs include hyperthread
// siblings: two workers on one physical core contend for the same execution
// resources and add capture jitter.
func checkGroupHTSiblings(field string, cpus []int, info map[int]cpuTopologyInfo, rep *report) {
	members := make(map[int]bool, len(cpus))
	for _, id := range cpus {
		members[id] = true
	}

	reported := make(map[[2]int]bool)
	for _, id := range cpus {
		for _, sibling := range info[id].siblings {
			if sibling == id || !members[sibling] {
				continue
			}
			low, high := id, sibling
			if low > high {
				low, high = high, low
			}
			pair := [2]int{low, high}
			if reported[pair] {
				continue
			}
			reported[pair] = true
			rep.warnf("%s: CPUs %d and %d are hyperthread siblings on the same physical core; expected one worker per physical core", field, low, high)
		}
	}
}

// loadNUMANodes returns a cpu -> NUMA node map. Any read failure disables the
// cross-NUMA warning with a warning of its own.
func loadNUMANodes(rep *report) map[int]int {
	names, err := readDirNames(numaNodeRoot)
	if err != nil {
		rep.warnf("cannot read NUMA topology from %s: %v; skipping cross-NUMA checks", numaNodeRoot, err)
		return nil
	}

	nodes := make(map[int]int)
	found := false
	for _, name := range names {
		match := numaNodePattern.FindStringSubmatch(name)
		if match == nil {
			continue
		}
		nodeID, err := strconv.Atoi(match[1])
		if err != nil {
			continue
		}
		found = true
		data, err := readFile(fmt.Sprintf("%s/%s/cpulist", numaNodeRoot, name))
		if err != nil {
			rep.warnf("cannot read NUMA node %d cpulist: %v; skipping cross-NUMA checks", nodeID, err)
			return nil
		}
		cpus, err := parseCPUList(string(data))
		if err != nil {
			rep.warnf("cannot parse NUMA node %d cpulist %q: %v; skipping cross-NUMA checks", nodeID, strings.TrimSpace(string(data)), err)
			return nil
		}
		for _, cpu := range cpus {
			nodes[cpu] = nodeID
		}
	}
	if !found {
		rep.warnf("no nodeN entries in %s; skipping cross-NUMA checks", numaNodeRoot)
		return nil
	}
	return nodes
}

func checkNUMAWarnings(cfg *model.Config, nodes map[int]int, rep *report) {
	checkGroupNUMANodes("capture.cpu.zeek", cfg.Capture.CPU.Zeek, nodes, rep)
	checkGroupNUMANodes("capture.cpu.suricata", cfg.Capture.CPU.Suricata, nodes, rep)
}

// checkGroupNUMANodes warns when one engine's workers span more than one NUMA
// node: cross-node memory access adds latency to the capture path.
func checkGroupNUMANodes(field string, cpus []int, nodes map[int]int, rep *report) {
	seen := make(map[int]bool)
	var list []int
	for _, id := range cpus {
		node, ok := nodes[id]
		if !ok || seen[node] {
			continue
		}
		seen[node] = true
		list = append(list, node)
	}
	if len(list) < 2 {
		return
	}
	sort.Ints(list)
	parts := make([]string, len(list))
	for i, node := range list {
		parts[i] = strconv.Itoa(node)
	}
	rep.warnf("%s: CPUs span NUMA nodes %s; expected one engine's workers on a single NUMA node", field, strings.Join(parts, ", "))
}

// checkMemoryBudget compares the estimated engine buffers against
// MemTotal * capture.memory_budget_pct / 100. The estimate follows the AF_PACKET
// TPACKET_V3 layout: Zeek allocates buffer_size per worker; Suricata allocates
// ring_size frames of MTU+274 bytes plus one block per worker.
func checkMemoryBudget(cfg *model.Config, rep *report) {
	pct := cfg.Capture.MemoryBudgetPct
	if math.IsNaN(pct) || pct < 1 || pct > 100 {
		rep.failf("capture.memory_budget_pct: must be between 1 and 100, got %v", pct)
		return
	}

	data, err := readFile(memInfoPath)
	if err != nil {
		rep.warnf("cannot read %s: %v; skipping capture memory budget check", memInfoPath, err)
		return
	}
	totalKB, err := parseMemTotalKB(data)
	if err != nil {
		rep.warnf("cannot parse %s: %v; skipping capture memory budget check", memInfoPath, err)
		return
	}

	workers := int64(cfg.Capture.Workers)
	if workers < 0 {
		workers = 0
	}
	frameSize := int64(cfg.Sensor.MTU) + suricataFrameOverhead

	ringFrames := int64(cfg.Engines.Suricata.RingSize)
	blockSize := int64(cfg.Engines.Suricata.BlockSize)
	zeekBuffer := int64(cfg.Engines.Zeek.BufferSize)

	ringBytes, ok := safeMulInt64(ringFrames, frameSize)
	if !ok {
		rep.failf("capture memory budget: arithmetic overflow or invalid ring/MTU values while estimating Suricata per-worker memory")
		return
	}
	suricataPerWorker, ok := safeAddInt64(ringBytes, blockSize)
	if !ok {
		rep.failf("capture memory budget: arithmetic overflow or invalid block size while estimating Suricata per-worker memory")
		return
	}
	zeekBytes, ok := safeMulInt64(zeekBuffer, workers)
	if !ok {
		rep.failf("capture memory budget: arithmetic overflow or invalid Zeek buffer/workers while estimating memory")
		return
	}
	suricataBytes, ok := safeMulInt64(suricataPerWorker, workers)
	if !ok {
		rep.failf("capture memory budget: arithmetic overflow or invalid Suricata ring/workers while estimating memory")
		return
	}
	estimated, ok := safeAddInt64(zeekBytes, suricataBytes)
	if !ok {
		rep.failf("capture memory budget: arithmetic overflow while summing engine memory estimates")
		return
	}

	totalBytes, ok := safeMulInt64(totalKB, 1024)
	if !ok {
		rep.warnf("cannot compute MemTotal bytes from %s: arithmetic overflow; skipping capture memory budget check", memInfoPath)
		return
	}
	budgetBytes := float64(totalBytes) * pct / 100
	if float64(estimated) > budgetBytes {
		rep.failf("capture memory budget: estimated %s (Zeek %s + Suricata %s) exceeds %s (%.1f%% of MemTotal %s); raise capture.memory_budget_pct or reduce engine buffer sizes",
			formatBytes(estimated), formatBytes(zeekBytes), formatBytes(suricataBytes),
			formatBytes(int64(budgetBytes)), pct, formatBytes(totalBytes))
	}
}

// parseMemTotalKB extracts MemTotal from /proc/meminfo and returns it in kB.
func parseMemTotalKB(data []byte) (int64, error) {
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0, fmt.Errorf("MemTotal line has %d fields, expected a value and unit", len(fields))
		}
		value, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			return 0, fmt.Errorf("parse MemTotal value %q: %w", fields[1], err)
		}
		if value <= 0 {
			return 0, fmt.Errorf("MemTotal value %d is not positive", value)
		}
		return value, nil
	}
	return 0, fmt.Errorf("MemTotal not found")
}

func formatBytes(value int64) string {
	const (
		kib = int64(1024)
		mib = kib * 1024
		gib = mib * 1024
	)
	switch {
	case value >= gib:
		return fmt.Sprintf("%.2f GiB", float64(value)/float64(gib))
	case value >= mib:
		return fmt.Sprintf("%.1f MiB", float64(value)/float64(mib))
	case value >= kib:
		return fmt.Sprintf("%.1f KiB", float64(value)/float64(kib))
	default:
		return fmt.Sprintf("%d B", value)
	}
}

// maxInt64Value is the largest positive int64. The memory estimate uses
// checked arithmetic so absurd ring/buffer/worker values cannot wrap negative
// and accidentally pass the budget check.
const maxInt64Value = int64(^uint64(0) >> 1)

func safeMulInt64(a, b int64) (int64, bool) {
	if a == 0 || b == 0 {
		return 0, true
	}
	if a < 0 || b < 0 {
		return 0, false
	}
	if a > maxInt64Value/b {
		return 0, false
	}
	return a * b, true
}

func safeAddInt64(a, b int64) (int64, bool) {
	if a < 0 || b < 0 {
		return 0, false
	}
	if a > maxInt64Value-b {
		return 0, false
	}
	return a + b, true
}

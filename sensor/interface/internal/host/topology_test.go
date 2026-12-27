package host

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
)

func TestInspectPhysicalCoreShortage(t *testing.T) {
	cfg := testConfig(t) // 2 workers + 2 management CPUs require 6 physical cores.
	fsys := defaultFakeFS(t)

	// Six CPUs but only five physical cores: CPU 5 is the hyperthread sibling
	// of CPU 4.
	fsys.dirs["/sys/devices/system/cpu"] = cpuDirEntries(6)
	for id := 0; id < 6; id++ {
		setCPUTopology(t, fsys, id, 0, id, strconv.Itoa(id))
	}
	setCPUTopology(t, fsys, 4, 0, 4, "4,5")
	setCPUTopology(t, fsys, 5, 0, 4, "4,5")
	fsys.files["/sys/devices/system/node/node0/cpulist"] = "0-5"

	f := successRunnerWithFS(t, fsys)
	res, err := Inspect(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Inspect() = nil, want a physical core capacity error")
	}
	if !strings.Contains(err.Error(), "6 physical cores required, host has 5") {
		t.Errorf("Inspect() error = %v, want a capacity shortfall", err)
	}
	if !containsSubstring(res.Warnings, "hyperthread siblings") {
		t.Errorf("Result.Warnings missing the HT sibling warning:\n%s", strings.Join(res.Warnings, "\n"))
	}
}

func TestInspectHTWarnings(t *testing.T) {
	cfg := testConfig(t)
	fsys := defaultFakeFS(t)

	// Both engine worker groups contain a hyperthread pair.
	setCPUTopology(t, fsys, 2, 0, 2, "2,3")
	setCPUTopology(t, fsys, 3, 0, 2, "2,3")
	setCPUTopology(t, fsys, 4, 0, 4, "4,5")
	setCPUTopology(t, fsys, 5, 0, 4, "4,5")

	f := successRunnerWithFS(t, fsys)
	res, err := Inspect(context.Background(), cfg, f)
	if err != nil {
		t.Fatalf("Inspect() error = %v, want nil; HT siblings are a warning", err)
	}
	for _, want := range []string{
		"capture.cpu.zeek: CPUs 2 and 3 are hyperthread siblings",
		"capture.cpu.suricata: CPUs 4 and 5 are hyperthread siblings",
	} {
		if !containsSubstring(res.Warnings, want) {
			t.Errorf("Result.Warnings missing %q:\n%s", want, strings.Join(res.Warnings, "\n"))
		}
	}
}

func TestInspectNUMAWarning(t *testing.T) {
	cfg := testConfig(t)
	cfg.Capture.CPU.Zeek = []int{3, 6} // node 0 and node 1.

	fsys := defaultFakeFS(t)
	fsys.dirs["/sys/devices/system/node"] = []string{"node0", "node1"}
	fsys.files["/sys/devices/system/node/node0/cpulist"] = "0-3"
	fsys.files["/sys/devices/system/node/node1/cpulist"] = "4-7"

	f := successRunnerWithFS(t, fsys)
	res, err := Inspect(context.Background(), cfg, f)
	if err != nil {
		t.Fatalf("Inspect() error = %v, want nil; cross-NUMA placement is a warning", err)
	}
	if !containsSubstring(res.Warnings, "capture.cpu.zeek: CPUs span NUMA nodes 0, 1") {
		t.Errorf("Result.Warnings missing the cross-NUMA warning:\n%s", strings.Join(res.Warnings, "\n"))
	}
}

func TestInspectTopologyUnreadableIsWarning(t *testing.T) {
	cfg := testConfig(t)
	fsys := defaultFakeFS(t)
	fsys.dirErrs["/sys/devices/system/cpu"] = errors.New("permission denied")

	f := successRunnerWithFS(t, fsys)
	res, err := Inspect(context.Background(), cfg, f)
	if err != nil {
		t.Fatalf("Inspect() error = %v, want nil; unreadable topology is a warning", err)
	}
	if !containsSubstring(res.Warnings, "cannot read CPU topology") {
		t.Errorf("Result.Warnings missing the topology warning:\n%s", strings.Join(res.Warnings, "\n"))
	}
}

func TestInspectMemoryOverBudget(t *testing.T) {
	cfg := testConfig(t)
	cfg.Capture.MemoryBudgetPct = 1
	f := successRunner(t, cfg)

	_, err := Inspect(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Inspect() = nil, want a capture memory budget error")
	}
	for _, want := range []string{"capture memory budget", "capture.memory_budget_pct"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Inspect() error missing %q:\n%s", want, err)
		}
	}
}

func TestInspectMemoryBudgetInvalid(t *testing.T) {
	cfg := testConfig(t)
	cfg.Capture.MemoryBudgetPct = 0
	f := successRunner(t, cfg)

	_, err := Inspect(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Inspect() = nil, want a memory_budget_pct validation error")
	}
	if !strings.Contains(err.Error(), "capture.memory_budget_pct: must be between 1 and 100") {
		t.Errorf("Inspect() error = %v, want a memory_budget_pct range error", err)
	}
}

func TestInspectMemoryEstimateOverflow(t *testing.T) {
	cfg := testConfig(t)
	cfg.Engines.Suricata.RingSize = int(^uint(0) >> 1)
	f := successRunner(t, cfg)

	_, err := Inspect(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Inspect() = nil, want an arithmetic overflow error")
	}
	if !strings.Contains(err.Error(), "arithmetic overflow") {
		t.Errorf("Inspect() error = %v, want an arithmetic overflow", err)
	}
}

func TestInspectMemoryUnreadableIsWarning(t *testing.T) {
	cfg := testConfig(t)
	fsys := defaultFakeFS(t)
	fsys.fileErrs["/proc/meminfo"] = errors.New("permission denied")

	f := successRunnerWithFS(t, fsys)
	res, err := Inspect(context.Background(), cfg, f)
	if err != nil {
		t.Fatalf("Inspect() error = %v, want nil; unreadable meminfo is a warning", err)
	}
	if !containsSubstring(res.Warnings, "skipping capture memory budget check") {
		t.Errorf("Result.Warnings missing the meminfo warning:\n%s", strings.Join(res.Warnings, "\n"))
	}
}

func TestParseMemTotalKB(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    int64
		wantErr bool
	}{
		{name: "standard", input: "MemTotal:       8192000 kB\nMemFree: 1 kB\n", want: 8192000},
		{name: "missing", input: "MemFree: 1 kB\n", wantErr: true},
		{name: "bad value", input: "MemTotal: abc kB\n", wantErr: true},
		{name: "non-positive", input: "MemTotal: 0 kB\n", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseMemTotalKB([]byte(tt.input))
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseMemTotalKB() = %d, want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseMemTotalKB() error = %v", err)
			}
			if got != tt.want {
				t.Errorf("parseMemTotalKB() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestParseCPUList(t *testing.T) {
	tests := []struct {
		input   string
		want    []int
		wantErr bool
	}{
		{input: "0", want: []int{0}},
		{input: "0,1", want: []int{0, 1}},
		{input: "0-3", want: []int{0, 1, 2, 3}},
		{input: "0-1,6,8-9", want: []int{0, 1, 6, 8, 9}},
		{input: " 2 , 4 ", want: []int{2, 4}},
		{input: "", wantErr: true},
		{input: "3-1", wantErr: true},
		{input: "a-b", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := parseCPUList(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseCPUList(%q) = %v, want error", tt.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseCPUList(%q) error = %v", tt.input, err)
			}
			if !equalCPUSets(got, tt.want) {
				t.Errorf("parseCPUList(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

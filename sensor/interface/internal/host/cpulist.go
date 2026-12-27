package host

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// parseCPUList parses kernel/cpu-list syntax such as "0-3,6,8-9". It accepts
// the ranges printed by the kernel in topology/thread_siblings_list,
// node*/cpulist, and /proc/irq/<n>/smp_affinity_list, plus the comma-separated
// form written by the collector.
func parseCPUList(text string) ([]int, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, fmt.Errorf("empty CPU list")
	}

	var cpus []int
	for _, part := range strings.Split(text, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("empty element in CPU list %q", text)
		}
		if lowText, highText, isRange := strings.Cut(part, "-"); isRange {
			low, err := strconv.Atoi(strings.TrimSpace(lowText))
			if err != nil {
				return nil, fmt.Errorf("invalid CPU range %q: %w", part, err)
			}
			high, err := strconv.Atoi(strings.TrimSpace(highText))
			if err != nil {
				return nil, fmt.Errorf("invalid CPU range %q: %w", part, err)
			}
			if low < 0 || high < low {
				return nil, fmt.Errorf("invalid CPU range %q", part)
			}
			if high-low > 1<<16 {
				return nil, fmt.Errorf("CPU range %q is unreasonably large", part)
			}
			for id := low; id <= high; id++ {
				cpus = append(cpus, id)
			}
			continue
		}
		id, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("invalid CPU ID %q: %w", part, err)
		}
		if id < 0 {
			return nil, fmt.Errorf("invalid CPU ID %q", part)
		}
		cpus = append(cpus, id)
	}

	if len(cpus) == 0 {
		return nil, fmt.Errorf("empty CPU list")
	}
	return cpus, nil
}

// formatCPUList renders CPU IDs as a sorted comma-separated list, which is the
// form accepted by smp_affinity_list.
func formatCPUList(cpus []int) string {
	ids := append([]int(nil), cpus...)
	sort.Ints(ids)
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = strconv.Itoa(id)
	}
	return strings.Join(parts, ",")
}

// equalCPUSets reports whether two CPU lists contain the same IDs regardless
// of order or range/comma notation.
func equalCPUSets(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	as := append([]int(nil), a...)
	bs := append([]int(nil), b...)
	sort.Ints(as)
	sort.Ints(bs)
	for i := range as {
		if as[i] != bs[i] {
			return false
		}
	}
	return true
}

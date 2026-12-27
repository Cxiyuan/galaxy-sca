package host

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/Cxiyuan/galaxy-sca/sensor/internal/execx"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/model"
)

const procInterruptsPath = "/proc/interrupts"

// discoverIRQs finds the interrupt numbers owned by monitor. It prefers the
// per-device MSI directory and falls back to matching names in
// /proc/interrupts, which is all a driver without msi_irqs exposes. An empty
// list is not an error: virtual interfaces commonly have no IRQs.
func discoverIRQs(monitor string) ([]int, error) {
	if strings.TrimSpace(monitor) == "" {
		return nil, fmt.Errorf("empty monitor interface")
	}

	msiDir := "/sys/class/net/" + monitor + "/device/msi_irqs"
	if names, err := readDirNames(msiDir); err == nil {
		var irqs []int
		for _, name := range names {
			id, err := strconv.Atoi(strings.TrimSpace(name))
			if err != nil {
				continue
			}
			irqs = append(irqs, id)
		}
		if len(irqs) > 0 {
			return sortUniqueInts(irqs), nil
		}
	}

	data, err := readFile(procInterruptsPath)
	if err != nil {
		return nil, fmt.Errorf("no MSI IRQs under %s and cannot read %s: %w", msiDir, procInterruptsPath, err)
	}
	return sortUniqueInts(parseProcInterrupts(data, monitor)), nil
}

// parseProcInterrupts extracts IRQ numbers from lines whose description
// references the monitor interface (for example eth0-TxRx-0, enp3s0, or
// mlx5_comp0@pci:... names that start with the interface name).
func parseProcInterrupts(data []byte, monitor string) []int {
	var irqs []int
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		head, ok := strings.CutSuffix(fields[0], ":")
		if !ok {
			continue
		}
		irq, err := strconv.Atoi(head)
		if err != nil {
			continue
		}
		if !interruptLineMatches(fields[1:], monitor) {
			continue
		}
		irqs = append(irqs, irq)
	}
	return irqs
}

func interruptLineMatches(fields []string, monitor string) bool {
	for _, field := range fields {
		if field == monitor ||
			strings.HasPrefix(field, monitor+"-") ||
			strings.HasPrefix(field, monitor+".") ||
			strings.HasPrefix(field, monitor+"@") ||
			strings.HasPrefix(field, monitor+":") {
			return true
		}
	}
	return false
}

func sortUniqueInts(values []int) []int {
	if len(values) == 0 {
		return nil
	}
	sort.Ints(values)
	out := values[:1]
	for _, value := range values[1:] {
		if value != out[len(out)-1] {
			out = append(out, value)
		}
	}
	return out
}

// checkIRQs performs the read-only IRQ discovery used by Inspect. Missing or
// unreadable IRQ information is a warning, because virtual interfaces expose
// none and the engines still work without explicit affinity.
func checkIRQs(cfg *model.Config, rep *report) {
	monitor := cfg.Sensor.MonitorInterface
	if strings.TrimSpace(monitor) == "" {
		return
	}

	irqs, err := discoverIRQs(monitor)
	if err != nil {
		rep.warnf("cannot discover monitor IRQs for %q: %v; IRQ affinity checks skipped", monitor, err)
		return
	}
	if len(irqs) == 0 {
		rep.warnf("no IRQs found for monitor interface %q; IRQ affinity will be skipped (virtual interfaces commonly expose none)", monitor)
	}
}

// applyIRQAffinity disables irqbalance (which would overwrite the affinity),
// writes capture.irq_cpus to every monitor IRQ, and verifies each write by
// reading smp_affinity_list back.
func applyIRQAffinity(ctx context.Context, cfg *model.Config, r execx.Runner, hasSystemctl bool, res *Result, rep *report) {
	monitor := cfg.Sensor.MonitorInterface

	if hasSystemctl {
		disableIrqbalance(ctx, r, res, rep)
	}

	irqs, err := discoverIRQs(monitor)
	if err != nil {
		rep.warnf("cannot discover monitor IRQs for %q: %v; IRQ affinity skipped", monitor, err)
		return
	}
	if len(irqs) == 0 {
		rep.warnf("no IRQs found for monitor interface %q; IRQ affinity skipped (virtual interfaces commonly expose none)", monitor)
		return
	}

	cpus := formatCPUList(cfg.Capture.IRQCPUs)
	for _, irq := range irqs {
		script := irqAffinityCommand(irq, cpus)
		if _, err := r.Run(ctx, "sh", "-c", script); err != nil {
			rep.failf("set IRQ %d affinity to %s (sh -c %q): %v", irq, cpus, script, err)
			continue
		}

		path := fmt.Sprintf("/proc/irq/%d/smp_affinity_list", irq)
		data, err := readFile(path)
		if err != nil {
			rep.failf("verify IRQ %d affinity: read %s: %v", irq, path, err)
			continue
		}
		got, err := parseCPUList(string(data))
		if err != nil {
			rep.failf("verify IRQ %d affinity: parse %s value %q: %v", irq, path, strings.TrimSpace(string(data)), err)
			continue
		}
		if !equalCPUSets(got, cfg.Capture.IRQCPUs) {
			rep.failf("verify IRQ %d affinity: %s is %q, expected %q", irq, path, strings.TrimSpace(string(data)), cpus)
			continue
		}
		res.Applied = append(res.Applied, fmt.Sprintf("IRQ %d affinity set to %s", irq, cpus))
	}
}

// irqAffinityCommand is the exact shell command used to write one IRQ's CPU
// list. It is a helper so tests can assert the command without duplicating the
// quoting rules.
func irqAffinityCommand(irq int, cpus string) string {
	return fmt.Sprintf("printf '%%s\\n' '%s' > /proc/irq/%d/smp_affinity_list", cpus, irq)
}

// disableIrqbalance stops irqbalance when it is active or transitioning and
// verifies that it is no longer active afterwards. A missing unit is skipped;
// an unreadable state is a failure.
func disableIrqbalance(ctx context.Context, r execx.Runner, res *Result, rep *report) {
	out, err := r.Run(ctx, "systemctl", "is-active", "irqbalance")
	state := strings.TrimSpace(string(out))
	switch state {
	case "inactive", "failed", "unknown":
		// systemctl exits non-zero for inactive, failed, and unknown units;
		// there is no active irqbalance to stop.
		return
	case "active", "activating", "deactivating", "reloading":
		// Continue below: disable also handles a unit that is transitioning.
	default:
		if err != nil {
			rep.failf("systemctl is-active irqbalance: %v", err)
			return
		}
		rep.failf("systemctl is-active irqbalance: unexpected state %q", state)
		return
	}

	if _, err := r.Run(ctx, "systemctl", "disable", "--now", "irqbalance"); err != nil {
		rep.failf("systemctl disable --now irqbalance: %v", err)
		return
	}
	readback, err := r.Run(ctx, "systemctl", "is-active", "irqbalance")
	state = strings.TrimSpace(string(readback))
	switch state {
	case "inactive", "failed":
		// is-active exits non-zero for inactive units; the reported state, not
		// the exit code, is authoritative after a successful disable.
		res.Applied = append(res.Applied, "disabled irqbalance")
	case "active", "activating", "deactivating", "reloading":
		rep.failf("systemctl disable --now irqbalance: irqbalance is still %s", state)
	default:
		if err != nil {
			rep.failf("systemctl is-active irqbalance after disable: %v", err)
			return
		}
		rep.failf("systemctl is-active irqbalance after disable: unexpected state %q", state)
	}
}

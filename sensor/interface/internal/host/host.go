// Package host implements the read-only inspection and root preparation of the
// Galaxy SCA collector host.
//
// Every privileged host operation is executed through execx.Runner so callers
// and tests can run the collector without touching the real network. Kernel and
// distribution state under /etc, /proc, and /sys is read through the injectable
// functions declared in fs.go. The only direct filesystem mutation is creating
// the configured log/state directories and atomically writing the sysctl
// drop-in; Preflight never modifies anything.
package host

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Cxiyuan/galaxy-sca/sensor/internal/execx"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/model"
)

// Result reports the platform Inspect observed and the tuning steps Apply
// performed. Warnings are non-fatal findings (no systemd, no discoverable
// IRQs, HT/NUMA layout, unsupported ring parameters, unreadable topology).
type Result struct {
	OSFamily string   // "debian" | "rhel"
	OSName   string   // /etc/os-release PRETTY_NAME
	Warnings []string // non-fatal findings
	Applied  []string // only Apply: tuning steps that were executed
}

// Inspect verifies, without modifying the host, that the configured monitor
// interface, OS family, required tools, CPU topology/capacity, capture memory
// budget, IRQ layout, offload state, and log/state directories can support the
// dual-fanout collector. It reports every failed check it can reach in one
// error and collects non-fatal findings in Result.Warnings.
func Inspect(ctx context.Context, cfg *model.Config, r execx.Runner) (Result, error) {
	res := Result{}
	if cfg == nil {
		return res, errors.New("host preflight: nil config")
	}

	rep := &report{}
	inspectOS(ctx, r, &res, rep)
	inspectResources(cfg, rep)
	checkInterfaceConfig(cfg, rep)
	checkMonitor(ctx, cfg, r, rep)
	checkIRQs(cfg, rep)
	checkLogStateDirs(cfg, rep)

	res.Warnings = rep.warnings
	return res, rep.err("host preflight failed")
}

// Apply idempotently applies the host-side capture settings: it first repeats
// the read-only resource checks that gate deployment (OS, capacities, memory
// budget), then creates the log/state directories, brings the monitor
// interface up, enables promiscuous mode, sets the configured MTU, disables
// supported offload features, tunes ring/channel sizing, disables irqbalance,
// pins monitor IRQs, and writes the sysctl drop-in. The management interface is
// never touched and no interface is ever brought down. All failures are
// aggregated; non-fatal findings are collected in Result.Warnings.
func Apply(ctx context.Context, cfg *model.Config, r execx.Runner) (Result, error) {
	res := Result{}
	if cfg == nil {
		return res, errors.New("host prepare: nil config")
	}
	if err := prepareTargetInterface(cfg); err != nil {
		return res, err
	}

	rep := &report{}
	hasSystemctl := inspectOS(ctx, r, &res, rep)
	inspectResources(cfg, rep)
	if err := rep.err("host prepare pre-checks failed"); err != nil {
		res.Warnings = rep.warnings
		return res, err
	}

	createLogStateDirs(cfg, &res, rep)
	prepareLink(ctx, cfg, r, &res, rep)
	if cfg.Sensor.DisableOffloads {
		prepareOffloads(ctx, cfg, r, &res, rep)
	}
	tuneRingAndChannels(ctx, cfg, r, &res, rep)
	applyIRQAffinity(ctx, cfg, r, hasSystemctl, &res, rep)
	writeSysctls(ctx, cfg, r, &res, rep)

	res.Warnings = rep.warnings
	return res, rep.err("host prepare failed")
}

// Preflight is the error-only form of Inspect, kept for callers that do not
// report the OS, warnings, or applied steps.
func Preflight(ctx context.Context, cfg *model.Config, r execx.Runner) error {
	_, err := Inspect(ctx, cfg, r)
	return err
}

// Prepare is the error-only form of Apply, kept for callers that do not report
// the OS, warnings, or applied steps.
func Prepare(ctx context.Context, cfg *model.Config, r execx.Runner) error {
	_, err := Apply(ctx, cfg, r)
	return err
}

// prepareTargetInterface refuses to proceed when the monitor interface is
// missing or identical to the management interface. This is the safety guard
// that keeps Apply from ever modifying the management link.
func prepareTargetInterface(cfg *model.Config) error {
	monitor := cfg.Sensor.MonitorInterface
	management := cfg.Sensor.ManagementInterface
	if strings.TrimSpace(monitor) == "" {
		return errors.New("host prepare: sensor.monitor_interface must not be empty")
	}
	if monitor == management {
		return fmt.Errorf("host prepare: sensor.monitor_interface %q equals sensor.management_interface; refusing to modify the management interface", monitor)
	}
	return nil
}

// report accumulates independent failures and warnings so a single invocation
// can list every actionable problem instead of stopping at the first one.
type report struct {
	failures []string
	warnings []string
}

func (r *report) failf(format string, args ...any) {
	r.failures = append(r.failures, fmt.Sprintf(format, args...))
}

func (r *report) warnf(format string, args ...any) {
	r.warnings = append(r.warnings, fmt.Sprintf(format, args...))
}

func (r *report) err(prefix string) error {
	if len(r.failures) == 0 {
		return nil
	}
	return fmt.Errorf("%s:\n- %s", prefix, strings.Join(r.failures, "\n- "))
}

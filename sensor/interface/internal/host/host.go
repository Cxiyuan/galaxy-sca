// Package host implements the read-only preflight checks and root preparation
// of the Galaxy SCA collector host.
//
// Every privileged host operation is executed through execx.Runner so callers
// and tests can run the collector without touching the real network. The only
// direct filesystem access is creating and inspecting the configured log/state
// directories; Preflight never modifies them.
package host

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Cxiyuan/galaxy-sca/sensor/interface/internal/execx"
	"github.com/Cxiyuan/galaxy-sca/sensor/interface/internal/model"
)

// Preflight verifies, without modifying the host, that the configured monitor
// interface, offload state, CPU layout, and log/state directories can support
// the dual-fanout collector. It reports every failed check it can reach in one
// error, naming the interface, field, and expected value. Offload features that
// the driver does not expose are skipped rather than treated as failures.
func Preflight(ctx context.Context, cfg *model.Config, r execx.Runner) error {
	if cfg == nil {
		return errors.New("host preflight: nil config")
	}

	rep := &report{}
	checkInterfaceConfig(cfg, rep)
	checkMonitor(ctx, cfg, r, rep)
	checkCPUConfig(ctx, cfg, r, rep)
	checkLogStateDirs(cfg, rep)

	return rep.err("host preflight failed")
}

// Prepare idempotently applies the host-side capture settings: it creates the
// log/state directories, brings the monitor interface up, enables promiscuous
// mode, sets the configured MTU, disables supported offload features, applies
// advisory ring/channel sizing, and writes the required sysctls. The management
// interface is never touched and no interface is ever brought down. Unsupported
// offload features are skipped; ring/channel failures are advisory and never
// abort the remaining steps.
func Prepare(ctx context.Context, cfg *model.Config, r execx.Runner) error {
	if cfg == nil {
		return errors.New("host prepare: nil config")
	}
	if err := prepareTargetInterface(cfg); err != nil {
		return err
	}

	rep := &report{}
	createLogStateDirs(cfg, rep)
	prepareLink(ctx, cfg, r, rep)
	if cfg.Sensor.DisableOffloads {
		prepareOffloads(ctx, cfg, r, rep)
	}
	prepareRingAndChannels(ctx, r, cfg.Sensor.MonitorInterface)
	prepareSysctls(ctx, cfg, r, rep)

	return rep.err("host prepare failed")
}

// prepareTargetInterface refuses to proceed when the monitor interface is
// missing or identical to the management interface. This is the safety guard
// that keeps Prepare from ever modifying the management link.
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

// report accumulates independent failures so a single invocation can list
// every actionable problem instead of stopping at the first one.
type report struct {
	failures []string
}

func (r *report) failf(format string, args ...any) {
	r.failures = append(r.failures, fmt.Sprintf(format, args...))
}

func (r *report) err(prefix string) error {
	if len(r.failures) == 0 {
		return nil
	}
	return fmt.Errorf("%s:\n- %s", prefix, strings.Join(r.failures, "\n- "))
}

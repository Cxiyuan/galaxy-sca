package host

import (
	"context"
	"fmt"
	"strconv"

	"github.com/Cxiyuan/galaxy-sca/sensor/internal/execx"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/model"
)

// prepareLink brings the monitor interface up and applies the configured
// promiscuous mode and MTU. It never touches the management interface and never
// brings a link down.
func prepareLink(ctx context.Context, cfg *model.Config, r execx.Runner, res *Result, rep *report) {
	monitor := cfg.Sensor.MonitorInterface
	before := len(rep.failures)

	if _, err := r.Run(ctx, "ip", "link", "set", "dev", monitor, "up"); err != nil {
		rep.failf("ip link set dev %s up: %v", monitor, err)
	}
	if cfg.Sensor.Promisc {
		if _, err := r.Run(ctx, "ip", "link", "set", "dev", monitor, "promisc", "on"); err != nil {
			rep.failf("ip link set dev %s promisc on: %v", monitor, err)
		}
	}
	if cfg.Sensor.MTU <= 0 {
		rep.failf("sensor.mtu: must be > 0, got %d; skipping ip link set mtu", cfg.Sensor.MTU)
	} else if _, err := r.Run(ctx, "ip", "link", "set", "dev", monitor, "mtu", strconv.Itoa(cfg.Sensor.MTU)); err != nil {
		rep.failf("ip link set dev %s mtu %d: %v", monitor, cfg.Sensor.MTU, err)
	}

	if len(rep.failures) == before {
		res.Applied = append(res.Applied, fmt.Sprintf("configured link %s (up, promisc=%t, mtu=%d)", monitor, cfg.Sensor.Promisc, cfg.Sensor.MTU))
	}
}

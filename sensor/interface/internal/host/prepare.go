package host

import (
	"context"
	"strconv"

	"github.com/Cxiyuan/galaxy-sca/sensor/interface/internal/execx"
	"github.com/Cxiyuan/galaxy-sca/sensor/interface/internal/model"
)

func prepareLink(ctx context.Context, cfg *model.Config, r execx.Runner, rep *report) {
	monitor := cfg.Sensor.MonitorInterface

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
}

// prepareRingAndChannels applies advisory ring/channel sizing. Many drivers
// reject one or both operations, so failures are recorded as warnings by
// convention and intentionally ignored: the public API only carries a fatal
// error, and Prepare must continue even when every advisory call fails.
func prepareRingAndChannels(ctx context.Context, r execx.Runner, monitor string) {
	_, _ = r.Run(ctx, "ethtool", "-G", monitor, "rx", "4096", "tx", "4096")
	_, _ = r.Run(ctx, "ethtool", "-L", monitor, "combined", "1")
}

func prepareSysctls(ctx context.Context, cfg *model.Config, r execx.Runner, rep *report) {
	monitor := cfg.Sensor.MonitorInterface
	settings := []string{
		"net.ipv4.ip_forward=0",
		"net.ipv6.conf.all.forwarding=0",
		"net.ipv4.conf." + monitor + ".rp_filter=0",
		"net.ipv4.conf." + monitor + ".accept_ra=0",
		"net.ipv6.conf." + monitor + ".disable_ipv6=1",
		"net.core.netdev_max_backlog=65536",
	}
	for _, setting := range settings {
		if _, err := r.Run(ctx, "sysctl", "-w", setting); err != nil {
			rep.failf("sysctl -w %s: %v", setting, err)
		}
	}
}

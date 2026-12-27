package host

import (
	"context"
	"strings"

	"github.com/Cxiyuan/galaxy-sca/sensor/internal/execx"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/model"
)

// offloadFeature maps the short name accepted by `ethtool -K` to the names
// printed by `ethtool -k`. The full names cover current ethtool output; the
// short aliases keep compatibility with older output and tool versions.
type offloadFeature struct {
	short string
	names []string
}

var offloadFeatures = []offloadFeature{
	{short: "rx", names: []string{"rx-checksumming", "rx"}},
	{short: "tx", names: []string{"tx-checksumming", "tx"}},
	{short: "sg", names: []string{"scatter-gather", "sg"}},
	{short: "tso", names: []string{"tcp-segmentation-offload", "tso"}},
	{short: "ufo", names: []string{"udp-fragmentation-offload", "ufo"}},
	{short: "gso", names: []string{"generic-segmentation-offload", "gso"}},
	{short: "gro", names: []string{"generic-receive-offload", "gro"}},
	{short: "lro", names: []string{"large-receive-offload", "lro"}},
	{short: "rxvlan", names: []string{"rx-vlan-offload", "rxvlan"}},
	{short: "txvlan", names: []string{"tx-vlan-offload", "txvlan"}},
}

type featureState struct {
	value string
	fixed bool
}

// parseEthtoolFeatures parses `ethtool -k` text output. It tolerates leading
// indentation (sub-features), extra spaces, and state suffixes such as
// "[fixed]". Only the first state token is significant.
func parseEthtoolFeatures(out []byte) map[string]featureState {
	states := make(map[string]featureState)
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		if name == "" || value == "" {
			continue
		}
		fields := strings.Fields(value)
		if len(fields) == 0 {
			continue
		}
		states[name] = featureState{
			value: strings.ToLower(fields[0]),
			fixed: strings.Contains(value, "[fixed]"),
		}
	}
	return states
}

func findFeature(states map[string]featureState, names []string) (string, featureState, bool) {
	for _, name := range names {
		if state, ok := states[name]; ok {
			return name, state, true
		}
	}
	return "", featureState{}, false
}

func checkMonitorOffloads(ctx context.Context, r execx.Runner, monitor string, rep *report) {
	out, err := r.Run(ctx, "ethtool", "-k", monitor)
	if err != nil {
		rep.failf("monitor interface %q: cannot read offload features (ethtool -k %s): %v", monitor, monitor, err)
		return
	}

	states := parseEthtoolFeatures(out)
	for _, feature := range offloadFeatures {
		name, state, ok := findFeature(states, feature.names)
		if !ok {
			// The driver does not expose this feature. Unsupported features
			// are not a failure; there is nothing to disable.
			continue
		}
		switch state.value {
		case "off":
			// Desired state.
		case "on":
			fixed := ""
			if state.fixed {
				fixed = " [fixed]"
			}
			rep.failf("monitor interface %q: offload feature %s (%s) is on%s, expected off", monitor, feature.short, name, fixed)
		default:
			rep.failf("monitor interface %q: offload feature %s (%s) has state %q, expected on or off", monitor, feature.short, name, state.value)
		}
	}
}

func prepareOffloads(ctx context.Context, cfg *model.Config, r execx.Runner, res *Result, rep *report) {
	monitor := cfg.Sensor.MonitorInterface
	before := len(rep.failures)

	out, err := r.Run(ctx, "ethtool", "-k", monitor)
	if err != nil {
		rep.failf("ethtool -k %s: %v", monitor, err)
		return
	}

	states := parseEthtoolFeatures(out)
	for _, feature := range offloadFeatures {
		name, state, ok := findFeature(states, feature.names)
		if !ok {
			// Missing on this driver: nothing to disable.
			continue
		}
		if state.fixed {
			// Fixed features cannot be changed with ethtool -K. An already-off
			// fixed feature satisfies the contract; a fixed-on feature is a
			// real host incompatibility, and Preflight reports it too.
			if state.value != "off" {
				rep.failf("ethtool -K %s %s off: feature %s is %q and marked [fixed]; cannot disable", monitor, feature.short, name, state.value)
			}
			continue
		}
		if _, err := r.Run(ctx, "ethtool", "-K", monitor, feature.short, "off"); err != nil {
			rep.failf("ethtool -K %s %s off: %v", monitor, feature.short, err)
		}
	}

	if len(rep.failures) == before {
		res.Applied = append(res.Applied, "offloads disabled on "+monitor)
	}
}

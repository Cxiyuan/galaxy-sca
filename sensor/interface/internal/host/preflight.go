package host

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/Cxiyuan/galaxy-sca/sensor/internal/execx"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/model"
)

func checkInterfaceConfig(cfg *model.Config, rep *report) {
	monitor := cfg.Sensor.MonitorInterface
	management := cfg.Sensor.ManagementInterface

	if strings.TrimSpace(monitor) == "" {
		rep.failf("sensor.monitor_interface: must not be empty")
	}
	if strings.TrimSpace(management) == "" {
		rep.failf("sensor.management_interface: must not be empty")
	}
	if monitor != "" && monitor == management {
		rep.failf("sensor.monitor_interface: %q equals sensor.management_interface; expected distinct interfaces", monitor)
	}
}

// checkMonitor runs the interface-dependent read-only checks. Address and
// offload checks are skipped when the link cannot be read, because those
// commands would only repeat the same failure; the route check is independent
// and always runs.
func checkMonitor(ctx context.Context, cfg *model.Config, r execx.Runner, rep *report) {
	monitor := cfg.Sensor.MonitorInterface
	if strings.TrimSpace(monitor) == "" {
		return
	}

	linkOK := checkMonitorLink(ctx, cfg, r, monitor, rep)
	if linkOK {
		checkMonitorAddresses(ctx, r, monitor, rep)
		if cfg.Sensor.DisableOffloads {
			checkMonitorOffloads(ctx, r, monitor, rep)
		}
	}
	checkDefaultRoute(ctx, r, monitor, rep)
}

type linkInfo struct {
	IfName      string   `json:"ifname"`
	MTU         int      `json:"mtu"`
	OperState   string   `json:"operstate"`
	Promiscuity int      `json:"promiscuity"`
	Flags       []string `json:"flags"`
}

// promiscuous accepts either the promiscuity counter or the PROMISC link
// flag. Plain `ip -j link show` (without -d) only exposes the flag, while
// newer/detailed iproute2 output also reports promiscuity.
func (l linkInfo) promiscuous() bool {
	if l.Promiscuity > 0 {
		return true
	}
	for _, flag := range l.Flags {
		if strings.EqualFold(flag, "PROMISC") {
			return true
		}
	}
	return false
}

func checkMonitorLink(ctx context.Context, cfg *model.Config, r execx.Runner, monitor string, rep *report) bool {
	out, err := r.Run(ctx, "ip", "-j", "link", "show", "dev", monitor)
	if err != nil {
		rep.failf("monitor interface %q: cannot read link state (ip -j link show dev %s): %v", monitor, monitor, err)
		return false
	}

	var links []linkInfo
	if err := decodeIPJSON(out, &links); err != nil {
		rep.failf("monitor interface %q: cannot parse ip -j link show dev %s output: %v", monitor, monitor, err)
		return false
	}
	if len(links) == 0 {
		rep.failf("monitor interface %q: not found; expected an existing link", monitor)
		return false
	}

	link := links[0]
	if link.IfName != "" && link.IfName != monitor {
		rep.failf("monitor interface %q: ip reported ifname %q; expected %q", monitor, link.IfName, monitor)
	}

	if cfg.Sensor.MTU <= 0 {
		rep.failf("sensor.mtu: must be > 0, got %d", cfg.Sensor.MTU)
	} else if link.MTU != cfg.Sensor.MTU {
		rep.failf("monitor interface %q: mtu is %d, expected sensor.mtu=%d", monitor, link.MTU, cfg.Sensor.MTU)
	}

	if cfg.Sensor.Promisc && !link.promiscuous() {
		rep.failf("monitor interface %q: not in promiscuous mode, expected PROMISC flag or promiscuity > 0", monitor)
	}

	switch strings.ToUpper(link.OperState) {
	case "UP", "UNKNOWN":
		// UP is the normal case; UNKNOWN is normal for virtual links whose
		// driver does not report carrier state.
	default:
		rep.failf("monitor interface %q: operstate is %q, expected UP or UNKNOWN", monitor, link.OperState)
	}

	return true
}

type addrInfo struct {
	IfName   string `json:"ifname"`
	AddrInfo []struct {
		Family    string `json:"family"`
		Local     string `json:"local"`
		PrefixLen int    `json:"prefixlen"`
		Scope     string `json:"scope"`
	} `json:"addr_info"`
}

func checkMonitorAddresses(ctx context.Context, r execx.Runner, monitor string, rep *report) {
	out, err := r.Run(ctx, "ip", "-j", "addr", "show", "dev", monitor)
	if err != nil {
		rep.failf("monitor interface %q: cannot read addresses (ip -j addr show dev %s): %v", monitor, monitor, err)
		return
	}

	var addrs []addrInfo
	if err := decodeIPJSON(out, &addrs); err != nil {
		rep.failf("monitor interface %q: cannot parse ip -j addr show dev %s output: %v", monitor, monitor, err)
		return
	}

	var found []string
	for _, entry := range addrs {
		for _, addr := range entry.AddrInfo {
			if addr.Family != "inet" && addr.Family != "inet6" {
				continue
			}
			text := addr.Local
			if text == "" {
				text = "<unknown>"
			}
			if addr.PrefixLen > 0 {
				text += "/" + strconv.Itoa(addr.PrefixLen)
			}
			found = append(found, addr.Family+" "+text)
		}
	}
	if len(found) > 0 {
		rep.failf("monitor interface %q: has IPv4/IPv6 addresses (%s), expected no L3 addresses", monitor, strings.Join(found, ", "))
	}
}

type routeInfo struct {
	Dst      string `json:"dst"`
	Gateway  string `json:"gateway"`
	Dev      string `json:"dev"`
	Nexthops []struct {
		Gateway string `json:"gateway"`
		Dev     string `json:"dev"`
	} `json:"nexthops"`
}

func checkDefaultRoute(ctx context.Context, r execx.Runner, monitor string, rep *report) {
	out, err := r.Run(ctx, "ip", "-j", "route", "show", "default")
	if err != nil {
		rep.failf("cannot read default routes (ip -j route show default): %v; expected no default route via monitor %q", err, monitor)
		return
	}

	var routes []routeInfo
	if err := decodeIPJSON(out, &routes); err != nil {
		rep.failf("cannot parse ip -j route show default output: %v", err)
		return
	}

	for _, route := range routes {
		matched := route.Dev == monitor
		gateway := route.Gateway
		for _, nh := range route.Nexthops {
			if nh.Dev == monitor {
				matched = true
			}
			if gateway == "" {
				gateway = nh.Gateway
			}
		}
		if !matched {
			continue
		}
		if gateway != "" {
			rep.failf("monitor interface %q: default route points at it (gateway %s), expected no default route via the monitor interface", monitor, gateway)
		} else {
			rep.failf("monitor interface %q: default route points at it, expected no default route via the monitor interface", monitor)
		}
	}
}

// decodeIPJSON accepts the JSON array emitted by iproute2 as well as a single
// object (some iproute2 releases emit an object for scalar queries) and decodes
// either into the destination slice.
func decodeIPJSON(data []byte, dst any) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return fmt.Errorf("empty JSON output")
	}
	switch trimmed[0] {
	case '[':
		return json.Unmarshal(trimmed, dst)
	case '{':
		wrapped := make([]byte, 0, len(trimmed)+2)
		wrapped = append(wrapped, '[')
		wrapped = append(wrapped, trimmed...)
		wrapped = append(wrapped, ']')
		return json.Unmarshal(wrapped, dst)
	default:
		return fmt.Errorf("unexpected JSON output starting with %q", trimmed[0])
	}
}

func checkCPUConfig(cfg *model.Config, hostCPUs []int, rep *report) {
	cpu := cfg.Capture.CPU

	if cfg.Capture.Workers < 1 {
		rep.failf("capture.workers: must be >= 1, got %d", cfg.Capture.Workers)
	}
	if len(cpu.Zeek) != cfg.Capture.Workers {
		rep.failf("capture.cpu.zeek: has %d CPUs, expected capture.workers=%d", len(cpu.Zeek), cfg.Capture.Workers)
	}
	if len(cpu.Suricata) != cfg.Capture.Workers {
		rep.failf("capture.cpu.suricata: has %d CPUs, expected capture.workers=%d", len(cpu.Suricata), cfg.Capture.Workers)
	}
	if len(cfg.Capture.IRQCPUs) == 0 {
		rep.failf("capture.irq_cpus: must not be empty; expected at least one CPU for monitor interface IRQs")
	}

	groups := []struct {
		field string
		cpus  []int
	}{
		{field: "capture.cpu.management", cpus: cpu.Management},
		{field: "capture.cpu.zeek", cpus: cpu.Zeek},
		{field: "capture.cpu.suricata", cpus: cpu.Suricata},
		{field: "capture.irq_cpus", cpus: cfg.Capture.IRQCPUs},
	}

	existing := make(map[int]bool, len(hostCPUs))
	for _, id := range hostCPUs {
		existing[id] = true
	}
	checkExistence := len(hostCPUs) > 0

	checked := make(map[int]bool)
	for _, group := range groups {
		for _, id := range group.cpus {
			if id < 0 {
				rep.failf("%s: CPU ID %d is invalid, expected >= 0", group.field, id)
				continue
			}
			if checked[id] {
				continue
			}
			checked[id] = true
			if checkExistence && !existing[id] {
				rep.failf("%s: CPU %d does not exist (not listed in %s)", group.field, id, cpuRoot)
			}
		}
	}

	// The three capture groups must be disjoint. IRQ CPUs are allowed to
	// overlap the management group, matching the reference deployment.
	owners := make(map[int][]string)
	for _, group := range groups[:3] {
		for _, id := range group.cpus {
			if id < 0 {
				continue
			}
			owners[id] = appendUnique(owners[id], group.field)
		}
	}
	ids := make([]int, 0, len(owners))
	for id := range owners {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	for _, id := range ids {
		if len(owners[id]) > 1 {
			rep.failf("CPU %d is assigned to multiple CPU groups (%s), expected disjoint capture.cpu.management, capture.cpu.zeek, and capture.cpu.suricata", id, strings.Join(owners[id], ", "))
		}
	}

	// IRQ CPUs may share the management reservation, but must never overlap a
	// Zeek or Suricata worker CPU: interrupt processing on a worker core adds
	// jitter to the capture pipeline.
	workerOwner := make(map[int]string)
	for _, group := range groups[1:3] {
		for _, id := range group.cpus {
			if id >= 0 {
				workerOwner[id] = group.field
			}
		}
	}
	seenIRQ := make(map[int]bool, len(cfg.Capture.IRQCPUs))
	for _, id := range cfg.Capture.IRQCPUs {
		if seenIRQ[id] {
			rep.failf("capture.irq_cpus: duplicate CPU ID %d", id)
			continue
		}
		seenIRQ[id] = true
		if group, ok := workerOwner[id]; ok {
			rep.failf("capture.irq_cpus: CPU %d is also assigned to %s; IRQ CPUs must be disjoint from worker CPUs", id, group)
		}
	}
}

func appendUnique(list []string, value string) []string {
	for _, existing := range list {
		if existing == value {
			return list
		}
	}
	return append(list, value)
}

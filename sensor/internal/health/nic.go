package health

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// nicDropMarkers select the per-queue and aggregate counters that indicate
// packet loss below the capture engines. Matching is case-insensitive and
// substring-based; "no_buffer" covers the ixgbe-style name.
var nicDropMarkers = []string{
	"drop",
	"miss",
	"err",
	"nobuf",
	"no_buffer",
	"over",
	"fifo",
}

// collectNIC reads driver statistics for the monitor interface. ethtool -S is
// read-only and does not touch the capture path.
func (c *Collector) collectNIC(ctx context.Context, report *Report) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	iface := c.cfg.Sensor.MonitorInterface
	report.NIC.Interface = iface

	if strings.TrimSpace(iface) == "" {
		nicFailed(report, errors.New("sensor.monitor_interface is not configured"))
		return nil
	}
	if c.run == nil {
		nicFailed(report, errors.New("no command runner configured"))
		return nil
	}

	output, err := c.run.Run(ctx, "ethtool", "-S", iface)
	if err != nil {
		if global := globalError(ctx, err); global != nil {
			return global
		}
		nicFailed(report, err)
		return nil
	}

	drops, issues, err := parseEthtoolStats(output)
	if err != nil {
		nicFailed(report, err)
		return nil
	}
	report.NIC.Drops = drops
	if len(issues) > 0 {
		report.NIC.Err = strings.Join(issues, "; ")
		for _, issue := range issues {
			report.Errors = append(report.Errors, "nic: "+issue)
		}
	}

	return nil
}

func nicFailed(report *Report, err error) {
	report.NIC.Err = err.Error()
	report.Errors = append(report.Errors, "nic: "+err.Error())
	if report.NIC.Drops == nil {
		report.NIC.Drops = make(map[string]int64)
	}
}

// parseEthtoolStats parses `ethtool -S` output ("key: value" lines) and keeps
// counters whose names look drop-, miss-, error-, buffer-, overflow-, or
// FIFO-related. Lines without a colon are ignored. When the output exposes no
// such counter at all, the result carries an issue: a driver that reports no
// drop counters leaves the snapshot incomplete and must not look healthy. If
// matching counters exist but none of them parse, the per-counter issues are
// kept and a second issue says that no counter could be read.
func parseEthtoolStats(data []byte) (map[string]int64, []string, error) {
	drops := make(map[string]int64)
	var issues []string
	matched := false

	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		key := strings.TrimSpace(line[:colon])
		value := strings.TrimSpace(line[colon+1:])
		if key == "" || !isNICDropCounter(key) {
			continue
		}
		matched = true
		parsed, err := parseCounterValue(value)
		if err != nil {
			issues = append(issues, fmt.Sprintf("counter %s: %v", key, err))
			continue
		}
		drops[key] = parsed
	}

	if err := scanner.Err(); err != nil {
		return drops, issues, fmt.Errorf("scan ethtool output: %w", err)
	}

	switch {
	case !matched:
		issues = append(issues, "no drop/miss/error counters found in ethtool -S output")
	case len(drops) == 0:
		issues = append(issues, "no parsable drop/miss/error counters in ethtool -S output")
	}

	return drops, issues, nil
}

func isNICDropCounter(key string) bool {
	lower := strings.ToLower(key)
	for _, marker := range nicDropMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}

	return false
}

func parseCounterValue(value string) (int64, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, errors.New("empty counter value")
	}
	if strings.HasPrefix(value, "0x") || strings.HasPrefix(value, "0X") {
		if parsed, err := strconv.ParseUint(value[2:], 16, 64); err == nil {
			return int64(parsed), nil
		}
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid counter value %q", value)
	}

	return parsed, nil
}

package health

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

// suricataCounterKeys are the dump-counters names summarized in Report.
var suricataCounterKeys = []string{
	"capture.kernel_packets",
	"capture.kernel_drops",
	"capture.errors",
	"decoder.afpacket.trunc_pkt",
	"tcp.reassembly_gap",
}

// collectSuricata asks the running Suricata process for its counters through
// the Compose service. suricatasc is queried with dump-counters because the
// EVE stats stream is disabled by the image contract.
func (c *Collector) collectSuricata(ctx context.Context, report *Report) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.run == nil {
		suricataFailed(report, errors.New("no command runner configured"))
		return nil
	}

	composeFile := filepath.Join(c.cfg.Logs.State, "rendered", "docker-compose.yaml")
	output, err := c.run.Run(ctx, "docker", "compose", "-f", composeFile, "exec", "-T", "suricata", "suricatasc", "-c", "dump-counters")
	if err != nil {
		if global := globalError(ctx, err); global != nil {
			return global
		}
		suricataFailed(report, err)
		return nil
	}

	values, issues, err := parseSuricataCounters(output)
	if err != nil {
		suricataFailed(report, fmt.Errorf("suricatasc dump-counters: %w", err))
		return nil
	}

	report.Suricata.Available = true
	report.Suricata.KernelPackets = values["capture.kernel_packets"]
	report.Suricata.KernelDrops = values["capture.kernel_drops"]
	report.Suricata.Errors = values["capture.errors"]
	report.Suricata.TruncPkt = values["decoder.afpacket.trunc_pkt"]
	report.Suricata.ReassemblyGaps = values["tcp.reassembly_gap"]

	for _, issue := range issues {
		report.Errors = append(report.Errors, "suricata: "+issue)
	}

	return nil
}

func suricataFailed(report *Report, err error) {
	report.Suricata.Available = false
	report.Suricata.Err = err.Error()
	report.Errors = append(report.Errors, "suricata: "+err.Error())
}

// parseSuricataCounters accepts either a top-level counter map or the
// suricatasc envelope {"message": {...}, "return": "OK"}. Keys are found both
// as flat dotted names and as nested maps (capture -> kernel_packets). Missing
// counters are returned as zero with a note, not as an error.
func parseSuricataCounters(data []byte) (map[string]int64, []string, error) {
	payload := bytes.TrimSpace(data)
	if len(payload) == 0 {
		return nil, nil, errors.New("empty output")
	}
	// Some suricatasc builds print a short diagnostic before the JSON body.
	if payload[0] != '{' {
		if start := bytes.IndexByte(payload, '{'); start >= 0 {
			payload = payload[start:]
		}
	}

	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()

	var root any
	if err := decoder.Decode(&root); err != nil {
		return nil, nil, err
	}

	object, ok := root.(map[string]any)
	if !ok {
		return nil, nil, fmt.Errorf("unexpected top-level JSON type %T", root)
	}
	if result, ok := object["return"].(string); ok && !strings.EqualFold(result, "OK") {
		return nil, nil, fmt.Errorf("suricatasc returned %q", result)
	}

	values := make(map[string]int64, len(suricataCounterKeys))
	var issues []string

	for _, key := range suricataCounterKeys {
		raw, found := lookupSuricataCounter(object, key)
		if !found {
			values[key] = 0
			issues = append(issues, fmt.Sprintf("counter %s not found", key))
			continue
		}
		value, err := counterInt64(raw)
		if err != nil {
			values[key] = 0
			issues = append(issues, fmt.Sprintf("counter %s: %v", key, err))
			continue
		}
		values[key] = value
	}

	return values, issues, nil
}

// lookupSuricataCounter tries a flat key first (for example
// "capture.kernel_drops"), then resolves the dotted key as a nested path under
// any map in the tree (including the message envelope).
func lookupSuricataCounter(object map[string]any, key string) (any, bool) {
	if value, ok := findMapKey(object, key); ok {
		return value, true
	}

	return findNestedPath(object, strings.Split(key, "."))
}

func findMapKey(node any, key string) (any, bool) {
	switch value := node.(type) {
	case map[string]any:
		if found, ok := value[key]; ok {
			return found, true
		}
		for _, child := range value {
			if found, ok := findMapKey(child, key); ok {
				return found, true
			}
		}
	case []any:
		for _, child := range value {
			if found, ok := findMapKey(child, key); ok {
				return found, true
			}
		}
	}

	return nil, false
}

func findNestedPath(node any, parts []string) (any, bool) {
	switch value := node.(type) {
	case map[string]any:
		if found, ok := resolveMapPath(value, parts); ok {
			return found, true
		}
		for _, child := range value {
			if found, ok := findNestedPath(child, parts); ok {
				return found, true
			}
		}
	case []any:
		for _, child := range value {
			if found, ok := findNestedPath(child, parts); ok {
				return found, true
			}
		}
	}

	return nil, false
}

func resolveMapPath(object map[string]any, parts []string) (any, bool) {
	var current any = object
	for _, part := range parts {
		next, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		current, ok = next[part]
		if !ok {
			return nil, false
		}
	}

	return current, true
}

func counterInt64(value any) (int64, error) {
	switch number := value.(type) {
	case json.Number:
		if parsed, err := number.Int64(); err == nil {
			return parsed, nil
		}
		parsed, err := number.Float64()
		if err != nil {
			return 0, fmt.Errorf("invalid number %s", number.String())
		}
		return int64(parsed), nil
	case float64:
		return int64(number), nil
	case int:
		return int64(number), nil
	case int64:
		return number, nil
	case string:
		text := strings.TrimSpace(number)
		if parsed, err := strconv.ParseInt(text, 10, 64); err == nil {
			return parsed, nil
		}
		parsed, err := strconv.ParseFloat(text, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid numeric string %q", number)
		}
		return int64(parsed), nil
	default:
		return 0, fmt.Errorf("unexpected value type %T", value)
	}
}

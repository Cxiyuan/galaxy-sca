package health

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const captureLossFile = "capture_loss.log"

// captureLossRecord is the most recent parsable row of capture_loss.log.
type captureLossRecord struct {
	percentLost float64
	gaps        int64
	acks        int64
}

// collectZeek reads the newest capture_loss log. It never asks Zeek anything;
// capture_loss.log is periodically rotated by Zeek, so the live file wins and
// a rotated capture_loss*.log is used when the live file is absent.
func (c *Collector) collectZeek(ctx context.Context, report *Report) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	logDir := strings.TrimSpace(c.cfg.Logs.Zeek)
	if logDir == "" {
		zeekFailed(report, errors.New("logs.zeek is not configured"))
		return nil
	}

	// Zeekctl writes live logs under SpoolDir/<node> and exposes them through
	// LogDir/current. In the container, current is an absolute symlink to
	// /var/lib/zeek/...; on the host that target does not exist, so also scan
	// the host-owned spool tree (commonly .../zeek/spool/logger-1).
	roots := []string{logDir}
	if state := strings.TrimSpace(c.cfg.Logs.State); state != "" {
		roots = append(roots, filepath.Join(state, "zeek", "spool"))
	}

	path, err := findCaptureLoss(roots)
	if err != nil {
		zeekFailed(report, err)
		return nil
	}
	report.Zeek.Source = path

	data, err := readCaptureLoss(path)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		zeekFailed(report, fmt.Errorf("read %s: %w", path, err))
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	record, warnings, err := parseCaptureLoss(data)
	if err != nil {
		message := err.Error()
		if len(warnings) > 0 {
			message += "; " + strings.Join(warnings, "; ")
		}
		zeekFailed(report, fmt.Errorf("%s: %s", path, message))
		return nil
	}
	if len(warnings) > 0 {
		report.Zeek.Err = strings.Join(warnings, "; ")
		for _, warning := range warnings {
			report.Errors = append(report.Errors, "zeek: "+warning)
		}
	}

	report.Zeek.Available = true
	report.Zeek.PercentLost = record.percentLost
	report.Zeek.Gaps = record.gaps
	report.Zeek.Acks = record.acks

	return nil
}

func zeekFailed(report *Report, err error) {
	report.Zeek.Available = false
	report.Zeek.Err = err.Error()
	report.Errors = append(report.Errors, "zeek: "+err.Error())
}

// findCaptureLoss walks every root and returns the newest capture_loss file.
// It accepts the live capture_loss.log, Zeek's rotated capture_loss*.log
// archives (including date directories), and gzip-compressed .log.gz files.
// Symlinks are skipped: LogDir/current in the container points at an absolute
// /var/lib/zeek path that is not valid on the host, while the state spool root
// contains the same files directly.
func findCaptureLoss(roots []string) (string, error) {
	var (
		best        string
		bestTime    time.Time
		searchedAny bool
	)

	for _, root := range roots {
		root = strings.TrimSpace(root)
		if root == "" {
			continue
		}
		info, err := os.Stat(root)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return "", fmt.Errorf("stat capture_loss root %s: %w", root, err)
		}
		if !info.IsDir() {
			continue
		}
		searchedAny = true

		walkErr := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				//nolint:nilerr // best-effort scan: skip an unreadable subtree; another root may contain the log
				return nil
			}
			if entry.IsDir() {
				return nil
			}
			if entry.Type()&fs.ModeSymlink != 0 {
				return nil
			}
			name := entry.Name()
			if !strings.HasPrefix(name, "capture_loss") {
				return nil
			}
			if !strings.HasSuffix(name, ".log") && !strings.HasSuffix(name, ".log.gz") {
				return nil
			}
			info, err := entry.Info()
			if err != nil {
				//nolint:nilerr // best-effort scan: skip an unreadable candidate file
				return nil
			}
			modTime := info.ModTime()
			if best == "" || modTime.After(bestTime) ||
				(modTime.Equal(bestTime) && path > best) {
				best = path
				bestTime = modTime
			}
			return nil
		})
		if walkErr != nil {
			return "", fmt.Errorf("walk capture_loss root %s: %w", root, walkErr)
		}
	}

	if best != "" {
		return best, nil
	}
	if !searchedAny {
		return "", fmt.Errorf("no capture_loss root exists: %s", strings.Join(roots, ", "))
	}
	return "", fmt.Errorf("no %s, rotated capture_loss*.log, or capture_loss*.log.gz under %s",
		captureLossFile, strings.Join(roots, ", "))
}

// readCaptureLoss reads a plain TSV or gzip-compressed rotated capture_loss
// file. Zeek archives rotated logs as .log.gz by default.
func readCaptureLoss(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if !strings.HasSuffix(path, ".gz") {
		return data, nil
	}

	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("open gzip: %w", err)
	}
	defer zr.Close()
	decoded, err := io.ReadAll(zr)
	if err != nil {
		return nil, fmt.Errorf("decompress gzip: %w", err)
	}
	return decoded, nil
}

// parseCaptureLoss parses Zeek TSV, keeps the last parsable data row, and
// returns human-readable warnings for empty or malformed rows. It returns an
// error when the header is missing required fields or when no data row can be
// parsed. Bad rows never panic.
func parseCaptureLoss(data []byte) (captureLossRecord, []string, error) {
	var (
		record   captureLossRecord
		warnings []string
		fields   []string
		found    bool
		lineNo   int
	)

	sep := "\t"
	lostIdx, gapsIdx, acksIdx := -1, -1, -1

	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)

	for scanner.Scan() {
		lineNo++
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}

		if strings.HasPrefix(line, "#") {
			switch {
			case strings.HasPrefix(line, "#separator"):
				sep = parseCaptureLossSeparator(line)
			case strings.HasPrefix(line, "#fields"):
				header := strings.Split(line, sep)
				if len(header) < 2 {
					return record, warnings, fmt.Errorf("line %d: #fields header has no fields", lineNo)
				}
				fields = make([]string, 0, len(header)-1)
				for _, field := range header[1:] {
					fields = append(fields, strings.TrimSpace(field))
				}
				lostIdx = fieldIndex(fields, "percent_lost")
				gapsIdx = fieldIndex(fields, "gaps")
				acksIdx = fieldIndex(fields, "acks")
				var missing []string
				if lostIdx < 0 {
					missing = append(missing, "percent_lost")
				}
				if gapsIdx < 0 {
					missing = append(missing, "gaps")
				}
				if acksIdx < 0 {
					missing = append(missing, "acks")
				}
				if len(missing) > 0 {
					return record, warnings, fmt.Errorf("missing required field(s): %s", strings.Join(missing, ", "))
				}
			}
			continue
		}

		if fields == nil {
			warnings = append(warnings, fmt.Sprintf("line %d: data row before #fields", lineNo))
			continue
		}

		values := strings.Split(line, sep)
		if len(values) != len(fields) {
			warnings = append(warnings, fmt.Sprintf("line %d: got %d fields, want %d", lineNo, len(values), len(fields)))
			continue
		}

		percentLost, err := parseZeekFloat(values[lostIdx])
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("line %d: percent_lost: %v", lineNo, err))
			continue
		}
		gaps, err := parseZeekInt(values[gapsIdx])
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("line %d: gaps: %v", lineNo, err))
			continue
		}
		acks, err := parseZeekInt(values[acksIdx])
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("line %d: acks: %v", lineNo, err))
			continue
		}

		record = captureLossRecord{percentLost: percentLost, gaps: gaps, acks: acks}
		found = true
	}

	if err := scanner.Err(); err != nil {
		return record, warnings, fmt.Errorf("scan capture_loss: %w", err)
	}
	if fields == nil {
		return record, warnings, errors.New("missing #fields header")
	}
	if !found {
		return record, warnings, errors.New("no data rows")
	}

	return record, warnings, nil
}

// parseCaptureLossSeparator decodes the "#separator" directive. Zeek writes
// tab as the escape sequence \x09, but accept a literal separator as well.
func parseCaptureLossSeparator(line string) string {
	rest := strings.TrimPrefix(line, "#separator")
	rest = strings.TrimLeft(rest, " ")
	if rest == "" {
		return "\t"
	}
	if sep := decodeZeekEscapes(rest); sep != "" {
		return sep
	}

	return "\t"
}

// decodeZeekEscapes expands the small escape vocabulary used in Zeek ASCII
// headers (for example \x09).
func decodeZeekEscapes(value string) string {
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] != '\\' || i+1 >= len(value) {
			b.WriteByte(value[i])
			continue
		}
		switch value[i+1] {
		case 'x':
			if i+3 < len(value) {
				if parsed, err := strconv.ParseUint(value[i+2:i+4], 16, 8); err == nil {
					b.WriteByte(byte(parsed))
					i += 3
					continue
				}
			}
			b.WriteByte(value[i])
		case 't':
			b.WriteByte('\t')
			i++
		case 'n':
			b.WriteByte('\n')
			i++
		case 'r':
			b.WriteByte('\r')
			i++
		case '\\':
			b.WriteByte('\\')
			i++
		default:
			b.WriteByte(value[i])
		}
	}

	return b.String()
}

func fieldIndex(fields []string, name string) int {
	for i, field := range fields {
		if field == name {
			return i
		}
	}

	return -1
}

// parseZeekFloat parses a finite float. strconv.ParseFloat accepts "NaN" and
// signed infinities; those must be rejected because NaN defeats the threshold
// comparisons (every comparison with NaN is false) and neither value can be
// represented in the JSON report.
func parseZeekFloat(value string) (float64, error) {
	value = strings.TrimSpace(value)
	if value == "-" || value == "(empty)" {
		return 0, nil
	}
	parsed, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid float %q", value)
	}
	if math.IsNaN(parsed) || math.IsInf(parsed, 0) {
		return 0, fmt.Errorf("invalid float %q: not finite", value)
	}

	return parsed, nil
}

func parseZeekInt(value string) (int64, error) {
	value = strings.TrimSpace(value)
	if value == "-" || value == "(empty)" {
		return 0, nil
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid integer %q", value)
	}

	return parsed, nil
}

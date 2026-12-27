// Package backend implements the data plane behind the galaxy-console HTTP
// API: read-only configuration, health, container, and log access plus the
// validated, atomic configuration save.
//
// It reuses the collector's internal packages for configuration loading,
// health collection, Compose rendering, and container status, so the console
// and the CLI share a single source of truth. Filesystem and command access is
// confined here; the server package only sees plain values and interfaces.
package backend

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/Cxiyuan/galaxy-sca/sensor/internal/execx"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/health"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/model"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/runtime"
)

// Command timeouts. The overview timeout covers its whole collection; the
// per-endpoint bounds keep a hung Docker or ethtool invocation from holding a
// request open indefinitely (which WriteTimeout alone does not cancel).
const (
	overviewTimeout = 10 * time.Second
	statusTimeout   = 10 * time.Second
	logsTimeout     = 30 * time.Second
)

// Options configures a Backend.
type Options struct {
	// ConfigPath is the collector YAML file served by the API.
	ConfigPath string

	// CollectorBin is the resolved galaxy-collector path. It may be empty
	// when the binary was not found; jobs reject actions in that case.
	CollectorBin string

	// CollectorAvailable reports whether CollectorBin is executable.
	CollectorAvailable bool

	// Runner executes host commands. Tests inject a fake; nil selects
	// execx.OSRunner.
	Runner execx.Runner
}

// Backend serves configuration, health, container, and overview data.
type Backend struct {
	configPath         string
	collectorBin       string
	collectorAvailable bool
	runner             execx.Runner

	// saveMu serializes configuration saves so concurrent PUTs cannot
	// interleave backups and replacements.
	saveMu sync.Mutex
}

// New returns a Backend. It performs no I/O.
func New(opts Options) *Backend {
	runner := opts.Runner
	if runner == nil {
		runner = execx.OSRunner{}
	}

	return &Backend{
		configPath:         opts.ConfigPath,
		collectorBin:       opts.CollectorBin,
		collectorAvailable: opts.CollectorAvailable,
		runner:             runner,
	}
}

// Info describes static process configuration for the session endpoint.
type Info struct {
	ConfigPath         string
	CollectorBin       string
	CollectorAvailable bool
}

// Info returns the static process information exposed by /api/v1/session.
func (b *Backend) Info() Info {
	return Info{
		ConfigPath:         b.configPath,
		CollectorBin:       b.collectorBin,
		CollectorAvailable: b.collectorAvailable,
	}
}

// ConfigSummary is the compact configuration view shown on the overview page.
// It mirrors the fields fixed by the console contract.
type ConfigSummary struct {
	SensorName          string  `json:"sensor_name"`
	MonitorInterface    string  `json:"monitor_interface"`
	ManagementInterface string  `json:"management_interface"`
	MTU                 int     `json:"mtu"`
	Workers             int     `json:"workers"`
	ZeekFanoutID        int     `json:"zeek_fanout_id"`
	SuricataFanoutID    int     `json:"suricata_fanout_id"`
	ZeekImage           string  `json:"zeek_image"`
	SuricataImage       string  `json:"suricata_image"`
	StateDir            string  `json:"state_dir"`
	LogRoot             string  `json:"log_root"`
	CaptureLossWarnPct  float64 `json:"capture_loss_warn_pct"`
	CaptureLossCritPct  float64 `json:"capture_loss_crit_pct"`
}

// Overview is the collection result for GET /api/v1/overview. Per-source
// failures are recorded in the *Error fields; the endpoint still answers 200.
type Overview struct {
	Timestamp       time.Time
	ConfigPath      string
	ConfigValid     bool
	ConfigError     string
	ConfigSummary   *ConfigSummary
	Status          *health.Report
	StatusError     string
	Containers      []runtime.ContainerStatus
	ContainersError string
}

// Status collects a health snapshot. A missing or invalid configuration is
// reported as an error because health collection depends on it.
func (b *Backend) Status(ctx context.Context) (health.Report, error) {
	cfg, err := b.configOrError()
	if err != nil {
		return health.Report{}, err
	}

	ctx, cancel := context.WithTimeout(ctx, statusTimeout)
	defer cancel()

	report, err := health.New(cfg, b.runner).Collect(ctx)
	if err != nil {
		return report, err
	}

	return sanitizeReport(report), nil
}

// Containers lists the Compose-managed containers.
func (b *Backend) Containers(ctx context.Context) ([]runtime.ContainerStatus, error) {
	cfg, err := b.configOrError()
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, statusTimeout)
	defer cancel()

	return runtime.New(cfg, b.runner).Status(ctx)
}

// Logs returns the tail of one service's Compose logs.
func (b *Backend) Logs(ctx context.Context, service string, tail int) (string, error) {
	cfg, err := b.configOrError()
	if err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(ctx, logsTimeout)
	defer cancel()

	out, err := runtime.New(cfg, b.runner).Logs(ctx, service, tail)
	if err != nil {
		return "", err
	}

	return string(out), nil
}

// Overview collects configuration, health, and container state. The
// configuration is read first (health and container commands need the state
// directory and interfaces); the two command-heavy sources then run in
// parallel under one 10-second deadline.
func (b *Backend) Overview(ctx context.Context) Overview {
	ctx, cancel := context.WithTimeout(ctx, overviewTimeout)
	defer cancel()

	overview := Overview{
		Timestamp:  time.Now().UTC().Truncate(time.Second),
		ConfigPath: b.configPath,
	}

	view := b.Config()
	overview.ConfigValid = view.Valid
	overview.ConfigError = view.Error
	if !view.Valid {
		reason := view.Error
		if reason == "" {
			reason = "configuration is invalid"
		}
		overview.StatusError = reason
		overview.ContainersError = reason
		return overview
	}

	cfg := view.Config
	overview.ConfigSummary = summarizeConfig(cfg)

	var (
		wg            sync.WaitGroup
		status        health.Report
		statusErr     error
		containers    []runtime.ContainerStatus
		containersErr error
	)

	wg.Add(2)
	go func() {
		defer wg.Done()
		status, statusErr = health.New(cfg, b.runner).Collect(ctx)
	}()
	go func() {
		defer wg.Done()
		containers, containersErr = runtime.New(cfg, b.runner).Status(ctx)
	}()
	wg.Wait()

	if statusErr != nil {
		overview.StatusError = statusErr.Error()
	} else {
		status = sanitizeReport(status)
		overview.Status = &status
	}

	if containersErr != nil {
		overview.ContainersError = containersErr.Error()
	} else {
		if containers == nil {
			containers = []runtime.ContainerStatus{}
		}
		overview.Containers = containers
	}

	return overview
}

func (b *Backend) configOrError() (*model.Config, error) {
	view := b.Config()
	if !view.Valid {
		if view.Error != "" {
			return nil, errors.New(view.Error)
		}
		return nil, errors.New("configuration is invalid")
	}

	return view.Config, nil
}

// sanitizeReport makes the health report JSON-encodable. A capture_loss row
// with "nan" or "inf" (ParseFloat accepts both) would otherwise make the
// overview and status responses fail to encode; report the anomaly and keep
// the rest of the snapshot.
func sanitizeReport(report health.Report) health.Report {
	if !math.IsNaN(report.Zeek.PercentLost) && !math.IsInf(report.Zeek.PercentLost, 0) {
		return report
	}

	report.Errors = append(report.Errors,
		fmt.Sprintf("zeek: percent_lost is not a finite number (%v)", report.Zeek.PercentLost))
	report.Problems = append(report.Problems, "zeek percent_lost is not a finite number")
	report.Healthy = false
	report.Zeek.PercentLost = 0

	return report
}

func summarizeConfig(cfg *model.Config) *ConfigSummary {
	if cfg == nil {
		return nil
	}

	return &ConfigSummary{
		SensorName:          cfg.Sensor.Name,
		MonitorInterface:    cfg.Sensor.MonitorInterface,
		ManagementInterface: cfg.Sensor.ManagementInterface,
		MTU:                 cfg.Sensor.MTU,
		Workers:             cfg.Capture.Workers,
		ZeekFanoutID:        cfg.Capture.Fanout.ZeekID,
		SuricataFanoutID:    cfg.Capture.Fanout.SuricataID,
		ZeekImage:           cfg.Engines.Zeek.Image,
		SuricataImage:       cfg.Engines.Suricata.Image,
		StateDir:            cfg.Logs.State,
		LogRoot:             cfg.Logs.Root,
		CaptureLossWarnPct:  cfg.Health.CaptureLossWarnPct,
		CaptureLossCritPct:  cfg.Health.CaptureLossCritPct,
	}
}

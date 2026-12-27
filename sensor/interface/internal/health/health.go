// Package health collects a point-in-time health snapshot for the Zeek and
// Suricata engines and the monitor NIC.
//
// Sources are read independently: the latest Zeek capture_loss record, a
// Suricata dump-counters reply obtained through Docker Compose, and ethtool
// NIC statistics. A failing source is recorded in Report.Errors and does not
// prevent the remaining sources from being collected. Only global failures,
// such as context cancellation, are returned as errors.
//
// Healthy is false when either engine's data source is unavailable, when any
// source reports a collection error, when the Zeek capture-loss thresholds are
// exceeded, or when Suricata reports a positive kernel drop counter. Suricata
// and NIC counters are cumulative since the engine or NIC was initialized, so a
// report is a snapshot: kernel_drops > 0 means "at least one drop has been
// observed", not the current loss rate. Compare successive reports to detect
// new drops. Missing sources and missing counters are reported in Errors and
// also make the snapshot unhealthy; inspect them alongside Problems.
package health

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Cxiyuan/galaxy-sca/sensor/interface/internal/execx"
	"github.com/Cxiyuan/galaxy-sca/sensor/interface/internal/model"
)

// Report is a point-in-time capture health snapshot. Its JSON form is the
// output of `galaxy-collector status --json`.
type Report struct {
	Timestamp time.Time      `json:"timestamp"`
	Zeek      ZeekReport     `json:"zeek"`
	Suricata  SuricataReport `json:"suricata"`
	NIC       NICReport      `json:"nic"`
	Healthy   bool           `json:"healthy"`
	Problems  []string       `json:"problems"`
	Errors    []string       `json:"errors"`
}

// ZeekReport summarizes the last capture_loss.log data record. Gaps and Acks
// are counts from that record; PercentLost is its percent_lost value, already
// expressed in percent (0.01 means 0.01%).
type ZeekReport struct {
	Available   bool    `json:"available"`
	PercentLost float64 `json:"percent_lost"`
	Gaps        int64   `json:"gaps"`
	Acks        int64   `json:"acks"`
	Source      string  `json:"source"`
	Err         string  `json:"err"`
}

// SuricataReport summarizes selected counters from `suricatasc -c
// dump-counters`. Counters missing from the reply are zero and also listed in
// Report.Errors. All counters are cumulative since Suricata started.
type SuricataReport struct {
	Available      bool   `json:"available"`
	KernelPackets  int64  `json:"kernel_packets"`
	KernelDrops    int64  `json:"kernel_drops"`
	Errors         int64  `json:"errors"`
	TruncPkt       int64  `json:"trunc_pkt"`
	ReassemblyGaps int64  `json:"reassembly_gaps"`
	Err            string `json:"err"`
}

// NICReport holds monitor-interface drop-like counters read from ethtool -S.
// Values are cumulative since the NIC or driver was initialized.
type NICReport struct {
	Interface string           `json:"interface"`
	Drops     map[string]int64 `json:"drops"`
	Err       string           `json:"err"`
}

// Collector reads health data from local logs and the host.
type Collector struct {
	cfg *model.Config
	run execx.Runner
}

// New returns a Collector. It performs no I/O; Collect does the work.
func New(cfg *model.Config, r execx.Runner) *Collector {
	return &Collector{cfg: cfg, run: r}
}

// Collect gathers a snapshot from every source. Source failures are stored in
// the returned Report (the source Err fields and Report.Errors); they do not
// stop the remaining sources and do not produce an error return. The error
// return is reserved for global failures: a nil configuration or a
// cancelled/expired context.
func (c *Collector) Collect(ctx context.Context) (Report, error) {
	report := Report{
		Timestamp: time.Now().UTC(),
		NIC:       NICReport{Drops: make(map[string]int64)},
		Problems:  []string{},
		Errors:    []string{},
	}

	if c == nil || c.cfg == nil {
		return report, errors.New("health: nil configuration")
	}
	if err := ctx.Err(); err != nil {
		return report, err
	}

	if err := c.collectZeek(ctx, &report); err != nil {
		return report, err
	}
	if err := c.collectSuricata(ctx, &report); err != nil {
		return report, err
	}
	if err := c.collectNIC(ctx, &report); err != nil {
		return report, err
	}

	evaluate(&report, c.cfg.Health)
	return report, nil
}

// evaluate applies the availability rules, capture-loss thresholds, and the
// kernel-drop rule. Both threshold comparisons are strict: a value equal to a
// threshold is not reported. kernel_drops is cumulative, so any positive value
// marks the snapshot unhealthy until Suricata restarts; compare successive
// reports to detect a new drop.
func evaluate(report *Report, limits model.HealthConfig) {
	report.Healthy = true

	if !report.Zeek.Available {
		report.Healthy = false
		report.Problems = append(report.Problems, "zeek capture_loss data is unavailable")
	}
	if !report.Suricata.Available {
		report.Healthy = false
		report.Problems = append(report.Problems, "suricata counters are unavailable")
	}
	// Collection errors (missing counters, unreadable logs, malformed rows, a
	// failed ethtool, and so on) mean the snapshot is incomplete. Keep the
	// individual messages in Errors and surface the count as a problem so the
	// top-level Healthy verdict cannot hide them.
	if len(report.Errors) > 0 {
		report.Healthy = false
		report.Problems = append(report.Problems,
			fmt.Sprintf("%d collection error(s); see errors", len(report.Errors)))
	}

	if report.Zeek.PercentLost > limits.CaptureLossCritPct {
		report.Healthy = false
		problem := fmt.Sprintf("zeek percent_lost %.6g%% exceeds critical threshold %.6g%%",
			report.Zeek.PercentLost, limits.CaptureLossCritPct)
		report.Problems = append(report.Problems, problem)
	} else if report.Zeek.PercentLost > limits.CaptureLossWarnPct {
		problem := fmt.Sprintf("zeek percent_lost %.6g%% exceeds warning threshold %.6g%%",
			report.Zeek.PercentLost, limits.CaptureLossWarnPct)
		report.Problems = append(report.Problems, problem)
	}

	if report.Suricata.KernelDrops > 0 {
		report.Healthy = false
		problem := fmt.Sprintf("suricata capture.kernel_drops is %d (cumulative, > 0)",
			report.Suricata.KernelDrops)
		report.Problems = append(report.Problems, problem)
	}
}

// globalError reports ctx or err when it represents a process-wide stop
// condition. Source command failures return nil so collection can continue.
func globalError(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}

	return nil
}

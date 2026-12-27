package host

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/Cxiyuan/galaxy-sca/sensor/internal/execx"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/model"
)

const (
	maxRingFrames          = 4096
	targetCombinedChannels = 1
)

// ringParams is the RX/TX ring view reported by ethtool -g.
type ringParams struct {
	maxRX int
	maxTX int
	curRX int
	curTX int
}

// channelParams is the queue channel view reported by ethtool -l.
type channelParams struct {
	maxCombined int
	curCombined int
}

// parseEthtoolRing parses the Pre-set maximums and Current hardware settings
// blocks of `ethtool -g`. Only the plain RX/TX entries are relevant; RX Mini and
// RX Jumbo are ignored.
func parseEthtoolRing(out []byte) (ringParams, error) {
	var params ringParams
	section := ""
	parsed := false

	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(lower, "pre-set maximums"):
			section = "max"
			continue
		case strings.HasPrefix(lower, "current hardware settings"):
			section = "current"
			continue
		}

		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		number, ok := parseFirstInt(value)
		if !ok {
			continue
		}
		name = strings.ToLower(strings.TrimSpace(name))
		switch section {
		case "max":
			switch name {
			case "rx":
				params.maxRX = number
				parsed = true
			case "tx":
				params.maxTX = number
				parsed = true
			}
		case "current":
			switch name {
			case "rx":
				params.curRX = number
				parsed = true
			case "tx":
				params.curTX = number
				parsed = true
			}
		}
	}

	if !parsed {
		return ringParams{}, fmt.Errorf("no RX/TX ring parameters found")
	}
	return params, nil
}

// parseEthtoolChannels parses the Combined entries of `ethtool -l`.
func parseEthtoolChannels(out []byte) (channelParams, error) {
	var params channelParams
	section := ""
	parsed := false

	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(lower, "pre-set maximums"):
			section = "max"
			continue
		case strings.HasPrefix(lower, "current hardware settings"):
			section = "current"
			continue
		}

		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(name), "combined") {
			continue
		}
		number, ok := parseFirstInt(value)
		if !ok {
			continue
		}
		switch section {
		case "max":
			params.maxCombined = number
			parsed = true
		case "current":
			params.curCombined = number
			parsed = true
		}
	}

	if !parsed {
		return channelParams{}, fmt.Errorf("no Combined channel parameters found")
	}
	return params, nil
}

func parseFirstInt(value string) (int, bool) {
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return 0, false
	}
	number, err := strconv.Atoi(fields[0])
	if err != nil {
		return 0, false
	}
	return number, true
}

// tuneRingAndChannels sizes the monitor interface for burst capture and reads
// the result back. Unsupported ring/channel parameters (drivers without them)
// produce warnings; a failed write or an inconsistent read-back is fatal.
func tuneRingAndChannels(ctx context.Context, cfg *model.Config, r execx.Runner, res *Result, rep *report) {
	monitor := cfg.Sensor.MonitorInterface
	tuneRing(ctx, monitor, r, res, rep)
	tuneCombinedChannels(ctx, monitor, r, res, rep)
}

func tuneRing(ctx context.Context, monitor string, r execx.Runner, res *Result, rep *report) {
	out, err := r.Run(ctx, "ethtool", "-g", monitor)
	if err != nil {
		rep.warnf("ethtool -g %s: %v; ring tuning skipped (driver may not support ring parameters)", monitor, err)
		return
	}
	params, err := parseEthtoolRing(out)
	if err != nil {
		rep.warnf("parse ethtool -g %s output: %v; ring tuning skipped", monitor, err)
		return
	}
	if params.maxRX <= 0 || params.maxTX <= 0 {
		rep.warnf("ethtool -g %s: driver exposes no RX/TX ring maximums; ring tuning skipped", monitor)
		return
	}

	wantRX := min(maxRingFrames, params.maxRX)
	wantTX := min(maxRingFrames, params.maxTX)
	if params.curRX == wantRX && params.curTX == wantTX {
		return
	}

	if _, err := r.Run(ctx, "ethtool", "-G", monitor, "rx", strconv.Itoa(wantRX), "tx", strconv.Itoa(wantTX)); err != nil {
		rep.failf("ethtool -G %s rx %d tx %d: %v", monitor, wantRX, wantTX, err)
		return
	}

	readback, err := r.Run(ctx, "ethtool", "-g", monitor)
	if err != nil {
		rep.failf("verify ring parameters for %s (ethtool -g): %v", monitor, err)
		return
	}
	verified, err := parseEthtoolRing(readback)
	if err != nil {
		rep.failf("verify ring parameters for %s: %v", monitor, err)
		return
	}
	if verified.curRX != wantRX || verified.curTX != wantTX {
		rep.failf("verify ring parameters for %s: rx=%d tx=%d, expected rx=%d tx=%d", monitor, verified.curRX, verified.curTX, wantRX, wantTX)
		return
	}
	res.Applied = append(res.Applied, fmt.Sprintf("ring rx=%d tx=%d on %s", wantRX, wantTX, monitor))
}

func tuneCombinedChannels(ctx context.Context, monitor string, r execx.Runner, res *Result, rep *report) {
	out, err := r.Run(ctx, "ethtool", "-l", monitor)
	if err != nil {
		rep.warnf("ethtool -l %s: %v; channel tuning skipped (driver may not support channel parameters)", monitor, err)
		return
	}
	params, err := parseEthtoolChannels(out)
	if err != nil {
		rep.warnf("parse ethtool -l %s output: %v; channel tuning skipped", monitor, err)
		return
	}
	if params.maxCombined < 1 {
		rep.warnf("ethtool -l %s: driver exposes no combined channels; channel tuning skipped", monitor)
		return
	}
	if params.curCombined == targetCombinedChannels {
		return
	}

	if _, err := r.Run(ctx, "ethtool", "-L", monitor, "combined", strconv.Itoa(targetCombinedChannels)); err != nil {
		rep.failf("ethtool -L %s combined %d: %v", monitor, targetCombinedChannels, err)
		return
	}

	readback, err := r.Run(ctx, "ethtool", "-l", monitor)
	if err != nil {
		rep.failf("verify channel parameters for %s (ethtool -l): %v", monitor, err)
		return
	}
	verified, err := parseEthtoolChannels(readback)
	if err != nil {
		rep.failf("verify channel parameters for %s: %v", monitor, err)
		return
	}
	if verified.curCombined != targetCombinedChannels {
		rep.failf("verify channel parameters for %s: combined=%d, expected %d", monitor, verified.curCombined, targetCombinedChannels)
		return
	}
	res.Applied = append(res.Applied, fmt.Sprintf("combined channels=%d on %s", targetCombinedChannels, monitor))
}

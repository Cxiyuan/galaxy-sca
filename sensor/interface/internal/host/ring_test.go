package host

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestParseEthtoolRing(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    ringParams
		wantErr bool
	}{
		{name: "small current", input: readTestdata(t, "ethtool_g_small.txt"), want: ringParams{maxRX: 4096, maxTX: 4096, curRX: 512, curTX: 512}},
		{name: "already maximum", input: readTestdata(t, "ethtool_g_max.txt"), want: ringParams{maxRX: 4096, maxTX: 4096, curRX: 4096, curTX: 4096}},
		{name: "unsupported", input: readTestdata(t, "ethtool_g_unsupported.txt"), want: ringParams{}},
		{name: "garbage", input: "Ring parameters for mon0:\nno fields here\n", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseEthtoolRing([]byte(tt.input))
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseEthtoolRing() = %+v, want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseEthtoolRing() error = %v", err)
			}
			if got != tt.want {
				t.Errorf("parseEthtoolRing() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestParseEthtoolChannels(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    channelParams
		wantErr bool
	}{
		{name: "combined 4", input: readTestdata(t, "ethtool_l_small.txt"), want: channelParams{maxCombined: 8, curCombined: 4}},
		{name: "already one", input: readTestdata(t, "ethtool_l_one.txt"), want: channelParams{maxCombined: 8, curCombined: 1}},
		{name: "unsupported", input: readTestdata(t, "ethtool_l_unsupported.txt"), want: channelParams{}},
		{name: "garbage", input: "Channel parameters for mon0:\nno fields here\n", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseEthtoolChannels([]byte(tt.input))
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseEthtoolChannels() = %+v, want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseEthtoolChannels() error = %v", err)
			}
			if got != tt.want {
				t.Errorf("parseEthtoolChannels() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestApplyTunesRingAndChannels(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.DisableOffloads = false
	f, _ := baseApplyRunner(t, cfg)
	registerRingCommands(t, f, "mon0",
		readTestdata(t, "ethtool_g_small.txt"),
		readTestdata(t, "ethtool_g_max.txt"),
		readTestdata(t, "ethtool_l_small.txt"),
		readTestdata(t, "ethtool_l_one.txt"))

	res, err := Apply(context.Background(), cfg, f)
	if err != nil {
		t.Fatalf("Apply() error = %v, want nil; calls:\n%s", err, strings.Join(f.calls, "\n"))
	}
	for _, want := range []string{"ring rx=4096 tx=4096 on mon0", "combined channels=1 on mon0"} {
		if !containsString(res.Applied, want) {
			t.Errorf("Result.Applied missing %q:\n%s", want, strings.Join(res.Applied, "\n"))
		}
	}
	if calls := countCalls(f, "ethtool -g mon0"); calls != 2 {
		t.Errorf("ethtool -g mon0 ran %d times, want initial read plus verification", calls)
	}
	if calls := countCalls(f, "ethtool -l mon0"); calls != 2 {
		t.Errorf("ethtool -l mon0 ran %d times, want initial read plus verification", calls)
	}
	if !callsContain(f, "ethtool -G mon0 rx 4096 tx 4096") {
		t.Error("Apply() did not resize the ring")
	}
	if !callsContain(f, "ethtool -L mon0 combined 1") {
		t.Error("Apply() did not resize the channels")
	}
}

func TestApplySkipsSatisfiedRingAndChannels(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.DisableOffloads = false
	f, _ := satisfiedApplyRunner(t, cfg)

	res, err := Apply(context.Background(), cfg, f)
	if err != nil {
		t.Fatalf("Apply() error = %v, want nil", err)
	}
	if callsContain(f, "ethtool -G mon0 rx 4096 tx 4096") || callsContain(f, "ethtool -L mon0 combined 1") {
		t.Errorf("Apply() changed already-satisfied ring/channel settings:\n%s", strings.Join(f.calls, "\n"))
	}
	for _, want := range []string{"ring rx=4096 tx=4096 on mon0", "combined channels=1 on mon0"} {
		if containsString(res.Applied, want) {
			t.Errorf("Result.Applied unexpectedly contains %q when nothing changed", want)
		}
	}
}

func TestApplyRingTargetCappedByMaximum(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.DisableOffloads = false
	f, _ := baseApplyRunner(t, cfg)
	f.sequence("ethtool -g mon0",
		fakeResponse{out: readTestdata(t, "ethtool_g_smallmax_before.txt")},
		fakeResponse{out: readTestdata(t, "ethtool_g_smallmax_after.txt")})
	f.ok("ethtool -G mon0 rx 2048 tx 2048", "")
	f.ok("ethtool -l mon0", readTestdata(t, "ethtool_l_one.txt"))

	res, err := Apply(context.Background(), cfg, f)
	if err != nil {
		t.Fatalf("Apply() error = %v, want nil", err)
	}
	if !callsContain(f, "ethtool -G mon0 rx 2048 tx 2048") {
		t.Errorf("Apply() did not cap the ring at the driver maximum:\n%s", strings.Join(f.calls, "\n"))
	}
	if !containsString(res.Applied, "ring rx=2048 tx=2048 on mon0") {
		t.Errorf("Result.Applied missing the capped ring entry:\n%s", strings.Join(res.Applied, "\n"))
	}
}

func TestApplyRingAndChannelProbeFailuresAreWarnings(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.DisableOffloads = false
	f, _ := baseApplyRunner(t, cfg)
	f.fail("ethtool -g mon0", errors.New("Operation not supported"))
	f.fail("ethtool -l mon0", errors.New("Operation not supported"))

	res, err := Apply(context.Background(), cfg, f)
	if err != nil {
		t.Fatalf("Apply() error = %v, want nil; probe failures are warnings", err)
	}
	for _, want := range []string{"ring tuning skipped", "channel tuning skipped"} {
		if !containsSubstring(res.Warnings, want) {
			t.Errorf("Result.Warnings missing %q:\n%s", want, strings.Join(res.Warnings, "\n"))
		}
	}
}

func TestApplyRingUnsupportedIsWarning(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.DisableOffloads = false
	f, _ := baseApplyRunner(t, cfg)
	f.ok("ethtool -g mon0", readTestdata(t, "ethtool_g_unsupported.txt"))
	f.ok("ethtool -l mon0", readTestdata(t, "ethtool_l_unsupported.txt"))

	res, err := Apply(context.Background(), cfg, f)
	if err != nil {
		t.Fatalf("Apply() error = %v, want nil; unsupported ring/channels are warnings", err)
	}
	for _, want := range []string{"no RX/TX ring maximums", "no combined channels"} {
		if !containsSubstring(res.Warnings, want) {
			t.Errorf("Result.Warnings missing %q:\n%s", want, strings.Join(res.Warnings, "\n"))
		}
	}
}

func TestApplyRingSetFailureIsError(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.DisableOffloads = false
	f, _ := baseApplyRunner(t, cfg)
	f.ok("ethtool -g mon0", readTestdata(t, "ethtool_g_small.txt"))
	f.fail("ethtool -G mon0 rx 4096 tx 4096", errors.New("Cannot set device ring parameters"))
	f.ok("ethtool -l mon0", readTestdata(t, "ethtool_l_one.txt"))

	_, err := Apply(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Apply() = nil, want a ring resize error")
	}
	for _, want := range []string{"ethtool -G mon0 rx 4096 tx 4096", "Cannot set device ring parameters"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Apply() error missing %q:\n%s", want, err)
		}
	}
}

func TestApplyRingReadbackMismatchIsError(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.DisableOffloads = false
	f, _ := baseApplyRunner(t, cfg)
	f.sequence("ethtool -g mon0",
		fakeResponse{out: readTestdata(t, "ethtool_g_small.txt")},
		fakeResponse{out: readTestdata(t, "ethtool_g_small.txt")})
	f.ok("ethtool -G mon0 rx 4096 tx 4096", "")
	f.ok("ethtool -l mon0", readTestdata(t, "ethtool_l_one.txt"))

	_, err := Apply(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Apply() = nil, want a ring read-back error")
	}
	for _, want := range []string{"verify ring parameters", "expected rx=4096 tx=4096"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Apply() error missing %q:\n%s", want, err)
		}
	}
}

func TestApplyChannelSetFailureIsError(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.DisableOffloads = false
	f, _ := baseApplyRunner(t, cfg)
	f.ok("ethtool -g mon0", readTestdata(t, "ethtool_g_max.txt"))
	f.ok("ethtool -l mon0", readTestdata(t, "ethtool_l_small.txt"))
	f.fail("ethtool -L mon0 combined 1", errors.New("Cannot set device channel parameters"))

	_, err := Apply(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Apply() = nil, want a channel resize error")
	}
	if !strings.Contains(err.Error(), "ethtool -L mon0 combined 1") {
		t.Errorf("Apply() error = %v, want the failed channel command", err)
	}
}

func TestApplyChannelReadbackMismatchIsError(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.DisableOffloads = false
	f, _ := baseApplyRunner(t, cfg)
	f.ok("ethtool -g mon0", readTestdata(t, "ethtool_g_max.txt"))
	f.sequence("ethtool -l mon0",
		fakeResponse{out: readTestdata(t, "ethtool_l_small.txt")},
		fakeResponse{out: readTestdata(t, "ethtool_l_small.txt")})
	f.ok("ethtool -L mon0 combined 1", "")

	_, err := Apply(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Apply() = nil, want a channel read-back error")
	}
	if !strings.Contains(err.Error(), "verify channel parameters") {
		t.Errorf("Apply() error = %v, want a channel read-back failure", err)
	}
}

func countCalls(f *fakeRunner, want string) int {
	count := 0
	for _, call := range f.calls {
		if call == want {
			count++
		}
	}
	return count
}

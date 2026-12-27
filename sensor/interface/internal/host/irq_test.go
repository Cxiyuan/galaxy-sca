package host

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestDiscoverIRQsFromMSI(t *testing.T) {
	fsys := newFakeFS()
	fsys.dirs["/sys/class/net/mon0/device/msi_irqs"] = []string{"45", "40", "40", "not-a-number"}
	installFakeFS(t, fsys)

	irqs, err := discoverIRQs("mon0")
	if err != nil {
		t.Fatalf("discoverIRQs() error = %v", err)
	}
	want := []int{40, 45}
	if len(irqs) != len(want) || irqs[0] != want[0] || irqs[1] != want[1] {
		t.Errorf("discoverIRQs() = %v, want %v", irqs, want)
	}
}

func TestDiscoverIRQsFallbackToProcInterrupts(t *testing.T) {
	fsys := newFakeFS()
	fsys.files["/proc/interrupts"] = readTestdata(t, "proc_interrupts_mon0")
	installFakeFS(t, fsys)

	irqs, err := discoverIRQs("mon0")
	if err != nil {
		t.Fatalf("discoverIRQs() error = %v", err)
	}
	want := []int{40, 41}
	if len(irqs) != len(want) || irqs[0] != want[0] || irqs[1] != want[1] {
		t.Errorf("discoverIRQs() = %v, want %v (mgmt0, veth-mon0, and nvme must not match)", irqs, want)
	}
}

func TestDiscoverIRQsUnreadable(t *testing.T) {
	fsys := newFakeFS()
	installFakeFS(t, fsys)

	_, err := discoverIRQs("mon0")
	if err == nil {
		t.Fatal("discoverIRQs() = nil, want an error when neither source is readable")
	}
	for _, want := range []string{"msi_irqs", "/proc/interrupts"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("discoverIRQs() error missing %q: %v", want, err)
		}
	}
}

func TestInspectNoIRQIsWarning(t *testing.T) {
	cfg := testConfig(t)
	fsys := defaultFakeFS(t)
	fsys.dirs["/sys/class/net/mon0/device/msi_irqs"] = nil
	fsys.files["/proc/interrupts"] = "           CPU0\nLOC:        1   Local timer interrupts\n"

	f := successRunnerWithFS(t, fsys)
	res, err := Inspect(context.Background(), cfg, f)
	if err != nil {
		t.Fatalf("Inspect() error = %v, want nil; missing IRQs are a warning", err)
	}
	if !containsSubstring(res.Warnings, "no IRQs found") {
		t.Errorf("Result.Warnings missing the no-IRQ warning:\n%s", strings.Join(res.Warnings, "\n"))
	}
}

func TestInspectRequiresIRQCPUs(t *testing.T) {
	cfg := testConfig(t)
	cfg.Capture.IRQCPUs = nil
	f := successRunner(t, cfg)

	_, err := Inspect(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Inspect() = nil, want an empty irq_cpus error")
	}
	if !strings.Contains(err.Error(), "capture.irq_cpus: must not be empty") {
		t.Errorf("Inspect() error = %v, want the empty irq_cpus message", err)
	}
}

func TestApplySetsIRQAffinity(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.DisableOffloads = false
	f, _ := satisfiedApplyRunner(t, cfg)

	res, err := Apply(context.Background(), cfg, f)
	if err != nil {
		t.Fatalf("Apply() error = %v, want nil; calls:\n%s", err, strings.Join(f.calls, "\n"))
	}
	for _, want := range []string{
		"IRQ 40 affinity set to 0,1",
		"IRQ 41 affinity set to 0,1",
		"disabled irqbalance",
	} {
		if !containsString(res.Applied, want) {
			t.Errorf("Result.Applied missing %q:\n%s", want, strings.Join(res.Applied, "\n"))
		}
	}
	// The fake read-back uses "0-1" for IRQ 40 and "0,1" for IRQ 41; both must
	// compare equal to capture.irq_cpus.
	if !callsContain(f, "systemctl disable --now irqbalance") {
		t.Error("Apply() did not disable an active irqbalance")
	}
}

func TestApplyIRQAffinityMismatch(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.DisableOffloads = false

	fsys := defaultFakeFS(t)
	fsys.files["/proc/irq/40/smp_affinity_list"] = "2-3"
	f, _ := baseApplyRunnerWithFS(t, cfg, fsys)
	f.ok("ethtool -g mon0", readTestdata(t, "ethtool_g_max.txt"))
	f.ok("ethtool -l mon0", readTestdata(t, "ethtool_l_one.txt"))

	_, err := Apply(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Apply() = nil, want an affinity read-back error")
	}
	for _, want := range []string{"verify IRQ 40 affinity", "2-3", "expected \"0,1\""} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Apply() error missing %q:\n%s", want, err)
		}
	}
}

func TestApplyIRQWriteFailure(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.DisableOffloads = false
	f, _ := satisfiedApplyRunner(t, cfg)
	f.fail(commandKey("sh", "-c", irqAffinityCommand(40, "0,1")), errors.New("permission denied"))

	_, err := Apply(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Apply() = nil, want an IRQ write error")
	}
	for _, want := range []string{"set IRQ 40 affinity", "permission denied"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Apply() error missing %q:\n%s", want, err)
		}
	}
}

func TestApplyIrqbalanceStillActive(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.DisableOffloads = false
	f, _ := satisfiedApplyRunner(t, cfg)
	f.sequence("systemctl is-active irqbalance",
		fakeResponse{out: "active\n"},
		fakeResponse{out: "active\n"})

	_, err := Apply(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Apply() = nil, want an error when irqbalance stays active")
	}
	if !strings.Contains(err.Error(), "still active") {
		t.Errorf("Apply() error = %v, want the irqbalance still-active message", err)
	}
}

func TestApplyIrqbalanceInitialQueryFailure(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.DisableOffloads = false
	f, _ := satisfiedApplyRunner(t, cfg)
	f.sequence("systemctl is-active irqbalance",
		fakeResponse{err: errors.New("Failed to connect to bus")})

	_, err := Apply(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Apply() = nil, want an irqbalance initial-query error")
	}
	if !strings.Contains(err.Error(), "systemctl is-active irqbalance") {
		t.Errorf("Apply() error = %v, want the initial-query command", err)
	}
	if callsContain(f, "systemctl disable --now irqbalance") {
		t.Error("Apply() attempted disable without a readable irqbalance state")
	}
}

func TestApplyIrqbalanceInitialUnknownSkipsDisable(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.DisableOffloads = false
	f, _ := satisfiedApplyRunner(t, cfg)
	f.sequence("systemctl is-active irqbalance",
		fakeResponse{out: "unknown\n", err: errors.New("exit status 4")})

	res, err := Apply(context.Background(), cfg, f)
	if err != nil {
		t.Fatalf("Apply() error = %v, want nil for a missing irqbalance unit", err)
	}
	if callsContain(f, "systemctl disable --now irqbalance") {
		t.Error("Apply() tried to disable a missing irqbalance unit")
	}
	if containsString(res.Applied, "disabled irqbalance") {
		t.Errorf("Result.Applied unexpectedly reports disabled irqbalance:\n%s", strings.Join(res.Applied, "\n"))
	}
}

func TestApplyIrqbalanceInitialTransitionIsDisabled(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.DisableOffloads = false
	f, _ := satisfiedApplyRunner(t, cfg)
	f.sequence("systemctl is-active irqbalance",
		fakeResponse{out: "activating\n"},
		fakeResponse{out: "inactive\n", err: errors.New("exit status 3")})

	res, err := Apply(context.Background(), cfg, f)
	if err != nil {
		t.Fatalf("Apply() error = %v, want nil for a transitioning unit", err)
	}
	if !callsContain(f, "systemctl disable --now irqbalance") {
		t.Error("Apply() did not disable a transitioning irqbalance")
	}
	if !containsString(res.Applied, "disabled irqbalance") {
		t.Errorf("Result.Applied missing disabled irqbalance:\n%s", strings.Join(res.Applied, "\n"))
	}
}

func TestApplyIrqbalanceReadbackFailure(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.DisableOffloads = false
	f, _ := satisfiedApplyRunner(t, cfg)
	f.sequence("systemctl is-active irqbalance",
		fakeResponse{out: "active\n"},
		fakeResponse{err: errors.New("Failed to connect to bus")})

	_, err := Apply(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Apply() = nil, want an irqbalance read-back error")
	}
	for _, want := range []string{"systemctl is-active irqbalance after disable", "Failed to connect to bus"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Apply() error missing %q:\n%s", want, err)
		}
	}
}

func TestApplyIrqbalanceInactiveReadbackExitErrorAccepted(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.DisableOffloads = false
	f, _ := satisfiedApplyRunner(t, cfg)
	// systemctl is-active exits non-zero for an inactive unit; the state it
	// prints is authoritative after a successful disable.
	f.sequence("systemctl is-active irqbalance",
		fakeResponse{out: "active\n"},
		fakeResponse{out: "inactive\n", err: errors.New("exit status 3")})

	res, err := Apply(context.Background(), cfg, f)
	if err != nil {
		t.Fatalf("Apply() error = %v, want nil for an inactive read-back", err)
	}
	if !containsString(res.Applied, "disabled irqbalance") {
		t.Errorf("Result.Applied missing disabled irqbalance:\n%s", strings.Join(res.Applied, "\n"))
	}
}

func TestApplyIrqbalanceReadbackStates(t *testing.T) {
	tests := []struct {
		name        string
		state       string
		readErr     error
		wantErr     string
		wantApplied bool
	}{
		{name: "failed is stopped", state: "failed\n", wantApplied: true},
		{name: "activating is rejected", state: "activating\n", wantErr: "still activating"},
		{name: "deactivating is rejected", state: "deactivating\n", wantErr: "still deactivating"},
		{name: "reloading is rejected", state: "reloading\n", wantErr: "still reloading"},
		{name: "unknown is rejected", state: "unknown\n", wantErr: "unexpected state"},
		{name: "empty with nil error is rejected", state: "", wantErr: "unexpected state"},
		{name: "empty with command error is rejected", state: "", readErr: errors.New("Failed to connect to bus"), wantErr: "Failed to connect to bus"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig(t)
			cfg.Sensor.DisableOffloads = false
			f, _ := satisfiedApplyRunner(t, cfg)
			f.sequence("systemctl is-active irqbalance",
				fakeResponse{out: "active\n"},
				fakeResponse{out: tt.state, err: tt.readErr})

			res, err := Apply(context.Background(), cfg, f)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Apply() error = %v, want nil", err)
				}
				if !tt.wantApplied || !containsString(res.Applied, "disabled irqbalance") {
					t.Errorf("Result.Applied missing disabled irqbalance:\n%s", strings.Join(res.Applied, "\n"))
				}
				return
			}
			if err == nil {
				t.Fatalf("Apply() = nil, want error containing %q", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Apply() error = %v, want it to contain %q", err, tt.wantErr)
			}
			if containsString(res.Applied, "disabled irqbalance") {
				t.Errorf("Result.Applied unexpectedly reports disabled irqbalance:\n%s", strings.Join(res.Applied, "\n"))
			}
		})
	}
}

func TestApplyIrqbalanceDisableFailure(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.DisableOffloads = false
	f, _ := satisfiedApplyRunner(t, cfg)
	f.fail("systemctl disable --now irqbalance", errors.New("Unit irqbalance.service not found."))

	_, err := Apply(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Apply() = nil, want an irqbalance disable error")
	}
	if !strings.Contains(err.Error(), "systemctl disable --now irqbalance") {
		t.Errorf("Apply() error = %v, want the failed systemctl command", err)
	}
}

func TestApplySystemctlMissingIsWarning(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.DisableOffloads = false
	f, _ := satisfiedApplyRunner(t, cfg)
	f.fail("sh -c command -v systemctl", errors.New("exit status 1"))

	res, err := Apply(context.Background(), cfg, f)
	if err != nil {
		t.Fatalf("Apply() error = %v, want nil; missing systemctl is a warning", err)
	}
	if !containsSubstring(res.Warnings, "systemctl not found") {
		t.Errorf("Result.Warnings missing the systemctl warning:\n%s", strings.Join(res.Warnings, "\n"))
	}
	for _, call := range f.calls {
		if strings.HasPrefix(call, "systemctl ") {
			t.Errorf("Apply() ran a systemctl command although systemctl was missing: %q", call)
		}
	}
	if !containsString(res.Applied, "IRQ 40 affinity set to 0,1") {
		t.Error("Apply() skipped IRQ affinity when only systemctl was missing")
	}
}

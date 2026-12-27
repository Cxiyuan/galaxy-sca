package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApplyWritesSysctlDropIn(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.DisableOffloads = false
	f, dropIn := satisfiedApplyRunner(t, cfg)

	res, err := Apply(context.Background(), cfg, f)
	if err != nil {
		t.Fatalf("Apply() error = %v, want nil", err)
	}
	if !containsString(res.Applied, "wrote "+dropIn) {
		t.Errorf("Result.Applied missing the sysctl write:\n%s", strings.Join(res.Applied, "\n"))
	}
	if !callsContain(f, "sysctl -p "+dropIn) {
		t.Error("Apply() did not run sysctl -p on the drop-in")
	}

	info, err := os.Stat(dropIn)
	if err != nil {
		t.Fatalf("stat sysctl drop-in: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o644 {
		t.Errorf("sysctl drop-in mode = %04o, want 0644", mode)
	}
	content, err := os.ReadFile(dropIn)
	if err != nil {
		t.Fatalf("read sysctl drop-in: %v", err)
	}
	want := strings.Join([]string{
		"net.ipv4.ip_forward=0",
		"net.ipv6.conf.all.forwarding=0",
		"net.ipv4.conf.mon0.rp_filter=0",
		"net.ipv4.conf.mon0.accept_ra=0",
		"net.ipv6.conf.mon0.disable_ipv6=1",
		"net.core.netdev_max_backlog=65536",
	}, "\n") + "\n"
	if string(content) != want {
		t.Errorf("sysctl drop-in =\n%s\nwant:\n%s", content, want)
	}
}

func TestApplySysctlWriteFailure(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.DisableOffloads = false
	f, _ := satisfiedApplyRunner(t, cfg)

	badPath := filepath.Join(t.TempDir(), "missing-dir", "99-galaxy-sca.conf")
	sysctlDropInPath = badPath

	_, err := Apply(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Apply() = nil, want a sysctl drop-in write error")
	}
	if !strings.Contains(err.Error(), "write sysctl drop-in "+badPath) {
		t.Errorf("Apply() error = %v, want the drop-in write failure", err)
	}
	if callsContain(f, "sysctl -p "+badPath) {
		t.Error("Apply() ran sysctl -p after the drop-in write failed")
	}
}

func TestApplySysctlPFailure(t *testing.T) {
	cfg := testConfig(t)
	cfg.Sensor.DisableOffloads = false
	f, dropIn := satisfiedApplyRunner(t, cfg)
	f.fail("sysctl -p "+dropIn, errors.New("sysctl: permission denied on key net.ipv4.ip_forward"))

	_, err := Apply(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Apply() = nil, want a sysctl -p error")
	}
	if !strings.Contains(err.Error(), "sysctl -p "+dropIn) {
		t.Errorf("Apply() error = %v, want the failed sysctl -p command", err)
	}
}

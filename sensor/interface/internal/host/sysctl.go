package host

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/Cxiyuan/galaxy-sca/sensor/internal/execx"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/model"
)

// sysctlDropInPath is the shared Debian/RHEL sysctl drop-in. It is a variable
// so tests can redirect the write into a temporary directory.
var sysctlDropInPath = "/etc/sysctl.d/99-galaxy-sca.conf"

func sysctlSettings(cfg *model.Config) []string {
	monitor := cfg.Sensor.MonitorInterface
	return []string{
		"net.ipv4.ip_forward=0",
		"net.ipv6.conf.all.forwarding=0",
		"net.ipv4.conf." + monitor + ".rp_filter=0",
		"net.ipv4.conf." + monitor + ".accept_ra=0",
		"net.ipv6.conf." + monitor + ".disable_ipv6=1",
		"net.core.netdev_max_backlog=65536",
	}
}

// writeSysctls persists the capture sysctls in a drop-in file and applies the
// file with sysctl -p. Writing the file atomically avoids leaving a truncated
// drop-in if the collector is interrupted; a write or sysctl failure is fatal.
func writeSysctls(ctx context.Context, cfg *model.Config, r execx.Runner, res *Result, rep *report) {
	content := strings.Join(sysctlSettings(cfg), "\n") + "\n"
	if err := atomicWriteFile(sysctlDropInPath, []byte(content), 0o644); err != nil {
		rep.failf("write sysctl drop-in %s: %v", sysctlDropInPath, err)
		return
	}
	res.Applied = append(res.Applied, "wrote "+sysctlDropInPath)

	if _, err := r.Run(ctx, "sysctl", "-p", sysctlDropInPath); err != nil {
		rep.failf("sysctl -p %s: %v", sysctlDropInPath, err)
	}
}

// atomicWriteFile writes data to a temporary file in the target directory,
// applies mode, and renames it over path.
func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

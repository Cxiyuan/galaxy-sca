package host

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Cxiyuan/galaxy-sca/sensor/internal/model"
)

type dirSpec struct {
	field string
	path  string
}

// configuredDirs lists the directories Prepare owns. The rendered directory is
// intentionally absent: the CLI creates it when writing render artifacts.
func configuredDirs(cfg *model.Config) []dirSpec {
	dirs := []dirSpec{
		{field: "logs.root", path: cfg.Logs.Root},
		{field: "logs.zeek", path: cfg.Logs.Zeek},
		{field: "logs.suricata", path: cfg.Logs.Suricata},
		{field: "logs.state", path: cfg.Logs.State},
	}
	if state := strings.TrimSpace(cfg.Logs.State); state != "" {
		dirs = append(dirs,
			dirSpec{field: "logs.state/zeek", path: filepath.Join(state, "zeek")},
			dirSpec{field: "logs.state/run/suricata", path: filepath.Join(state, "run", "suricata")},
		)
	}
	return dirs
}

func checkLogStateDirs(cfg *model.Config, rep *report) {
	for _, dir := range configuredDirs(cfg) {
		path := strings.TrimSpace(dir.path)
		if path == "" {
			rep.failf("%s: path must not be empty", dir.field)
			continue
		}
		if err := checkDirWritable(path); err != nil {
			rep.failf("%s: %q: %v", dir.field, path, err)
		}
	}
}

// checkDirWritable is read-only: an existing directory must have a write bit;
// a missing directory must have a nearest existing ancestor that is a writable
// directory. ACLs and root's capability to bypass mode bits are deliberately
// not simulated.
func checkDirWritable(path string) error {
	info, err := os.Stat(path)
	if err == nil {
		if !info.IsDir() {
			return fmt.Errorf("exists but is not a directory")
		}
		if info.Mode().Perm()&0o222 == 0 {
			return fmt.Errorf("directory exists but is not writable (mode %04o)", info.Mode().Perm())
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return fmt.Errorf("stat failed: %w", err)
	}

	candidate := filepath.Dir(path)
	for {
		info, statErr := os.Stat(candidate)
		if statErr == nil {
			if !info.IsDir() {
				return fmt.Errorf("missing, and nearest existing ancestor %q is not a directory", candidate)
			}
			if info.Mode().Perm()&0o222 == 0 {
				return fmt.Errorf("missing, and nearest existing ancestor %q is not writable (mode %04o)", candidate, info.Mode().Perm())
			}
			return nil
		}
		if !os.IsNotExist(statErr) {
			return fmt.Errorf("stat nearest existing ancestor %q: %w", candidate, statErr)
		}
		parent := filepath.Dir(candidate)
		if parent == candidate {
			return fmt.Errorf("missing, and no existing ancestor can be written")
		}
		candidate = parent
	}
}

func createLogStateDirs(cfg *model.Config, res *Result, rep *report) {
	before := len(rep.failures)
	for _, dir := range configuredDirs(cfg) {
		path := strings.TrimSpace(dir.path)
		if path == "" {
			rep.failf("%s: path must not be empty", dir.field)
			continue
		}
		if err := os.MkdirAll(path, 0o755); err != nil {
			rep.failf("%s: create directory %q: %v", dir.field, path, err)
		}
	}
	if len(rep.failures) == before {
		res.Applied = append(res.Applied, "created log/state directories")
	}
}

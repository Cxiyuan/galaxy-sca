package host

import (
	"context"
	"strconv"
	"strings"

	"github.com/Cxiyuan/galaxy-sca/sensor/internal/execx"
)

const osReleasePath = "/etc/os-release"

// osRelease is the subset of /etc/os-release the collector cares about.
type osRelease struct {
	ID         string
	IDLike     []string
	PrettyName string
}

// parseOSRelease parses KEY=value lines from /etc/os-release. Values may be
// unquoted, single-quoted, or double-quoted; unknown keys are ignored.
func parseOSRelease(data []byte) osRelease {
	var rel osRelease
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = unquoteOSReleaseValue(strings.TrimSpace(value))
		switch key {
		case "ID":
			rel.ID = strings.ToLower(value)
		case "ID_LIKE":
			rel.IDLike = strings.Fields(strings.ToLower(value))
		case "PRETTY_NAME":
			rel.PrettyName = value
		}
	}
	return rel
}

func unquoteOSReleaseValue(value string) string {
	if len(value) < 2 {
		return value
	}
	if value[0] == '"' && value[len(value)-1] == '"' {
		if unquoted, err := strconv.Unquote(value); err == nil {
			return unquoted
		}
		return value[1 : len(value)-1]
	}
	if value[0] == '\'' && value[len(value)-1] == '\'' {
		return value[1 : len(value)-1]
	}
	return value
}

var debianOSIDs = map[string]bool{
	"debian": true,
	"ubuntu": true,
}

var rhelOSIDs = map[string]bool{
	"rhel":      true,
	"centos":    true,
	"fedora":    true,
	"rocky":     true,
	"alma":      true,
	"almalinux": true,
	"ol":        true,
}

// osFamily maps a distribution to the Debian or RHEL family, including
// derivatives that identify themselves via ID_LIKE. An empty string means the
// distribution is unsupported.
func osFamily(rel osRelease) string {
	if debianOSIDs[rel.ID] {
		return "debian"
	}
	for _, like := range rel.IDLike {
		if debianOSIDs[like] {
			return "debian"
		}
	}
	if rhelOSIDs[rel.ID] {
		return "rhel"
	}
	for _, like := range rel.IDLike {
		if rhelOSIDs[like] {
			return "rhel"
		}
	}
	return ""
}

func displayOSName(rel osRelease) string {
	if rel.PrettyName != "" {
		return rel.PrettyName
	}
	if rel.ID != "" {
		return rel.ID
	}
	return "unknown"
}

// inspectOS fills Result.OSFamily/OSName, records unsupported or unreadable
// distributions as failures, verifies the required external tools, and reports
// whether systemctl is available. A missing systemctl is a warning because only
// irqbalance management depends on it.
func inspectOS(ctx context.Context, r execx.Runner, res *Result, rep *report) bool {
	data, err := readFile(osReleasePath)
	if err != nil {
		rep.failf("cannot read %s: %v", osReleasePath, err)
	} else {
		rel := parseOSRelease(data)
		res.OSName = displayOSName(rel)
		switch family := osFamily(rel); family {
		case "":
			rep.failf("unsupported OS: %s (ID=%q, ID_LIKE=%q); expected a Debian/Ubuntu or RHEL/CentOS family distribution",
				res.OSName, rel.ID, strings.Join(rel.IDLike, " "))
		case "debian", "rhel":
			res.OSFamily = family
		}
	}

	return checkDependencies(ctx, r, rep)
}

// checkDependencies verifies the tools the collector drives. A missing ip,
// ethtool, or sysctl is fatal; a missing systemctl only disables irqbalance
// management and is reported as a warning.
func checkDependencies(ctx context.Context, r execx.Runner, rep *report) bool {
	for _, tool := range []string{"ip", "ethtool", "sysctl"} {
		if _, err := r.Run(ctx, "sh", "-c", "command -v "+tool); err != nil {
			rep.failf("required tool %q is not installed (sh -c \"command -v %s\"): %v", tool, tool, err)
		}
	}

	if _, err := r.Run(ctx, "sh", "-c", "command -v systemctl"); err != nil {
		rep.warnf("systemctl not found: irqbalance cannot be disabled automatically")
		return false
	}
	return true
}

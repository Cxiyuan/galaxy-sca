package host

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestParseOSRelease(t *testing.T) {
	rel := parseOSRelease([]byte(`
NAME="Ubuntu"
ID=ubuntu
ID_LIKE="debian"
PRETTY_NAME="Ubuntu 24.04.1 LTS"
`))
	if rel.ID != "ubuntu" {
		t.Errorf("ID = %q, want ubuntu", rel.ID)
	}
	if got := strings.Join(rel.IDLike, ","); got != "debian" {
		t.Errorf("ID_LIKE = %q, want debian", got)
	}
	if rel.PrettyName != "Ubuntu 24.04.1 LTS" {
		t.Errorf("PRETTY_NAME = %q, want Ubuntu 24.04.1 LTS", rel.PrettyName)
	}
}

func TestOSFamily(t *testing.T) {
	tests := []struct {
		name    string
		release string
		want    string
	}{
		{name: "debian", release: "ID=debian\nPRETTY_NAME=\"Debian GNU/Linux 12\"\n", want: "debian"},
		{name: "ubuntu", release: "ID=ubuntu\nID_LIKE=debian\n", want: "debian"},
		{name: "linux mint", release: "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\n", want: "debian"},
		{name: "rhel", release: "ID=\"rhel\"\nID_LIKE=\"fedora\"\n", want: "rhel"},
		{name: "centos stream", release: "ID=\"centos\"\nID_LIKE=\"rhel fedora\"\n", want: "rhel"},
		{name: "rocky", release: "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n", want: "rhel"},
		{name: "almalinux", release: "ID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\n", want: "rhel"},
		{name: "unknown", release: "ID=arch\nPRETTY_NAME=\"Arch Linux\"\n", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := osFamily(parseOSRelease([]byte(tt.release))); got != tt.want {
				t.Errorf("osFamily() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestInspectAcceptedOSFamilies(t *testing.T) {
	tests := []struct {
		name       string
		fixture    string
		wantFamily string
		wantName   string
	}{
		{name: "debian", fixture: "os_release_debian", wantFamily: "debian", wantName: "Debian GNU/Linux 12 (bookworm)"},
		{name: "ubuntu", fixture: "os_release_ubuntu", wantFamily: "debian", wantName: "Ubuntu 24.04 LTS"},
		{name: "rhel", fixture: "os_release_rhel", wantFamily: "rhel", wantName: "Red Hat Enterprise Linux 9.4 (Plow)"},
		{name: "rocky", fixture: "os_release_rocky", wantFamily: "rhel", wantName: "Rocky Linux 9.4 (Blue Onyx)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig(t)
			fsys := defaultFakeFS(t)
			fsys.files["/etc/os-release"] = readTestdata(t, tt.fixture)
			f := successRunnerWithFS(t, fsys)

			res, err := Inspect(context.Background(), cfg, f)
			if err != nil {
				t.Fatalf("Inspect() error = %v, want nil", err)
			}
			if res.OSFamily != tt.wantFamily {
				t.Errorf("Result.OSFamily = %q, want %q", res.OSFamily, tt.wantFamily)
			}
			if res.OSName != tt.wantName {
				t.Errorf("Result.OSName = %q, want %q", res.OSName, tt.wantName)
			}
		})
	}
}

func TestInspectUnsupportedOS(t *testing.T) {
	cfg := testConfig(t)
	fsys := defaultFakeFS(t)
	fsys.files["/etc/os-release"] = readTestdata(t, "os_release_arch")
	f := successRunnerWithFS(t, fsys)

	res, err := Inspect(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Inspect() = nil, want an unsupported-OS error")
	}
	for _, want := range []string{"unsupported OS", "Arch Linux", `ID="arch"`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Inspect() error missing %q:\n%s", want, err)
		}
	}
	if res.OSFamily != "" {
		t.Errorf("Result.OSFamily = %q, want empty for an unsupported OS", res.OSFamily)
	}
	if res.OSName != "Arch Linux" {
		t.Errorf("Result.OSName = %q, want Arch Linux", res.OSName)
	}
}

func TestInspectOSReleaseUnreadable(t *testing.T) {
	cfg := testConfig(t)
	fsys := defaultFakeFS(t)
	fsys.fileErrs["/etc/os-release"] = errors.New("permission denied")
	f := successRunnerWithFS(t, fsys)

	res, err := Inspect(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Inspect() = nil, want an OS-release read error")
	}
	if !strings.Contains(err.Error(), "cannot read /etc/os-release") {
		t.Errorf("Inspect() error = %v, want the unreadable os-release path", err)
	}
	if res.OSFamily != "" || res.OSName != "" {
		t.Errorf("Result OS fields = %q/%q, want empty", res.OSFamily, res.OSName)
	}
}

func TestInspectMissingDependencies(t *testing.T) {
	cfg := testConfig(t)
	f := successRunner(t, cfg)
	f.fail("sh -c command -v ethtool", errors.New("exit status 1"))
	f.fail("sh -c command -v systemctl", errors.New("exit status 1"))

	res, err := Inspect(context.Background(), cfg, f)
	if err == nil {
		t.Fatal("Inspect() = nil, want a missing-ethtool error")
	}
	if !strings.Contains(err.Error(), `required tool "ethtool" is not installed`) {
		t.Errorf("Inspect() error = %v, want the missing ethtool message", err)
	}
	if strings.Contains(err.Error(), "systemctl") {
		t.Errorf("Inspect() error mentions systemctl; a missing systemctl must be a warning only:\n%s", err)
	}
	if !containsSubstring(res.Warnings, "systemctl not found") {
		t.Errorf("Result.Warnings missing the systemctl warning:\n%s", strings.Join(res.Warnings, "\n"))
	}
}

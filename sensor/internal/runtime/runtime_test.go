package runtime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Cxiyuan/galaxy-sca/sensor/internal/model"
)

const healthyComposePS = `[
  {"ID":"aaa","Name":"galaxy-sca-zeek-1","Service":"zeek","State":"running","Health":"healthy","ExitCode":0},
  {"ID":"bbb","Name":"galaxy-sca-suricata-1","Service":"suricata","State":"running","Health":"healthy","ExitCode":0}
]
`

const startingComposePS = `{"ID":"aaa","Name":"galaxy-sca-zeek-1","Service":"zeek","State":"running","Health":"starting","ExitCode":0}
{"ID":"bbb","Name":"galaxy-sca-suricata-1","Service":"suricata","State":"running","Health":"starting","ExitCode":0}
`

const exitedComposePS = `{"ID":"aaa","Name":"galaxy-sca-zeek-1","Service":"zeek","State":"running","Health":"healthy","ExitCode":0}
{"ID":"bbb","Name":"galaxy-sca-suricata-1","Service":"suricata","State":"exited","Health":"","ExitCode":2}
`

type fakeCall struct {
	name string
	args []string
}

type fakeRunner struct {
	calls []fakeCall
	fn    func(name string, args []string) ([]byte, error)
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, fakeCall{name: name, args: append([]string(nil), args...)})
	if f.fn != nil {
		return f.fn(name, args)
	}

	return nil, nil
}

func assertCall(t *testing.T, call fakeCall, want ...string) {
	t.Helper()

	if len(want) == 0 {
		t.Fatal("assertCall: empty want")
	}
	if call.name != want[0] {
		t.Fatalf("command = %q, want %q", call.name, want[0])
	}
	if !slices.Equal(call.args, want[1:]) {
		t.Fatalf("arguments = %v, want %v", call.args, want[1:])
	}
}

func assertStatusCall(t *testing.T, call fakeCall, composePath string) {
	t.Helper()

	assertCall(t, call, "docker", "compose", "-f", composePath, "ps", "--format", "json")
}

func isStatusCall(args []string) bool {
	if len(args) < 2 {
		return false
	}

	return args[len(args)-2] == "--format" && args[len(args)-1] == "json"
}

func testConfig(t *testing.T) *model.Config {
	t.Helper()

	cfg := defaultTestConfig()
	state := t.TempDir()
	cfg.Logs.State = state
	cfg.Logs.Root = filepath.Join(state, "logs")
	cfg.Logs.Zeek = filepath.Join(state, "logs", "zeek")
	cfg.Logs.Suricata = filepath.Join(state, "logs", "suricata")
	envFile := filepath.Join(state, "body-uploader.env")
	if err := os.WriteFile(envFile, []byte("GALAXY_BODY_S3_ENDPOINT=http://minio:9000\n"), 0o600); err != nil {
		t.Fatalf("write body uploader env file: %v", err)
	}
	cfg.Engines.BodyUploader.EnvFile = envFile

	return cfg
}

func TestComposePath(t *testing.T) {
	cfg := testConfig(t)
	manager := New(cfg, &fakeRunner{})

	want := filepath.Join(cfg.Logs.State, "rendered", "docker-compose.yaml")
	if got := manager.ComposePath(); got != want {
		t.Errorf("ComposePath() = %q, want %q", got, want)
	}
}

func TestWriteCompose(t *testing.T) {
	cfg := testConfig(t)
	manager := New(cfg, &fakeRunner{})

	if err := manager.WriteCompose(); err != nil {
		t.Fatalf("WriteCompose: %v", err)
	}

	path := manager.ComposePath()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read compose file: %v", err)
	}
	if !bytes.Equal(data, renderCompose(cfg)) {
		t.Error("compose file content does not match the in-memory rendering")
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat compose file: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o644 {
		t.Errorf("compose file mode = %o, want 644", got)
	}

	if err := manager.WriteCompose(); err != nil {
		t.Fatalf("second WriteCompose: %v", err)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatalf("read rendered directory: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "docker-compose.yaml" {
		t.Errorf("rendered directory entries = %v, want only docker-compose.yaml", entries)
	}
}

func TestNewRendersComposeInMemory(t *testing.T) {
	cfg := testConfig(t)
	manager := New(cfg, &fakeRunner{})

	if !bytes.Equal(manager.compose, renderCompose(cfg)) {
		t.Fatal("New did not capture the rendered compose file")
	}

	cfg.Engines.Zeek.Image = "example.invalid/zeek:mutated"
	if bytes.Contains(manager.compose, []byte("example.invalid/zeek:mutated")) {
		t.Error("Manager re-rendered after construction; compose must be captured by New")
	}
}

func TestCheck(t *testing.T) {
	cfg := testConfig(t)
	runner := &fakeRunner{}
	manager := New(cfg, runner)

	if err := manager.Check(context.Background()); err != nil {
		t.Fatalf("Check: %v", err)
	}

	if len(runner.calls) != 2 {
		t.Fatalf("commands = %d, want 2", len(runner.calls))
	}
	assertCall(t, runner.calls[0], "docker", "--version")
	assertCall(t, runner.calls[1], "docker", "compose", "version")

	if _, err := os.Stat(manager.ComposePath()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Check must not write the compose file, stat error = %v", err)
	}
}

func TestCheckRequiresUploaderEnvFile(t *testing.T) {
	cfg := testConfig(t)
	if err := os.Remove(cfg.Engines.BodyUploader.EnvFile); err != nil {
		t.Fatalf("remove env file: %v", err)
	}
	runner := &fakeRunner{}
	manager := New(cfg, runner)

	err := manager.Check(context.Background())
	if err == nil || !strings.Contains(err.Error(), "body uploader env file") {
		t.Fatalf("Check error = %v, want missing body uploader env file", err)
	}
	if len(runner.calls) != 0 {
		t.Errorf("commands = %d, want 0 before docker checks", len(runner.calls))
	}
}

func TestUpRequiresUploaderEnvFile(t *testing.T) {
	cfg := testConfig(t)
	if err := os.Remove(cfg.Engines.BodyUploader.EnvFile); err != nil {
		t.Fatalf("remove env file: %v", err)
	}
	runner := &fakeRunner{}
	manager := New(cfg, runner)

	err := manager.Up(context.Background())
	if err == nil || !strings.Contains(err.Error(), "body uploader env file") {
		t.Fatalf("Up error = %v, want missing body uploader env file", err)
	}
	if len(runner.calls) != 0 {
		t.Errorf("commands = %d, want 0 before compose up", len(runner.calls))
	}
}

func TestRestartRequiresUploaderEnvFile(t *testing.T) {
	cfg := testConfig(t)
	if err := os.Remove(cfg.Engines.BodyUploader.EnvFile); err != nil {
		t.Fatalf("remove env file: %v", err)
	}
	runner := &fakeRunner{}
	manager := New(cfg, runner)

	err := manager.Restart(context.Background())
	if err == nil || !strings.Contains(err.Error(), "body uploader env file") {
		t.Fatalf("Restart error = %v, want missing body uploader env file", err)
	}
	if len(runner.calls) != 0 {
		t.Errorf("commands = %d, want 0 before compose restart", len(runner.calls))
	}
}

func TestCheckDockerUnavailable(t *testing.T) {
	cfg := testConfig(t)
	sentinel := errors.New("exec: docker: executable file not found in $PATH")
	runner := &fakeRunner{fn: func(string, []string) ([]byte, error) {
		return nil, sentinel
	}}
	manager := New(cfg, runner)

	err := manager.Check(context.Background())
	if !errors.Is(err, sentinel) {
		t.Fatalf("Check error = %v, want wrapped sentinel", err)
	}
	if !strings.Contains(err.Error(), "docker CLI is not available") {
		t.Errorf("error %v does not mention the docker CLI", err)
	}
	if len(runner.calls) != 1 {
		t.Errorf("commands = %d, want 1 (stop after the docker CLI failure)", len(runner.calls))
	}
}

func TestCheckComposePluginUnavailable(t *testing.T) {
	cfg := testConfig(t)
	sentinel := errors.New("docker: 'compose' is not a docker command")
	runner := &fakeRunner{fn: func(_ string, args []string) ([]byte, error) {
		if len(args) == 1 && args[0] == "--version" {
			return []byte("Docker version 27.0.0, build x\n"), nil
		}

		return nil, sentinel
	}}
	manager := New(cfg, runner)

	err := manager.Check(context.Background())
	if !errors.Is(err, sentinel) {
		t.Fatalf("Check error = %v, want wrapped sentinel", err)
	}
	if !strings.Contains(err.Error(), "docker compose plugin is not available") {
		t.Errorf("error %v does not mention the compose plugin", err)
	}
	if len(runner.calls) != 2 {
		t.Errorf("commands = %d, want 2", len(runner.calls))
	}
}

func TestCheckEmptyRender(t *testing.T) {
	cfg := testConfig(t)
	runner := &fakeRunner{}
	manager := New(cfg, runner)
	manager.compose = nil

	err := manager.Check(context.Background())
	if err == nil || !strings.Contains(err.Error(), "compose rendering produced no output") {
		t.Fatalf("Check error = %v, want compose rendering error", err)
	}
	if len(runner.calls) != 0 {
		t.Errorf("commands = %d, want 0 when rendering fails", len(runner.calls))
	}
}

func TestNilConfig(t *testing.T) {
	manager := New(nil, &fakeRunner{})

	if got := manager.ComposePath(); got != "" {
		t.Errorf("ComposePath() = %q, want empty", got)
	}
	if err := manager.WriteCompose(); !errors.Is(err, errNilConfig) {
		t.Errorf("WriteCompose error = %v, want %v", err, errNilConfig)
	}
	if err := manager.Check(context.Background()); !errors.Is(err, errNilConfig) {
		t.Errorf("Check error = %v, want %v", err, errNilConfig)
	}
	if _, err := manager.Status(context.Background()); !errors.Is(err, errNilConfig) {
		t.Errorf("Status error = %v, want %v", err, errNilConfig)
	}
}

func TestNilRunner(t *testing.T) {
	cfg := testConfig(t)
	manager := New(cfg, nil)

	if err := manager.Check(context.Background()); !errors.Is(err, errNilRunner) {
		t.Errorf("Check error = %v, want %v", err, errNilRunner)
	}
	if err := manager.Restart(context.Background()); !errors.Is(err, errNilRunner) {
		t.Errorf("Restart error = %v, want %v", err, errNilRunner)
	}
	if _, err := manager.Logs(context.Background(), "zeek", 10); !errors.Is(err, errNilRunner) {
		t.Errorf("Logs error = %v, want %v", err, errNilRunner)
	}
}

func TestRulesSync(t *testing.T) {
	cfg := testConfig(t)
	runner := &fakeRunner{}
	manager := New(cfg, runner)

	if err := manager.RulesSync(context.Background()); err != nil {
		t.Fatalf("RulesSync: %v", err)
	}

	if len(runner.calls) != 1 {
		t.Fatalf("commands = %d, want 1", len(runner.calls))
	}
	assertCall(t, runner.calls[0], "docker", "compose", "-f", manager.ComposePath(), "run", "--rm", "rules-sync")

	data, err := os.ReadFile(manager.ComposePath())
	if err != nil {
		t.Fatalf("read compose file: %v", err)
	}
	if !bytes.Equal(data, renderCompose(cfg)) {
		t.Error("RulesSync did not write the rendered compose file")
	}
}

func TestRulesSyncError(t *testing.T) {
	cfg := testConfig(t)
	sentinel := errors.New("rules container failed")
	runner := &fakeRunner{fn: func(string, []string) ([]byte, error) {
		return []byte("partial output"), sentinel
	}}
	manager := New(cfg, runner)

	err := manager.RulesSync(context.Background())
	if !errors.Is(err, sentinel) {
		t.Fatalf("RulesSync error = %v, want wrapped sentinel", err)
	}
	if !strings.Contains(err.Error(), "sync suricata rules") {
		t.Errorf("error %v does not mention the rule sync", err)
	}
}

func TestUpWaitsForHealthyEngines(t *testing.T) {
	cfg := testConfig(t)
	psCalls := 0
	runner := &fakeRunner{fn: func(_ string, args []string) ([]byte, error) {
		if isStatusCall(args) {
			psCalls++
			if psCalls == 1 {
				return []byte(startingComposePS), nil
			}

			return []byte(healthyComposePS), nil
		}

		return nil, nil
	}}
	manager := New(cfg, runner)
	manager.upTimeout = 5 * time.Second
	manager.upPollInterval = time.Millisecond

	if err := manager.Up(context.Background()); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if len(runner.calls) != 3 {
		t.Fatalf("commands = %d, want 3 (up, ps, ps)", len(runner.calls))
	}
	assertCall(t, runner.calls[0], "docker", "compose", "-f", manager.ComposePath(), "up", "-d", "zeek", "suricata")
	assertStatusCall(t, runner.calls[1], manager.ComposePath())
	assertStatusCall(t, runner.calls[2], manager.ComposePath())
}

func TestUpFirstStatusHealthy(t *testing.T) {
	cfg := testConfig(t)
	runner := &fakeRunner{fn: func(_ string, args []string) ([]byte, error) {
		if isStatusCall(args) {
			return []byte(healthyComposePS), nil
		}

		return nil, nil
	}}
	manager := New(cfg, runner)
	manager.upTimeout = 5 * time.Second
	manager.upPollInterval = time.Millisecond

	if err := manager.Up(context.Background()); err != nil {
		t.Fatalf("Up: %v", err)
	}
	if len(runner.calls) != 2 {
		t.Fatalf("commands = %d, want 2 (up, ps)", len(runner.calls))
	}
}

func TestUpTimeout(t *testing.T) {
	cfg := testConfig(t)
	runner := &fakeRunner{fn: func(_ string, args []string) ([]byte, error) {
		if isStatusCall(args) {
			return []byte(startingComposePS), nil
		}

		return nil, nil
	}}
	manager := New(cfg, runner)
	manager.upTimeout = 25 * time.Millisecond
	manager.upPollInterval = 5 * time.Millisecond

	err := manager.Up(context.Background())
	if err == nil {
		t.Fatal("Up succeeded, want a timeout error")
	}
	for _, want := range []string{"engines not healthy within", "health=starting"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %v does not contain %q", err, want)
		}
	}
}

func TestUpFailsOnExitedEngine(t *testing.T) {
	cfg := testConfig(t)
	runner := &fakeRunner{fn: func(_ string, args []string) ([]byte, error) {
		if isStatusCall(args) {
			return []byte(exitedComposePS), nil
		}

		return nil, nil
	}}
	manager := New(cfg, runner)
	manager.upTimeout = 5 * time.Second
	manager.upPollInterval = time.Millisecond

	err := manager.Up(context.Background())
	if err == nil || !strings.Contains(err.Error(), "engine stopped during startup") {
		t.Fatalf("Up error = %v, want stopped engine error", err)
	}
	if !strings.Contains(err.Error(), "exit code 2") {
		t.Errorf("error %v does not include the exit code", err)
	}
	if len(runner.calls) != 2 {
		t.Errorf("commands = %d, want 2 (up, ps)", len(runner.calls))
	}
}

func TestUpSkipsWaitWhenDisabled(t *testing.T) {
	cfg := testConfig(t)
	runner := &fakeRunner{}
	manager := New(cfg, runner)
	manager.upTimeout = 0

	if err := manager.Up(context.Background()); err != nil {
		t.Fatalf("Up: %v", err)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("commands = %d, want 1 (up only)", len(runner.calls))
	}
	assertCall(t, runner.calls[0], "docker", "compose", "-f", manager.ComposePath(), "up", "-d", "zeek", "suricata")
}

func TestUpCommandError(t *testing.T) {
	cfg := testConfig(t)
	sentinel := errors.New("compose up failed")
	runner := &fakeRunner{fn: func(_ string, args []string) ([]byte, error) {
		if isStatusCall(args) {
			return []byte(healthyComposePS), nil
		}

		return nil, sentinel
	}}
	manager := New(cfg, runner)

	err := manager.Up(context.Background())
	if !errors.Is(err, sentinel) {
		t.Fatalf("Up error = %v, want wrapped sentinel", err)
	}
	if !strings.Contains(err.Error(), "start engines") {
		t.Errorf("error %v does not mention engine startup", err)
	}
	if len(runner.calls) != 1 {
		t.Errorf("commands = %d, want 1 (no status after a failed up)", len(runner.calls))
	}
}

func TestDownWritesMissingComposeFile(t *testing.T) {
	cfg := testConfig(t)
	runner := &fakeRunner{}
	manager := New(cfg, runner)

	if err := manager.Down(context.Background()); err != nil {
		t.Fatalf("Down: %v", err)
	}

	if _, err := os.Stat(manager.ComposePath()); err != nil {
		t.Fatalf("Down did not write the missing compose file: %v", err)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("commands = %d, want 1", len(runner.calls))
	}
	assertCall(t, runner.calls[0], "docker", "compose", "-f", manager.ComposePath(), "down")
}

func TestDownKeepsExistingComposeFile(t *testing.T) {
	cfg := testConfig(t)
	runner := &fakeRunner{}
	manager := New(cfg, runner)

	path := manager.ComposePath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("create rendered directory: %v", err)
	}
	if err := os.WriteFile(path, []byte("existing\n"), 0o644); err != nil {
		t.Fatalf("write existing compose file: %v", err)
	}

	if err := manager.Down(context.Background()); err != nil {
		t.Fatalf("Down: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read compose file: %v", err)
	}
	if string(data) != "existing\n" {
		t.Errorf("Down overwrote the existing compose file: %q", data)
	}
	assertCall(t, runner.calls[0], "docker", "compose", "-f", path, "down")
}

func TestDownCommandError(t *testing.T) {
	cfg := testConfig(t)
	sentinel := errors.New("compose down failed")
	runner := &fakeRunner{fn: func(string, []string) ([]byte, error) {
		return nil, sentinel
	}}
	manager := New(cfg, runner)

	err := manager.Down(context.Background())
	if !errors.Is(err, sentinel) {
		t.Fatalf("Down error = %v, want wrapped sentinel", err)
	}
	if !strings.Contains(err.Error(), "stop engines") {
		t.Errorf("error %v does not mention engine shutdown", err)
	}
}

func TestStatusParsesComposePS(t *testing.T) {
	tests := []struct {
		name string
		out  string
		want []ContainerStatus
	}{
		{
			name: "json array",
			out:  healthyComposePS,
			want: []ContainerStatus{
				{Service: "zeek", Name: "galaxy-sca-zeek-1", State: "running", Health: "healthy", ExitCode: 0},
				{Service: "suricata", Name: "galaxy-sca-suricata-1", State: "running", Health: "healthy", ExitCode: 0},
			},
		},
		{
			name: "ndjson",
			out: `{"ID":"aaa","Name":"galaxy-sca-zeek-1","Service":"zeek","State":"running","Health":"healthy","ExitCode":0}
{"ID":"bbb","Name":"galaxy-sca-suricata-1","Service":"suricata","State":"running","Health":"starting","ExitCode":0}
`,
			want: []ContainerStatus{
				{Service: "zeek", Name: "galaxy-sca-zeek-1", State: "running", Health: "healthy", ExitCode: 0},
				{Service: "suricata", Name: "galaxy-sca-suricata-1", State: "running", Health: "starting", ExitCode: 0},
			},
		},
		{
			name: "ndjson exited without health",
			out: `{"ID":"ccc","Name":"galaxy-sca-rules-sync-1","Service":"rules-sync","State":"exited","ExitCode":0}
`,
			want: []ContainerStatus{
				{Service: "rules-sync", Name: "galaxy-sca-rules-sync-1", State: "exited", Health: "", ExitCode: 0},
			},
		},
		{
			name: "empty output",
			out:  "",
			want: nil,
		},
		{
			name: "empty array",
			out:  "[]\n",
			want: []ContainerStatus{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig(t)
			runner := &fakeRunner{fn: func(string, []string) ([]byte, error) {
				return []byte(tt.out), nil
			}}
			manager := New(cfg, runner)

			got, err := manager.Status(context.Background())
			if err != nil {
				t.Fatalf("Status: %v", err)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("statuses = %#v, want %#v", got, tt.want)
			}
			if len(runner.calls) != 1 {
				t.Fatalf("commands = %d, want 1", len(runner.calls))
			}
			assertStatusCall(t, runner.calls[0], manager.ComposePath())
		})
	}
}

func TestStatusParseErrorIncludesRawOutput(t *testing.T) {
	cfg := testConfig(t)
	raw := []byte("this is not json")
	runner := &fakeRunner{fn: func(string, []string) ([]byte, error) {
		return raw, nil
	}}
	manager := New(cfg, runner)

	_, err := manager.Status(context.Background())
	if err == nil {
		t.Fatal("Status succeeded, want a parse error")
	}
	for _, want := range []string{"parse docker compose ps output", "this is not json"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %v does not contain %q", err, want)
		}
	}
}

func TestStatusCommandError(t *testing.T) {
	cfg := testConfig(t)
	sentinel := errors.New("compose ps failed")
	runner := &fakeRunner{fn: func(string, []string) ([]byte, error) {
		return nil, sentinel
	}}
	manager := New(cfg, runner)

	_, err := manager.Status(context.Background())
	if !errors.Is(err, sentinel) {
		t.Fatalf("Status error = %v, want wrapped sentinel", err)
	}
	if !strings.Contains(err.Error(), "query container status") {
		t.Errorf("error %v does not mention container status", err)
	}
}

func TestRestart(t *testing.T) {
	cfg := testConfig(t)
	psCalls := 0
	runner := &fakeRunner{fn: func(_ string, args []string) ([]byte, error) {
		if isStatusCall(args) {
			psCalls++
			if psCalls == 1 {
				return []byte(startingComposePS), nil
			}

			return []byte(healthyComposePS), nil
		}

		return nil, nil
	}}
	manager := New(cfg, runner)
	manager.upTimeout = 5 * time.Second
	manager.upPollInterval = time.Millisecond

	if err := manager.Restart(context.Background()); err != nil {
		t.Fatalf("Restart: %v", err)
	}

	if len(runner.calls) != 3 {
		t.Fatalf("commands = %d, want 3 (restart, ps, ps)", len(runner.calls))
	}
	assertCall(t, runner.calls[0], "docker", "compose", "-f", manager.ComposePath(), "restart", "zeek", "suricata")
	assertStatusCall(t, runner.calls[1], manager.ComposePath())
	assertStatusCall(t, runner.calls[2], manager.ComposePath())

	data, err := os.ReadFile(manager.ComposePath())
	if err != nil {
		t.Fatalf("read compose file: %v", err)
	}
	if !bytes.Equal(data, renderCompose(cfg)) {
		t.Error("Restart did not write the rendered compose file")
	}
}

func TestRestartKeepsExistingComposeFile(t *testing.T) {
	cfg := testConfig(t)
	runner := &fakeRunner{}
	manager := New(cfg, runner)
	manager.upTimeout = 0 // This test only exercises file handling.

	path := manager.ComposePath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("create rendered directory: %v", err)
	}
	if err := os.WriteFile(path, []byte("existing\n"), 0o644); err != nil {
		t.Fatalf("write existing compose file: %v", err)
	}

	if err := manager.Restart(context.Background()); err != nil {
		t.Fatalf("Restart: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read compose file: %v", err)
	}
	if string(data) != "existing\n" {
		t.Errorf("Restart overwrote the existing compose file: %q", data)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("commands = %d, want 1 (restart only)", len(runner.calls))
	}
	assertCall(t, runner.calls[0], "docker", "compose", "-f", path, "restart", "zeek", "suricata")
}

func TestRestartTimeout(t *testing.T) {
	cfg := testConfig(t)
	runner := &fakeRunner{fn: func(_ string, args []string) ([]byte, error) {
		if isStatusCall(args) {
			return []byte(startingComposePS), nil
		}

		return nil, nil
	}}
	manager := New(cfg, runner)
	manager.upTimeout = 25 * time.Millisecond
	manager.upPollInterval = 5 * time.Millisecond

	err := manager.Restart(context.Background())
	if err == nil {
		t.Fatal("Restart succeeded, want a timeout error")
	}
	for _, want := range []string{"engines not healthy within", "health=starting"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %v does not contain %q", err, want)
		}
	}
}

func TestRestartFailsOnExitedEngine(t *testing.T) {
	cfg := testConfig(t)
	runner := &fakeRunner{fn: func(_ string, args []string) ([]byte, error) {
		if isStatusCall(args) {
			return []byte(exitedComposePS), nil
		}

		return nil, nil
	}}
	manager := New(cfg, runner)
	manager.upTimeout = 5 * time.Second
	manager.upPollInterval = time.Millisecond

	err := manager.Restart(context.Background())
	if err == nil || !strings.Contains(err.Error(), "engine stopped during startup") {
		t.Fatalf("Restart error = %v, want stopped engine error", err)
	}
	if !strings.Contains(err.Error(), "exit code 2") {
		t.Errorf("error %v does not include the exit code", err)
	}
	if len(runner.calls) != 2 {
		t.Errorf("commands = %d, want 2 (restart, ps)", len(runner.calls))
	}
}

func TestRestartCommandError(t *testing.T) {
	cfg := testConfig(t)
	sentinel := errors.New("compose restart failed")
	runner := &fakeRunner{fn: func(string, []string) ([]byte, error) {
		return nil, sentinel
	}}
	manager := New(cfg, runner)

	err := manager.Restart(context.Background())
	if !errors.Is(err, sentinel) {
		t.Fatalf("Restart error = %v, want wrapped sentinel", err)
	}
	if !strings.Contains(err.Error(), "restart engines") {
		t.Errorf("error %v does not mention the engine restart", err)
	}
	if len(runner.calls) != 1 {
		t.Errorf("commands = %d, want 1 (no status after a failed restart)", len(runner.calls))
	}
}

func TestRestartNilConfig(t *testing.T) {
	manager := New(nil, &fakeRunner{})

	if err := manager.Restart(context.Background()); !errors.Is(err, errNilConfig) {
		t.Errorf("Restart error = %v, want %v", err, errNilConfig)
	}
}

func TestLogs(t *testing.T) {
	cfg := testConfig(t)
	want := []byte("2026-12-27T00:00:00Z zeek starting\n")
	runner := &fakeRunner{fn: func(string, []string) ([]byte, error) {
		return want, nil
	}}
	manager := New(cfg, runner)

	got, err := manager.Logs(context.Background(), "zeek", 50)
	if err != nil {
		t.Fatalf("Logs: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("Logs output = %q, want %q", got, want)
	}

	if len(runner.calls) != 1 {
		t.Fatalf("commands = %d, want 1", len(runner.calls))
	}
	assertCall(t, runner.calls[0], "docker", "compose", "-f", manager.ComposePath(),
		"logs", "--no-color", "--tail", "50", "zeek")
}

func TestLogsAllowedServices(t *testing.T) {
	for _, service := range []string{"zeek", "suricata", "rules-sync"} {
		t.Run(service, func(t *testing.T) {
			cfg := testConfig(t)
			runner := &fakeRunner{}
			manager := New(cfg, runner)

			if _, err := manager.Logs(context.Background(), service, 10); err != nil {
				t.Fatalf("Logs(%q): %v", service, err)
			}

			if len(runner.calls) != 1 {
				t.Fatalf("commands = %d, want 1", len(runner.calls))
			}
			assertCall(t, runner.calls[0], "docker", "compose", "-f", manager.ComposePath(),
				"logs", "--no-color", "--tail", "10", service)
		})
	}
}

func TestLogsRejectsUnknownService(t *testing.T) {
	for _, service := range []string{"", "bogus", "Zeek", "zeek suricata", "docker"} {
		t.Run(service, func(t *testing.T) {
			cfg := testConfig(t)
			runner := &fakeRunner{}
			manager := New(cfg, runner)

			_, err := manager.Logs(context.Background(), service, 10)
			if err == nil {
				t.Fatalf("Logs(%q) succeeded, want a whitelist error", service)
			}
			if !strings.Contains(err.Error(), "unsupported log service") {
				t.Errorf("error %v does not mention the unsupported service", err)
			}
			if len(runner.calls) != 0 {
				t.Errorf("commands = %d, want 0 for a rejected service", len(runner.calls))
			}
		})
	}
}

func TestLogsDefaultTail(t *testing.T) {
	for _, tail := range []int{0, -1, -10000} {
		t.Run(fmt.Sprintf("tail=%d", tail), func(t *testing.T) {
			cfg := testConfig(t)
			runner := &fakeRunner{}
			manager := New(cfg, runner)

			if _, err := manager.Logs(context.Background(), "suricata", tail); err != nil {
				t.Fatalf("Logs(tail=%d): %v", tail, err)
			}

			if len(runner.calls) != 1 {
				t.Fatalf("commands = %d, want 1", len(runner.calls))
			}
			assertCall(t, runner.calls[0], "docker", "compose", "-f", manager.ComposePath(),
				"logs", "--no-color", "--tail", "200", "suricata")
		})
	}
}

func TestLogsTailLimit(t *testing.T) {
	cfg := testConfig(t)
	runner := &fakeRunner{}
	manager := New(cfg, runner)

	if _, err := manager.Logs(context.Background(), "rules-sync", maxLogTail); err != nil {
		t.Fatalf("Logs(maxLogTail): %v", err)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("commands = %d, want 1", len(runner.calls))
	}
	assertCall(t, runner.calls[0], "docker", "compose", "-f", manager.ComposePath(),
		"logs", "--no-color", "--tail", "10000", "rules-sync")

	runner.calls = nil
	_, err := manager.Logs(context.Background(), "rules-sync", maxLogTail+1)
	if err == nil {
		t.Fatal("Logs above the tail limit succeeded, want an error")
	}
	if !strings.Contains(err.Error(), "exceeds maximum") {
		t.Errorf("error %v does not mention the tail limit", err)
	}
	if len(runner.calls) != 0 {
		t.Errorf("commands = %d, want 0 for a rejected tail", len(runner.calls))
	}
}

func TestLogsCommandError(t *testing.T) {
	cfg := testConfig(t)
	sentinel := errors.New("compose logs failed")
	runner := &fakeRunner{fn: func(string, []string) ([]byte, error) {
		return []byte("partial output"), sentinel
	}}
	manager := New(cfg, runner)

	out, err := manager.Logs(context.Background(), "suricata", 10)
	if !errors.Is(err, sentinel) {
		t.Fatalf("Logs error = %v, want wrapped sentinel", err)
	}
	if !strings.Contains(err.Error(), "read suricata logs") {
		t.Errorf("error %v does not mention the logs read", err)
	}
	if out != nil {
		t.Errorf("Logs output on error = %q, want nil", out)
	}
}

func TestLogsNilConfig(t *testing.T) {
	manager := New(nil, &fakeRunner{})

	if _, err := manager.Logs(context.Background(), "zeek", 10); !errors.Is(err, errNilConfig) {
		t.Errorf("Logs error = %v, want %v", err, errNilConfig)
	}
}

// Command galaxy-collector is the Galaxy SCA capture control plane.
//
// It never captures packets. It renders engine configuration, prepares the
// capture NIC, and orchestrates the Zeek and Suricata containers; the kernel
// AF_PACKET fanout groups do the actual per-engine delivery.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/Cxiyuan/galaxy-sca/sensor/interface/internal/host"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/config"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/execx"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/health"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/model"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/render"
	"github.com/Cxiyuan/galaxy-sca/sensor/internal/runtime"
)

const defaultConfigPath = "/etc/galaxy-sca/collector.yaml"

// version is overridden at build time via -ldflags "-X main.version=...".
var version = "dev"

// errUsage marks command-line parsing errors. run maps these to exit code 2,
// matching ps/logs/status, while operational failures stay at exit code 1.
var errUsage = errors.New("usage error")

func main() {
	os.Exit(run(os.Args))
}

func run(argv []string) int {
	if len(argv) < 2 {
		usage(os.Stderr)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cmd := argv[1]
	args := argv[2:]

	var err error

	switch cmd {
	case "check":
		err = cmdCheck(ctx, args)
	case "prepare":
		err = cmdPrepare(ctx, args)
	case "render":
		err = cmdRender(ctx, args)
	case "rules":
		err = cmdRules(ctx, args)
	case "up":
		err = cmdUp(ctx, args)
	case "down":
		err = cmdDown(ctx, args)
	case "restart":
		err = cmdRestart(ctx, args)
	case "ps":
		return cmdPs(ctx, args)
	case "logs":
		return cmdLogs(ctx, args)
	case "status":
		return cmdStatus(ctx, args)
	case "version":
		fmt.Println("galaxy-collector " + version)
		return 0
	case "help", "-h", "--help":
		usage(os.Stdout)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		usage(os.Stderr)
		return 2
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "galaxy-collector %s: %v\n", cmd, err)
		if errors.Is(err, errUsage) {
			return 2
		}
		return 1
	}

	return 0
}

func usage(w *os.File) {
	fmt.Fprintf(w, `galaxy-collector - Galaxy SCA capture control plane

Usage:
  galaxy-collector <command> [flags]

Commands:
  check      Validate configuration and the capture host (read-only)
  prepare    Prepare the monitor NIC, sysctls, and directories (root)
  render     Render Zeek/Suricata configuration and docker-compose.yaml
  rules      Sync the Suricata rules image into the shared volume
  up         Render, then start Zeek and Suricata
  down       Stop the sensor containers
  restart    Re-render configuration and restart the sensor containers
  ps         List sensor containers (--json for machine-readable output)
  logs       Show logs: logs <zeek|suricata|rules-sync> [--tail N] (or -service <name>)
  status     Report capture health (exit 1 when unhealthy)
  version    Print the build version

Common flags:
  -config path   Collector YAML (default %s or $GALAXY_COLLECTOR_CONFIG)

Logs flags:
  --tail N       Number of lines from the end of the logs (default 200)
`, defaultConfigPath)
}

func configPath(fs *flag.FlagSet, args []string) (string, error) {
	path := defaultConfigPath
	if env := os.Getenv("GALAXY_COLLECTOR_CONFIG"); env != "" {
		path = env
	}

	fs.StringVar(&path, "config", path, "collector YAML path")

	if err := fs.Parse(args); err != nil {
		return "", fmt.Errorf("%w: %v", errUsage, err)
	}
	if fs.NArg() != 0 {
		return "", fmt.Errorf("%w: unexpected arguments: %s", errUsage, strings.Join(fs.Args(), " "))
	}

	return path, nil
}

func loadConfig(path string) (*model.Config, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	if err := config.Validate(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func cmdCheck(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	path, err := configPath(fs, args)
	if err != nil {
		return err
	}

	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}

	res, err := host.Inspect(ctx, cfg, execx.OSRunner{})
	printHostOS(res)
	printHostWarnings(res)
	if err != nil {
		return err
	}

	// Rendered artifacts are cheap to validate without writing them.
	if _, err := render.EngineArtifacts(cfg); err != nil {
		return fmt.Errorf("render check: %w", err)
	}

	// Container runtime and rules-volume readiness (read-only).
	if err := runtime.New(cfg, execx.OSRunner{}).Check(ctx); err != nil {
		return err
	}

	fmt.Printf("check: OK (%s)\n", path)
	return nil
}

func cmdPrepare(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("prepare", flag.ContinueOnError)
	path, err := configPath(fs, args)
	if err != nil {
		return err
	}

	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}

	res, err := host.Apply(ctx, cfg, execx.OSRunner{})
	printHostOS(res)
	printHostApplied(res)
	printHostWarnings(res)
	if err != nil {
		return err
	}

	fmt.Println("prepare: OK")
	return nil
}

func cmdRestart(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("restart", flag.ContinueOnError)
	path, err := configPath(fs, args)
	if err != nil {
		return err
	}

	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}

	// Refresh engine configuration and docker-compose.yaml before restarting
	// so a config change between up and restart is not silently ignored.
	if err := renderAll(cfg); err != nil {
		return err
	}

	mgr := runtime.New(cfg, execx.OSRunner{})
	if err := mgr.Restart(ctx); err != nil {
		return err
	}

	fmt.Println("restart: OK")
	return nil
}

func cmdRender(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	path, err := configPath(fs, args)
	if err != nil {
		return err
	}

	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}

	if err := renderAll(cfg); err != nil {
		return err
	}

	fmt.Printf("render: OK (%s/rendered)\n", cfg.Logs.State)
	return nil
}

func cmdRules(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	path, err := configPath(fs, args)
	if err != nil {
		return err
	}

	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}

	mgr := runtime.New(cfg, execx.OSRunner{})
	if err := mgr.RulesSync(ctx); err != nil {
		return err
	}

	fmt.Println("rules: OK")
	return nil
}

func cmdUp(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	path, err := configPath(fs, args)
	if err != nil {
		return err
	}

	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}

	if err := renderAll(cfg); err != nil {
		return err
	}

	mgr := runtime.New(cfg, execx.OSRunner{})
	if err := mgr.Up(ctx); err != nil {
		return err
	}

	fmt.Println("up: OK")
	return nil
}

func cmdDown(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("down", flag.ContinueOnError)
	path, err := configPath(fs, args)
	if err != nil {
		return err
	}

	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}

	mgr := runtime.New(cfg, execx.OSRunner{})
	if err := mgr.Down(ctx); err != nil {
		return err
	}

	fmt.Println("down: OK")
	return nil
}

// cmdPs is informational: it exits 0 even when containers are stopped or
// missing. Only configuration and docker/compose failures are non-zero.
func cmdPs(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("ps", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print JSON")

	path, err := configPath(fs, args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "galaxy-collector ps: %v\n", err)
		return 2
	}

	cfg, err := loadConfig(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "galaxy-collector ps: %v\n", err)
		return 1
	}

	statuses, err := runtime.New(cfg, execx.OSRunner{}).Status(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "galaxy-collector ps: %v\n", err)
		return 1
	}

	if *asJSON {
		if statuses == nil {
			statuses = []runtime.ContainerStatus{}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(statuses); err != nil {
			fmt.Fprintf(os.Stderr, "galaxy-collector ps: %v\n", err)
			return 1
		}
		return 0
	}

	printPS(statuses)
	return 0
}

func printPS(statuses []runtime.ContainerStatus) {
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "SERVICE\tNAME\tSTATE\tHEALTH\tEXIT")
	for _, s := range statuses {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\n",
			dashIfEmpty(s.Service), dashIfEmpty(s.Name), dashIfEmpty(s.State),
			dashIfEmpty(s.Health), s.ExitCode)
	}
	_ = w.Flush()
}

func dashIfEmpty(v string) string {
	if v == "" {
		return "-"
	}
	return v
}

func cmdLogs(ctx context.Context, args []string) int {
	path, service, tail, err := parseLogsArgs(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "galaxy-collector logs: %v\n", err)
		return 2
	}

	cfg, err := loadConfig(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "galaxy-collector logs: %v\n", err)
		return 1
	}

	out, err := runtime.New(cfg, execx.OSRunner{}).Logs(ctx, service, tail)
	if err != nil {
		fmt.Fprintf(os.Stderr, "galaxy-collector logs: %v\n", err)
		return 1
	}

	if len(out) > 0 {
		if _, err := os.Stdout.Write(out); err != nil {
			fmt.Fprintf(os.Stderr, "galaxy-collector logs: write output: %v\n", err)
			return 1
		}
	}

	return 0
}

// logServices is the frozen whitelist accepted by the logs command.
var logServices = map[string]bool{
	"zeek":       true,
	"suricata":   true,
	"rules-sync": true,
}

// parseLogsArgs hand-parses flags because the standard flag package stops at
// the first positional argument; logs must accept both "logs zeek --tail 50"
// and "logs --tail 50 zeek". It also supports -config/--config.
func parseLogsArgs(args []string) (string, string, int, error) {
	path := defaultConfigPath
	if env := os.Getenv("GALAXY_COLLECTOR_CONFIG"); env != "" {
		path = env
	}

	service := ""
	haveService := false
	tail := 200

	for i := 0; i < len(args); i++ {
		arg := args[i]

		switch {
		case arg == "-config" || arg == "--config":
			if i+1 >= len(args) {
				return "", "", 0, fmt.Errorf("%s requires a value", arg)
			}
			i++
			path = args[i]
		case strings.HasPrefix(arg, "-config="):
			path = strings.TrimPrefix(arg, "-config=")
		case strings.HasPrefix(arg, "--config="):
			path = strings.TrimPrefix(arg, "--config=")

		case arg == "-tail" || arg == "--tail":
			if i+1 >= len(args) {
				return "", "", 0, fmt.Errorf("%s requires a value", arg)
			}
			i++
			n, err := parseLogTail(args[i])
			if err != nil {
				return "", "", 0, err
			}
			tail = n
		case strings.HasPrefix(arg, "-tail="):
			n, err := parseLogTail(strings.TrimPrefix(arg, "-tail="))
			if err != nil {
				return "", "", 0, err
			}
			tail = n
		case strings.HasPrefix(arg, "--tail="):
			n, err := parseLogTail(strings.TrimPrefix(arg, "--tail="))
			if err != nil {
				return "", "", 0, err
			}
			tail = n

		case arg == "-service" || arg == "--service":
			if i+1 >= len(args) {
				return "", "", 0, fmt.Errorf("%s requires a value", arg)
			}
			if haveService {
				return "", "", 0, fmt.Errorf("service specified more than once")
			}
			i++
			service = args[i]
			haveService = true
		case strings.HasPrefix(arg, "-service="):
			if haveService {
				return "", "", 0, fmt.Errorf("service specified more than once")
			}
			service = strings.TrimPrefix(arg, "-service=")
			haveService = true
		case strings.HasPrefix(arg, "--service="):
			if haveService {
				return "", "", 0, fmt.Errorf("service specified more than once")
			}
			service = strings.TrimPrefix(arg, "--service=")
			haveService = true

		case strings.HasPrefix(arg, "-"):
			return "", "", 0, fmt.Errorf("unknown flag %q", arg)

		default:
			if haveService {
				return "", "", 0, fmt.Errorf("unexpected argument %q", arg)
			}
			service = arg
			haveService = true
		}
	}

	if !haveService {
		return "", "", 0, fmt.Errorf("service required (one of zeek, suricata, rules-sync)")
	}
	if !logServices[service] {
		return "", "", 0, fmt.Errorf("invalid service %q (want zeek, suricata, or rules-sync)", service)
	}
	if path == "" {
		return "", "", 0, fmt.Errorf("--config path must not be empty")
	}

	return path, service, tail, nil
}

func parseLogTail(value string) (int, error) {
	n, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("invalid --tail value %q", value)
	}
	if n < 1 {
		return 0, fmt.Errorf("--tail must be a positive integer, got %d", n)
	}
	return n, nil
}

func cmdStatus(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print JSON")

	path, err := configPath(fs, args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "galaxy-collector status: %v\n", err)
		return 2
	}

	cfg, err := loadConfig(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "galaxy-collector status: %v\n", err)
		return 1
	}

	report, err := health.New(cfg, execx.OSRunner{}).Collect(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "galaxy-collector status: %v\n", err)
		return 1
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(os.Stderr, "galaxy-collector status: %v\n", err)
			return 1
		}
	} else {
		printStatus(report)
	}

	if !report.Healthy {
		return 1
	}
	return 0
}

func printStatus(r health.Report) {
	state := "healthy"
	if !r.Healthy {
		state = "unhealthy"
	}

	fmt.Printf("status: %s (%s)\n", state, r.Timestamp.Format(time.RFC3339))
	fmt.Printf("zeek:     available=%t percent_lost=%.4f gaps=%d acks=%d\n",
		r.Zeek.Available, r.Zeek.PercentLost, r.Zeek.Gaps, r.Zeek.Acks)
	fmt.Printf("suricata: available=%t kernel_packets=%d kernel_drops=%d trunc=%d gaps=%d\n",
		r.Suricata.Available, r.Suricata.KernelPackets, r.Suricata.KernelDrops,
		r.Suricata.TruncPkt, r.Suricata.ReassemblyGaps)
	fmt.Printf("nic:      interface=%s drops=%v\n", r.NIC.Interface, r.NIC.Drops)

	for _, p := range r.Problems {
		fmt.Printf("problem:  %s\n", p)
	}
	for _, e := range r.Errors {
		fmt.Printf("error:    %s\n", e)
	}
}

// printHostOS always reports the detected platform, including when Inspect or
// Apply fails partway, so operators can see what the collector saw.
func printHostOS(res host.Result) {
	name := strings.TrimSpace(res.OSName)
	if name == "" {
		name = "unknown"
	}
	family := strings.TrimSpace(res.OSFamily)
	if family == "" {
		family = "unknown"
	}
	fmt.Printf("os: %s (%s)\n", name, family)
}

func printHostApplied(res host.Result) {
	for _, step := range res.Applied {
		fmt.Printf("applied: %s\n", step)
	}
}

func printHostWarnings(res host.Result) {
	for _, warning := range res.Warnings {
		fmt.Fprintf(os.Stderr, "warning: %s\n", warning)
	}
}

// renderAll writes engine artifacts and docker-compose.yaml under the state
// directory. Writing is atomic per file; repeated runs are idempotent.
func renderAll(cfg *model.Config) error {
	root := filepath.Join(cfg.Logs.State, "rendered")
	if err := os.MkdirAll(root, 0o755); err != nil {
		return fmt.Errorf("create render directory: %w", err)
	}

	artifacts, err := render.EngineArtifacts(cfg)
	if err != nil {
		return err
	}
	for _, a := range artifacts {
		if err := writeArtifact(root, a); err != nil {
			return err
		}
	}

	// Runtime writes docker-compose.yaml into the same render tree.
	mgr := runtime.New(cfg, execx.OSRunner{})
	if err := mgr.WriteCompose(); err != nil {
		return err
	}

	return nil
}

func writeArtifact(root string, a model.Artifact) error {
	rel := filepath.Clean(a.Path)
	if rel == "." || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("artifact path %q escapes render root", a.Path)
	}

	dst := filepath.Join(root, rel)
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}

	mode := a.Mode
	if mode == 0 {
		mode = 0o644
	}

	tmp, err := os.CreateTemp(dir, ".galaxy-*")
	if err != nil {
		return fmt.Errorf("create temp for %s: %w", dst, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if _, err := tmp.Write(a.Content); err != nil {
		tmp.Close()
		return fmt.Errorf("write %s: %w", dst, err)
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod %s: %w", dst, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", dst, err)
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return fmt.Errorf("rename %s: %w", dst, err)
	}

	return nil
}

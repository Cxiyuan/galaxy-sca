# QA lane for AI-generated changes

This directory is the repository's defect-first QA layer. It is intentionally
small and deterministic: structural rules catch AI-generated stubs and silent
fallbacks, Go linters catch real control-flow and error-handling defects, and
the module QA workflows add real-binary, browser, image and deployment gates.

## Layout

- `sgconfig.yml` — ast-grep project configuration.
- `rules/` — seven Go rules and two shell rules for AI-code smells.
- `rule-tests/` — ast-grep `valid`/`invalid` fixtures and snapshots.
- `golangci.yml` — blocking Go linters: `govet`, `ineffassign`, `staticcheck`,
  `unused`, `nilerr`, and strict `nolintlint`.
- `golangci-errcheck.yml` — advisory `errcheck` pass.
- `run.sh` — local entry point for the ast-grep and ShellCheck layers.
- `codex-review-prompt.md` — prompt used by the optional Codex PR review job.

## Run locally

```sh
.qa/run.sh rules          # ast-grep rule self-tests
.qa/run.sh scan           # scan the repository with the rules
.qa/run.sh shellcheck     # ShellCheck on tracked shell scripts
.qa/run.sh all            # all of the above
```

`run.sh` uses a local `ast-grep` binary when present, otherwise it runs the
pinned `@ast-grep/cli` through `npx`. ShellCheck must be installed separately.
The local runner defaults to ShellCheck `warning` severity (strict); set
`SHELLCHECK_SEVERITY=error` to mirror CI's blocking step.

Go checks:

```sh
cd sensor
go test -race -coverprofile=coverage.out ./interface/... ./internal/...
go tool cover -func=coverage.out | tail -1
golangci-lint run --config ../.qa/golangci.yml ./interface/... ./internal/...
```

## CI gates

The QA lane is split by module. Build workflows own compilation and upload
artifacts; the QA workflows only consume those artifacts and run verification.

- `qa-static.yml`: ast-grep rule self-tests and scan, ShellCheck, actionlint,
  build/QA wiring contract, optional Codex review, and the repository-level
  static gate.
- `qa-go-control.yml`: Go control-plane race tests, coverage floor,
  golangci-lint, collector binary smoke, PR Gremlins, and its gate.
- `qa-sensor-manager.yml`: console race tests, golangci-lint, real-binary API
  and config atomicity, jobs/fake collector, binary smoke, CSP browser check,
  Playwright E2E against the CI dist + loopback mock, deploy checks, and gate.
- `qa-zeek.yml`: Zeek cluster/capture-loss smoke, Community ID strict set, and
  gate.
- `qa-suricata.yml`: main image smoke, Community ID strict set, rules image
  smoke, and gate. The build workflow selects which artifact to pass.

Each module build workflow calls its QA workflow with a `uses:` job, for
example:

```yaml
  qa:
    needs: test
    uses: ./.github/workflows/qa-go-control.yml
```

The build job must upload the artifact before the QA job starts. The QA
workflow never builds a distributable binary or frontend.

Artifact contract:

| Build workflow | Artifact | QA workflow |
|---|---|---|
| `sensor-interface.yml` | `galaxy-collector-linux-amd64` | `qa-go-control.yml` |
| `sensor-console.yml` | `galaxy-console-linux-amd64`, `galaxy-console-web-dist` | `qa-sensor-manager.yml` |
| `sensor-zeek.yml` | `zeek-image` (`zeek-image.tar`, `image-tag.txt`) | `qa-zeek.yml` |
| `sensor-suricata.yml` | `suricata-image` (`tar`, `tag`, `sha256`) | `qa-suricata.yml` |
| `sensor-suricata-rules.yml` | `suricata-rules-image` (`tar`, `tag`, `sha256`) | `qa-suricata.yml` |

The module build workflows must stay separate. Do not add a second module's
build or tests to an existing workflow.

## Blocking vs advisory

Blocking errors are reserved for defects that are both actionable and
unambiguous: empty implementations, placeholder panics, empty error branches,
blank-identifier error drops, empty tests, downloaded scripts piped into a
shell, compile/test failures, dead-code findings, `nilerr`-style error
swallowing, and unexplained or rule-wide `//nolint` directives.

Advisory findings are still reported in the job log or step summary:

- `errcheck` currently has known pre-existing findings around deferred
  `Close`, `Remove`, and help-output writes.
- ShellCheck currently reports three SC3043 (`local` in POSIX `sh`) warnings
  and one SC1007 warning.

Do not add a blanket exclusion for these. Fix them, or add a narrow waiver with
a reason.

## Waivers

ast-grep supports inline suppression:

```go
_ = closeIt() // ast-grep-ignore: go-ignored-error
```

The comment can also be on the line immediately before the statement. The rule
ID is required; a bare `ast-grep-ignore` suppresses every rule and should be
rejected in review.

golangci-lint uses the standard form:

```go
//nolint:nilerr // optional lookup: missing data is not an error
```

A waiver without a reason should be treated as a review finding.

## Baseline

The control-plane coverage floor is 70%. The console packages have their own
race gate and are not forced into the control-plane coverage number. Gremlins
starts at 50% efficacy and 20% mutant coverage; raise both after a few clean
pull requests.

## Current scope

This lane gates the Go module, tracked shell scripts, GitHub workflows, the
console browser surface, the Zeek/Suricata images, and the deploy files. The
console web app is built by `sensor-console.yml`; QA consumes
`galaxy-console-web-dist`. The Python payload tools are validated by the
Suricata rules QA job.

The scan excludes generated Suricata payloads (`sensor/docker/suricata/payload`)
and golden/testdata files. Those are inputs, not hand-written collector code.

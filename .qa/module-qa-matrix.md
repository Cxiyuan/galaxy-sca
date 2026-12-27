# Module QA matrix

This is the ownership and artifact contract for the split QA lane. Build
workflows own compilation and image construction. QA workflows only consume the
artifacts listed here and run blocking test gates.

| Module | Build workflow (module-owned) | QA workflow (QA-owned) | Required build artifact |
|---|---|---|---|
| Go control plane (collector) | `.github/workflows/sensor-interface.yml` | `.github/workflows/qa-go-control.yml` | `galaxy-collector-linux-amd64` |
| sensor-manager / console | `.github/workflows/sensor-console.yml` | `.github/workflows/qa-sensor-manager.yml` | `galaxy-console-linux-amd64`, `galaxy-console-web-dist` |
| Zeek | `.github/workflows/sensor-zeek.yml` | `.github/workflows/qa-zeek.yml` | `zeek-image` (`zeek-image.tar`, `image-tag.txt`) |
| Suricata main image | `.github/workflows/sensor-suricata.yml` | `.github/workflows/qa-suricata.yml` | `suricata-image` (`tar`, `tag`, `sha256`) |
| Suricata rules image | `.github/workflows/sensor-suricata-rules.yml` | `.github/workflows/qa-suricata.yml` | `suricata-rules-image` (`tar`, `tag`, `sha256`) |

Repository-wide static checks (`ast-grep`, ShellCheck, actionlint, optional
Codex review) live in `.github/workflows/qa-static.yml`.

## Ownership and split rule

- Module sessions own `sensor-*.yml`: compilation, image/binary/frontend
  construction, artifact upload, and trigger paths.
- QA owns `.github/workflows/qa-*.yml` and `.qa/**`: verification, fixtures,
  evidence upload, and blocking gates.
- One module per workflow. Never merge module builds, and never reintroduce an
  all-in-one `qa.yml`. `bash .qa/check-ci-wiring.sh` enforces the split,
  artifact names, QA calls, and publish dependencies.
- A module session that needs a new gate, fixture, or artifact contract asks
  QA; it must not add tests to `qa-*.yml` or bypass the QA job.

## Build-to-QA call contract

Each build workflow adds one reusable-workflow job after its build job:

```yaml
  qa:
    needs: test
    uses: ./.github/workflows/qa-go-control.yml
```

Console:

```yaml
  qa:
    needs: test
    uses: ./.github/workflows/qa-sensor-manager.yml
    with:
      console-artifact: galaxy-console-linux-amd64
      web-artifact: galaxy-console-web-dist
```

Zeek:

```yaml
  qa:
    needs: build
    uses: ./.github/workflows/qa-zeek.yml
    with:
      image-artifact: zeek-image
```

Suricata main:

```yaml
  qa:
    needs: build
    uses: ./.github/workflows/qa-suricata.yml
    with:
      main-artifact: suricata-image
      rules-artifact: ""
```

Suricata rules:

```yaml
  qa:
    needs: build
    uses: ./.github/workflows/qa-suricata.yml
    with:
      main-artifact: ""
      rules-artifact: suricata-rules-image
```

The QA job must not use `continue-on-error`. A missing artifact must fail the
module workflow; do not silently rebuild the binary/image in QA.

## QA checks

| QA workflow | Blocking checks |
|---|---|
| `qa-static.yml` | ast-grep self-test/scan, ShellCheck errors, actionlint, build/QA wiring contract, static gate |
| `qa-go-control.yml` | Go race tests, coverage floor 70%, go vet, gofmt, golangci-lint, collector binary smoke, optional Gremlins |
| `qa-sensor-manager.yml` | console race tests, golangci-lint, API/config atomicity, jobs/fake collector, binary smoke, graceful shutdown, CSP browser check, Playwright mock E2E, deploy/systemd checks |
| `qa-zeek.yml` | static proxy/StopTimeout/capture-loss/community-id contract, cluster smoke with `capture_loss.log` TSV, Community ID strict set |
| `qa-suricata.yml` | main image config/payload/run-script/negative tests, Community ID strict set, rules image payload copy and blocking-rule checks |

## Current status

Baseline: `a3146e7` (2026-12-27 21:46 CST). The earlier `dde060b` baseline is
obsolete. `bash .qa/check-ci-wiring.sh` passes: all five build workflows call
their module QA workflow, artifact names match, and every `publish` job needs
`qa`. There is no all-in-one `qa.yml`.

- `qa-static` passed on `a3146e7` (run `52117694690`): ast-grep, ShellCheck,
  actionlint, and the wiring contract are green.
- Go control plane passed on `a3146e7` (run `52117695372`, includes the
  `b126149` health `SkipDir` fix): unit/race,
  static-analysis, collector binary smoke, and gate green; mutation is skipped
  on push by design (`run-mutation` default is now `false`).
- Zeek passed on `e3a46f7` (run `52116270351`): build, static contract,
  cluster/capture-loss smoke, community-id, gate, and publish all green.
  `latest` now points to the QA-tested image
  `sha256:ee67fd0217e745b02976d95ee2ab2165d7af622d562c41334e5bfd099b2bafd2`;
  the old bad `sha-77a99cb` tag still exists and should be deleted separately.
  `b7a12ce` adds an image-ID equality check before publish; run `52117377367`
  also passed with build, smoke, community-id, gate, and publish green.
- Suricata main passed on `4230249` (run `52116741081`) and rules passed on
  `4230249` (run `52116703664`): both QA gates and both publish jobs succeeded.
  The final `a3146e7` main-image run `52117976708` also passed.
  The rules payload is tracked (48 files), so the previous untracked-payload
  blocker is closed.
- Console passed on `a3146e7` (run `52117695341`): build, unit/race,
  static-analysis, API/config atomicity, jobs/fake collector, binary smoke,
  graceful shutdown, CSP, browser E2E, deploy/systemd checks, and the
  sensor-manager QA gate are all green. The save confirmation is a Radix
  `AlertDialog`, so E2E now uses `getByRole("alertdialog")`.
- QA-owned script coverage is complete for Go (`qa-go-control.yml`,
  `.qa/collector-smoke.sh`, golangci configs), console (`qa-sensor-manager.yml`,
  `.qa/console-*`, `.qa/console-e2e/**`, `.qa/fake-collector.sh`,
  `.qa/job-status.py`), Zeek (`qa-zeek.yml`, `.qa/zeek-static-contract.sh`),
  and Suricata (`qa-suricata.yml`, `.qa/suricata-*.sh`).
- Module-owned trigger gaps still remain (build workflows, not QA files):
  console lacks `sensor/interface/deploy/**`; Zeek lacks
  `sensor/internal/render/testdata/golden/**` and
  `sensor/interface/deploy/**`; Suricata payload-only changes still do not run
  the main-image `suricata -T` smoke. These are future-change coverage gaps,
  not current red jobs.

Final `a3146e7` runs: `sensor-interface` `52117695372`, `sensor-console`
`52117695341`, `sensor-zeek` `52117968318`, `sensor-suricata` `52117976708`,
and `qa-static` `52117694690` all passed.

Local Go/Node/Playwright/Docker toolchains are intentionally unavailable; CI is
the only build and runtime verification environment.

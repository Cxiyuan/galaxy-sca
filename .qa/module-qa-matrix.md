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
| `qa-static.yml` | ast-grep self-test/scan, ShellCheck errors, actionlint, static gate |
| `qa-go-control.yml` | Go race tests, coverage floor 70%, go vet, gofmt, golangci-lint, collector binary smoke, optional Gremlins |
| `qa-sensor-manager.yml` | console race tests, golangci-lint, API/config atomicity, jobs/fake collector, binary smoke, CSP browser check, Playwright mock E2E, deploy/systemd checks |
| `qa-zeek.yml` | static proxy/StopTimeout/capture-loss/community-id contract, cluster smoke with `capture_loss.log` TSV, Community ID strict set |
| `qa-suricata.yml` | main image config/payload/run-script/negative tests, Community ID strict set, rules image payload copy and blocking-rule checks |

## Current blockers

- `sensor-zeek.yml` currently uploads only `sensor-zeek-image-digest`; it must
  also export and upload `zeek-image.tar` plus `image-tag.txt` as
  `zeek-image`.
- None of the build workflows currently calls its QA workflow. The build
  owners must add the `qa:` job shown above.
- `sensor-interface.yml`, `sensor-console.yml`, `sensor-zeek.yml`,
  `sensor-suricata.yml`, and `sensor-suricata-rules.yml` must remain separate.
  Do not merge module builds into one workflow.
- `qa-sensor-manager.yml` requires `.qa/console-e2e/package-lock.json`; the
  lockfile is present but the first CI run is the first real `npm ci` proof.

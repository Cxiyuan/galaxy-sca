# Galaxy Console QA Matrix

Build/compile ownership belongs to the sensor-manager workflow
(`.github/workflows/sensor-console.yml`). This file and
`.github/workflows/qa-sensor-manager.yml` are QA-owned; do not move build
steps into them.

## Artifact contract

| Producer | Artifact | Consumer |
|---|---|---|
| `sensor-console.yml` | `galaxy-console-linux-amd64` | console API/jobs/binary/shutdown/CSP |
| `sensor-console.yml` | `galaxy-console-web-dist` | console CSP/E2E |

The QA workflow must fail when an artifact is missing. It must not rebuild a
release binary or frontend.

## Blocking jobs

| Job | Fixture / input | Command | Expected evidence |
|---|---|---|---|
| `unit` | module checkout | `go test -race -shuffle=on -count=1 ./console/...` | `qa-sensor-manager-coverage` |
| `static-analysis` | module checkout | blocking `golangci-lint run ./console/...` | job log; errcheck advisory |
| `console-api` | console binary, `collector.yaml.example`, missing collector | `.qa/console-api-smoke.sh` | `qa-sensor-manager-api-evidence` |
| `console-jobs` | console binary, `.qa/fake-collector.sh` | `.qa/console-jobs-smoke.sh` | `qa-sensor-manager-jobs-evidence` |
| `console-binary` | console binary, CI dist embedded | `.qa/console-binary-smoke.sh` | `qa-sensor-manager-binary-evidence` |
| `console-shutdown` | console binary | `.qa/console-shutdown-smoke.sh` | `qa-sensor-manager-shutdown-evidence` |
| `console-csp` | console binary, web dist, Playwright | `.qa/console-csp-smoke.sh` | CSP evidence, HTML report, `test-results` |
| `console-e2e` | web dist, `preview/mock_server.py`, Playwright | `.qa/console-e2e/run-e2e.sh` | E2E evidence, HTML report, `test-results` |
| `deploy-check` | systemd unit/env, compose files | `.qa/console-deploy-check.sh` | `qa-sensor-manager-deploy-evidence` |
| `gate` | all above | result aggregation | failure/cancelled/skipped blocks |

## API assertions

- Public: `GET /healthz`, `GET /api/v1/health`.
- Auth: missing/wrong/valid bearer; 401 JSON and `WWW-Authenticate`.
- Static: `/`, SPA deep link, missing asset 404, unknown `/api/` 404 JSON,
  `POST /runtime` 405 with `Allow`, security headers.
- Config: read, strict validation (unknown field/multi-document), render four
  artifacts + Compose, 1 MiB+ 413.
- Atomic save: valid save preserves content/mode, creates `.bak`, rejects
  invalid content without changing either file, creates new file 0600,
  concurrent saves leave no temp file.
- Failure paths: missing config and missing dependencies return HTTP 200 with
  in-band `error`/`status_error`/`containers_error`, not a 500.

## Jobs assertions

- unknown action 400; missing job 404; second job while running 409.
- cancel running job -> `canceled`; cancel finished -> 409.
- fake `render` exits 7 -> `failed`, merged stdout/stderr visible.
- fake `rules` emits >1 MiB -> `succeeded`, output <= 1 MiB, truncation marker.
- missing collector -> session `actions_enabled=false`, POST jobs 503
  `actions_unavailable`.

## Browser assertions

- CSP response header contains a real script hash, no script `unsafe-inline`,
  and `frame-ancestors 'none'`.
- No `securitypolicyviolation`, `pageerror`, or console error on login,
  overview, config, runtime, logs, and operations.
- Mock E2E covers login, overview, config validate/render/save, runtime action,
  logs, and operations history.

## Triggers and failure handling

`sensor-console.yml` must include `.github/workflows/qa-sensor-manager.yml` and
the QA-owned console scripts/harness in its `push`/`pull_request` paths;
otherwise QA changes cannot be tested.

On failure, download the job evidence first. Playwright failures need
`test-results` for trace/screenshot/video. A missing artifact is a QA failure,
not a reason to rebuild in QA. Do not use `continue-on-error` for functional
jobs.

The first real GitHub Actions run is still pending. Until it is green, the
console result is **BLOCKED / unverified**, not PASS.

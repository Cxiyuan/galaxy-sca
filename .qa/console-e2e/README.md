# galaxy-console Playwright QA harness

This directory is QA-owned. It never builds the console or frontend; CI must
provide the built artifacts.

## Inputs

- `sensor/console/web/dist/index.html` (or `DIST` pointing at the extracted
  `galaxy-console-web-dist` artifact).
- A real `galaxy-console` linux/amd64 binary for `tests/csp.spec.ts`.
- Python 3 standard library for `sensor/console/web/preview/mock_server.py`.

## Mock API E2E

```sh
cd .qa/console-e2e
npm ci --no-audit --no-fund
npm run install:browsers
./run-e2e.sh
```

`npm ci` requires `package-lock.json`; the QA lockfile is committed in this
directory. The first CI run is the first real `npm ci` proof and must fail if
the lockfile is missing or inconsistent.

`run-e2e.sh` starts the loopback mock server on `127.0.0.1:4173`, then runs
`tests/e2e.spec.ts`. Any non-empty token is accepted by the mock; the harness
uses `demo` unless `E2E_TOKEN` is set.

## CSP E2E

Start the real binary on a loopback port with a token, then:

```sh
CSP_BASE_URL=http://127.0.0.1:18080 \
CSP_TOKEN="$TOKEN" \
npm run test:csp
```

The test asserts the real `Content-Security-Policy` response header, checks
`securitypolicyviolation` events, and fails on `pageerror` or console errors.
Do not run this against the mock server: the mock does not implement CSP.

## Artifact hygiene

- Never write the bearer token into HTML reports, traces, or logs.
- Keep `playwright-report/` and `test-results/` as CI artifacts only.
- Use `fullyParallel: false` and one worker because the mock API keeps job
  state and both harnesses bind fixed loopback ports.

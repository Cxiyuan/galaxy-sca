#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

require_line() {
  local file="$1"
  local pattern="$2"
  local description="$3"
  grep -Fq -- "$pattern" "$file" \
    || fail "$description ($file: missing '$pattern')"
}

require_regex() {
  local file="$1"
  local pattern="$2"
  local description="$3"
  grep -Eq -- "$pattern" "$file" \
    || fail "$description ($file: missing /$pattern/)"
}

echo "== module build workflows are separate =="
for file in \
  sensor-interface.yml \
  sensor-console.yml \
  sensor-zeek.yml \
  sensor-suricata.yml \
  sensor-suricata-rules.yml; do
  test -f ".github/workflows/$file" || fail "missing build workflow $file"
done
test ! -e .github/workflows/qa.yml \
  || fail "all-in-one qa.yml must not be reintroduced"

echo "== build -> qa wiring =="
require_line .github/workflows/sensor-interface.yml \
  "uses: ./.github/workflows/qa-go-control.yml" \
  "Go control plane must call qa-go-control"
require_line .github/workflows/sensor-console.yml \
  "uses: ./.github/workflows/qa-sensor-manager.yml" \
  "console must call qa-sensor-manager"
require_line .github/workflows/sensor-console.yml \
  "uses: ./.github/workflows/qa-uploader.yml" \
  "console must call qa-uploader"
require_line .github/workflows/sensor-console.yml \
  "uses: ./.github/workflows/qa-uploader-s3.yml" \
  "console must call qa-uploader-s3"
for path in ".github/workflows/qa-uploader-s3.yml" ".qa/uploader-s3-smoke.sh"; do
  count=$(grep -Fc -- "\"$path\"" .github/workflows/sensor-console.yml || true)
  [ "$count" -ge 2 ] \
    || fail "sensor-console push/PR paths must include $path twice (push and pull_request)"
done
require_line .github/workflows/sensor-zeek.yml \
  "uses: ./.github/workflows/qa-zeek.yml" \
  "Zeek must call qa-zeek"
require_line .github/workflows/sensor-suricata.yml \
  "uses: ./.github/workflows/qa-suricata.yml" \
  "Suricata main must call qa-suricata"
require_line .github/workflows/sensor-suricata-rules.yml \
  "uses: ./.github/workflows/qa-suricata.yml" \
  "Suricata rules must call qa-suricata"

echo "== artifact contract =="
require_line .github/workflows/sensor-interface.yml \
  "name: galaxy-collector-linux-amd64" \
  "collector artifact name changed"
require_line .github/workflows/sensor-console.yml \
  "name: galaxy-console-linux-amd64" \
  "console binary artifact name changed"
require_line .github/workflows/sensor-console.yml \
  "name: galaxy-console-web-dist" \
  "console web artifact name changed"
require_line .github/workflows/sensor-console.yml \
  "name: galaxy-body-uploader-linux-amd64" \
  "body uploader binary artifact name changed"
require_line .github/workflows/sensor-console.yml \
  "name: body-uploader-image" \
  "body uploader image artifact name changed"
require_line .github/workflows/sensor-zeek.yml \
  "name: zeek-image" \
  "Zeek artifact must be zeek-image"
require_line .github/workflows/sensor-zeek.yml \
  "zeek-image.tar" \
  "Zeek artifact must contain zeek-image.tar"
require_line .github/workflows/sensor-zeek.yml \
  "image-tag.txt" \
  "Zeek artifact must contain image-tag.txt"
require_line .github/workflows/sensor-suricata.yml \
  "name: suricata-image" \
  "Suricata main artifact name changed"
require_line .github/workflows/sensor-suricata-rules.yml \
  "name: suricata-rules-image" \
  "Suricata rules artifact name changed"

echo "== module test scope =="
require_line .github/workflows/sensor-interface.yml \
  "go test ./interface/... ./internal/..." \
  "collector build must test interface + shared internal packages"
require_line .github/workflows/qa-go-control.yml \
  "go test -race -shuffle=on -count=1 -coverprofile=coverage.out -covermode=atomic ./interface/... ./internal/..." \
  "qa-go-control must test interface + shared internal packages"
require_line .github/workflows/sensor-console.yml \
  "go test ./console/..." \
  "console build must test console packages"
require_line .github/workflows/qa-sensor-manager.yml \
  "go test -race -shuffle=on -count=1 -coverprofile=coverage.out -covermode=atomic ./console/..." \
  "qa-sensor-manager must test console packages"

echo "== module files and lockfiles are reproducible =="
for file in \
  sensor/console/web/package-lock.json \
  .qa/console-e2e/package-lock.json; do
  git ls-files --error-unmatch "$file" >/dev/null 2>&1 \
    || fail "$file must be tracked"
done
for file in sensor-interface.yml sensor-console.yml; do
  require_line ".github/workflows/$file" \
    "git diff --exit-code -- go.mod go.sum" \
    "$file must verify go.mod/go.sum"
done
require_line .github/workflows/sensor-console.yml \
  "npm ci --no-audit --no-fund" \
  "sensor-console must use npm ci"
require_line .github/workflows/qa-sensor-manager.yml \
  "npm ci --no-audit --no-fund" \
  "qa-sensor-manager must use npm ci for its Playwright harness"

echo "== QA must gate publication =="
require_regex .github/workflows/sensor-zeek.yml \
  '^[[:space:]]*needs:[[:space:]]*\[build, qa\]' \
  "Zeek publish must depend on qa"
for file in sensor-suricata.yml sensor-suricata-rules.yml; do
  require_line ".github/workflows/$file" \
    "push: false" \
    "$file build job must not push before QA"
  require_regex ".github/workflows/$file" \
    '^[[:space:]]*needs:[[:space:]]*\[build, qa\]' \
    "$file publish must depend on qa"
done
require_line .github/workflows/sensor-console.yml \
  "push: false" \
  "sensor-console uploader image build must not push before QA"
require_regex .github/workflows/sensor-console.yml \
  '^[[:space:]]*needs:[[:space:]]*\[uploader-image, qa-uploader\]' \
  "uploader publish must depend on qa-uploader"

echo "== QA workflows are reusable and module-scoped =="
for file in qa-go-control.yml qa-sensor-manager.yml qa-uploader.yml qa-uploader-s3.yml qa-zeek.yml qa-suricata.yml; do
  require_line ".github/workflows/$file" "workflow_call:" \
    "$file must be a reusable workflow"
done
require_line .github/workflows/qa-static.yml \
  "pull_request:" \
  "qa-static must run on pull_request"

echo "== QA workflows do not build or publish products =="
for file in qa-go-control.yml qa-sensor-manager.yml qa-uploader.yml qa-uploader-s3.yml qa-zeek.yml qa-suricata.yml; do
  if grep -Eq '^[[:space:]]*(go build|docker build|docker push|npm run build)' \
      ".github/workflows/$file"; then
    fail "$file must not build or publish product artifacts"
  fi
  if grep -Eq '^[[:space:]]*publish:' ".github/workflows/$file"; then
    fail "$file must not contain a publish job"
  fi
done

echo "== QA artifacts use the qa- namespace =="
python3 - <<'PY'
import pathlib
import re
import sys

bad = []
for name in (
    "qa-go-control.yml",
    "qa-sensor-manager.yml",
    "qa-uploader.yml",
    "qa-uploader-s3.yml",
    "qa-zeek.yml",
    "qa-suricata.yml",
):
    text = pathlib.Path(".github/workflows", name).read_text(encoding="utf-8")
    for match in re.finditer(
        r"uses:\s*actions/upload-artifact@v4(.*?)(?=\n\s*-\s+name:|\Z)",
        text,
        re.S,
    ):
        block = match.group(1)
        artifact = re.search(r"^\s*name:\s*(\S+)", block, re.M)
        if not artifact or not artifact.group(1).startswith("qa-"):
            bad.append(f"{name}: {artifact.group(1) if artifact else '<missing>'}")

if bad:
    for item in bad:
        print(f"FAIL: QA artifact is not in the qa- namespace: {item}", file=sys.stderr)
    raise SystemExit(1)
PY

echo "ci wiring contract passed"

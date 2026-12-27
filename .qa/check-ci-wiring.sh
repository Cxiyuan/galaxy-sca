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

echo "== QA workflows are reusable and module-scoped =="
for file in qa-go-control.yml qa-sensor-manager.yml qa-zeek.yml qa-suricata.yml; do
  require_line ".github/workflows/$file" "workflow_call:" \
    "$file must be a reusable workflow"
done
require_line .github/workflows/qa-static.yml \
  "pull_request:" \
  "qa-static must run on pull_request"

echo "ci wiring contract passed"

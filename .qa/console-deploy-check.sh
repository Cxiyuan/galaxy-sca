#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

WORK="${WORK:-$(mktemp -d)}"
EVIDENCE="${EVIDENCE:-$WORK/evidence}"
mkdir -p "$WORK" "$EVIDENCE"

UNIT="sensor/console/deploy/galaxy-console.service"
ENV_FILE="sensor/console/deploy/galaxy-console.env.example"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

assert_unit_line() {
  local pattern="$1"
  local description="$2"
  grep -Eq "$pattern" "$UNIT" || fail "$description"
}

test -f "$UNIT" || fail "missing console systemd unit"
test -f "$ENV_FILE" || fail "missing console environment example"

echo "== systemd unit invariants =="
assert_unit_line '^After=.*docker\.service' "unit must start after docker.service"
assert_unit_line '^Requires=docker\.service' "unit must require docker.service"
assert_unit_line '^ExecStart=.*--listen 127\.0\.0\.1:8080' "ExecStart must bind loopback :8080"
assert_unit_line '^ExecStart=.*--config[[:space:]]+/etc/galaxy-sca/collector\.yaml' "ExecStart must pass the collector config"
assert_unit_line '^ExecStart=.*--collector-bin[[:space:]]+/usr/local/bin/galaxy-collector' "ExecStart must pin the collector binary"
assert_unit_line '^EnvironmentFile=-/etc/galaxy-sca/console\.env' "EnvironmentFile path or optional prefix changed"
assert_unit_line '^Environment=PATH=.*/usr/local/sbin:.*/usr/sbin:.*/sbin:.*/bin' "PATH does not pin sbin/bin"
assert_unit_line '^ProtectSystem=full' "ProtectSystem must remain full"
assert_unit_line '^ReadWritePaths=.*-/etc/galaxy-sca.*-/etc/sysctl\.d.*-/var/lib/galaxy-sca.*-/var/log/galaxy-sca' "ReadWritePaths is missing a required writable path"
assert_unit_line '^RestrictAddressFamilies=.*AF_UNIX.*AF_INET.*AF_INET6.*AF_NETLINK' "RestrictAddressFamilies is too narrow"
assert_unit_line '^NoNewPrivileges=yes' "NoNewPrivileges is required"
assert_unit_line '^PrivateTmp=yes' "PrivateTmp is required"
assert_unit_line '^PrivateDevices=yes' "PrivateDevices is required"
assert_unit_line '^ProtectHome=yes' "ProtectHome is required"
assert_unit_line '^ProtectKernelModules=yes' "ProtectKernelModules is required"
assert_unit_line '^ProtectControlGroups=yes' "ProtectControlGroups is required"
assert_unit_line '^Restart=on-failure' "Restart policy changed"
assert_unit_line '^RestartSec=5s' "RestartSec changed"

if grep -Eq '^ProtectKernelTunables=yes' "$UNIT"; then
  fail "ProtectKernelTunables=yes blocks collector sysctl/IRQ prepares"
fi
if grep -Fq -- '--token ' "$UNIT"; then
  fail "unit must not pass the bearer token on the command line"
fi

echo "== environment example =="
grep -Eq '^GALAXY_CONSOLE_TOKEN=$' "$ENV_FILE" \
  || fail "GALAXY_CONSOLE_TOKEN must be empty in the example"
if grep -Eq '^GALAXY_CONSOLE_TOKEN=.+' "$ENV_FILE"; then
  fail "environment example contains a non-empty token"
fi
grep -Fq 'mode 0600' "$ENV_FILE" || fail "environment example must document mode 0600"

echo "== systemd-analyze (advisory for missing runtime dependencies) =="
if command -v systemd-analyze >/dev/null 2>&1; then
  if systemd-analyze verify "$UNIT" >"$WORK/systemd-verify.log" 2>&1; then
    echo "systemd-analyze verify passed"
  else
    if grep -Eiq 'Failed to parse|Invalid|Unknown key|Syntax error' "$WORK/systemd-verify.log"; then
      cat "$WORK/systemd-verify.log" >&2
      fail "systemd-analyze reported a unit syntax error"
    fi
    echo "systemd-analyze warnings (advisory):" >&2
    sed -n '1,120p' "$WORK/systemd-verify.log" >&2
  fi
else
  echo "systemd-analyze not available; static assertions remain blocking" >&2
fi

echo "== Compose syntax =="
if ! command -v docker >/dev/null 2>&1; then
  fail "docker is required for Compose validation"
fi
docker compose version
docker compose -f sensor/interface/deploy/docker-compose.yaml config -q
docker compose -f sensor/internal/runtime/testdata/golden/default-compose.yaml config -q
docker compose -f sensor/internal/runtime/testdata/golden/custom-compose.yaml config -q

echo "== rendered compose invariants =="
grep -Eq '^name: "galaxy-sca"$' sensor/interface/deploy/docker-compose.yaml \
  || fail "deploy compose project name changed"
grep -Eq '^  zeek:$' sensor/interface/deploy/docker-compose.yaml \
  || fail "deploy compose missing zeek service"
grep -Eq '^  suricata:$' sensor/interface/deploy/docker-compose.yaml \
  || fail "deploy compose missing suricata service"
grep -Eq '^  rules-sync:$' sensor/interface/deploy/docker-compose.yaml \
  || fail "deploy compose missing rules-sync service"

cp "$UNIT" "$EVIDENCE/galaxy-console.service"
cp "$ENV_FILE" "$EVIDENCE/galaxy-console.env.example"
if [ -f "$WORK/systemd-verify.log" ]; then
  cp "$WORK/systemd-verify.log" "$EVIDENCE/systemd-verify.log"
fi

echo "deploy check passed"

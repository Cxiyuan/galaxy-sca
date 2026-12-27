#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

BIN="${BIN:?set BIN to the galaxy-collector binary}"
CFG_SOURCE="${CFG_SOURCE:-$ROOT/sensor/interface/deploy/collector.yaml.example}"
WORK="${WORK:-$(mktemp -d)}"
EVIDENCE="${EVIDENCE:-$WORK/evidence}"
mkdir -p "$WORK" "$EVIDENCE"

cleanup() {
  local status=$?
  if [ -f "$WORK/render.log" ]; then
    cp "$WORK/render.log" "$EVIDENCE/render.log" 2>/dev/null || true
  fi
  if [ -d "$WORK/state/rendered" ]; then
    cp -R "$WORK/state/rendered" "$EVIDENCE/rendered" 2>/dev/null || true
  fi
  exit "$status"
}
trap cleanup EXIT

test -x "$BIN" || {
  echo "collector binary is not executable: $BIN" >&2
  exit 1
}

echo "== collector flags =="
"$BIN" version | tee "$WORK/version"
grep -q '^galaxy-collector ' "$WORK/version"

"$BIN" help >"$WORK/help"
grep -q '^Usage:' "$WORK/help"

if "$BIN" does-not-exist >"$WORK/unknown.out" 2>&1; then
  echo "FAIL: unknown command must exit 2" >&2
  exit 1
else
  test "$?" = 2
fi

for args in \
  "check --bogus" \
  "prepare --bogus" \
  "render --bogus" \
  "rules --bogus" \
  "up --bogus" \
  "down --bogus" \
  "restart --bogus" \
  "logs" \
  "logs invalid-service" \
  "logs zeek --tail 0" \
  "logs zeek --tail nope" \
  "ps --bogus"; do
  # shellcheck disable=SC2086
  if "$BIN" $args >"$WORK/cli-error.out" 2>&1; then
    echo "FAIL: galaxy-collector $args must exit 2" >&2
    sed -n '1,80p' "$WORK/cli-error.out" >&2
    exit 1
  else
    test "$?" = 2
  fi
done

if "$BIN" render -config "$WORK/missing.yaml" >"$WORK/missing.out" 2>&1; then
  echo "FAIL: missing config must fail" >&2
  exit 1
else
  test "$?" = 1
fi

for command in check prepare render rules up down restart ps logs status; do
  extra=()
  if [ "$command" = "logs" ]; then
    # logs validates -service before loading the config; pass a valid service
    # so this case exercises the missing-config path rather than usage.
    extra=(-service zeek)
  fi
  if "$BIN" "$command" -config "$WORK/missing.yaml" "${extra[@]}" >"$WORK/missing-$command.out" 2>&1; then
    echo "FAIL: galaxy-collector $command with a missing config must fail" >&2
    exit 1
  else
    status=$?
    if [ "$status" -ne 1 ]; then
      echo "FAIL: galaxy-collector $command with a missing config must exit 1, got $status" >&2
      sed -n '1,80p' "$WORK/missing-$command.out" >&2
      exit 1
    fi
  fi
done

echo "== render artifacts =="
python3 - "$CFG_SOURCE" "$WORK/collector.yaml" "$WORK/state" "$WORK/logs" <<'PY'
import sys

source, target, state, logs = sys.argv[1:]
text = open(source, encoding="utf-8").read()
text = text.replace("/var/lib/galaxy-sca", state)
text = text.replace("/var/log/galaxy-sca", logs)
with open(target, "w", encoding="utf-8") as handle:
    handle.write(text)
PY

"$BIN" render -config "$WORK/collector.yaml" >"$WORK/render.log" 2>&1
cat "$WORK/render.log"

for path in \
  "$WORK/state/rendered/docker-compose.yaml" \
  "$WORK/state/rendered/zeek/local.zeek" \
  "$WORK/state/rendered/zeek/node.cfg" \
  "$WORK/state/rendered/zeek/zeekctl.cfg" \
  "$WORK/state/rendered/suricata/run-suricata.sh"; do
  test -s "$path" || {
    echo "FAIL: missing rendered artifact $path" >&2
    exit 1
  }
done

grep -q '^name: "galaxy-sca"$' "$WORK/state/rendered/docker-compose.yaml"
grep -q '^  zeek:$' "$WORK/state/rendered/docker-compose.yaml"
grep -q '^  suricata:$' "$WORK/state/rendered/docker-compose.yaml"
grep -q '^  rules-sync:$' "$WORK/state/rendered/docker-compose.yaml"
grep -q '^    stop_grace_period: "30s"$' "$WORK/state/rendered/docker-compose.yaml"
grep -q '^\[proxy-1\]$' "$WORK/state/rendered/zeek/node.cfg"
grep -Eq '^type=proxy$' "$WORK/state/rendered/zeek/node.cfg"
grep -Eq '^StopTimeout[[:space:]]*=[[:space:]]*20$' "$WORK/state/rendered/zeek/zeekctl.cfg"
grep -q 'af_packet::' "$WORK/state/rendered/zeek/node.cfg"

grep -q '^@load sensor$' "$WORK/state/rendered/zeek/local.zeek"
grep -q '^@load misc/capture-loss$' "$WORK/state/rendered/zeek/local.zeek"
grep -q '^@load policy/protocols/conn/community-id-logging$' \
  "$WORK/state/rendered/zeek/local.zeek"
grep -q '^redef CommunityID::seed = 0;$' "$WORK/state/rendered/zeek/local.zeek"
grep -Fq 'Log::add_filter(CaptureLoss::LOG' \
  sensor/docker/zeek/scripts/sensor.zeek
grep -Fq 'event zeek_init() &priority=5' \
  sensor/docker/zeek/scripts/sensor.zeek
if grep -Eq '^[[:space:]]*@load policy/protocols/conn/community-id-logging' \
  sensor/docker/zeek/scripts/sensor.zeek; then
  echo "FAIL: sensor.zeek must not load community-id unconditionally" >&2
  exit 1
fi

echo "collector smoke passed"

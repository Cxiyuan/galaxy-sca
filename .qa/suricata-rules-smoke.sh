#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TAG="${1:-${TAG:-sensor-suricata-rules:ci}}"
WORK="${WORK:-$(mktemp -d)}"
EVIDENCE="${EVIDENCE:-$WORK/evidence}"
mkdir -p "$WORK" "$EVIDENCE"

cleanup() {
  local status=$?
  exit "$status"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

docker image inspect "$TAG" >/dev/null 2>&1 || fail "image $TAG is not loaded"

echo "== payload source validation =="
python3 -I sensor/docker/suricata/rules-image/validate_payload.py \
  sensor/docker/suricata/payload

echo "== rules image copy =="
out="$WORK/rules-out"
mkdir -p "$out"
docker run --rm -v "$out:/rules" "$TAG"
sudo chmod -R a+rX "$out"

for name in suricata.rules classification.config RULESET_VERSION \
  manifest.json README.md CVE-INDEX.json CVE-INDEX.md; do
  test -s "$out/$name" || fail "$name is missing or empty"
done

for name in suricata.rules classification.config RULESET_VERSION \
  manifest.json CVE-INDEX.json CVE-INDEX.md; do
  cmp "sensor/docker/suricata/payload/$name" "$out/$name"
done

echo "== payload tree copy =="
if ! diff -r "$PWD/sensor/docker/suricata/payload" "$out" \
  >"$WORK/payload-tree.diff" 2>&1; then
  head -n 80 "$WORK/payload-tree.diff" >&2 || true
  fail "rules output tree differs from source payload"
fi

dirs="$(find "$out" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | sort)"
if ! LC_ALL=C.UTF-8 grep -qP '\p{Han}' <<<"$dirs"; then
  fail "no Chinese-named category directory found: ${dirs:-<none>}"
fi

if grep -Eq '^[[:space:]]*(pass|drop|reject|rejectsrc|rejectdst|rejectboth)[[:space:]]' \
  "$out/suricata.rules"; then
  fail "synced suricata.rules contains blocking actions"
fi

if grep -Eq '^alert .*signature_severity Informational' "$out/suricata.rules"; then
  fail "aggregate rules still contain signature_severity Informational"
fi

echo "suricata rules smoke passed"

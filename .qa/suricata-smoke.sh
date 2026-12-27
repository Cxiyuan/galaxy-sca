#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TAG="${1:-${TAG:-sensor-suricata:ci}}"
EXPECTED_SURICATA_VERSION="${EXPECTED_SURICATA_VERSION:-8.0.9}"
WORK="${WORK:-$(mktemp -d)}"
EVIDENCE="${EVIDENCE:-$WORK/evidence}"
mkdir -p "$WORK" "$EVIDENCE"

cleanup() {
  local status=$?
  if [ -f "$WORK/suricata.log" ]; then
    cp "$WORK/suricata.log" "$EVIDENCE/suricata.log" 2>/dev/null || true
  fi
  exit "$status"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

docker image inspect "$TAG" >/dev/null 2>&1 || fail "image $TAG is not loaded"

echo "== version and config =="
docker run --rm --entrypoint suricata "$TAG" -V 2>&1 | tee "$WORK/version"
grep -Eq "Suricata version ${EXPECTED_SURICATA_VERSION//./\\.}([^0-9]|$)" "$WORK/version"

rules_dir="$WORK/rules"
mkdir -p "$rules_dir"
printf '%s\n' 'alert ip any any -> any any (msg:"qa smoke"; sid:1000001; rev:1;)' \
  >"$rules_dir/suricata.rules"
container="$(docker create "$TAG")"
docker cp "$container:/etc/suricata/classification.config" \
  "$rules_dir/classification.config"
docker rm "$container" >/dev/null

docker run --rm \
  --tmpfs /var/lib/suricata/rules:size=16m \
  --entrypoint /bin/sh \
  "$TAG" -c '
    set -eu
    mkdir -p /var/lib/suricata/rules
    printf "%s\n" "alert ip any any -> any any (msg:\"qa smoke\"; sid:1000001; rev:1;)" \
      > /var/lib/suricata/rules/suricata.rules
    cp /etc/suricata/classification.config /var/lib/suricata/rules/classification.config
    test ! -e /usr/share/suricata/rules
    command -v suricatasc
    suricatasc --help >/dev/null 2>&1
    exec suricata -T -c /etc/suricata/suricata.yaml
  '

echo "== local rules payload =="
test -s sensor/docker/suricata/payload/suricata.rules \
  || fail "local Suricata rules payload is missing"
docker run --rm --read-only \
  --tmpfs /var/log/suricata:size=16m \
  --tmpfs /var/run/suricata:size=1m \
  --tmpfs /var/lib/suricata/cache:size=16m \
  -e SURICATA_RULES_WATCH=0 \
  -e SURICATA_RUN_SCRIPT= \
  -v "$PWD/sensor/docker/suricata/payload:/var/lib/suricata/rules:ro" \
  "$TAG" -T | tee "$WORK/suricata.log"

echo "== collector run-script contract =="
script="$WORK/run-suricata.sh"
cat >"$script" <<'SH'
#!/bin/sh
set -eu
printf '%s\n' 'run-suricata-smoke: executed'
exec suricata -T \
  -c /etc/suricata/suricata.yaml \
  -l /var/log/suricata \
  --af-packet=lo \
  --set runmode=workers \
  --set af-packet.0.threads=1 \
  --set af-packet.0.cluster-id=12345 \
  --set af-packet.0.cluster-type=cluster_flow \
  --set af-packet.0.tpacket-v3=yes \
  --set af-packet.0.ring-size=2048 \
  --set af-packet.0.block-size=32768 \
  --set af-packet.0.buffer-size=32768 \
  --set af-packet.0.checksum-checks=kernel \
  --set af-packet.0.disable-promisc=no \
  --set capture.disable-offloading=no \
  --set default-packet-size=9018 \
  --set outputs.0.eve-log.community-id=yes \
  --set outputs.0.eve-log.community-id-seed=7
SH
chmod 0755 "$script"

output="$(docker run --rm --read-only \
  --tmpfs /var/log/suricata:size=16m \
  --tmpfs /var/run/suricata:size=1m \
  -e SURICATA_RULES_WATCH=0 \
  -v "$rules_dir:/var/lib/suricata/rules:ro" \
  -v "$script:/etc/galaxy-sca/suricata/run-suricata.sh:ro" \
  "$TAG" 2>&1)"
printf '%s\n' "$output" | tee "$WORK/run-script.log"
grep -F 'run-suricata-smoke: executed' <<<"$output"

dump="$(docker run --rm --read-only \
  --tmpfs /var/log/suricata:size=16m \
  --entrypoint /bin/sh \
  "$TAG" -c '
    exec suricata --dump-config \
      -c /etc/suricata/suricata.yaml \
      --af-packet=lo \
      --set runmode=workers \
      --set af-packet.0.threads=1 \
      --set af-packet.0.cluster-id=12345 \
      --set af-packet.0.cluster-type=cluster_flow \
      --set af-packet.0.tpacket-v3=yes \
      --set af-packet.0.ring-size=2048 \
      --set af-packet.0.block-size=32768 \
      --set af-packet.0.buffer-size=32768 \
      --set af-packet.0.checksum-checks=kernel \
      --set af-packet.0.disable-promisc=no \
      --set capture.disable-offloading=no \
      --set default-packet-size=9018 \
      --set outputs.0.eve-log.community-id=yes \
      --set outputs.0.eve-log.community-id-seed=7
  ')"
for expected in \
  'runmode = workers' \
  'stats.enabled = yes' \
  'af-packet.0.threads = 1' \
  'af-packet.0.cluster-id = 12345' \
  'af-packet.0.cluster-type = cluster_flow' \
  'af-packet.0.tpacket-v3 = yes' \
  'af-packet.0.ring-size = 2048' \
  'af-packet.0.block-size = 32768' \
  'af-packet.0.buffer-size = 32768' \
  'af-packet.0.checksum-checks = kernel' \
  'af-packet.0.disable-promisc = no' \
  'capture.disable-offloading = no' \
  'default-packet-size = 9018' \
  'outputs.0.eve-log.community-id = yes' \
  'outputs.0.eve-log.community-id-seed = 7'; do
  grep -F "$expected" <<<"$dump"
done

echo "== rules-volume rejection =="
if docker run --rm --read-only \
  --tmpfs /var/log/suricata:size=16m \
  -e SURICATA_RULES_WATCH=0 \
  -v "$script:/etc/galaxy-sca/suricata/run-suricata.sh:ro" \
  "$TAG" >"$WORK/missing-rules.log" 2>&1; then
  fail "entrypoint accepted an empty rules volume"
fi
grep -F 'rules volume is not ready' "$WORK/missing-rules.log"

blocking_dir="$WORK/blocking-rules"
mkdir -p "$blocking_dir"
printf '%s\n' 'drop ip any any -> any any (msg:"blocking qa"; sid:1000002; rev:1;)' \
  >"$blocking_dir/suricata.rules"
cp "$rules_dir/classification.config" "$blocking_dir/classification.config"
if docker run --rm --read-only \
  --tmpfs /var/log/suricata:size=16m \
  -e SURICATA_RULES_WATCH=0 \
  -v "$blocking_dir:/var/lib/suricata/rules:ro" \
  -v "$script:/etc/galaxy-sca/suricata/run-suricata.sh:ro" \
  "$TAG" >"$WORK/blocking-rules.log" 2>&1; then
  fail "entrypoint accepted blocking rules in a passive sensor"
fi
grep -F 'pass/drop/reject action' "$WORK/blocking-rules.log"

echo "suricata smoke passed"

#!/bin/sh
# Live-loopback Zeek -> fake UDS uploader integration test (P2-8 Zeek side).
#
# CI-only.  Runs the real sensor-zeek image with the real body plugin and site
# scripts, captures loopback HTTP traffic from a local fixture, and has a fake
# GSCB uploader ACK the bytes it receives.
set -eu

IMAGE="${1:-sensor-zeek:ci}"
HERE=$(CDPATH= cd "$(dirname "$0")" && pwd)
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/sensor-zeek-body-int.XXXXXX")"
CONTAINER="sensor-zeek-body-int-$$"
UPLOADER_PID=""

cleanup() {
    if [ -n "$UPLOADER_PID" ]; then
        kill "$UPLOADER_PID" >/dev/null 2>&1 || true
        wait "$UPLOADER_PID" >/dev/null 2>&1 || true
    fi
    docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
    rm -rf "$WORKDIR" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 1' INT TERM

log() {
    printf '%s\n' "body-integration: $*"
}

mkdir -p "$WORKDIR/out"
chmod 0755 "$WORKDIR"
chmod 0777 "$WORKDIR/out"

cat > "$WORKDIR/local.zeek" <<'EOF'
@load base/init-bare
@load sensor
redef Pcap::snaplen = 262144;
redef GalaxyHTTP::sensor_id = "body-integration";
redef GalaxyBody::sensor_id = "body-integration";
EOF

log "starting fake uploader"
python3 "$HERE/fake_uploader.py" "$WORKDIR/body.sock" "$WORKDIR/uploader.jsonl" \
    > "$WORKDIR/uploader.log" 2>&1 &
UPLOADER_PID=$!
i=0
while [ ! -S "$WORKDIR/body.sock" ]; do
    if ! kill -0 "$UPLOADER_PID" 2>/dev/null; then
        echo "ERROR: fake uploader exited before creating socket" >&2
        cat "$WORKDIR/uploader.log" >&2 || true
        exit 1
    fi
    i=$((i + 1))
    if [ "$i" -ge 50 ]; then
        echo "ERROR: fake uploader socket not ready" >&2
        cat "$WORKDIR/uploader.log" >&2 || true
        exit 1
    fi
    sleep 0.1
done
chmod 0666 "$WORKDIR/body.sock"

log "starting Zeek on lo"
docker run --rm --volume "$WORKDIR:/work:ro" --entrypoint /bin/ls \
    "$IMAGE" -l /work/local.zeek /work/out
ZEEKPATH_VALUE="/usr/local/zeek/share/zeek:/usr/local/zeek/share/zeek/policy:/usr/local/zeek/share/zeek/site:/usr/local/zeek/share/zeek/builtin-plugins"
docker run -d --name "$CONTAINER" \
    --user 0:0 \
    --network host \
    --cap-drop ALL --cap-add NET_RAW --cap-add NET_ADMIN \
    --security-opt no-new-privileges:true \
    --env "ZEEKPATH=$ZEEKPATH_VALUE" \
    --env "GALAXY_SENSOR_ID=body-integration" \
    --env "GALAXY_BODY_SOCKET=/work/body.sock" \
    --volume "$WORKDIR:/work" \
    --workdir /work/out \
    --entrypoint /usr/local/zeek/bin/zeek \
    "$IMAGE" -C -i lo /work/local.zeek >/dev/null

sleep 3
if [ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null || true)" != "true" ]; then
    echo "ERROR: Zeek container exited during startup" >&2
    docker logs "$CONTAINER" >&2 || true
    exit 1
fi

log "sending HTTP fixture traffic"
python3 "$HERE/http_fixture.py"

log "waiting for ACKs"
sleep 3

log "stopping Zeek"
docker stop --time 20 "$CONTAINER" >/dev/null || true
docker logs "$CONTAINER" > "$WORKDIR/zeek-stderr.log" 2>&1 || true

kill "$UPLOADER_PID" >/dev/null 2>&1 || true
wait "$UPLOADER_PID" >/dev/null 2>&1 || true
UPLOADER_PID=""

for f in http.log http_ext.log http_body_meta.log; do
    if [ ! -s "$WORKDIR/out/$f" ]; then
        echo "ERROR: $f missing or empty" >&2
        ls -la "$WORKDIR/out" >&2 || true
        cat "$WORKDIR/zeek-stderr.log" >&2 || true
        exit 1
    fi
done

if ! python3 "$HERE/check.py" "$WORKDIR"; then
    echo "== http.log ==" >&2
    cat "$WORKDIR/out/http.log" >&2 || true
    echo "== http_ext.log ==" >&2
    cat "$WORKDIR/out/http_ext.log" >&2 || true
    echo "== http_body_meta.log ==" >&2
    cat "$WORKDIR/out/http_body_meta.log" >&2 || true
    echo "== uploader.jsonl ==" >&2
    cat "$WORKDIR/uploader.jsonl" >&2 || true
    echo "== zeek stderr ==" >&2
    cat "$WORKDIR/zeek-stderr.log" >&2 || true
    exit 1
fi

log "passed"

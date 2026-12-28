#!/bin/sh
# HTTP framing regression fixture (205/206/101/Content-Range).
#
# Runs the production site scripts against script-raised HTTP events; no pcap
# and no uploader socket are required.  CI-only (project rule: no local
# Docker/Zeek runs).
set -eu

IMAGE="${1:-sensor-zeek:ci}"
HERE=$(CDPATH= cd "$(dirname "$0")" && pwd)
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/sensor-zeek-framing.XXXXXX")"

cleanup() {
    rm -rf "$WORKDIR" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 1' INT TERM

log() {
    printf '%s\n' "framing: $*"
}

# Empty classic pcap (global header only); Zeek still runs zeek_init/zeek_done
# and dispatches events raised by framing.zeek.
python3 -c 'import struct,sys
with open(sys.argv[1], "wb") as f:
    f.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))' \
    "$WORKDIR/empty.pcap"
[ -s "$WORKDIR/empty.pcap" ] || {
    echo "ERROR: failed to create empty pcap" >&2
    exit 1
}

ZEEKPATH_VALUE="/usr/local/zeek/share/zeek:/usr/local/zeek/share/zeek/policy:/usr/local/zeek/share/zeek/site:/usr/local/zeek/share/zeek/builtin-plugins"

mkdir -p "$WORKDIR/out"
log "running zeek event fixture"
docker run --rm --network none --pull=never \
    --env "ZEEKPATH=$ZEEKPATH_VALUE" \
    --env "GALAXY_BODY_SOCKET=/work/body.sock" \
    --volume "$WORKDIR:/work" \
    --volume "$HERE/framing.zeek:/work/framing.zeek:ro" \
    --workdir /work/out \
    --entrypoint /usr/local/zeek/bin/zeek \
    "$IMAGE" -C -r /work/empty.pcap /work/framing.zeek

for f in http.log http_ext.log http_body_meta.log; do
    if [ ! -s "$WORKDIR/out/$f" ]; then
        echo "ERROR: $f missing or empty" >&2
        ls -la "$WORKDIR/out" >&2 || true
        exit 1
    fi
done

if ! python3 "$HERE/check.py" "$WORKDIR/out"; then
    for f in http.log http_ext.log http_body_meta.log; do
        printf '== %s ==\n' "$f" >&2
        cat "$WORKDIR/out/$f" >&2 || true
    done
    exit 1
fi
log "passed"

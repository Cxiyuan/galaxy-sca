#!/bin/sh
# sensor-zeek CI 冒烟：配置检查 + zeekctl 集群启动 + 进程/路径/TERM 验收。
# 在 GitHub Actions runner 上运行，不用于本地构建。
set -eu

IMAGE="${1:-sensor-zeek:ci}"
CONTAINER="sensor-zeek-smoke"
IFACE="mon0"
SCRIPT_DIR=$(CDPATH= cd "$(dirname "$0")" && pwd)
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/sensor-zeek-smoke.XXXXXX")"
CONF_DIR="$WORKDIR/conf"
LOG_DIR="$WORKDIR/logs"
STATE_DIR="$WORKDIR/state"

cleanup() {
    docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
    sudo ip link del "$IFACE" >/dev/null 2>&1 || true
    sudo rm -rf "$WORKDIR" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 1' INT TERM

mkdir -p "$CONF_DIR" "$LOG_DIR" "$STATE_DIR/spool/tmp"
cp "$SCRIPT_DIR/node.cfg" "$CONF_DIR/node.cfg"
cp "$SCRIPT_DIR/zeekctl.cfg" "$CONF_DIR/zeekctl.cfg"
cp "$SCRIPT_DIR/local.zeek" "$CONF_DIR/local.zeek"

# 生产 compose 以 root 运行并 cap_drop ALL；挂载目录必须由 root 拥有才可写。
sudo chown -R 0:0 "$LOG_DIR" "$STATE_DIR"

# 创建 AF_PACKET 监听口；容器使用 host network 才能看到该接口。
sudo ip link del "$IFACE" >/dev/null 2>&1 || true
sudo modprobe dummy 2>/dev/null || true
sudo ip link add "$IFACE" type dummy
sudo ip link set "$IFACE" up

echo "== zeekctl check =="
docker run --rm \
    --network host \
    --cap-drop ALL \
    --cap-add NET_RAW \
    --cap-add NET_ADMIN \
    --security-opt no-new-privileges:true \
    --read-only \
    --cpuset-cpus 0,1 \
    -v "$CONF_DIR:/etc/galaxy-sca/zeek:ro" \
    -v "$LOG_DIR:/var/log/zeek" \
    -v "$STATE_DIR:/var/lib/zeek" \
    --entrypoint /usr/local/zeek/bin/zeekctl \
    "$IMAGE" check

echo "== start zeekctl cluster =="
docker run -d \
    --name "$CONTAINER" \
    --network host \
    --cap-drop ALL \
    --cap-add NET_RAW \
    --cap-add NET_ADMIN \
    --security-opt no-new-privileges:true \
    --read-only \
    --cpuset-cpus 0,1 \
    -v "$CONF_DIR:/etc/galaxy-sca/zeek:ro" \
    -v "$LOG_DIR:/var/log/zeek" \
    -v "$STATE_DIR:/var/lib/zeek" \
    "$IMAGE"

health=""
i=0
while [ "$i" -lt 90 ]; do
    health="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$CONTAINER" 2>/dev/null || true)"
    if [ "$health" = "healthy" ]; then
        break
    fi
    if [ "$health" = "unhealthy" ]; then
        break
    fi
    running="$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null || true)"
    if [ "$running" != "true" ]; then
        break
    fi
    sleep 2
    i=$((i + 1))
done

if [ "$health" != "healthy" ]; then
    echo "ERROR: cluster not healthy (health=${health:-unknown})" >&2
    docker logs "$CONTAINER" 2>&1 || true
    docker exec "$CONTAINER" /usr/local/zeek/bin/zeekctl status 2>&1 || true
    exit 1
fi

echo "== zeekctl status =="
status_out="$(docker exec "$CONTAINER" /usr/local/zeek/bin/zeekctl status)"
printf '%s\n' "$status_out"

nodes="$(printf '%s\n' "$status_out" | grep -Ec '^[^[:space:]]+[[:space:]]+(manager|logger|worker|proxy)[[:space:]]+[^[:space:]]+[[:space:]]+running([[:space:]]|$)' || true)"
workers="$(printf '%s\n' "$status_out" | grep -Ec '^[^[:space:]]+[[:space:]]+worker[[:space:]]+[^[:space:]]+[[:space:]]+running([[:space:]]|$)' || true)"

if [ "$nodes" -ne 5 ]; then
    echo "ERROR: expected 5 running nodes (manager/logger/proxy/2 workers), got $nodes" >&2
    exit 1
fi
if [ "$workers" -ne 2 ]; then
    echo "ERROR: expected 2 running workers, got $workers" >&2
    exit 1
fi

echo "== AF_PACKET workers =="
# run-zeek 包装脚本的命令行同样包含 af_packet::mon0；这里只匹配真正的
# /usr/local/zeek/bin/zeek 进程，避免把包装脚本算成 worker。
procs="$(docker exec "$CONTAINER" pgrep -af '/usr/local/zeek/bin/zeek .*af_packet::mon0' || true)"
printf '%s\n' "$procs"
proc_count="$(printf '%s\n' "$procs" | grep -c 'af_packet::mon0' || true)"
if [ "$proc_count" -ne 2 ]; then
    echo "ERROR: expected 2 workers on af_packet::mon0, got $proc_count" >&2
    docker exec "$CONTAINER" pgrep -af 'af_packet::mon0' || true
    exit 1
fi

echo "== AF_Packet generated config =="
auto_dir=/var/lib/zeek/spool/installed-scripts-do-not-touch/auto
for needle in \
    'AF_Packet::fanout_id = 2301' \
    'AF_Packet::fanout_mode = AF_Packet::FANOUT_HASH' \
    'AF_Packet::buffer_size = 134217728' \
    'AF_Packet::enable_defrag = T'; do
    if ! docker exec "$CONTAINER" grep -R -q "$needle" "$auto_dir"; then
        echo "ERROR: missing generated config: $needle" >&2
        docker exec "$CONTAINER" grep -R 'AF_Packet::' "$auto_dir" 2>&1 || true
        exit 1
    fi
    echo "ok: $needle"
done

echo "== log directory =="
docker exec "$CONTAINER" sh -c 'test -L /var/log/zeek/current && ls -ld /var/log/zeek/current'

echo "== TERM =="
docker stop --time 30 "$CONTAINER" >/dev/null
code="$(docker inspect -f '{{.State.ExitCode}}' "$CONTAINER")"
echo "container exit code: $code"
if [ "$code" -ne 0 ]; then
    docker logs "$CONTAINER" 2>&1 || true
    exit 1
fi
if ! docker logs "$CONTAINER" 2>&1 | grep -q 'stopping zeekctl cluster'; then
    echo "ERROR: TERM trap did not run zeekctl stop" >&2
    docker logs "$CONTAINER" 2>&1 || true
    exit 1
fi

echo "sensor-zeek smoke test passed"

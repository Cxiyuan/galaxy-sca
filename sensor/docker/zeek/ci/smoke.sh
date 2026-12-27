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
if ! status_out="$(docker exec "$CONTAINER" /usr/local/zeek/bin/zeekctl status 2>&1)"; then
    echo "ERROR: zeekctl status failed" >&2
    printf '%s\n' "$status_out" >&2
    docker logs "$CONTAINER" 2>&1 || true
    exit 1
fi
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
# run-zeek 包装脚本的命令行同样包含 af_packet::mon0；这里只保留真正的
# /usr/local/zeek/bin/zeek 进程，避免把包装脚本算成 worker。
procs="$(docker exec "$CONTAINER" pgrep -af '/usr/local/zeek/bin/zeek' 2>/dev/null | grep 'af_packet::mon0' || true)"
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

echo "== capture_loss.log TSV =="
# capture-loss 的首次 measurement 在 worker 启动 60s 后，日志由 logger 节点
# 写出；等待文件出现且非空，最多约 90 秒，不假定它即时存在。
# LogDir/current 在容器内是指向 spool/logger-1 的绝对符号链接，宿主无法
# 跟随该容器绝对路径；必须通过 docker exec 在容器内读取，不能 test -s 宿主路径。
capture_log="/var/log/zeek/current/capture_loss.log"
i=0
while [ "$i" -lt 45 ] && ! docker exec "$CONTAINER" test -s "$capture_log" 2>/dev/null; do
    if [ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null || true)" != "true" ]; then
        echo "ERROR: container stopped while waiting for $capture_log" >&2
        docker logs "$CONTAINER" 2>&1 || true
        exit 1
    fi
    sleep 2
    i=$((i + 1))
done

if ! docker exec "$CONTAINER" test -s "$capture_log"; then
    echo "ERROR: $capture_log missing or empty after ~90s" >&2
    ls -l "$LOG_DIR/current" 2>&1 || true
    docker logs "$CONTAINER" 2>&1 | tail -n 50 || true
    docker exec "$CONTAINER" /usr/local/zeek/bin/zeekctl status 2>&1 || true
    exit 1
fi
if ! docker exec "$CONTAINER" test -r "$capture_log"; then
    echo "ERROR: $capture_log is not readable inside the container" >&2
    docker exec "$CONTAINER" ls -l "$capture_log" 2>&1 || true
    exit 1
fi

# per-filter use_json=F 失效时 json-logs 会把该流写成 JSON：没有 TSV 头，
# 首行/数据行以 '{' 开头。先单独判定，给出明确诊断。
if docker exec "$CONTAINER" grep -Eq '^\{' "$capture_log"; then
    echo "ERROR: capture_loss.log contains JSON lines, expected TSV" >&2
    docker exec "$CONTAINER" head -n 10 "$capture_log" >&2 || true
    exit 1
fi

first_line="$(docker exec "$CONTAINER" head -n 1 "$capture_log")"
case "$first_line" in
    '#separator '*) ;;
    *)
        echo "ERROR: capture_loss.log first line is not a '#separator ' directive" >&2
        printf 'first line: %s\n' "$first_line" >&2
        docker exec "$CONTAINER" head -n 10 "$capture_log" >&2 || true
        exit 1
        ;;
esac
if ! docker exec "$CONTAINER" grep -q '^#fields' "$capture_log"; then
    echo "ERROR: capture_loss.log has no '#fields' header line" >&2
    docker exec "$CONTAINER" head -n 10 "$capture_log" >&2 || true
    exit 1
fi
echo "ok: capture_loss.log is TSV"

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

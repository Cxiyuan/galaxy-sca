#!/bin/sh
# Galaxy SCA Zeek 健康检查：zeekctl status 中所有配置节点必须为 running。
# 状态表列：Name Type Host Status Pid Started；按 Type/Status 两列匹配，
# 避免依赖节点名（lb_procs 会生成 worker-1-1 之类的名字）。
set -eu

ZEEKCTL="${ZEEKCTL:-/usr/local/zeek/bin/zeekctl}"

# zeekctl 的所有命令都通过 spool/lock 串行化。status 在锁被 cron 短暂占用时
# 会等待（最多 30s），因此 Docker healthcheck 的 timeout 必须大于 30s；
# 镜像默认设为 45s。这里不再自行重试，避免一次检查叠加多个 30s 等待。
if ! status="$("$ZEEKCTL" status 2>&1)"; then
    printf '%s\n' "$status"
    exit 1
fi

printf '%s\n' "$status"

node_re='^[^[:space:]]+[[:space:]]+(manager|logger|worker|proxy)[[:space:]]+[^[:space:]]+[[:space:]]+'
total="$(printf '%s\n' "$status" | grep -Ec "$node_re" || true)"
running="$(printf '%s\n' "$status" | grep -Ec "${node_re}running([[:space:]]|$)" || true)"
bad="$(printf '%s\n' "$status" | grep -Ec "${node_re}(stopped|crashed|unknown|[?][?][?])" || true)"

if [ "$total" -lt 3 ] || [ "$running" -ne "$total" ] || [ "$bad" -ne 0 ]; then
    printf 'healthcheck failed: total=%s running=%s bad=%s\n' "$total" "$running" "$bad" >&2
    exit 1
fi

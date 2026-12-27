#!/bin/sh
# Galaxy SCA Zeek 传感器入口脚本：zeekctl manager/logger/proxy/worker 集群模式。
#
# 采集器将渲染好的 node.cfg / zeekctl.cfg / local.zeek 只读挂载到
# ZEEK_CONFIG_DIR；本脚本校验并把它们链接到 zeekctl 的固定路径，然后执行
# zeekctl deploy，前台循环执行 zeekctl cron，收到 TERM/INT 时 zeekctl stop。
set -eu

ZEEK_CONFIG_DIR="${ZEEK_CONFIG_DIR:-/etc/galaxy-sca/zeek}"
ZEEK_LOG_DIR="${ZEEK_LOG_DIR:-/var/log/zeek}"
ZEEK_SPOOL_DIR="${ZEEK_SPOOL_DIR:-/var/lib/zeek/spool}"
ZEEK_CRON_INTERVAL="${ZEEK_CRON_INTERVAL:-60}"
ZEEK_ETC_DIR="${ZEEK_ETC_DIR:-/usr/local/zeek/etc}"
ZEEK_SITE_DIR="${ZEEK_SITE_DIR:-/usr/local/zeek/share/zeek/site}"
ZEEKCTL="${ZEEKCTL:-/usr/local/zeek/bin/zeekctl}"

# 去掉末尾斜杠，保证软链目标比较一致。
ZEEK_CONFIG_DIR="${ZEEK_CONFIG_DIR%/}"

log() {
    printf '%s\n' "sensor-zeek: $*" >&2
}

die() {
    log "$*"
    exit 1
}

[ -x "$ZEEKCTL" ] || die "zeekctl not found: $ZEEKCTL"

for f in node.cfg zeekctl.cfg local.zeek; do
    [ -r "$ZEEK_CONFIG_DIR/$f" ] \
        || die "missing collector-rendered config: $ZEEK_CONFIG_DIR/$f"
done

# zeekctl 的固定路径：${ZeekBase}/etc/node.cfg、${ZeekBase}/etc/zeekctl.cfg、
# ${ZeekScriptDir}/site/local.zeek。镜像构建期已建立指向默认 ZEEK_CONFIG_DIR
# 的软链；若运行时改到其他目录，只有在根文件系统可写时才能重建。
ensure_link() {
    src="$1"
    dst="$2"

    if [ -L "$dst" ] && [ "$(readlink "$dst")" = "$src" ]; then
        return 0
    fi

    ln -sfn "$src" "$dst" 2>/dev/null \
        || die "cannot link $dst -> $src (read-only rootfs with non-default ZEEK_CONFIG_DIR?)"
}

ensure_link "$ZEEK_CONFIG_DIR/node.cfg" "$ZEEK_ETC_DIR/node.cfg"
ensure_link "$ZEEK_CONFIG_DIR/zeekctl.cfg" "$ZEEK_ETC_DIR/zeekctl.cfg"
ensure_link "$ZEEK_CONFIG_DIR/local.zeek" "$ZEEK_SITE_DIR/local.zeek"

# 日志、spool 和临时目录由采集器以可写卷挂载；根文件系统保持只读。
# TMPDIR 指到 spool，避免 Python/zeekctl 在只读根文件系统上写 /tmp。
mkdir -p "$ZEEK_LOG_DIR" "$ZEEK_SPOOL_DIR" "$ZEEK_SPOOL_DIR/tmp" \
    || die "cannot create log/spool directories"
export TMPDIR="$ZEEK_SPOOL_DIR/tmp"

case "$ZEEK_CRON_INTERVAL" in
    ''|*[!0-9]*) die "ZEEK_CRON_INTERVAL must be a positive integer" ;;
esac
[ "$ZEEK_CRON_INTERVAL" -ge 1 ] \
    || die "ZEEK_CRON_INTERVAL must be >= 1"

stopped=0
stop_cluster() {
    if [ "$stopped" -eq 1 ]; then
        return 0
    fi
    stopped=1
    trap - TERM INT EXIT
    log "stopping zeekctl cluster"
    if "$ZEEKCTL" stop; then
        return 0
    fi
    log "zeekctl stop failed"
    return 1
}

trap 'stop_cluster; exit $?' TERM INT
trap 'stop_cluster' EXIT

# 清理上次容器异常退出可能留下的状态；没有集群时该命令会失败，忽略。
"$ZEEKCTL" stop >/dev/null 2>&1 || true

log "deploying zeekctl cluster from $ZEEK_CONFIG_DIR"
"$ZEEKCTL" deploy

# zeekctl deploy 会返回，节点在后台运行。前台循环执行 cron：日志轮转、
# worker 崩溃拉起与统计；TERM/INT 时由 trap 停止整个集群。
while :; do
    sleep "$ZEEK_CRON_INTERVAL" &
    wait $! || true
    "$ZEEKCTL" cron >/dev/null 2>&1 || log "zeekctl cron failed"
done

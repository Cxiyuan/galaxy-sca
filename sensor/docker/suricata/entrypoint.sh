#!/bin/sh
# Galaxy SCA Suricata 传感器入口脚本。
#
# 规则是独立规则镜像产出的外部数据，主镜像不内置任何 ET 规则。启动前规则卷
# （默认 /var/lib/suricata/rules，可用 SURICATA_RULES_DIR 覆盖）必须已同步完成，
# 至少包含：
#   suricata.rules         聚合规则，由 suricata.yaml 的 rule-files 加载
#   classification.config  规则分类配置，由 classification-file 加载
# 规则镜像还会写入 RULESET_VERSION（同步完成后最后写入）以及 manifest.json、
# 中文分类子目录等元数据；这些文件不直接加载。覆盖 SURICATA_RULES_DIR 时，
# legacy 启动模式会通过 --set 同步 default-rule-path 和 classification-file。
#
# 旁路 IDS 约束：Suricata 通过 AF_PACKET 被动抓包，不具备阻断/拒绝能力。
# 启动前会拒绝包含 pass/drop/reject 动作的规则文件；规则镜像和构建阶段也会
# 做同样的校验。
#
# 启动命令有两种模式：
#
# 1. 采集器模式（默认）：SURICATA_RUN_SCRIPT 非空（镜像默认
#    /etc/galaxy-sca/suricata/run-suricata.sh）。规则卷校验通过后，entrypoint
#    校验并执行该脚本。脚本由采集器渲染为完整 suricata 命令，包含
#    --af-packet=<监听口> 和全部 --set 参数；entrypoint 不再追加 -i 或 --set，
#    避免与渲染结果冲突。渲染脚本应使用 exec 启动 suricata，让 TERM/INT 直接
#    送达引擎进程。
#
# 2. legacy 模式：显式设置 SURICATA_RUN_SCRIPT=（空值）时启用。此时默认监听
#    SURICATA_INTERFACE（eth0），配置为 SURICATA_CONFIG，日志目录为
#    SURICATA_LOG_DIR；额外参数原样传给 suricata。该模式仅用于兼容旧部署。
#
# SURICATA_RULES_WATCH=1（默认）时后台运行规则监视器，RULESET_VERSION 变化后
# 通过 unix-command socket 执行 suricatasc -c reload-rules 热加载；
# SURICATA_RULES_WATCH=0 时保持 exec 语义，让 suricata（或运行脚本）直接成为 PID 1。
# SURICATA_SOCKET 可选，用于覆盖 unix-command socket 路径；legacy 模式下会通过
# --set unix-command.filename 同步给 Suricata 和 suricatasc。采集器模式必须由
# 渲染脚本自行保证 socket 路径与 SURICATA_SOCKET 一致。Suricata 以约 0660
# 创建 socket；容器内健康检查以 root 执行，host 端非 root 查询需同组权限。
#
# 容器需要抓包权限，典型运行参数：
#   --network host --cap-add NET_ADMIN --cap-add NET_RAW
set -eu

SURICATA_CONFIG="${SURICATA_CONFIG:-/etc/suricata/suricata.yaml}"
SURICATA_INTERFACE="${SURICATA_INTERFACE:-eth0}"
SURICATA_LOG_DIR="${SURICATA_LOG_DIR:-/var/log/suricata}"
SURICATA_RULES_DIR="${SURICATA_RULES_DIR:-/var/lib/suricata/rules}"
SURICATA_RULES_WATCH="${SURICATA_RULES_WATCH:-1}"
SURICATA_RULES_WATCH_INTERVAL="${SURICATA_RULES_WATCH_INTERVAL:-10}"
SURICATA_SOCKET="${SURICATA_SOCKET:-}"
# 仅当变量未设置时使用默认脚本路径；显式空值保留 legacy 模式。
SURICATA_RUN_SCRIPT="${SURICATA_RUN_SCRIPT-/etc/galaxy-sca/suricata/run-suricata.sh}"

RULES_FILE="${SURICATA_RULES_DIR}/suricata.rules"
CLASSIFICATION_FILE="${SURICATA_RULES_DIR}/classification.config"

# 启动前校验规则卷。主镜像不提供任何规则，缺失时明确提示先同步规则镜像/卷，
# 避免 Suricata 在没有规则或分类配置的状态下静默启动。
missing_files=""
if [ ! -s "$RULES_FILE" ] || [ ! -r "$RULES_FILE" ]; then
    missing_files="${missing_files} ${RULES_FILE}"
fi
if [ ! -s "$CLASSIFICATION_FILE" ] || [ ! -r "$CLASSIFICATION_FILE" ]; then
    missing_files="${missing_files} ${CLASSIFICATION_FILE}"
fi
if [ -n "$missing_files" ]; then
    printf 'ERROR: Suricata rules volume is not ready; missing:%s\n' "$missing_files" >&2
    printf 'ERROR: this image does not bundle detection rules. Sync the rules image into the shared rules volume before starting the sensor.\n' >&2
    printf 'ERROR: rules volume: %s\n' "$SURICATA_RULES_DIR" >&2
    exit 1
fi

# Suricata 以 AF_PACKET 旁路模式抓包，不能阻断或拒绝流量。规则镜像和构建阶段
# 已剔除 pass/drop/reject 动作，这里再校验实际挂载的规则卷，避免其他来源的
# 规则让运维误以为旁路部署具备阻断能力。
if grep -Eq '^[[:space:]]*(pass|drop|reject|rejectsrc|rejectdst|rejectboth)[[:space:]]' \
    "$RULES_FILE"; then
    printf 'ERROR: rules file contains a pass/drop/reject action: %s\n' "$RULES_FILE" >&2
    printf 'ERROR: this sensor runs as a passive AF_PACKET IDS and cannot block or reject traffic.\n' >&2
    printf 'ERROR: use an alert-only rules payload produced by the Galaxy SCA rules image.\n' >&2
    exit 1
fi

# 采集器模式：脚本由采集器渲染并只读挂载。规则卷就绪后才检查脚本，确保
# 运维首先看到的是“规则未同步”，而不是一个因规则镜像未运行导致的脚本错误。
if [ -n "$SURICATA_RUN_SCRIPT" ]; then
    if [ ! -f "$SURICATA_RUN_SCRIPT" ] || [ ! -x "$SURICATA_RUN_SCRIPT" ]; then
        printf 'ERROR: SURICATA_RUN_SCRIPT is not an executable file: %s\n' \
            "$SURICATA_RUN_SCRIPT" >&2
        printf 'ERROR: the collector must render run-suricata.sh with mode 0755 and mount it read-only at /etc/galaxy-sca/suricata/run-suricata.sh.\n' >&2
        printf 'ERROR: set SURICATA_RUN_SCRIPT= (empty) only for legacy -i/--set startup.\n' >&2
        exit 1
    fi
fi

if [ "$SURICATA_RULES_WATCH" != "0" ]; then
    case "$SURICATA_RULES_WATCH_INTERVAL" in
        ''|*[!0-9]*)
            printf 'ERROR: SURICATA_RULES_WATCH_INTERVAL must be a positive integer, got: %s\n' \
                "$SURICATA_RULES_WATCH_INTERVAL" >&2
            exit 1
            ;;
    esac
    if [ "$SURICATA_RULES_WATCH_INTERVAL" -lt 1 ]; then
        printf 'ERROR: SURICATA_RULES_WATCH_INTERVAL must be >= 1, got: %s\n' \
            "$SURICATA_RULES_WATCH_INTERVAL" >&2
        exit 1
    fi
fi

mkdir -p "$SURICATA_LOG_DIR"

# unix-command socket 的父目录：filename 为绝对路径时 Suricata 不会自动创建
# 目录；/run 也可能被 tmpfs 覆盖，因此启动时确保目录存在。
SOCKET_PATH="${SURICATA_SOCKET:-/var/run/suricata/suricata-command.socket}"
mkdir -p "$(dirname "$SOCKET_PATH")" 2>/dev/null || true

# legacy 模式：未提供额外参数时使用默认网卡；提供参数时完全交给调用者
# （例如 -r file.pcap、--af-packet=eth1 或自定义 --set 选项）。
# 采集器模式下启动参数全部由渲染脚本负责，entrypoint 不注入 -i 或 --set。
if [ -z "$SURICATA_RUN_SCRIPT" ]; then
    if [ "$#" -eq 0 ]; then
        set -- -i "$SURICATA_INTERFACE"
    fi

    # SURICATA_RULES_DIR / SURICATA_SOCKET 是运行时覆盖项。suricata.yaml 中的
    # 默认路径固定为 /var/lib/suricata/rules 和 /var/run/suricata/
    # suricata-command.socket；覆盖时通过 --set 同步给 Suricata，保证规则加载、
    # classification 和热加载客户端使用同一组路径。调用者自己的 --set 参数排在
    # 后面，仍可覆盖这里的默认值。
    if [ "$SURICATA_RULES_DIR" != "/var/lib/suricata/rules" ]; then
        set -- --set "default-rule-path=${SURICATA_RULES_DIR}" \
            --set "classification-file=${SURICATA_RULES_DIR}/classification.config" \
            "$@"
    fi
    if [ -n "$SURICATA_SOCKET" ]; then
        set -- --set "unix-command.filename=${SURICATA_SOCKET}" "$@"
    fi
fi

# 不启用热加载：保持 exec 语义，让 suricata（采集器模式下为渲染脚本）成为
# PID 1，直接接收容器的 SIGTERM/SIGINT 并正常退出。
if [ "$SURICATA_RULES_WATCH" = "0" ]; then
    if [ -n "$SURICATA_RUN_SCRIPT" ]; then
        exec "$SURICATA_RUN_SCRIPT" "$@"
    fi
    exec suricata -c "$SURICATA_CONFIG" -l "$SURICATA_LOG_DIR" "$@"
fi

# 热加载模式：entrypoint 保持为 PID 1，引擎和规则监视器作为子进程。
# 收到 TERM/INT 时转发给引擎、停止监视器，并等待引擎退出。
watcher_pid=""
engine_pid=""

# 优先向整棵引擎进程树发送信号：渲染脚本正常情况下应 exec suricata，此时
# engine_pid 就是 Suricata；若脚本只是以子进程方式启动引擎，这里也能把
# TERM/INT 送到实际抓包进程，避免只终止外层 shell。Linux /proc 不可用时
# 退化为只向 engine_pid 发送。
signal_engine_tree() {
    local signal="$1"
    local pid="$2"
    local children child

    if [ -r "/proc/${pid}/task/${pid}/children" ]; then
        children="$(cat "/proc/${pid}/task/${pid}/children" 2>/dev/null || true)"
        for child in $children; do
            signal_engine_tree "$signal" "$child"
        done
    fi
    kill -s "$signal" "$pid" 2>/dev/null || true
}

stop_children() {
    signal="$1"

    # 避免重复进入：后续的等待和退出都在本处理器内完成。
    trap - TERM INT

    if [ -n "$watcher_pid" ]; then
        kill -TERM "$watcher_pid" 2>/dev/null || true
    fi
    if [ -n "$engine_pid" ] && kill -0 "$engine_pid" 2>/dev/null; then
        signal_engine_tree "$signal" "$engine_pid"
        wait "$engine_pid" 2>/dev/null || true
    fi
    if [ -n "$watcher_pid" ]; then
        wait "$watcher_pid" 2>/dev/null || true
    fi

    case "$signal" in
        TERM) exit 143 ;;
        INT) exit 130 ;;
        *) exit 1 ;;
    esac
}

# 先安装陷阱，再启动子进程，尽量缩小信号丢失窗口。
trap 'stop_children TERM' TERM
trap 'stop_children INT' INT

# 监视器需要这些变量；显式导出，保证脚本内补的默认值也能传给子进程。
# 采集器渲染脚本也可以使用同一组变量，但脚本中的完整命令仍是最终事实来源。
export SURICATA_CONFIG SURICATA_INTERFACE SURICATA_LOG_DIR SURICATA_RULES_DIR \
    SURICATA_RULES_WATCH_INTERVAL SURICATA_SOCKET SURICATA_RUN_SCRIPT

/usr/local/bin/suricata-watch-rules.sh &
watcher_pid=$!

if [ -n "$SURICATA_RUN_SCRIPT" ]; then
    "$SURICATA_RUN_SCRIPT" "$@" &
    engine_pid=$!
else
    suricata -c "$SURICATA_CONFIG" -l "$SURICATA_LOG_DIR" "$@" &
    engine_pid=$!
fi

# 等待引擎退出。wait 可能因捕获到信号而提前返回；只要进程还在就继续等待，
# 确保正常关闭完成后再退出容器。
status=0
while :; do
    set +e
    wait "$engine_pid"
    status=$?
    set -e
    if ! kill -0 "$engine_pid" 2>/dev/null; then
        break
    fi
done

# 引擎自行退出：停止监视器，并以引擎的退出码结束容器。
if [ -n "$watcher_pid" ]; then
    kill -TERM "$watcher_pid" 2>/dev/null || true
    wait "$watcher_pid" 2>/dev/null || true
fi

exit "$status"

#!/bin/sh
# Galaxy SCA Suricata 规则热加载监视器。
#
# 由 suricata-entrypoint.sh 在 SURICATA_RULES_WATCH=1（默认）时后台启动。
# 规则卷由独立规则镜像同步，RULESET_VERSION 在同步完成后最后写入；本脚本
# 轮询该文件，内容变化后调用
#   suricatasc -c reload-rules
# 通知 Suricata 重新加载 suricata.rules，不重启容器。
#
# 环境变量（由 entrypoint 导出）：
#   SURICATA_RULES_DIR             规则卷，默认 /var/lib/suricata/rules
#   SURICATA_RULES_WATCH_INTERVAL  轮询间隔（秒），默认 10
#   SURICATA_SOCKET                可选，Suricata unix-command socket 路径；
#                                  为空时使用 suricatasc 编译期默认值
#                                  （本镜像为 /var/run/suricata/suricata-command.socket，
#                                  与 suricata.yaml 的 unix-command.filename 一致）。
#
# 本脚本刻意不使用 set -e：重载是后台尽力而为的动作，瞬时失败只记录日志，
# 不能让监视器或容器退出。

SURICATA_RULES_DIR="${SURICATA_RULES_DIR:-/var/lib/suricata/rules}"
SURICATA_RULES_WATCH_INTERVAL="${SURICATA_RULES_WATCH_INTERVAL:-10}"
SURICATA_SOCKET="${SURICATA_SOCKET:-}"

VERSION_FILE="${SURICATA_RULES_DIR}/RULESET_VERSION"
RULES_FILE="${SURICATA_RULES_DIR}/suricata.rules"

# 读取 RULESET_VERSION 内容；文件不存在、为空或读取失败时返回非零。
read_version() {
    [ -s "$VERSION_FILE" ] || return 1
    version_value="$(cat "$VERSION_FILE" 2>/dev/null)" || return 1
    [ -n "$version_value" ] || return 1
    printf '%s' "$version_value"
}

# 回退指纹：suricata.rules 的大小与 mtime（GNU stat，Debian 运行时）。
read_rules_fingerprint() {
    [ -e "$RULES_FILE" ] || return 1
    rules_fingerprint="$(stat -c '%s:%Y' "$RULES_FILE" 2>/dev/null)" || return 1
    [ -n "$rules_fingerprint" ] || return 1
    printf '%s' "$rules_fingerprint"
}

# 触发 Suricata 重新加载规则。
# 注意：重载被 Suricata 拒绝时它仍会正常回复，Rust 版 suricatasc 对此也以 0
# 退出，因此必须检查响应 JSON 的 "return":"OK" 才能判断是否成功。
reload_rules() {
    # A sync publishes RULESET_VERSION last, but keep a defensive check: never
    # ask Suricata to reload an empty/missing aggregate (for example if the
    # volume was cleared manually).
    if [ ! -s "$RULES_FILE" ]; then
        printf 'rules-watch: refusing reload: rules file is missing or empty: %s\n' \
            "$RULES_FILE"
        return 1
    fi

    if [ -n "$SURICATA_SOCKET" ]; then
        response="$(suricatasc -c reload-rules "$SURICATA_SOCKET" 2>&1)"
        rc=$?
    else
        response="$(suricatasc -c reload-rules 2>&1)"
        rc=$?
    fi

    if [ "$rc" -ne 0 ]; then
        printf 'rules-watch: reload-rules command failed (exit %s): %s\n' \
            "$rc" "$response"
        return 1
    fi

    case "$response" in
        *'"return":"OK"'*|*'"return": "OK"'*)
            printf 'rules-watch: reload-rules succeeded: %s\n' "$response"
            return 0
            ;;
        *)
            printf 'rules-watch: reload-rules rejected: %s\n' "$response"
            return 1
            ;;
    esac
}

# 记住启动时的版本，避免启动即重载。
last_value=""
version_source=0

if initial_value="$(read_version)"; then
    last_value="$initial_value"
    version_source=1
elif initial_value="$(read_rules_fingerprint)"; then
    last_value="$initial_value"
    version_source=0
fi

if [ "$version_source" -eq 1 ]; then
    printf 'rules-watch: watching %s via RULESET_VERSION every %ss\n' \
        "$SURICATA_RULES_DIR" "$SURICATA_RULES_WATCH_INTERVAL"
else
    printf 'rules-watch: watching %s via suricata.rules fingerprint every %ss (RULESET_VERSION not found at startup)\n' \
        "$SURICATA_RULES_DIR" "$SURICATA_RULES_WATCH_INTERVAL"
fi

while :; do
    sleep "$SURICATA_RULES_WATCH_INTERVAL"

    next_version_source=0

    if [ "$version_source" -eq 1 ]; then
        # 版本文件曾经存在：同步过程中它可能短暂消失或为空，此时等待新值，
        # 不退回 suricata.rules 指纹，避免在同步尚未完成时触发重载。
        if ! current_value="$(read_version)"; then
            continue
        fi
        next_version_source=1
    else
        if current_value="$(read_version)"; then
            # 启动时没有版本文件，现在出现：视为一次规则同步完成。
            next_version_source=1
        elif current_value="$(read_rules_fingerprint)"; then
            next_version_source=0
        else
            # 规则文件暂时不可读（同步中），等待下一轮。
            continue
        fi
    fi

    if [ "$current_value" = "$last_value" ]; then
        # 内容未变（例如版本文件只是被重新写入），无需重载。
        version_source="$next_version_source"
        continue
    fi

    if reload_rules; then
        last_value="$current_value"
        version_source="$next_version_source"
    fi
    # 重载失败时保留 last_value，下一轮继续尝试；不退出，容器保持运行。
done

#!/bin/sh
# Community ID v1 严格支持集 CI 测试（仅在 GitHub Actions runner 上运行）。
#
# 使用已构建的 sensor-zeek:ci 镜像离线处理官方 corelight/community-id-spec
# fixture（固定 commit/SHA256，见 SOURCE.txt），验证：
#   - seed 0 与官方 baseline_deflt.json 一致；
#   - seed 1 与官方 baseline_seed1.json 一致；
#   - seed 7 与参考实现生成的 expected_seed7.json 一致；
#   - community_id=false（只 @load sensor）时 conn.log 不含 community_id 字段。
# 严格集 = TCP/UDP（IPv4/IPv6，非 same-IP）+ 双向 ICMPv4/ICMPv6 echo。
# baseline 中共 5 个唯一流 / 10 条方向记录；Zeek conn.log 通常每流一行。
# SCTP/RSVP/单向 ICMP/ND 等不在 v1 范围。
#
# 本脚本不访问网络；不用于本地执行（项目规则：构建与运行只在 CI）。
set -eu

IMAGE="${1:-sensor-zeek:ci}"
FIXTURE_DIR=$(CDPATH= cd "$(dirname "$0")" && pwd)
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/sensor-zeek-cid.XXXXXX")"

cleanup() {
    rm -rf "$WORKDIR" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 1' INT TERM

log() {
    printf '%s\n' "community-id: $*"
}

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        echo "no SHA256 tool (sha256sum/shasum) available" >&2
        exit 1
    fi
}

check_sha() {
    file="$1"
    want="$2"
    got="$(sha256_file "$FIXTURE_DIR/$file")"
    if [ "$got" != "$want" ]; then
        echo "ERROR: SHA256 mismatch for $file: got $got want $want" >&2
        exit 1
    fi
    log "ok: sha256 $file"
}

# 运行 Zeek 之前先核对 fixture；check.py 末尾也会再核对一次。
check_sha combined.pcap.gz d4b34207d16524477970b0581149ccad1921a7d7150529665222ba99f5307fdc
check_sha baseline_deflt.json bf2a59debb5c10866fa2dbeeb93d960576dc150ea96564c37143a439402ab573
check_sha baseline_seed1.json e6c4bde1cf774a7bd464379be90941638c546798d5b304ae54c5ff91f4c55062
check_sha expected_seed7.json 9320ece23255af4d3c5237a982b7e8fc2eaf8fc341b829e14fb408569d91b18d
check_sha COPYING b6e27e3172626378bef2898de29e2a27c28222c7f82d6774eb2d8c155f84a0ea

# zeek -r 直接读 gzip 的行为在不同构建间不保证一致，这里在本地解压。
gzip -dc "$FIXTURE_DIR/combined.pcap.gz" > "$WORKDIR/combined.pcap"
[ -s "$WORKDIR/combined.pcap" ] || {
    echo "ERROR: failed to decompress combined.pcap.gz" >&2
    exit 1
}

for seed in 0 1 7; do
    cat > "$WORKDIR/local-seed$seed.zeek" <<EOF
@load sensor
@load policy/protocols/conn/community-id-logging
redef CommunityID::seed = $seed;
redef CommunityID::do_base64 = T;
EOF
done

cat > "$WORKDIR/local-off.zeek" <<'EOF'
@load sensor
EOF

# ZEEKPATH 与 Zeek 9.0.2 默认编译值一致，额外显式包含 site（@load sensor 的
# 安装位置）和 builtin-plugins，避免官方镜像环境变量差异导致解析失败。
ZEEKPATH_VALUE="/usr/local/zeek/share/zeek:/usr/local/zeek/share/zeek/policy:/usr/local/zeek/share/zeek/site:/usr/local/zeek/share/zeek/builtin-plugins"

mkdir -p "$WORKDIR/out"

run_case() {
    name="$1"
    log "running zeek ($name)"
    mkdir -p "$WORKDIR/out/$name"
    # 离线运行：--network none 且 --pull=never，只使用已加载的 sensor-zeek:ci；
    # 只挂载本次 mktemp 生成的临时目录。
    docker run --rm --network none --pull=never \
        --env "ZEEKPATH=$ZEEKPATH_VALUE" \
        --volume "$WORKDIR:/work" \
        --workdir "/work/out/$name" \
        --entrypoint /usr/local/zeek/bin/zeek \
        "$IMAGE" -C -r /work/combined.pcap "/work/local-$name.zeek"
    if [ ! -s "$WORKDIR/out/$name/conn.log" ]; then
        echo "ERROR: conn.log missing or empty for case $name" >&2
        ls -la "$WORKDIR/out/$name" >&2 || true
        exit 1
    fi
}

run_case seed0
run_case seed1
run_case seed7
run_case off

log "checking conn.log against baselines/reference"
python3 "$FIXTURE_DIR/check.py" "$FIXTURE_DIR" "$WORKDIR/out"

log "passed"

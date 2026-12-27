# Galaxy SCA Suricata 传感器镜像。
#
# 构建内容：
# - 基于 Suricata 8.0.9 源码构建，并应用 patches/0001-eve-alert-only.patch：
#   EVE 只允许输出规则匹配的 alert 事件，flow/netflow/dns/http/tls/anomaly/stats
#   等网络信息事件在代码层被强制拦截，suricata.yaml 同时只注册 alert 类型。
# - 主镜像不内置任何 ET 规则内容；规则由独立规则镜像写入共享卷，运行时热加载。
# - Suricata 以 AF_PACKET 旁路 IDS 模式运行，只输出 alert。构建时不启用
#   NFQUEUE/内联 IPS 支持，规则载荷也会剔除 pass/drop/reject 动作，确保镜像
#   本身不具备阻断或拒绝流量的能力。
#
# 外部规则契约（规则卷默认 /var/lib/suricata/rules，以 VOLUME 暴露；
# legacy 模式可用 SURICATA_RULES_DIR 覆盖该路径；采集器模式的规则路径由
# 渲染脚本保证与之一致）：
#   suricata.rules         聚合规则，由 suricata.yaml 的 rule-files 加载
#   classification.config  规则分类配置，由 classification-file 加载
#   RULESET_VERSION        规则版本标记，同步完成后最后写入；entrypoint 监视
#                          其变化并调用 suricatasc -c reload-rules 热加载
#   manifest.json          规则元数据，不直接加载
#   <中文分类>/            分类规则源，不直接加载
# 规则卷缺少 suricata.rules 或 classification.config 时 entrypoint 拒绝启动，
# 并提示运维先同步规则镜像/规则卷。
#
# 启动方式：
# - 默认由采集器渲染 /etc/galaxy-sca/suricata/run-suricata.sh 并只读挂载，
#   通过 SURICATA_RUN_SCRIPT 指定；规则卷校验通过后执行该脚本。脚本是完整
#   suricata 命令（显式 --af-packet=mon0、runmode/threads/cluster-id 等全部
#   --set），entrypoint 不再注入 -i 或 --set。
# - 显式设置 SURICATA_RUN_SCRIPT= 可回退到旧的 -i/--set 启动方式，仅供兼容。
#
# 构建上下文应为本目录（sensor/docker/suricata），下面的 COPY 路径相对于该目录。
ARG SURICATA_VERSION=8.0.9
ARG SURICATA_SHA256=fcf4f12278cce0670633b91c9dd87b73d1939cdc86a08572e0f7632d56dcf518

# 构建阶段使用带 Rust 工具链的 Debian bookworm，Suricata 8 要求 Rust >= 1.75。
FROM rust:1.92.0-bookworm AS builder

ARG SURICATA_VERSION
ARG SURICATA_SHA256

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        autoconf \
        automake \
        build-essential \
        ca-certificates \
        curl \
        libcap-ng-dev \
        libjansson-dev \
        liblz4-dev \
        liblzma-dev \
        libmagic-dev \
        libmaxminddb-dev \
        libpcap-dev \
        libpcre2-dev \
        libtool \
        libyaml-dev \
        patch \
        pkg-config \
        zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

RUN curl -fsSL --retry 3 --retry-delay 2 -o "suricata-${SURICATA_VERSION}.tar.gz" \
        "https://www.openinfosecfoundation.org/download/suricata-${SURICATA_VERSION}.tar.gz" \
    && echo "${SURICATA_SHA256}  suricata-${SURICATA_VERSION}.tar.gz" | sha256sum -c - \
    && tar -xzf "suricata-${SURICATA_VERSION}.tar.gz"

COPY patches/0001-eve-alert-only.patch /src/0001-eve-alert-only.patch
RUN cd "suricata-${SURICATA_VERSION}" \
    && patch -p1 --batch --forward < /src/0001-eve-alert-only.patch

# 规则热加载依赖 Suricata 8 的 Rust 版 suricatasc（make install 会安装到
# /usr/bin/suricatasc，与 --disable-python 无关）。构建阶段显式断言，
# 避免运行时才发现客户端缺失。
RUN cd "suricata-${SURICATA_VERSION}" \
    && ./configure \
        --prefix=/usr \
        --sysconfdir=/etc \
        --localstatedir=/var \
        --disable-gccmarch-native \
        --disable-python \
        --disable-suricata-update \
        --enable-geoip \
    && make -j"$(nproc)" \
    && make install DESTDIR=/staging \
    && make install-conf DESTDIR=/staging \
    && test -x /staging/usr/bin/suricatasc

# 运行阶段只安装 Suricata 运行期依赖。
FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libcap-ng0 \
        libjansson4 \
        liblz4-1 \
        liblzma5 \
        libmagic1 \
        libmaxminddb0 \
        libpcap0.8 \
        libpcre2-8-0 \
        libyaml-0-2 \
        zlib1g \
    && rm -rf /var/lib/apt/lists/*

# Debian 的 /var/run 是指向 /run 的符号链接，不能把 builder 的
# /staging/var/run 目录直接覆盖到 final image。这里只复制安装到
# /usr 与 /etc 的内容；/var/log|lib|run/suricata 在下方显式创建。
COPY --from=builder /staging/usr/ /usr/
COPY --from=builder /staging/etc/ /etc/

# 自定义配置、入口脚本和规则热加载监视器。
# 规则不再 COPY 进镜像：/var/lib/suricata/rules 由规则镜像同步到共享卷，
# 主镜像只保留空目录和 VOLUME 声明。
COPY suricata.yaml /etc/suricata/suricata.yaml
COPY entrypoint.sh /usr/local/bin/suricata-entrypoint.sh
COPY watch-rules.sh /usr/local/bin/suricata-watch-rules.sh

# Suricata 的 make install 会附带 OISF 内置事件规则（/usr/share/suricata/rules）。
# 这些也是规则文件，主镜像不需要；统一移除，确保规则集合只存在于独立规则镜像。
RUN chmod 0755 \
        /usr/local/bin/suricata-entrypoint.sh \
        /usr/local/bin/suricata-watch-rules.sh \
    && mkdir -p /var/log/suricata /var/lib/suricata/rules \
        /var/lib/suricata/cache/sgh /var/run/suricata \
        /etc/galaxy-sca/suricata \
    && rm -rf /usr/share/suricata/rules

# 默认使用采集器渲染的运行脚本：采集器把 run-suricata.sh 只读挂载到该路径，
# entrypoint 在规则卷校验通过后执行。SURICATA_INTERFACE 仅保留给 legacy 模式
# （显式 SURICATA_RUN_SCRIPT= 时）。
# SURICATA_SOCKET 可选；不设置时使用 suricatasc 编译期默认路径
# （/var/run/suricata/suricata-command.socket，与 suricata.yaml 一致）。
# legacy 模式下覆盖 SURICATA_RULES_DIR 或 SURICATA_SOCKET 时，entrypoint 会通过
# --set 同步对应的 YAML 配置项；采集器模式的路径由渲染脚本负责。
ENV SURICATA_CONFIG=/etc/suricata/suricata.yaml \
    SURICATA_INTERFACE=eth0 \
    SURICATA_LOG_DIR=/var/log/suricata \
    SURICATA_RULES_DIR=/var/lib/suricata/rules \
    SURICATA_RULES_WATCH=1 \
    SURICATA_RULES_WATCH_INTERVAL=10 \
    SURICATA_RUN_SCRIPT=/etc/galaxy-sca/suricata/run-suricata.sh

# 日志卷和外部规则卷；规则镜像把规则同步到其 /rules 卷（RULES_TARGET_DIR），
# 主容器把同一个命名卷/PVC 挂载到 /var/lib/suricata/rules。
VOLUME ["/var/log/suricata", "/var/lib/suricata/rules"]
WORKDIR /var/log/suricata

ENTRYPOINT ["/usr/local/bin/suricata-entrypoint.sh"]

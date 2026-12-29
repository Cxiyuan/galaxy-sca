# Galaxy SCA Zeek body 插件构建 stage（M1）。
#
# 使用与最终镜像完全相同的 zeek/zeek:9.0.2（官方镜像由源码安装，自带
# include/、zeek-config、bifcl 和 share/zeek/cmake）。这里只安装编译工具链，
# 不在本地验证；首次 CI 构建若发现官方镜像缺少开发文件，需要改用带 zeek-dev
# 的 builder（见交付报告的风险项）。
FROM zeek/zeek:9.0.2 AS body-plugin-builder

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential cmake \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src/body-plugin
COPY body-plugin/ /src/body-plugin/

# BRO_PLUGIN_INSTALL_ROOT 让动态插件包安装到 stage 内固定目录，最终 stage
# 再根据 zeek-config --plugin_dir 放到官方 Zeek 插件目录，避免对 lib/lib64
# 布局做硬编码假设。测试 -f 让构建在插件没有产出 __zeek_plugin__ 时立即失败。
RUN set -eux; \
    cmake -S /src/body-plugin -B /build/body-plugin \
          -DCMAKE_BUILD_TYPE=Release \
          -DBRO_PLUGIN_INSTALL_ROOT=/body-plugin-out; \
    cmake --build /build/body-plugin --parallel "$(nproc)"; \
    ctest --test-dir /build/body-plugin --output-on-failure; \
    cmake --install /build/body-plugin; \
    test -f /body-plugin-out/Galaxy_Body/__zeek_plugin__; \
    test -f /body-plugin-out/Galaxy_Body/lib/bif/__load__.zeek; \
    set -- /body-plugin-out/Galaxy_Body/lib/*.so; \
    test -f "$1"

# Galaxy SCA Zeek 传感器镜像（zeekctl 集群模式）。
# 基于官方 Zeek 9.0.2 镜像，不从源码编译 Zeek。
# 构建上下文应为本目录（sensor/docker/zeek），下面的 COPY 路径相对于该目录。
FROM zeek/zeek:9.0.2

# 采集器渲染的配置目录（运行时只读挂载）；日志与 spool 使用可写卷。
# 生产 compose 设置了 read_only: true，因此配置软链在构建期创建。
ENV ZEEK_CONFIG_DIR=/etc/galaxy-sca/zeek \
    ZEEK_LOG_DIR=/var/log/zeek \
    ZEEK_SPOOL_DIR=/var/lib/zeek/spool \
    ZEEK_CRON_INTERVAL=60 \
    HOME=/var/lib/zeek \
    TMPDIR=/var/lib/zeek/spool/tmp \
    PYTHONDONTWRITEBYTECODE=1

# 站点脚本安装到 Zeek 的 site 目录，供采集器 local.zeek 的 @load sensor 使用。
# scripts/galaxy-body.zeek 随本 COPY 一起进入 site；sensor.zeek 中 @load。
COPY scripts/ /usr/local/zeek/share/zeek/site/
COPY entrypoint.sh /usr/local/bin/zeek-entrypoint.sh
COPY healthcheck.sh /usr/local/bin/zeek-healthcheck.sh

# 1) 创建运行时挂载点与可写子目录；
# 2) 将 zeekctl 期望的固定路径软链到采集器渲染目录。软链在构建期创建，
#    以兼容只读根文件系统；entrypoint 启动时仍会校验并在可写时修复。
# zeekctl install/status 每次都会把 scriptsdir/zeekctl-config.sh 指向 SpoolDir
# 下的 zeekctl-config.sh，并比较软链的“字面值”。官方镜像的软链指向默认
# spool，在 read_only 根文件系统上重建会失败。这里预先写成 zeekctl 期望的
# 相对路径：
#   relpath("/var/lib/zeek/spool/zeekctl-config.sh",
#           "/usr/local/zeek/share/zeekctl/scripts/zeekctl-config.sh")
# 若修改 ZEEK_SPOOL_DIR，必须同步修改此行。
RUN chmod 0755 /usr/local/bin/zeek-entrypoint.sh /usr/local/bin/zeek-healthcheck.sh \
    && mkdir -p "$ZEEK_CONFIG_DIR" "$ZEEK_LOG_DIR" "$ZEEK_SPOOL_DIR/tmp" \
    && rm -f /usr/local/zeek/etc/node.cfg \
             /usr/local/zeek/etc/zeekctl.cfg \
             /usr/local/zeek/share/zeek/site/local.zeek \
    && ln -s "$ZEEK_CONFIG_DIR/node.cfg" /usr/local/zeek/etc/node.cfg \
    && ln -s "$ZEEK_CONFIG_DIR/zeekctl.cfg" /usr/local/zeek/etc/zeekctl.cfg \
    && ln -s "$ZEEK_CONFIG_DIR/local.zeek" /usr/local/zeek/share/zeek/site/local.zeek \
    && rm -f /usr/local/zeek/share/zeekctl/scripts/zeekctl-config.sh \
    && ln -s ../../../../../../var/lib/zeek/spool/zeekctl-config.sh \
             /usr/local/zeek/share/zeekctl/scripts/zeekctl-config.sh

# Galaxy::Body 动态插件（lib/Galaxy-Body.<arch>.so + lib/bif/__load__.zeek）。
# 通过 zeek-config 查询实际插件目录，避免硬编码 lib vs lib64。插件在最终
# 镜像中静态存在，运行时 read_only 根文件系统不影响加载。
COPY --from=body-plugin-builder /body-plugin-out/Galaxy_Body /opt/galaxy-body-plugin
RUN set -eux; \
    zc="$(command -v zeek-config || true)"; \
    if [ -z "$zc" ] && [ -x /usr/local/zeek/bin/zeek-config ]; then \
        zc=/usr/local/zeek/bin/zeek-config; \
    fi; \
    if [ -n "$zc" ]; then \
        plugin_dir="$("$zc" --plugin_dir)"; \
    else \
        plugin_dir=/usr/local/zeek/lib/zeek/plugins; \
    fi; \
    if [ -z "$plugin_dir" ]; then plugin_dir=/usr/local/zeek/lib/zeek/plugins; fi; \
    mkdir -p "$plugin_dir"; \
    rm -rf "$plugin_dir/Galaxy_Body"; \
    cp -a /opt/galaxy-body-plugin "$plugin_dir/Galaxy_Body"; \
    rm -rf /opt/galaxy-body-plugin; \
    test -f "$plugin_dir/Galaxy_Body/__zeek_plugin__"; \
    test -f "$plugin_dir/Galaxy_Body/lib/bif/__load__.zeek"; \
    set -- "$plugin_dir"/Galaxy_Body/lib/*.so; \
    test -f "$1"

WORKDIR /var/log/zeek

# 全部配置节点必须处于 running；集群未部署或节点掉线时 healthcheck 失败。
# timeout 必须大于 zeekctl 等待 spool/lock 的最长时间（30s）。
HEALTHCHECK --interval=30s --timeout=45s --start-period=60s --retries=3 \
    CMD ["/usr/local/bin/zeek-healthcheck.sh"]

ENTRYPOINT ["/usr/local/bin/zeek-entrypoint.sh"]

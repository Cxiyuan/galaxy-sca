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

WORKDIR /var/log/zeek

# 全部配置节点必须处于 running；集群未部署或节点掉线时 healthcheck 失败。
# timeout 必须大于 zeekctl 等待 spool/lock 的最长时间（30s）。
HEALTHCHECK --interval=30s --timeout=45s --start-period=60s --retries=3 \
    CMD ["/usr/local/bin/zeek-healthcheck.sh"]

ENTRYPOINT ["/usr/local/bin/zeek-entrypoint.sh"]

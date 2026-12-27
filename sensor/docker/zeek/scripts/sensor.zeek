# Galaxy SCA Zeek 传感器站点入口脚本。
# 由采集器渲染的 site/local.zeek 通过 `@load sensor` 加载；zeekctl 集群的
# manager/logger/worker 都会加载该站点策略。基础分析框架（包括 Notice）由
# Zeek 默认的 base/init-default 加载；本阶段只加载传感器级策略。
@load ./disable-notice

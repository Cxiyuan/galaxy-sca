# CI 冒烟用站点策略：验证采集器的 @load sensor 与可选 community-id 脚本。
# 生产配置由采集器渲染到 <state>/rendered/zeek/local.zeek。

@load sensor
@load policy/protocols/conn/community-id-logging

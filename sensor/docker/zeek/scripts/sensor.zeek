# Galaxy SCA Zeek 传感器站点入口脚本。
# 由采集器渲染的 site/local.zeek 通过 `@load sensor` 加载；zeekctl 集群的
# manager/logger/proxy/worker 都会加载该站点策略。基础分析框架（包括 Notice）
# 由 Zeek 默认的 base/init-default 加载；本脚本加载传感器级策略。
@load ./disable-notice

# P0 低风险策略（调研文档 §3.2 / §6.1）。路径与选项已按 Zeek v9.0.2 核对：
# - policy/tuning/json-logs：redef LogAscii::use_json=T，Flink 消费更稳；
# - policy/protocols/http/header-names：增加 client_header_names/server_header_names，
#   选项 HTTP::log_server_header_names 默认 F，这里显式打开；
# - policy/frameworks/files/hash-all-files：所有文件 MD5/SHA1/SHA256。
#
# community-id 不在本脚本加载：采集器渲染的 local.zeek 仅在 community_id=true
# 时加载 policy/protocols/conn/community-id-logging，并 redef CommunityID::seed
# 与 do_base64；community_id=false 时该 @load 与两个 redef 都不会出现，
# conn.log 因而没有 community_id 字段。
@load policy/tuning/json-logs

# P0 HTTP 字段增强（L1 + http_ext/http_header/http_auth）。
# 放在 header-names 之前加载：HTTP::Info 的记录字段按加载顺序排列，先把
# L1 证据字段排在 header-names 的两个名字向量之前，避免异常超长/超多头名
# 先耗尽 http.log 记录级字符串预算，把 auth/uri 等 P0 字段挤成空串。
@load ./galaxy-http

# M1 全量 body：明文 HTTP/1.0/1.1 实体经 UDS 推送到 galaxy-body-uploader，
# 元数据写入独立的 http_body_meta 流；body 字节不经 Kafka、不落本地文件。
# 插件不可用/未连接/队列满/ACK 超时时 body_meta 显式记录失败，不阻塞主循环。
# galaxy-body 只依赖 base HTTP 事件，不修改 galaxy-http（P0）状态。
@load ./galaxy-body

@load policy/protocols/http/header-names
redef HTTP::log_server_header_names = T;

# 每个响应的 server_header_names 清理（含 100/103/101）需要 header-names 已
# 声明该字段，因此必须在 header-names 之后加载；galaxy-http 仍保持在其之前，
# 以固定 L1 字段列序。不要把这部分逻辑挪回 galaxy-http.zeek（会变成“先使用
# 后声明”）。
@load ./galaxy-http-1xx

@load policy/frameworks/files/hash-all-files

# 兼容当前采集器：galaxy-collector 的 health 解析器（internal/health/zeek.go）
# 仍按 TSV 读取 capture_loss.log 的 #fields/data 行。json-logs 会把该流也切到
# JSON，导致采集器 Zeek 健康指标解析失败；这里只为 capture_loss 流加回 TSV
# filter，其余日志保持 JSON。采集器未来支持 JSON 后可删除此兼容块。
# per-filter use_json=F 的依据：v9.0.2 src/logging/writers/ascii/Ascii.cc
# 的 InitFilterOptions 会在 LogAscii::use_json 之后用 Filter 的 config 覆盖。
# 采集器渲染的 local.zeek 也会 @load misc/capture-loss；Zeek 会去重加载。
#
# 时序（v9.0.2 scripts/policy/misc/capture-loss.zeek）：CaptureLoss::LOG 在
# event zeek_init() &priority=5 中才由 Log::create_stream 创建。这里使用相同
# priority=5，并且本 event 是在上面的 @load misc/capture-loss 之后才注册的；
# Zeek 对相同 priority 的 event body 保持注册顺序（stable sort），因此
# create_stream 先执行、本 add_filter 后执行。不要改成更高的 10：Zeek 的
# &priority 是高值先执行，10 会跑到 capture-loss 的 5 前面，反而在流不存在时
# add_filter，返回 F。
# add_filter 失败时显式报错：Reporter::error 在 zeek_init 阶段为致命错误，
# 让节点启动失败，而不是静默产出采集器无法解析的 JSON。
@load misc/capture-loss
event zeek_init() &priority=5
	{
	if ( ! Log::add_filter(CaptureLoss::LOG,
			Log::Filter($name="default", $path="capture_loss",
			            $config=table(["use_json"] = "F"))) )
		Reporter::error("sensor.zeek: Log::add_filter(CaptureLoss::LOG) failed; capture_loss.log will not be TSV and collector health parsing will fail");
	}

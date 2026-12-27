##! 100/103 响应头名清理（GalaxyHTTP L1 辅助脚本，Zeek v9.0.2）。
##!
##! 背景与加载顺序约束：
##!   - HTTP::Info 的 server_header_names 字段由
##!     policy/protocols/http/header-names 声明，该 policy 只在
##!     http_header(&priority=3) 中惰性初始化并追加头名；
##!   - galaxy-http.zeek 必须先于 header-names 加载，才能把 L1 证据字段排在
##!     client_header_names/server_header_names 两个名字向量之前（见
##!     sensor.zeek 的字段列序说明）。因此 galaxy-http.zeek 自身不能在解析期
##!     引用 server_header_names，否则 Zeek 会报“先使用后声明”。
##!
##! 本脚本在 header-names 之后加载，只负责一件事：最终响应开始时清空 1xx
##! 期间累积的 server_header_names，避免 100/103 的响应头名混入最终响应的
##! L1 字段。header-names 不在 http_reply 中追加头名，而最终响应的
##! http_header 事件只会在本 http_reply 的所有 handler 返回后才派发，因此
##! 这里（&priority=0，与 galaxy-http.zeek 的 http_reply 同优先级）不会与
##! 最终响应头产生竞争。

event http_reply(c: connection, version: string, code: count, reason: string) &priority=0
	{
	if ( ! c?$http )
		return;

	# 1xx（含 101 Upgrade）的响应头属于该响应本身；101 是 Upgrade 的最终
	# 响应，header-names 必须保留其头名（Upgrade/Sec-WebSocket-Accept 等）。
	if ( code >= 100 && code <= 199 )
		return;

	if ( c$http?$server_header_names )
		c$http$server_header_names = vector();
	}

##! 响应头名清理（GalaxyHTTP L1 辅助脚本，Zeek v9.0.2）。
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
##! 本脚本在 header-names 之后加载，只负责一件事：每个响应行开始时清空
##! server_header_names，让该 Info 的 L1 头名只属于当前响应。header-names
##! 不在 http_reply 中追加头名，而当前响应的 http_header 事件只会在本
##! http_reply 的所有 handler 返回后才派发，因此这里（&priority=0）不会与
##! 当前响应头产生竞争。
##!
##! 1xx 也清空：100/103 的头名必须在后续最终响应行（含 101 Upgrade）之前
##! 丢弃；101 自己的响应头会在本 reply 之后重新追加，因此 101-only 时清空
##! 是空操作，不丢 Upgrade/Sec-WebSocket-Accept 等头名。不要清空
##! client_header_names（它属于请求方向）。

event http_reply(c: connection, version: string, code: count, reason: string) &priority=0
	{
	if ( ! c?$http )
		return;

	# Every reply starts a fresh server header-name set.  This includes 100/103
	# and 101: a 100/103 -> 101 chain must keep only the 101 headers, while a
	# lone 101 still has its headers appended after this handler returns.
	if ( c$http?$server_header_names )
		c$http$server_header_names = vector();
	}

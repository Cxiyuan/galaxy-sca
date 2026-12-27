##! Galaxy SCA HTTP P0 字段增强（Zeek v9.0.2 站点脚本）。
##!
##! 目标（调研文档 §6.1 / 附录 B 的 P0）：
##!   1) L1：在 http.log 追加事务标量（原始 URI、声明 CT/CL/TE/CE、逐事务时序、
##!      body SHA256、认证摘要、Cookie 名、Location/Server、http_event 等）；
##!   2) http_ext：每事务一行，时序/完整性/体积/request-target/Host/CL/TE/
##!      响应安全/CORS/缓存/代理候选头/body 前缀；
##!   3) http_header：一行一个头，5 参 http_header（含 multipart part 头与 trailer），
##!      保序、保重复、保留 MIME 规范化后的原始大小写；
##!   4) http_auth：仅有认证材料时写，明文 HTTP 的 Authorization/Cookie/
##!      Set-Cookie/API Key/JWT 候选原文 + 派生 SHA256（用户已授权，字段层不脱敏）。
##!
##! 明确不在 P0（代码里以 P1/P2 注释标注）：
##!   - http_body_chunk（全量 body 分块）、http_multipart、websocket_frame、
##!     http_stream（SSE）、Flink 侧 http_param/http_cookie/http_proxy；
##!   - OAuth/SAML/DPoP/SigV4 细字段、JWT 解码/claims/签名校验（Flink 负责）；
##!   - 原始 wire 头字节、chunk 边界、obs-fold、trailer 原始分帧（pcap/代理侧）；
##!   - Basic password 解码（P1，可配合 HTTP::default_capture_password=T）；
##!   - URL/form/JSON body 参数键与 Cookie 属性解析（Flink norm 层）。
##!
##! v9.0.2 依据（tag v9.0.2，实施前已逐项核对）：
##!   - HTTP::Info / HTTP 日志流：scripts/base/protocols/http/main.zeek
##!     （Info 默认字段；http_message_done 的 base handler 为 &priority=5 与 -5，
##!      因此本脚本的 message_done 使用 &priority=0，既读得到 stat 又能早于落盘）。
##!   - 5 参 http_header / http_begin_entity / http_end_entity / http_content_type /
##!     http_entity_data / http_message_done 签名：
##!     src/analyzer/protocol/http/events.bif。
##!   - 实体序号（orig_mime_depth/resp_mime_depth 是累计实体数，不是深度）与
##!     begin/end：scripts/base/protocols/http/entities.zeek。
##!   - 头/体的实际事件顺序、trailer 头经 http_header、http_entity_data 只交付
##!     叶子 part 的解码后数据：src/analyzer/protocol/http/HTTP.cc、MIME.cc。
##!   - Log::Stream 的 max_field_string_bytes / max_total_string_bytes /
##!     max_field_container_elements / max_total_container_elements：
##!     scripts/base/frameworks/logging/main.zeek；默认 4 KiB/100 元素/256000 B
##!     在 scripts/base/init-bare.zeek（Log::default_*）。
##!   - sha256_hash_init/update/finish、split_string1、sub_bytes、encode_base64、
##!     interval_to_double、getenv：src/zeek.bif、src/strings.bif。
##!   - HTTP::finalize_http 与 Conn::RemovalHook：
##!     scripts/base/protocols/http/main.zeek、base/protocols/conn/removal-hooks.zeek。
##!   - HTTP::log_policy（Log::PolicyHook）：HTTP::LOG 的 stream policy；在每次
##!     Log::write(HTTP::LOG) 时同步调用（src/logging/Manager.cc Manager::Write）。
##!     用它作为统一兜底，可覆盖 base 的 finalize_http 以及 max_pending_requests
##!     超限时的直接 Log::write，避免无响应/被 flush 的事务丢 ext/auth。
##!   - 策略路径与选项：scripts/policy/tuning/json-logs.zeek、
##!     scripts/policy/protocols/http/header-names.zeek（HTTP::log_server_header_names）、
##!     scripts/policy/protocols/conn/community-id-logging.zeek、
##!     scripts/policy/frameworks/files/hash-all-files.zeek。
##!
##! 注意：
##!   - http_entity_data 是“分析器交付流”：gzip/deflate 已解压、chunk 已去帧、
##!     MIME CTE 已解码；multipart 下只交付叶子 part 内容（不含 boundary/part 头）。
##!     因此 *_body_sha256 是内容指纹，不是 wire 哈希；Brotli（Content-Encoding: br）
##!     原样交付，需要 Flink 侧解压。
##!   - 5 参 http_header 的 original_name 保留大小写但已 MIME 规范化，value 去掉
##!     冒号后前导空白、折行直接拼接；不是 raw wire 字节。
##!   - 本脚本依赖全局 skip_http_data=F（v9.0.2 默认）；若被改为 T，则不会产生
##!     http_entity_data，body 前缀与 SHA256 为空。
##!   - http.log 主表仍继承 Log::default_max_total_string_bytes=256000（记录级），
##!     超长 URI/超多头名仍可能触发记录级截断；本脚本把 L1 字段排在 header-names
##!     名字向量之前（sensor.zeek 的加载顺序），但仍需按 §7.2 在目标流量上实测。
##!     自定义的三个流已用 Log::Stream 显式设置上限。

@load base/protocols/http
@load base/protocols/conn/removal-hooks
@load base/utils/strings
@load base/frameworks/cluster

module GalaxyHTTP;

export {
	## 站点/传感器标识；多传感器必须使其全局唯一，否则 tx_key 会碰撞。
	## 不要使用 ':'（tx_key 以 ':' 分隔）。采集器当前不注入该环境变量，
	## 部署侧可通过环境变量 GALAXY_SENSOR_ID 或站点脚本 redef
	## GalaxyHTTP::sensor_id 设置。未设置时 zeek_init 回退为
	## "<HOSTNAME>/<Cluster::node>"（HOSTNAME 是容器 UID，避免不同传感器都叫
	## worker-1 时碰撞）；两者都为空则 "unknown"。注意：容器重建会改变该回退值，
	## 生产部署应显式设置 GALAXY_SENSOR_ID。
	global sensor_id: string = getenv("GALAXY_SENSOR_ID") &redef;

	## 字段/Schema 版本，供 Flink 回放与演进。
	const schema_version: string = "galaxy-http-p0-2" &redef;

	## 请求/响应 body 前缀上限（P0 兼容模式；全量 body 属于 P1 http_body_chunk）。
	const req_body_prefix_cap: count = 4096 &redef;
	const resp_body_prefix_cap: count = 8192 &redef;

	## 单头值落盘上限；超过则截断并在 http_header.truncated / ext 标志中显式标记。
	## 该值小于本脚本为 http_header 设置的 max_field_string_bytes，避免 writer 静默截断。
	const max_header_value_bytes: count = 16384 &redef;

	## 头名上限；极端长头名（MIME 允许到 64 KiB）会在汇总键/日志行中截断并标记。
	const max_header_name_bytes: count = 1024 &redef;

	## http_ext/http_auth 汇总时保存的单头值上限。它低于 http_header 行上限：
	## 完整值仍在 http_header 子表；这里 8 KiB 足够覆盖 Authorization/JWT 的
	## P0 上限，并限制同一事务多个候选头向量叠加后的记录体积。
	const max_summary_header_value_bytes: count = 8192 &redef;

	## 每方向 http_header 行数上限（§3.11.15 建议 256）；超过后不再写行，
	## ext 中 headers_truncated=T。完整头通常远低于此值。
	const max_header_rows_per_dir: count = 256 &redef;

	## http_ext 中 header value 向量与重复头名的上限。
	const max_header_values: count = 8 &redef;
	const max_header_names: count = 64 &redef;

	## http_auth 上限（按 §3.4.1 的 P0 建议）。
	const max_auth_value_bytes: count = 8192 &redef;
	const max_cookie_value_bytes: count = 1024 &redef;
	## Cookie/Set-Cookie 整条头在事务汇总中的保存上限。不能先用
	## max_cookie_value_bytes 截断整条 Cookie 头，否则多 Cookie 请求会丢失
	## 尾部 cookie；先按 ';' 拆分，再对每个 cookie 值应用 1 KiB 上限。
	const max_cookie_header_bytes: count = 16384 &redef;
	const max_cookie_values: count = 32 &redef;
	const max_auth_tokens: count = 32 &redef;
	const max_auth_headers: count = 16 &redef;
	const max_csrf_values: count = 16 &redef;
	const max_cookie_names: count = 32 &redef;
	const max_cookie_name_bytes: count = 256 &redef;
	const max_events: count = 32 &redef;
	const max_event_detail_bytes: count = 1024 &redef;
	const max_info_responses: count = 16 &redef;

	## 认证相关头名。使用 vector 而不是 set，保证多个候选头时选择顺序确定。
	const api_key_header_names: vector of string = vector(
		"X-API-KEY", "API-KEY", "X-API-TOKEN", "X-AUTH-TOKEN",
		"X-ACCESS-TOKEN", "X-JWT", "X-AUTHORIZATION"
	) &redef;
	const csrf_header_names: vector of string = vector(
		"X-CSRF-TOKEN", "X-XSRF-TOKEN", "X-CSRFTOKEN",
		"CSRF-TOKEN", "X-CSRF", "X-XSRF"
	) &redef;

	## 会话 Cookie 名（大小写不敏感：调用方先 to_lower）。
	const session_cookie_names: set[string] = {
		"session", "sessionid", "sess", "sid", "jsessionid", "phpsessid",
		"asp.net_sessionid", "laravel_session", "ci_session", "connect.sid",
		"cf_clearance", "remember_token", "_session_id"
	} &redef;

	## query 中的 token 名（P0 只识别常见名字；body 中 token 需 P1 body 重组）。
	const query_token_names: set[string] = {
		"access_token", "id_token", "refresh_token", "token", "jwt",
		"auth", "api_key", "apikey", "session", "sessionid", "sid"
	} &redef;

	## 只有这些头名进入 http_ext/http_auth 的汇总表与 L1 标量；其余头仍在
	## http_header 子表逐行保留。限制汇总表键集可避免任意头名/头值撑大事务状态。
	const summary_header_names: set[string] = {
		"CONTENT-TYPE", "CONTENT-LENGTH", "TRANSFER-ENCODING", "CONTENT-ENCODING",
		"HOST", "COOKIE", "SET-COOKIE", "AUTHORIZATION", "PROXY-AUTHORIZATION",
		"LOCATION", "SERVER", "WWW-AUTHENTICATE", "PROXY-AUTHENTICATE",
		"X-POWERED-BY", "CONTENT-SECURITY-POLICY",
		"CONTENT-SECURITY-POLICY-REPORT-ONLY", "X-FRAME-OPTIONS",
		"X-CONTENT-TYPE-OPTIONS", "REFERRER-POLICY", "PERMISSIONS-POLICY",
		"STRICT-TRANSPORT-SECURITY", "ACCESS-CONTROL-ALLOW-ORIGIN",
		"ACCESS-CONTROL-ALLOW-CREDENTIALS", "ACCESS-CONTROL-ALLOW-METHODS",
		"ACCESS-CONTROL-ALLOW-HEADERS", "ACCESS-CONTROL-EXPOSE-HEADERS",
		"ACCESS-CONTROL-MAX-AGE", "VARY", "CACHE-CONTROL", "PRAGMA", "EXPIRES",
		"AGE", "X-CACHE", "CF-CACHE-STATUS", "SURROGATE-CONTROL", "ETAG",
		"LAST-MODIFIED", "CONTENT-DISPOSITION", "CONTENT-RANGE", "ACCEPT-RANGES",
		"X-FORWARDED-FOR", "X-REAL-IP", "FORWARDED", "VIA", "X-FORWARDED-HOST",
		"X-FORWARDED-PROTO", "X-FORWARDED-PORT", "X-ORIGINAL-URL",
		"X-REWRITE-URL", "X-HTTP-METHOD-OVERRIDE", "CF-CONNECTING-IP",
		"TRUE-CLIENT-IP", "X-API-KEY", "API-KEY", "X-API-TOKEN", "X-AUTH-TOKEN",
		"X-ACCESS-TOKEN", "X-JWT", "X-AUTHORIZATION", "X-CSRF-TOKEN",
		"X-XSRF-TOKEN", "X-CSRFTOKEN", "CSRF-TOKEN", "X-CSRF", "X-XSRF"
	} &redef;

	## 代理/路由候选头（http_ext 只保留原文，可信链解析在 Flink http_proxy）。
	const proxy_header_names: vector of string = vector(
		"X-FORWARDED-FOR", "X-REAL-IP", "FORWARDED", "VIA",
		"X-FORWARDED-HOST", "X-FORWARDED-PROTO", "X-FORWARDED-PORT",
		"X-ORIGINAL-URL", "X-REWRITE-URL", "X-HTTP-METHOD-OVERRIDE",
		"CF-CONNECTING-IP", "TRUE-CLIENT-IP"
	) &redef;

	## 每方向事务内临时状态。除 ext_written/auth_written 外均不落日志。
	type DirState: record {
		depth: count &default=0;
		part_seq: count &default=0;
		headers_done: bool &default=F;
		block_seq: count &default=0;
		block_phase: string &default="";
		block_index: count &default=0;
		block_counts: table[string] of count &default=table();
		hdr_written: count &default=0;
		hdr_truncated: bool &default=F;
		hdr_count: count &default=0;          # 仅顶层 initial 头
		hdr_counts: table[string] of count &default=table();
		hdr_dup_names: vector of string &default=vector();
		hdr_dup_count: count &default=0;
		hdr_values: table[string] of vector of string &default=table();
		hdr_values_truncated: bool &default=F;
		headers_ts: time &optional;
		body_done: bool &default=F;
		body_done_ts: time &optional;
		header_bytes: count &optional;
		body_len: count &optional;
		interrupted: bool &optional;
		content_gap: count &optional;
		body_complete: bool &optional;
		body_seen: bool &default=F;
		body_chunks: count &default=0;
		prefix: string &default="";
		prefix_truncated: bool &default=F;
		hash: opaque of sha256 &optional;
		hash_finished: bool &default=F;
		sha256: string &optional;
		trailer_seen: bool &default=F;
	};

	type AuthInfo: record {
		ts: time &log;
		uid: string &log;
		trans_depth: count &log;
		tx_key: string &log;
		sensor_id: string &log;
		schema_version: string &log;
		informational: bool &log &default=F;

		auth_present: bool &log &default=F;
		auth_source: string &log &optional;
		auth_scheme: string &log &optional;
		auth_subject: string &log &optional;
		auth_subject_sha256: string &log &optional;
		auth_token_sha256: string &log &optional;
		auth_header_count: count &log &default=0;
		credential_locations: vector of string &log &default=vector();
		multiple_credentials: bool &log &default=F;

		authorization_raw: string &log &optional;
		authorization_scheme: string &log &optional;
		authorization_sha256: string &log &optional;
		proxy_authorization_raw: string &log &optional;
		basic_raw: string &log &optional;
		basic_username: string &log &optional;
		bearer_raw: string &log &optional;

		jwt_raw: string &log &optional;
		jwt_sha256: string &log &optional;
		jwt_count: count &log &default=0;
		jwt_locations: vector of string &log &default=vector();

		req_cookies_raw: vector of string &log &default=vector();
		resp_set_cookies_raw: vector of string &log &default=vector();
		cookie_count: count &log &default=0;
		set_cookie_count: count &log &default=0;
		cookie_names: vector of string &log &optional;
		set_cookie_names: vector of string &log &optional;

		api_key_raw: string &log &optional;
		api_key_header: string &log &optional;
		api_key_sha256: string &log &optional;

		session_tokens_raw: vector of string &log &default=vector();
		session_token_sha256: string &log &optional;
		csrf_tokens_raw: vector of string &log &default=vector();
		csrf_token_sha256: string &log &optional;
		auth_headers_raw: vector of string &log &default=vector();

		www_authenticate: string &log &optional;
		proxy_authenticate: string &log &optional;
		truncated: bool &log &default=F;

		# 仅供本脚本在 prepare 阶段选择 L1 主凭证；不带 &log。
		primary_token: string &optional;
		primary_token_source: string &optional;
		primary_token_name: string &optional;
	};

	type TxnState: record {
		req: DirState &default=DirState();
		resp: DirState &default=DirState();
		resp_ts_first: time &optional;
		resp_ts_final: time &optional;
		## 100/103（以及 101）响应链，格式 "code / reason / ts"。
		info_responses: vector of string &default=vector();
		auth: AuthInfo &optional;
		auth_present: bool &default=F;
		prepared: bool &default=F;
		ext_written: bool &default=F;
		auth_written: bool &default=F;
	};

	## L1：带 &log 的字段由 base 的 HTTP 流自动写入 http.log。
	## 字段名已核对不与 HTTP::Info / entities / header-names 的既有字段冲突。
	redef record HTTP::Info += {
		tx_key: string &log &optional;
		sensor_id: string &log &optional;
		schema_version: string &log &optional;
		uri_raw: string &log &optional;
		uri_path: string &log &optional;
		uri_query: string &log &optional;
		version_req: string &log &optional;
		version_resp: string &log &optional;
		content_type_req: string &log &optional;
		content_length_req: count &log &optional;
		transfer_encoding_req: string &log &optional;
		content_encoding_req: string &log &optional;
		content_type_resp: string &log &optional;
		content_length_resp: count &log &optional;
		content_encoding_resp: string &log &optional;
		req_ts: time &log &optional;
		req_headers_ts: time &log &optional;
		resp_ts: time &log &optional;          # 首个响应行（含 1xx）
		resp_ts_first: time &log &optional;
		resp_ts_final: time &log &optional;
		resp_headers_ts: time &log &optional;
		done_ts: time &log &optional;
		ttfb_ms: double &log &optional;        # 首响应行 - 请求行
		ttfb_final_ms: double &log &optional;  # 最终响应行 - 请求行
		tx_ms: double &log &optional;
		ttlb_ms: double &log &optional;        # 末字节 - 请求行，与 tx_ms 同值
		body_complete: bool &log &optional;
		info_responses: vector of string &log &optional;
		req_body_sha256: string &log &optional;
		resp_body_sha256: string &log &optional;
		auth_present: bool &log &optional;
		auth_scheme: string &log &optional;
		auth_source: string &log &optional;
		auth_subject: string &log &optional;
		auth_subject_sha256: string &log &optional;
		auth_token_sha256: string &log &optional;
		cookie_names: vector of string &log &optional;
		set_cookie_names: vector of string &log &optional;
		location: string &log &optional;
		server_header: string &log &optional;
		http_events: vector of string &log &optional;
		suspicious_flags: vector of string &log &optional;

		## 事务内临时状态；不带 &log，不写 http.log。
		galaxy_state: TxnState &optional;
	};

	type ExtInfo: record {
		ts: time &log;
		uid: string &log;
		trans_depth: count &log;
		tx_key: string &log;
		sensor_id: string &log;
		schema_version: string &log;
		## 1xx（100/103/101）行标记。正常 200 等最终事务为 F/缺失。
		informational: bool &log &optional;

		# ---- 时序 ----
		req_ts: time &log &optional;
		req_headers_ts: time &log &optional;
		resp_ts: time &log &optional;
		resp_ts_first: time &log &optional;
		resp_ts_final: time &log &optional;
		resp_headers_ts: time &log &optional;
		done_ts: time &log &optional;
		req_body_done_ts: time &log &optional;
		info_responses: vector of string &log &optional;
		ttfb_ms: double &log &optional;
		ttfb_final_ms: double &log &optional;
		tx_ms: double &log &optional;
		ttlb_ms: double &log &optional;
		req_header_ms: double &log &optional;
		resp_header_ms: double &log &optional;

		# ---- 体积/完整性 ----
		req_header_count: count &log &optional;
		resp_header_count: count &log &optional;
		req_header_rows: count &log &optional;
		resp_header_rows: count &log &optional;
		req_header_bytes: count &log &optional;
		resp_header_bytes: count &log &optional;
		req_body_len_declared: count &log &optional;
		resp_body_len_declared: count &log &optional;
		# *_len_wire：优先取声明的 Content-Length；无 CL 且无 Transfer-Encoding
		# 时用交付长度近似。chunked/压缩的 wire 长度事件层无法精确还原，留空。
		req_body_len_wire: count &log &optional;
		resp_body_len_wire: count &log &optional;
		# *_len_decoded 来自 http_message_stat.body_length（top-level 视角：
		# multipart 含 boundary/part 头，CTE 可能未解码）；可靠 wire 长度属于 P1，
		# 事件层只能给声明 CL 与实际交付长度。
		req_body_len_decoded: count &log &optional;
		resp_body_len_decoded: count &log &optional;
		req_body_chunks: count &log &optional;
		resp_body_chunks: count &log &optional;
		req_interrupted: bool &log &optional;
		resp_interrupted: bool &log &optional;
		req_content_gap: count &log &optional;
		resp_content_gap: count &log &optional;
		req_body_complete: bool &log &optional;
		resp_body_complete: bool &log &optional;
		req_headers_truncated: bool &log &optional;
		resp_headers_truncated: bool &log &optional;
		# P0 只落 body 前缀；*_body_truncated 表示存储前缀被截断。
		# 全量 body 的截断/中断由 *_body_complete 与 P1 http_body_chunk 表达。
		req_body_truncated: bool &log &optional;
		resp_body_truncated: bool &log &optional;
		req_body_prefix_truncated: bool &log &optional;
		resp_body_prefix_truncated: bool &log &optional;
		req_body_prefix_b64: string &log &optional;
		resp_body_prefix_b64: string &log &optional;

		# ---- request-target ----
		request_target_form: string &log &optional;
		absolute_uri: string &log &optional;
		uri_scheme: string &log &optional;
		uri_authority: string &log &optional;
		uri_path_raw: string &log &optional;
		uri_path_decoded: string &log &optional;
		uri_query_raw: string &log &optional;
		uri_query_decoded: string &log &optional;

		# ---- Host / CL / TE / 重复头 ----
		host_values: vector of string &log &optional;
		host_header_count: count &log &optional;
		host_mismatch_absolute: bool &log &optional;
		content_length_values: vector of string &log &optional;
		transfer_encoding_values: vector of string &log &optional;
		cl_te_conflict: bool &log &optional;
		dup_content_length: bool &log &optional;
		# *_dup_header_count 是“超出首次出现”的重复行数；names 只列出现过重复的头名。
		req_dup_header_count: count &log &optional;
		req_dup_header_names: vector of string &log &optional;
		resp_dup_header_count: count &log &optional;
		resp_dup_header_names: vector of string &log &optional;
		resp_content_length_values: vector of string &log &optional;
		resp_transfer_encoding_values: vector of string &log &optional;

		# ---- 响应安全/CORS/缓存/内容 ----
		server: string &log &optional;
		x_powered_by: string &log &optional;
		csp: string &log &optional;
		csp_report_only: string &log &optional;
		x_frame_options: string &log &optional;
		x_content_type_options: string &log &optional;
		referrer_policy: string &log &optional;
		permissions_policy: string &log &optional;
		strict_transport_security: string &log &optional;
		acao: string &log &optional;
		acac: string &log &optional;
		acam: string &log &optional;
		acah: string &log &optional;
		acae: string &log &optional;
		acmaxage: string &log &optional;
		vary: string &log &optional;
		cache_control: string &log &optional;
		pragma: string &log &optional;
		expires: string &log &optional;
		age: count &log &optional;
		age_raw: string &log &optional;
		x_cache: string &log &optional;
		cf_cache_status: string &log &optional;
		surrogate_control: string &log &optional;
		etag: string &log &optional;
		last_modified: string &log &optional;
		content_disposition: string &log &optional;
		content_range: string &log &optional;
		accept_ranges: string &log &optional;
		location: string &log &optional;
		www_authenticate: string &log &optional;
		proxy_authenticate: string &log &optional;
		resp_content_encoding: string &log &optional;
		resp_transfer_encoding: string &log &optional;

		# ---- 代理/路由候选（原文，可信解析在 Flink） ----
		xff_values: vector of string &log &optional;
		x_real_ip_values: vector of string &log &optional;
		forwarded_values: vector of string &log &optional;
		via_values: vector of string &log &optional;
		x_forwarded_host_values: vector of string &log &optional;
		x_forwarded_proto_values: vector of string &log &optional;
		x_forwarded_port_values: vector of string &log &optional;
		x_original_url_values: vector of string &log &optional;
		x_rewrite_url_values: vector of string &log &optional;
		x_method_override_values: vector of string &log &optional;
		cdn_client_ip_values: vector of string &log &optional;
		true_client_ip_values: vector of string &log &optional;
		proxy_header_count: count &log &optional;

		# ---- 认证摘要（原文在 http_auth） ----
		auth_present: bool &log &optional;
		credential_locations: vector of string &log &optional;
		cookie_count: count &log &optional;
		set_cookie_count: count &log &optional;

		# ---- 廉价检测标记 ----
		suspicious_flags: vector of string &log &optional;
		http_events: vector of string &log &optional;
	};

	type HeaderInfo: record {
		ts: time &log;
		uid: string &log;
		trans_depth: count &log;
		tx_key: string &log;
		sensor_id: string &log;
		is_orig: bool &log;
		entity_seq: count &log;   # base 的 orig/resp_mime_depth：累计实体序号，不是深度
		mime_depth: count &log;   # 本脚本 begin/end 栈维护的真实嵌套深度
		phase: string &log;       # initial / part / trailer
		part_seq: count &log;     # 顶层=0；depth>=2 的实体按出现顺序递增
		index: count &log;        # 同一 (is_orig, entity_seq, phase) 内从 1 递增
		original_name: string &log;
		name: string &log;
		# value 是 MIME 规范化后的 Zeek string（不是 wire 原样）；非 UTF-8/NUL
		# 的 value_b64 兜底属于 P1，原文仍可在该字段按字节读取。
		value: string &log;
		value_len: count &log;
		is_duplicate: bool &log;
		dup_index: count &log;
		canonicalization: string &log;
		truncated: bool &log;
	};

	redef enum Log::ID += { LOG_EXT, LOG_HEADER, LOG_AUTH };

	global log_ext: event(rec: ExtInfo);
	global log_header: event(rec: HeaderInfo);
	global log_auth: event(rec: AuthInfo);
}

## 当前打开的请求/响应实体所属的 HTTP::Info。HTTP 的 entity_data/end_entity/
## content_type 事件没有 trans_depth 参数，而 base 的 c$http 是连接级“最后
## set_state 的事务”；pipelining 或请求/响应交错时，c$http 可能已经切到另一个
## 事务。这里在 http_begin_entity（base entities.zeek 已先 set_state）按方向
## 缓存真实 Info，后续实体事件只更新该事务。
redef record connection += {
	galaxy_http_info_orig: HTTP::Info &optional;
	galaxy_http_info_resp: HTTP::Info &optional;
};

# ---------------------------------------------------------------------------
# 基础工具
# ---------------------------------------------------------------------------

function is_1xx(code: count): bool
	{
	return code >= 100 && code <= 199;
	}

function vec_contains(v: vector of string, s: string): bool
	{
	for ( i in v )
		{
		if ( v[i] == s )
			return T;
		}
	return F;
	}

function ensure_info_state(rec: HTTP::Info)
	{
	if ( ! rec?$galaxy_state )
		rec$galaxy_state = TxnState();
	}

function ensure_state(c: connection): bool
	{
	if ( ! c?$http )
		return F;

	ensure_info_state(c$http);
	return T;
	}

function dir_state_rec(rec: HTTP::Info, is_orig: bool): DirState
	{
	local st = rec$galaxy_state;

	if ( is_orig )
		return st$req;

	return st$resp;
	}

function dir_state(c: connection, is_orig: bool): DirState
	{
	return dir_state_rec(c$http, is_orig);
	}

function entity_info(c: connection, is_orig: bool): HTTP::Info
	{
	if ( is_orig && c?$galaxy_http_info_orig )
		return c$galaxy_http_info_orig;
	if ( ! is_orig && c?$galaxy_http_info_resp )
		return c$galaxy_http_info_resp;

	# begin_entity 之前的异常/降级路径；正常实体事件都有缓存。
	if ( c?$http )
		return c$http;

	local empty: HTTP::Info;
	return empty;
	}

function entity_dir_state(c: connection, is_orig: bool): DirState
	{
	local rec = entity_info(c, is_orig);
	ensure_info_state(rec);
	return dir_state_rec(rec, is_orig);
	}

function clear_entity_info(c: connection, is_orig: bool)
	{
	if ( is_orig )
		{
		if ( c?$galaxy_http_info_orig )
			delete c$galaxy_http_info_orig;
		}
	else
		{
		if ( c?$galaxy_http_info_resp )
			delete c$galaxy_http_info_resp;
		}
	}

function tx_key_for(rec: HTTP::Info): string
	{
	return fmt("%s:%s:%d", sensor_id, rec$uid, rec$trans_depth);
	}

function target_form(method: string, uri: string): string
	{
	if ( method == "CONNECT" )
		return "authority";
	if ( uri == "*" )
		return "asterisk";
	# absolute-form 必须以 scheme:// 开头；不能在整串里找 "://"，
	# 否则 origin-form 的 query（如 /r?u=http://x）会被误判。
	if ( uri == /^[A-Za-z][A-Za-z0-9+.-]*:\/\/.*/ )
		return "absolute";
	return "origin";
	}

function looks_jwt(s: string): bool
	{
	# 只做形态判断，不 base64 解码；claims/签名校验在 Flink。
	return |s| >= 20 &&
	       s == /^[A-Za-z0-9_=-]+\.[A-Za-z0-9_=-]+\.[A-Za-z0-9_=-]*$/;
	}

function add_unique(v: vector of string, s: string)
	{
	if ( s == "" || vec_contains(v, s) )
		return;
	v += s;
	}

function add_flag(v: vector of string, f: string)
	{
	add_unique(v, f);
	}

function finish_hash(d: DirState)
	{
	if ( d?$hash && ! d$hash_finished )
		{
		d$sha256 = sha256_hash_finish(d$hash);
		d$hash_finished = T;
		}
	}

function hdr_vals(d: DirState, n: string): vector of string
	{
	if ( n in d$hdr_values )
		return d$hdr_values[n];

	local empty: vector of string = vector();
	return empty;
	}

function hdr_count(d: DirState, n: string): count
	{
	if ( n in d$hdr_counts )
		return d$hdr_counts[n];

	return 0;
	}

function first_hdr(d: DirState, n: string): string
	{
	if ( n in d$hdr_values && |d$hdr_values[n]| > 0 )
		{
		local v = d$hdr_values[n];
		return v[0];
		}

	return "";
	}

function has_hdr(d: DirState, n: string): bool
	{
	return n in d$hdr_counts;
	}

function add_hdr_value(t: table[string] of vector of string, n: string, v: string,
                       cap: count): bool
	{
	if ( n !in t )
		t[n] = vector();

	if ( |t[n]| >= cap )
		return F;

	t[n] += v;
	return T;
	}

function cookie_names_from(vals: vector of string): vector of string
	{
	local out: vector of string = vector();

	for ( i in vals )
		{
		local parts = split_string(vals[i], /;/);
		for ( j in parts )
			{
			local p = strip(parts[j]);
			if ( p == "" )
				next;

			local kv = split_string1(p, /=/);
			local n = strip(kv[0]);
			# 名字异常超长时截断；完整 Cookie 头在 http_header。
			if ( |n| > max_cookie_name_bytes )
				n = sub_bytes(n, 0, max_cookie_name_bytes);
			if ( n != "" && |out| < max_cookie_names )
				out += n;
			}
		}

	return out;
	}

function set_cookie_names_from(vals: vector of string): vector of string
	{
	local out: vector of string = vector();

	for ( i in vals )
		{
		local p = strip(vals[i]);
		if ( p == "" )
			next;

		local kv = split_string1(p, /=/);
		local n = strip(kv[0]);
		if ( |n| > max_cookie_name_bytes )
			n = sub_bytes(n, 0, max_cookie_name_bytes);
		if ( n != "" && |out| < max_cookie_names )
			out += n;
		}

	return out;
	}

function is_session_cookie_name(n: string): bool
	{
	local l = to_lower(n);
	return l in session_cookie_names ||
	       /session/ in l || /sess/ in l ||
	       /token/ in l || /auth/ in l || /jwt/ in l;
	}

function is_csrf_name(n: string): bool
	{
	local l = to_lower(n);
	return /csrf/ in l || /xsrf/ in l || l == "authenticity_token";
	}

function add_auth_loc(a: AuthInfo, loc: string)
	{
	if ( loc == "" || vec_contains(a$credential_locations, loc) )
		return;

	a$credential_locations += loc;
	}

function add_auth_header(a: AuthInfo, n: string, v: string)
	{
	if ( |a$auth_headers_raw| >= max_auth_headers )
		{
		a$truncated = T;
		return;
		}

	local val = v;
	if ( |val| > max_auth_value_bytes )
		{
		val = sub_bytes(val, 0, max_auth_value_bytes);
		a$truncated = T;
		}

	a$auth_headers_raw += fmt("%s / %s", n, val);
	}

function add_session_token(a: AuthInfo, n: string, v: string, src: string, cap: count)
	{
	local val = v;
	if ( |val| > cap )
		{
		val = sub_bytes(val, 0, cap);
		a$truncated = T;
		}

	if ( val == "" )
		return;

	if ( ! a?$primary_token )
		{
		a$primary_token = val;
		a$primary_token_source = src;
		a$primary_token_name = n;
		}

	if ( |a$session_tokens_raw| >= max_auth_tokens )
		{
		a$truncated = T;
		return;
		}

	a$session_tokens_raw += fmt("%s / %s / %s", n, val, src);
	}

function add_csrf_token(a: AuthInfo, n: string, v: string, src: string, cap: count)
	{
	local val = v;
	if ( |val| > cap )
		{
		val = sub_bytes(val, 0, cap);
		a$truncated = T;
		}

	if ( val == "" )
		return;

	if ( ! a?$csrf_token_sha256 )
		a$csrf_token_sha256 = sha256_hash(val);

	if ( |a$csrf_tokens_raw| >= max_csrf_values )
		{
		a$truncated = T;
		return;
		}

	a$csrf_tokens_raw += fmt("%s / %s / %s", n, val, src);
	}

function add_jwt(a: AuthInfo, v: string, loc: string)
	{
	local val = v;
	if ( |val| > max_auth_value_bytes )
		{
		val = sub_bytes(val, 0, max_auth_value_bytes);
		a$truncated = T;
		}

	if ( ! a?$jwt_raw )
		{
		a$jwt_raw = val;
		a$jwt_sha256 = sha256_hash(val);
		}

	a$jwt_count += 1;
	add_unique(a$jwt_locations, loc);
	}

# ---------------------------------------------------------------------------
# 认证材料解析（P0 子集）
# ---------------------------------------------------------------------------
# 只在明文 HTTP 的已有头/query 上做廉价识别；不解析 body、不解析 JWT/claims、
# 不做任何脱敏。req_cookies_raw 每条为 "name=value" 原文片段；
# resp_set_cookies_raw 保留完整 Set-Cookie 原文（含属性）。
# Cookie 按 ';' 和第一个 '=' 做 P0 简单切分；带引号值、RFC 6265 属性/前缀等
# 语义解析留给 Flink 的 http_cookie norm（P1），原文在 http_header/http_auth。
# P1：body 内 token、OAuth/SAML/DPoP/SigV4 细字段、Basic password 解码。

function collect_auth(rec: HTTP::Info, st: TxnState): AuthInfo
	{
	local a: AuthInfo;
	a$ts = rec$ts;
	a$uid = rec$uid;
	a$trans_depth = rec$trans_depth;
	a$tx_key = tx_key_for(rec);
	a$sensor_id = sensor_id;
	a$schema_version = schema_version;
	if ( rec?$status_code && is_1xx(rec$status_code) )
		a$informational = T;

	local req = st$req;
	local resp = st$resp;
	local present = F;

	# 汇总层单值超过 max_summary_header_value_bytes 时，原文仍在 http_header 行；
	# auth 行保守标记 truncated，避免把汇总值当完整原文。
	if ( req$hdr_values_truncated || resp$hdr_values_truncated ||
	     req$hdr_truncated || resp$hdr_truncated )
		a$truncated = T;

	local cnames = cookie_names_from(hdr_vals(req, "COOKIE"));
	if ( |cnames| > 0 )
		a$cookie_names = cnames;
	local scnames = set_cookie_names_from(hdr_vals(resp, "SET-COOKIE"));
	if ( |scnames| > 0 )
		a$set_cookie_names = scnames;

	# ---- Authorization / Proxy-Authorization ----
	local av = hdr_vals(req, "AUTHORIZATION");
	if ( |av| > 0 )
		{
		present = T;
		a$auth_header_count += |av|;
		add_auth_loc(a, "authorization_header");

		local raw = av[0];
		local full = raw;
		if ( |raw| > max_auth_value_bytes )
			{
			raw = sub_bytes(raw, 0, max_auth_value_bytes);
			a$truncated = T;
			}

		a$authorization_raw = raw;
		# 哈希与 raw 实际存值一致（raw 已按 max_auth_value_bytes 截断）；
		# 避免同一行 raw 与 sha256 是两种口径。
		a$authorization_sha256 = sha256_hash(raw);
		add_auth_header(a, "AUTHORIZATION", full);

		local sp = split_string1(raw, /[[:blank:]]+/);
		local scheme = sp[0];
		local token = "";
		if ( |sp| > 1 )
			token = sp[1];

		a$authorization_scheme = scheme;

		if ( to_lower(scheme) == "basic" )
			{
			a$basic_raw = token;
			if ( rec?$username && rec$username != "" )
				a$basic_username = rec$username;
			}
		else if ( to_lower(scheme) == "bearer" )
			a$bearer_raw = token;

		if ( token != "" )
			{
			add_session_token(a, scheme, token, "authorization",
			                  max_auth_value_bytes);
			if ( looks_jwt(token) )
				add_jwt(a, token, "authorization");
			}
		}

	local pav = hdr_vals(req, "PROXY-AUTHORIZATION");
	if ( |pav| > 0 )
		{
		present = T;
		a$auth_header_count += |pav|;
		add_auth_loc(a, "proxy_authorization_header");

		local raw = pav[0];
		if ( |raw| > max_auth_value_bytes )
			{
			raw = sub_bytes(raw, 0, max_auth_value_bytes);
			a$truncated = T;
			}
		a$proxy_authorization_raw = raw;
		add_auth_header(a, "PROXY-AUTHORIZATION", pav[0]);
		}

	# ---- 请求 Cookie ----
	local cov = hdr_vals(req, "COOKIE");
	if ( |cov| > 0 )
		{
		present = T;
		a$auth_header_count += |cov|;
		add_auth_loc(a, "cookie");

		for ( i in cov )
			{
			local parts = split_string(cov[i], /;/);
			for ( j in parts )
				{
				local p = strip(parts[j]);
				if ( p == "" )
					next;

				a$cookie_count += 1;

				local out = p;
				if ( |out| > max_cookie_value_bytes )
					{
					out = sub_bytes(out, 0, max_cookie_value_bytes);
					a$truncated = T;
					}

				if ( |a$req_cookies_raw| < max_cookie_values )
					a$req_cookies_raw += out;
				else
					a$truncated = T;

				local kv = split_string1(p, /=/);
				local cn = strip(kv[0]);
				local cv = "";
				if ( |kv| > 1 )
					cv = kv[1];

				if ( cn == "" )
					next;

				if ( is_session_cookie_name(cn) && cv != "" )
					{
					add_session_token(a, cn, cv, "cookie",
					                  max_cookie_value_bytes);
					if ( looks_jwt(cv) )
						add_jwt(a, cv, "cookie");
					}

				if ( is_csrf_name(cn) && cv != "" )
					add_csrf_token(a, cn, cv, "cookie",
					               max_cookie_value_bytes);
				}
			}
		}

	# ---- 响应 Set-Cookie ----
	local scv = hdr_vals(resp, "SET-COOKIE");
	if ( |scv| > 0 )
		{
		present = T;
		a$auth_header_count += |scv|;
		a$set_cookie_count = hdr_count(resp, "SET-COOKIE");
		add_auth_loc(a, "set_cookie");

		for ( i in scv )
			{
			local full = scv[i];
			local out = full;
			if ( |out| > max_cookie_value_bytes )
				{
				out = sub_bytes(out, 0, max_cookie_value_bytes);
				a$truncated = T;
				}

			if ( |a$resp_set_cookies_raw| < max_cookie_values )
				a$resp_set_cookies_raw += out;
			else
				a$truncated = T;

			local first = split_string1(full, /;/);
			local kv = split_string1(first[0], /=/);
			local cn = strip(kv[0]);
			local cv = "";
			if ( |kv| > 1 )
				cv = kv[1];

			if ( cn == "" )
				next;

			if ( is_session_cookie_name(cn) && cv != "" )
				{
				add_session_token(a, cn, cv, "set_cookie",
				                  max_cookie_value_bytes);
				if ( looks_jwt(cv) )
					add_jwt(a, cv, "set_cookie");
				}

			if ( is_csrf_name(cn) && cv != "" )
				add_csrf_token(a, cn, cv, "set_cookie",
				               max_cookie_value_bytes);
			}
		}

	# ---- API Key 候选头（按固定顺序，保证确定性） ----
	for ( i in api_key_header_names )
		{
		local hn = api_key_header_names[i];
		local vals = hdr_vals(req, hn);
		if ( |vals| == 0 )
			next;

		present = T;
		a$auth_header_count += |vals|;
		add_auth_loc(a, "api_key_header");
		add_auth_header(a, hn, vals[0]);

		if ( ! a?$api_key_raw )
			{
			local raw = vals[0];
			if ( |raw| > max_auth_value_bytes )
				{
				raw = sub_bytes(raw, 0, max_auth_value_bytes);
				a$truncated = T;
				}
			a$api_key_raw = raw;
			a$api_key_header = hn;
			a$api_key_sha256 = sha256_hash(raw);
			}

		if ( looks_jwt(vals[0]) )
			add_jwt(a, vals[0], "custom_header");
		}

	# ---- CSRF 头 ----
	for ( i in csrf_header_names )
		{
		local hn = csrf_header_names[i];
		local vals = hdr_vals(req, hn);
		if ( |vals| == 0 )
			next;

		present = T;
		a$auth_header_count += |vals|;
		add_auth_loc(a, "csrf_header");
		add_auth_header(a, hn, vals[0]);

		for ( j in vals )
			add_csrf_token(a, hn, vals[j], "header",
			               max_cookie_value_bytes);
		}

	# ---- query 中的 token / csrf（原文；不解码） ----
	if ( rec?$uri_query && rec$uri_query != "" )
		{
		local parts = split_string(rec$uri_query, /&/);
		for ( i in parts )
			{
			if ( parts[i] == "" )
				next;

			local kv = split_string1(parts[i], /=/);
			local qn = kv[0];
			local qv = "";
			if ( |kv| > 1 )
				qv = kv[1];

			if ( qn == "" || qv == "" )
				next;

			local lqn = to_lower(qn);
			if ( lqn in query_token_names || /token/ in lqn ||
			     lqn == "jwt" || lqn == "auth" )
				{
				present = T;
				add_auth_loc(a, "query");
				add_session_token(a, qn, qv, "query",
				                  max_auth_value_bytes);
				if ( looks_jwt(qv) )
					add_jwt(a, qv, "query");
				}

			if ( is_csrf_name(qn) )
				{
				present = T;
				add_auth_loc(a, "query");
				add_csrf_token(a, qn, qv, "query",
				               max_cookie_value_bytes);
				}
			}
		}

	# ---- 认证挑战（响应侧） ----
	# 挑战不是凭证：只保存在 ext/auth 的摘要字段，不单独触发 http_auth 行，
	# 避免只有 WWW-Authenticate 的 401 也写成认证事务。
	local wav = hdr_vals(resp, "WWW-AUTHENTICATE");
	if ( |wav| > 0 )
		a$www_authenticate = wav[0];

	local wpav = hdr_vals(resp, "PROXY-AUTHENTICATE");
	if ( |wpav| > 0 )
		a$proxy_authenticate = wpav[0];

	a$auth_present = present;
	a$multiple_credentials = |a$credential_locations| > 1;

	if ( ! present )
		{
		a$auth_source = "none";
		return a;
		}

	# ---- L1 摘要选择：Authorization > API Key > 主 token > 首个位置 ----
	if ( a?$authorization_raw )
		{
		a$auth_source = "authorization_header";
		if ( a?$authorization_scheme )
			a$auth_scheme = a$authorization_scheme;
		}
	else if ( a?$api_key_raw )
		{
		a$auth_source = "custom_header";
		a$auth_scheme = "api_key";
		}
	else if ( a?$primary_token && a?$primary_token_source )
		{
		if ( a$primary_token_source == "authorization" )
			a$auth_source = "authorization_header";
		else if ( a$primary_token_source == "set_cookie" )
			a$auth_source = "cookie";
		else
			a$auth_source = a$primary_token_source;
		a$auth_scheme = a$auth_source;
		}
	else if ( |a$credential_locations| > 0 )
		{
		local loc = a$credential_locations[0];
		if ( loc == "set_cookie" )
			loc = "cookie";
		else if ( loc == "proxy_authorization_header" )
			loc = "authorization_header";
		else if ( loc == "api_key_header" || loc == "csrf_header" )
			loc = "custom_header";
		a$auth_source = loc;
		a$auth_scheme = loc;
		}
	else
		a$auth_source = "unknown";

	if ( a?$primary_token )
		{
		a$session_token_sha256 = sha256_hash(a$primary_token);
		a$auth_token_sha256 = a$session_token_sha256;
		}
	else if ( a?$api_key_raw && a?$api_key_sha256 )
		# Authorization/cookie/query 都缺失时，至少给 API Key 派生一个关联键。
		a$auth_token_sha256 = a$api_key_sha256;

	if ( a?$basic_username )
		{
		a$auth_subject = a$basic_username;
		a$auth_subject_sha256 = sha256_hash(a$basic_username);
		}

	return a;
	}

# ---------------------------------------------------------------------------
# L1 / http_ext 组装
# ---------------------------------------------------------------------------

function prepare_l1(rec: HTTP::Info, st: TxnState)
	{
	local req = st$req;
	local resp = st$resp;

	rec$tx_key = tx_key_for(rec);
	rec$sensor_id = sensor_id;
	rec$schema_version = schema_version;

	if ( req?$headers_ts )
		rec$req_headers_ts = req$headers_ts;
	if ( resp?$headers_ts )
		rec$resp_headers_ts = resp$headers_ts;
	if ( st?$resp_ts_first )
		rec$resp_ts_first = st$resp_ts_first;
	if ( st?$resp_ts_final )
		rec$resp_ts_final = st$resp_ts_final;

	if ( has_hdr(req, "CONTENT-TYPE") )
		rec$content_type_req = first_hdr(req, "CONTENT-TYPE");
	if ( has_hdr(req, "TRANSFER-ENCODING") )
		rec$transfer_encoding_req = first_hdr(req, "TRANSFER-ENCODING");
	if ( has_hdr(req, "CONTENT-ENCODING") )
		rec$content_encoding_req = first_hdr(req, "CONTENT-ENCODING");

	if ( has_hdr(resp, "CONTENT-TYPE") )
		rec$content_type_resp = first_hdr(resp, "CONTENT-TYPE");
	if ( has_hdr(resp, "CONTENT-ENCODING") )
		rec$content_encoding_resp = first_hdr(resp, "CONTENT-ENCODING");
	if ( has_hdr(resp, "LOCATION") )
		rec$location = first_hdr(resp, "LOCATION");
	if ( has_hdr(resp, "SERVER") )
		rec$server_header = first_hdr(resp, "SERVER");

	# 重复 Content-Length 在分析器里是后值覆盖；L1 单值字段跟随该语义。
	local clv = hdr_vals(req, "CONTENT-LENGTH");
	for ( i in clv )
		if ( clv[i] == /[0-9]+/ )
			rec$content_length_req = to_count(clv[i]);

	local clvr = hdr_vals(resp, "CONTENT-LENGTH");
	for ( i in clvr )
		if ( clvr[i] == /[0-9]+/ )
			rec$content_length_resp = to_count(clvr[i]);

	if ( req?$sha256 )
		rec$req_body_sha256 = req$sha256;
	if ( resp?$sha256 )
		rec$resp_body_sha256 = resp$sha256;

	# TTFB 使用首个响应行（100/103 也计入）；最终响应行单独给
	# ttfb_final_ms，避免把 100-continue/103 的等待算进“首字节”。
	if ( rec?$req_ts && st?$resp_ts_first )
		rec$ttfb_ms = interval_to_double(st$resp_ts_first - rec$req_ts) * 1000.0;
	else if ( rec?$req_ts && rec?$resp_ts )
		rec$ttfb_ms = interval_to_double(rec$resp_ts - rec$req_ts) * 1000.0;

	if ( rec?$req_ts && st?$resp_ts_final )
		rec$ttfb_final_ms = interval_to_double(st$resp_ts_final - rec$req_ts) * 1000.0;
	else if ( rec?$req_ts && rec?$resp_ts )
		rec$ttfb_final_ms = interval_to_double(rec$resp_ts - rec$req_ts) * 1000.0;

	if ( rec?$req_ts && rec?$done_ts )
		{
		rec$tx_ms = interval_to_double(rec$done_ts - rec$req_ts) * 1000.0;
		rec$ttlb_ms = rec$tx_ms;
		}

	if ( |st$info_responses| > 0 )
		rec$info_responses = st$info_responses;

	# 事务级完整性：没有 body 的方向视为完整；有 body 时必须收到正常
	# http_message_done 且无 interrupted/content_gap。
	local req_ok = T;
	if ( req$body_seen )
		{
		if ( req?$body_complete )
			req_ok = req$body_complete;
		else
			req_ok = F;
		}
	local resp_ok = T;
	if ( resp$body_seen )
		{
		if ( resp?$body_complete )
			resp_ok = resp$body_complete;
		else
			resp_ok = F;
		}
	rec$body_complete = req_ok && resp_ok;

	local a = collect_auth(rec, st);
	st$auth = a;
	st$auth_present = a$auth_present;

	rec$auth_present = a$auth_present;
	if ( a?$auth_source )
		rec$auth_source = a$auth_source;
	if ( a?$auth_scheme )
		rec$auth_scheme = a$auth_scheme;
	if ( a?$auth_subject )
		rec$auth_subject = a$auth_subject;
	if ( a?$auth_subject_sha256 )
		rec$auth_subject_sha256 = a$auth_subject_sha256;
	if ( a?$auth_token_sha256 )
		rec$auth_token_sha256 = a$auth_token_sha256;
	if ( a?$cookie_names )
		rec$cookie_names = a$cookie_names;
	if ( a?$set_cookie_names )
		rec$set_cookie_names = a$set_cookie_names;

	st$prepared = T;
	}

function build_ext(rec: HTTP::Info, st: TxnState): ExtInfo
	{
	local e: ExtInfo;
	local req = st$req;
	local resp = st$resp;

	e$ts = rec$ts;
	e$uid = rec$uid;
	e$trans_depth = rec$trans_depth;
	e$tx_key = tx_key_for(rec);
	e$sensor_id = sensor_id;
	e$schema_version = schema_version;
	if ( rec?$status_code && is_1xx(rec$status_code) )
		e$informational = T;

	# ---- 时序 ----
	if ( rec?$req_ts )
		e$req_ts = rec$req_ts;
	if ( req?$headers_ts )
		e$req_headers_ts = req$headers_ts;
	if ( rec?$resp_ts )
		e$resp_ts = rec$resp_ts;
	if ( st?$resp_ts_first )
		e$resp_ts_first = st$resp_ts_first;
	if ( st?$resp_ts_final )
		e$resp_ts_final = st$resp_ts_final;
	if ( resp?$headers_ts )
		e$resp_headers_ts = resp$headers_ts;
	if ( rec?$done_ts )
		e$done_ts = rec$done_ts;
	if ( req?$body_done_ts )
		e$req_body_done_ts = req$body_done_ts;
	if ( |st$info_responses| > 0 )
		e$info_responses = st$info_responses;
	if ( rec?$ttfb_ms )
		e$ttfb_ms = rec$ttfb_ms;
	if ( rec?$ttfb_final_ms )
		e$ttfb_final_ms = rec$ttfb_final_ms;
	if ( rec?$tx_ms )
		e$tx_ms = rec$tx_ms;
	if ( rec?$ttlb_ms )
		e$ttlb_ms = rec$ttlb_ms;

	if ( rec?$req_ts && req?$headers_ts )
		e$req_header_ms = interval_to_double(req$headers_ts - rec$req_ts) * 1000.0;
	if ( st?$resp_ts_final && resp?$headers_ts )
		e$resp_header_ms = interval_to_double(resp$headers_ts - st$resp_ts_final) * 1000.0;

	# ---- 体积/完整性 ----
	e$req_header_count = req$hdr_count;
	e$resp_header_count = resp$hdr_count;
	e$req_header_rows = req$hdr_written;
	e$resp_header_rows = resp$hdr_written;
	if ( req?$header_bytes )
		e$req_header_bytes = req$header_bytes;
	if ( resp?$header_bytes )
		e$resp_header_bytes = resp$header_bytes;

	local clv = hdr_vals(req, "CONTENT-LENGTH");
	for ( i in clv )
		if ( clv[i] == /[0-9]+/ )
			{
			e$req_body_len_declared = to_count(clv[i]);
			e$req_body_len_wire = to_count(clv[i]);
			}
	local clvr = hdr_vals(resp, "CONTENT-LENGTH");
	for ( i in clvr )
		if ( clvr[i] == /[0-9]+/ )
			{
			e$resp_body_len_declared = to_count(clvr[i]);
			e$resp_body_len_wire = to_count(clvr[i]);
			}

	# 无 CL 且无 TE 时，交付长度可近似 wire；chunked/压缩不猜。
	if ( ! has_hdr(req, "CONTENT-LENGTH") && ! has_hdr(req, "TRANSFER-ENCODING") &&
	     req?$body_len )
		e$req_body_len_wire = req$body_len;
	if ( ! has_hdr(resp, "CONTENT-LENGTH") && ! has_hdr(resp, "TRANSFER-ENCODING") &&
	     resp?$body_len )
		e$resp_body_len_wire = resp$body_len;

	if ( req?$body_len )
		e$req_body_len_decoded = req$body_len;
	if ( resp?$body_len )
		e$resp_body_len_decoded = resp$body_len;

	e$req_body_chunks = req$body_chunks;
	e$resp_body_chunks = resp$body_chunks;

	if ( req?$interrupted )
		e$req_interrupted = req$interrupted;
	if ( resp?$interrupted )
		e$resp_interrupted = resp$interrupted;
	if ( req?$content_gap )
		e$req_content_gap = req$content_gap;
	if ( resp?$content_gap )
		e$resp_content_gap = resp$content_gap;
	if ( req?$body_complete )
		e$req_body_complete = req$body_complete;
	else if ( rec?$done_ts || req$body_seen )
		# 服务器提前响应/请求方向缺包：此时写的 req hash 只是已交付前缀。
		e$req_body_complete = F;

	if ( resp?$body_complete )
		e$resp_body_complete = resp$body_complete;
	else if ( rec?$status_code || resp$body_seen )
		# 响应已开始但未正常 done（连接移除/中断）。
		e$resp_body_complete = F;

	e$req_headers_truncated = req$hdr_truncated || req$hdr_values_truncated;
	e$resp_headers_truncated = resp$hdr_truncated || resp$hdr_values_truncated;
	e$req_body_truncated = req$prefix_truncated;
	e$resp_body_truncated = resp$prefix_truncated;
	e$req_body_prefix_truncated = req$prefix_truncated;
	e$resp_body_prefix_truncated = resp$prefix_truncated;

	if ( req$body_seen )
		e$req_body_prefix_b64 = encode_base64(req$prefix);
	if ( resp$body_seen )
		e$resp_body_prefix_b64 = encode_base64(resp$prefix);

	# ---- request-target（原文与解码视图） ----
	local raw = "";
	if ( rec?$uri_raw )
		raw = rec$uri_raw;
	local decoded = "";
	if ( rec?$uri )
		decoded = rec$uri;

	local method = "";
	if ( rec?$method )
		method = rec$method;

	local form = "";
	local rawpath = "";
	local rawquery = "";
	if ( raw != "" )
		{
		form = target_form(method, raw);
		local rq = split_string1(raw, /\?/);
		rawpath = rq[0];
		if ( |rq| > 1 )
			rawquery = rq[1];

		e$request_target_form = form;

		if ( form == "absolute" )
			{
			e$absolute_uri = raw;
			local sp = split_string1(rawpath, /:\/\//);
			if ( |sp| > 0 )
				e$uri_scheme = sp[0];
			local rest = "";
			if ( |sp| > 1 )
				rest = sp[1];
			local ap = split_string1(rest, /\//);
			if ( |ap| > 0 )
				e$uri_authority = ap[0];
			rawpath = "/";
			if ( |ap| > 1 )
				rawpath = fmt("/%s", ap[1]);
			}
		else if ( form == "authority" )
			{
			e$uri_authority = rawpath;
			rawpath = "";
			}

		if ( rawpath != "" )
			e$uri_path_raw = rawpath;
		if ( rawquery != "" )
			e$uri_query_raw = rawquery;
		}

	if ( decoded != "" )
		{
		# decoded 视图来自 unescape_URI；%3F 会被解码成 '?'，这里的切分可能
		# 与原始 request-target 不同。安全判断以 raw 字段为准。
		local dq = split_string1(decoded, /\?/);
		local dpath = dq[0];
		local dquery = "";
		if ( |dq| > 1 )
			dquery = dq[1];

		if ( form == "absolute" )
			{
			local sp = split_string1(dpath, /:\/\//);
			local rest = "";
			if ( |sp| > 1 )
				rest = sp[1];
			local ap = split_string1(rest, /\//);
			dpath = "/";
			if ( |ap| > 1 )
				dpath = fmt("/%s", ap[1]);
			}
		else if ( form == "authority" )
			dpath = "";

		if ( dpath != "" )
			e$uri_path_decoded = dpath;
		if ( dquery != "" )
			e$uri_query_decoded = dquery;
		}

	# ---- Host / CL / TE / 重复头 ----
	local hosts = hdr_vals(req, "HOST");
	local host_hm = F;
	if ( |hosts| > 0 )
		{
		e$host_values = hosts;
		e$host_header_count = hdr_count(req, "HOST");

		if ( form == "absolute" && e?$uri_authority &&
		     e$uri_authority != hosts[0] )
			host_hm = T;
		}
	e$host_mismatch_absolute = host_hm;

	local req_cl = hdr_vals(req, "CONTENT-LENGTH");
	if ( |req_cl| > 0 )
		e$content_length_values = req_cl;
	local req_te = hdr_vals(req, "TRANSFER-ENCODING");
	if ( |req_te| > 0 )
		e$transfer_encoding_values = req_te;

	local cl_te = |req_cl| > 0 && |req_te| > 0;
	local dup_cl = |req_cl| > 1;
	e$cl_te_conflict = cl_te;
	e$dup_content_length = dup_cl;

	e$req_dup_header_count = req$hdr_dup_count;
	if ( |req$hdr_dup_names| > 0 )
		e$req_dup_header_names = req$hdr_dup_names;
	e$resp_dup_header_count = resp$hdr_dup_count;
	if ( |resp$hdr_dup_names| > 0 )
		e$resp_dup_header_names = resp$hdr_dup_names;

	local resp_cl = hdr_vals(resp, "CONTENT-LENGTH");
	if ( |resp_cl| > 0 )
		e$resp_content_length_values = resp_cl;
	local resp_te = hdr_vals(resp, "TRANSFER-ENCODING");
	if ( |resp_te| > 0 )
		e$resp_transfer_encoding_values = resp_te;

	# ---- 响应安全/CORS/缓存 ----
	if ( has_hdr(resp, "SERVER") )
		e$server = first_hdr(resp, "SERVER");
	if ( has_hdr(resp, "X-POWERED-BY") )
		e$x_powered_by = first_hdr(resp, "X-POWERED-BY");
	if ( has_hdr(resp, "CONTENT-SECURITY-POLICY") )
		e$csp = first_hdr(resp, "CONTENT-SECURITY-POLICY");
	if ( has_hdr(resp, "CONTENT-SECURITY-POLICY-REPORT-ONLY") )
		e$csp_report_only = first_hdr(resp, "CONTENT-SECURITY-POLICY-REPORT-ONLY");
	if ( has_hdr(resp, "X-FRAME-OPTIONS") )
		e$x_frame_options = first_hdr(resp, "X-FRAME-OPTIONS");
	if ( has_hdr(resp, "X-CONTENT-TYPE-OPTIONS") )
		e$x_content_type_options = first_hdr(resp, "X-CONTENT-TYPE-OPTIONS");
	if ( has_hdr(resp, "REFERRER-POLICY") )
		e$referrer_policy = first_hdr(resp, "REFERRER-POLICY");
	if ( has_hdr(resp, "PERMISSIONS-POLICY") )
		e$permissions_policy = first_hdr(resp, "PERMISSIONS-POLICY");
	if ( has_hdr(resp, "STRICT-TRANSPORT-SECURITY") )
		e$strict_transport_security = first_hdr(resp, "STRICT-TRANSPORT-SECURITY");
	if ( has_hdr(resp, "ACCESS-CONTROL-ALLOW-ORIGIN") )
		e$acao = first_hdr(resp, "ACCESS-CONTROL-ALLOW-ORIGIN");
	if ( has_hdr(resp, "ACCESS-CONTROL-ALLOW-CREDENTIALS") )
		e$acac = first_hdr(resp, "ACCESS-CONTROL-ALLOW-CREDENTIALS");
	if ( has_hdr(resp, "ACCESS-CONTROL-ALLOW-METHODS") )
		e$acam = first_hdr(resp, "ACCESS-CONTROL-ALLOW-METHODS");
	if ( has_hdr(resp, "ACCESS-CONTROL-ALLOW-HEADERS") )
		e$acah = first_hdr(resp, "ACCESS-CONTROL-ALLOW-HEADERS");
	if ( has_hdr(resp, "ACCESS-CONTROL-EXPOSE-HEADERS") )
		e$acae = first_hdr(resp, "ACCESS-CONTROL-EXPOSE-HEADERS");
	if ( has_hdr(resp, "ACCESS-CONTROL-MAX-AGE") )
		e$acmaxage = first_hdr(resp, "ACCESS-CONTROL-MAX-AGE");
	if ( has_hdr(resp, "VARY") )
		e$vary = first_hdr(resp, "VARY");
	if ( has_hdr(resp, "CACHE-CONTROL") )
		e$cache_control = first_hdr(resp, "CACHE-CONTROL");
	if ( has_hdr(resp, "PRAGMA") )
		e$pragma = first_hdr(resp, "PRAGMA");
	if ( has_hdr(resp, "EXPIRES") )
		e$expires = first_hdr(resp, "EXPIRES");
	if ( has_hdr(resp, "AGE") )
		{
		local av = strip(first_hdr(resp, "AGE"));
		e$age_raw = av;
		if ( av == /[0-9]+/ )
			e$age = to_count(av);
		}
	if ( has_hdr(resp, "X-CACHE") )
		e$x_cache = first_hdr(resp, "X-CACHE");
	if ( has_hdr(resp, "CF-CACHE-STATUS") )
		e$cf_cache_status = first_hdr(resp, "CF-CACHE-STATUS");
	if ( has_hdr(resp, "SURROGATE-CONTROL") )
		e$surrogate_control = first_hdr(resp, "SURROGATE-CONTROL");
	if ( has_hdr(resp, "ETAG") )
		e$etag = first_hdr(resp, "ETAG");
	if ( has_hdr(resp, "LAST-MODIFIED") )
		e$last_modified = first_hdr(resp, "LAST-MODIFIED");
	if ( has_hdr(resp, "CONTENT-DISPOSITION") )
		e$content_disposition = first_hdr(resp, "CONTENT-DISPOSITION");
	if ( has_hdr(resp, "CONTENT-RANGE") )
		e$content_range = first_hdr(resp, "CONTENT-RANGE");
	if ( has_hdr(resp, "ACCEPT-RANGES") )
		e$accept_ranges = first_hdr(resp, "ACCEPT-RANGES");
	if ( has_hdr(resp, "LOCATION") )
		e$location = first_hdr(resp, "LOCATION");
	if ( has_hdr(resp, "WWW-AUTHENTICATE") )
		e$www_authenticate = first_hdr(resp, "WWW-AUTHENTICATE");
	if ( has_hdr(resp, "PROXY-AUTHENTICATE") )
		e$proxy_authenticate = first_hdr(resp, "PROXY-AUTHENTICATE");
	if ( has_hdr(resp, "CONTENT-ENCODING") )
		e$resp_content_encoding = first_hdr(resp, "CONTENT-ENCODING");
	if ( has_hdr(resp, "TRANSFER-ENCODING") )
		e$resp_transfer_encoding = first_hdr(resp, "TRANSFER-ENCODING");

	# ---- 代理候选 ----
	local xff = hdr_vals(req, "X-FORWARDED-FOR");
	if ( |xff| > 0 )
		e$xff_values = xff;
	local xri = hdr_vals(req, "X-REAL-IP");
	if ( |xri| > 0 )
		e$x_real_ip_values = xri;
	local fwd = hdr_vals(req, "FORWARDED");
	if ( |fwd| > 0 )
		e$forwarded_values = fwd;
	local via = hdr_vals(req, "VIA");
	if ( |via| > 0 )
		e$via_values = via;
	local xfh = hdr_vals(req, "X-FORWARDED-HOST");
	if ( |xfh| > 0 )
		e$x_forwarded_host_values = xfh;
	local xfp = hdr_vals(req, "X-FORWARDED-PROTO");
	if ( |xfp| > 0 )
		e$x_forwarded_proto_values = xfp;
	local xfport = hdr_vals(req, "X-FORWARDED-PORT");
	if ( |xfport| > 0 )
		e$x_forwarded_port_values = xfport;
	local xou = hdr_vals(req, "X-ORIGINAL-URL");
	if ( |xou| > 0 )
		e$x_original_url_values = xou;
	local xru = hdr_vals(req, "X-REWRITE-URL");
	if ( |xru| > 0 )
		e$x_rewrite_url_values = xru;
	local xmo = hdr_vals(req, "X-HTTP-METHOD-OVERRIDE");
	if ( |xmo| > 0 )
		e$x_method_override_values = xmo;
	local cfc = hdr_vals(req, "CF-CONNECTING-IP");
	if ( |cfc| > 0 )
		e$cdn_client_ip_values = cfc;
	local tci = hdr_vals(req, "TRUE-CLIENT-IP");
	if ( |tci| > 0 )
		e$true_client_ip_values = tci;

	local pc: count = 0;
	for ( i in proxy_header_names )
		pc += hdr_count(req, proxy_header_names[i]);
	e$proxy_header_count = pc;

	# ---- 认证摘要 ----
	e$auth_present = st$auth_present;
	if ( st?$auth )
		{
		if ( |st$auth$credential_locations| > 0 )
			e$credential_locations = st$auth$credential_locations;
		e$cookie_count = st$auth$cookie_count;
		e$set_cookie_count = st$auth$set_cookie_count;
		}
	else
		{
		e$cookie_count = 0;
		e$set_cookie_count = 0;
		}

	# ---- 廉价标记 ----
	local flags: vector of string = vector();
	if ( cl_te )
		add_flag(flags, "cl_te_conflict");
	if ( dup_cl )
		add_flag(flags, "dup_content_length");
	if ( hdr_count(req, "HOST") > 1 )
		add_flag(flags, "duplicate_host");
	if ( form == "absolute" )
		add_flag(flags, "absolute_uri");
	if ( host_hm )
		add_flag(flags, "host_mismatch_absolute");
	if ( e$req_headers_truncated || e$resp_headers_truncated )
		add_flag(flags, "headers_truncated");
	if ( req$trailer_seen || resp$trailer_seen )
		add_flag(flags, "trailer_present");
	if ( (rec?$done_ts || req$body_seen) && ! req$body_done )
		add_flag(flags, "req_body_incomplete");
	if ( (rec?$status_code || resp$body_seen) && ! resp$body_done )
		add_flag(flags, "resp_body_incomplete");
	if ( st$auth_present )
		add_flag(flags, "auth_present");
	if ( hdr_count(req, "COOKIE") > 0 )
		add_flag(flags, "cookie_present");

	if ( raw != "" )
		{
		local lraw = to_lower(raw);
		if ( /\.\.\// in lraw || /\.\.%2f/ in lraw || /%2e%2e/ in lraw )
			add_flag(flags, "dotdot_path");
		if ( /%25[0-9a-f][0-9a-f]/ in lraw )
			add_flag(flags, "double_encoding_candidate");
		if ( |raw| > 8192 )
			add_flag(flags, "long_uri");
		}

	if ( |flags| > 0 )
		e$suspicious_flags = flags;
	if ( rec?$http_events )
		e$http_events = rec$http_events;

	return e;
	}

function write_txn(rec: HTTP::Info)
	{
	# 注意：100/103 正常情况下不在这里写；只有 base 在连接移除/finalize
	# 仍把仅 1xx 的 pending 记录落主表时，HTTP::log_policy 才会走到这里。
	# 这类行写 ext 并置 informational=T，避免主表孤儿；101 按 Upgrade
	# 最终事务处理，也置 informational=T。

	if ( ! rec?$galaxy_state )
		rec$galaxy_state = TxnState();

	local st = rec$galaxy_state;

	# 连接移除/被 flush 时可能仍有未 finish 的哈希；对已交付内容收尾，
	# 完整性由 interrupted/content_gap/body_complete 显式表达。
	finish_hash(st$req);
	finish_hash(st$resp);

	if ( ! st$prepared )
		prepare_l1(rec, st);

	if ( ! st$ext_written )
		{
		local e = build_ext(rec, st);
		st$ext_written = T;
		if ( e?$suspicious_flags )
			rec$suspicious_flags = e$suspicious_flags;
		Log::write(LOG_EXT, e);
		}

	if ( st$auth_present && ! st$auth_written )
		{
		if ( st?$auth )
			{
			st$auth_written = T;
			Log::write(LOG_AUTH, st$auth);
			}
		}
	else if ( ! st$auth_present )
		st$auth_written = T;

	# 事务已固化到 L1/ext/auth。entities.zeek 会把 c$http 引用挂到 fa_file，
	# 可能延长 HTTP::Info 生命周期；释放已完成方向的大对象（头表/前缀/hash）。
	# 请求方向若尚未 done（服务器提前响应），保留状态以正确标记后续 request
	# trailer/body，待 http_message_done(T) 再释放。ext/auth 记录自身持有字段引用。
	if ( st$req$body_done )
		st$req = DirState();
	st$resp = DirState();
	if ( st?$auth )
		delete st$auth;
	}

# ---------------------------------------------------------------------------
# 事件处理
# ---------------------------------------------------------------------------

event zeek_init() &priority=5
	{
	Log::create_stream(LOG_EXT,
		Log::Stream($columns=ExtInfo, $ev=log_ext, $path="http_ext",
		            $max_field_string_bytes=32768,
		            $max_total_string_bytes=4194304,
		            $max_field_container_elements=128,
		            $max_total_container_elements=1024));

	Log::create_stream(LOG_HEADER,
		Log::Stream($columns=HeaderInfo, $ev=log_header, $path="http_header",
		            $max_field_string_bytes=32768,
		            $max_total_string_bytes=1048576,
		            $max_field_container_elements=32,
		            $max_total_container_elements=64));

	Log::create_stream(LOG_AUTH,
		Log::Stream($columns=AuthInfo, $ev=log_auth, $path="http_auth",
		            $max_field_string_bytes=65536,
		            $max_total_string_bytes=1048576,
		            $max_field_container_elements=128,
		            $max_total_container_elements=512));
	}

event zeek_init() &priority=4
	{
	if ( sensor_id == "" )
		{
		local host = getenv("HOSTNAME");
		if ( host != "" && Cluster::node != "" )
			sensor_id = fmt("%s/%s", host, Cluster::node);
		else if ( host != "" )
			sensor_id = host;
		else if ( Cluster::node != "" )
			sensor_id = Cluster::node;
		else
			sensor_id = "unknown";
		}

	# tx_key 以 ':' 分隔，sensor_id 中不能出现冒号；环境变量误配时做确定性替换。
	if ( /:/ in sensor_id )
		sensor_id = gsub(sensor_id, /:/, "-");
	}

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string) &priority=0
	{
	if ( ! ensure_state(c) )
		return;

	clear_entity_info(c, T);

	# 新请求消息起点（http_request 在 http_begin_entity/头事件之前）。
	# 正常情况下 base 为每个 trans_depth 建独立 Info；这里重置可覆盖
	# response-before-request/重传等复用同一 Info 的边缘情况。
	local st = c$http$galaxy_state;
	st$req = DirState();

	c$http$req_ts = network_time();
	c$http$uri_raw = original_URI;
	c$http$version_req = version;
	c$http$tx_key = tx_key_for(c$http);
	c$http$sensor_id = sensor_id;

	# L1 的 uri_path 必须是 path，不能把 absolute-form 的
	# scheme://authority 也塞进去；完整语义解析仍在 http_ext。
	local form = target_form(method, original_URI);
	local pathpart = original_URI;
	if ( form == "absolute" )
		{
		local sp = split_string1(original_URI, /:\/\//);
		if ( |sp| > 1 )
			{
			local rest = sp[1];
			local ap = split_string1(rest, /\//);
			if ( |ap| > 1 )
				pathpart = fmt("/%s", ap[1]);
			else
				{
				local aq = split_string1(ap[0], /\?/);
				pathpart = "/";
				if ( |aq| > 1 )
					pathpart = fmt("/?%s", aq[1]);
				}
			}
		}
	else if ( form == "authority" )
		pathpart = "";

	local q = split_string1(pathpart, /\?/);
	c$http$uri_path = q[0];
	if ( |q| > 1 )
		c$http$uri_query = q[1];
	}

event http_reply(c: connection, version: string, code: count, reason: string) &priority=0
	{
	if ( ! ensure_state(c) )
		return;

	clear_entity_info(c, F);

	local st = c$http$galaxy_state;
	local now = network_time();

	c$http$tx_key = tx_key_for(c$http);
	c$http$sensor_id = sensor_id;

	if ( ! st?$resp_ts_first )
		st$resp_ts_first = now;

	if ( is_1xx(code) )
		{
		# 1xx 链保留给 http_ext/L1 的 info_responses；100/103 的响应头
		# 不混入最终响应，因此 http_header 对它们跳过。
		if ( |st$info_responses| < max_info_responses )
			st$info_responses += fmt("%d / %s / %T", code, reason, now);

		if ( code == 101 )
			{
			# 101 是 Upgrade 的最终响应。base 在 message_done 不落主表，
			# 但连接移除 finalize 会落；这里按最终事务准备，确保 ext/auth/
			# Upgrade 响应头与主表成对出现。
			st$resp = DirState();
			st$resp$body_done = T;
			st$resp$body_complete = T;
			st$resp_ts_final = now;
			if ( ! c$http?$resp_ts )
				c$http$resp_ts = now;
			c$http$version_resp = version;
			c$http$done_ts = now;
			return;
			}

		if ( ! c$http?$resp_ts )
			c$http$resp_ts = now;
		return;
		}

	# 最终响应开始：清空 1xx 可能留下的响应侧累积状态（headers/body/hash）。
	st$resp = DirState();
	st$resp_ts_final = now;
	if ( ! c$http?$resp_ts )
		c$http$resp_ts = now;
	c$http$version_resp = version;
	}

event http_begin_entity(c: connection, is_orig: bool) &priority=5
	{
	if ( ! ensure_state(c) )
		return;

	# entities.zeek 在 &priority=10 已对本方向 set_state；此时 c$http 才是
	# 该实体真正所属的事务。缓存后，后续无 trans_depth 参数的实体事件
	# 不再受另一方向/后续 pipelined 请求切换 c$http 的影响。
	if ( is_orig )
		c$galaxy_http_info_orig = c$http;
	else
		c$galaxy_http_info_resp = c$http;

	local d = entity_dir_state(c, is_orig);
	d$depth += 1;

	if ( d$depth == 1 )
		{
		# 顶层实体：消息起点（在请求/响应行之后、头解析之前）。
		d$part_seq = 0;
		d$headers_done = F;
		}
	else
		d$part_seq += 1;
	}

event http_end_entity(c: connection, is_orig: bool) &priority=5
	{
	if ( ! c?$http )
		return;

	local d = entity_dir_state(c, is_orig);
	if ( d$depth > 0 )
		d$depth -= 1;
	}

event http_content_type(c: connection, is_orig: bool, ty: string, subty: string) &priority=0
	{
	if ( ! ensure_state(c) )
		return;

	local d = entity_dir_state(c, is_orig);
	if ( d$depth == 1 )
		{
		# 顶层头结束。http_content_type 对每个实体都会触发；嵌套 part 不更新顶层时间。
		d$headers_done = T;
		d$headers_ts = network_time();
		}
	}

event http_header(c: connection, is_orig: bool, original_name: string, name: string,
                  value: string) &priority=0
	{
	if ( ! ensure_state(c) )
		return;

	# 100/103 的响应头不混入最终响应；101 Upgrade 的响应头必须保留
	# （Upgrade/Sec-WebSocket-Accept/Set-Cookie 是 WS 资产与握手证据）。
	if ( ! is_orig && c$http?$status_code && is_1xx(c$http$status_code) &&
	     c$http$status_code != 101 )
		return;

	local d = dir_state(c, is_orig);
	local seq = is_orig ? c$http$orig_mime_depth : c$http$resp_mime_depth;

	# 头名常规很小；对异常超长名做显式截断，避免 MIME 允许的 64 KiB 头名
	# 直接进入日志行或作为巨大的 table key。
	local oname = original_name;
	local uname = name;
	local name_cut = F;
	if ( |oname| > max_header_name_bytes )
		{
		oname = sub_bytes(oname, 0, max_header_name_bytes);
		name_cut = T;
		}
	if ( |uname| > max_header_name_bytes )
		{
		uname = sub_bytes(uname, 0, max_header_name_bytes);
		name_cut = T;
		}

	# 行数上限先于汇总：超过后不再处理头事件，避免异常超多头把 table 状态撑大。
	# 已写的前 N 行保序/保重复；ext 中 headers_truncated 显式标记。
	if ( d$hdr_written >= max_header_rows_per_dir )
		{
		d$hdr_truncated = T;
		return;
		}

	local phase = "initial";
	if ( d$depth >= 2 )
		phase = "part";
	else if ( d$headers_done )
		phase = "trailer";   # body 开始后再次出现的顶层头行动作为 trailer（启发式）

	if ( d$block_seq != seq || d$block_phase != phase )
		{
		d$block_seq = seq;
		d$block_phase = phase;
		d$block_index = 0;
		d$block_counts = table();
		if ( phase == "trailer" )
			d$trailer_seen = T;
		}

	d$block_index += 1;
	local dup = 1;
	if ( uname in d$block_counts )
		dup = d$block_counts[uname] + 1;
	d$block_counts[uname] = dup;

	local top_initial = d$depth == 1 && phase == "initial";
	if ( top_initial )
		{
		d$hdr_count += 1;
		if ( name_cut )
			d$hdr_values_truncated = T;

		local prev = 0;
		if ( uname in d$hdr_counts )
			prev = d$hdr_counts[uname];
		d$hdr_counts[uname] = prev + 1;

		if ( prev == 1 )
			{
			if ( |d$hdr_dup_names| < max_header_names )
				d$hdr_dup_names += uname;
			else
				d$hdr_values_truncated = T;
			}
		if ( prev >= 1 )
			d$hdr_dup_count += 1;

		if ( uname in summary_header_names )
			{
			local stored = value;
			local vcap = max_summary_header_value_bytes;
			# 整条 Cookie/Set-Cookie 先按 16 KiB 保存在汇总表；collect_auth
			# 再按 ';' 拆分，并对每个 cookie 值应用 1 KiB 上限。不能先按
			# 1 KiB 截整条头，否则多 Cookie 请求的尾部会静默丢失。
			if ( uname == "COOKIE" || uname == "SET-COOKIE" )
				vcap = max_cookie_header_bytes;
			if ( |stored| > vcap )
				{
				stored = sub_bytes(stored, 0, vcap);
				d$hdr_values_truncated = T;
				}

			local hcap = max_header_values;
			if ( uname == "COOKIE" || uname == "SET-COOKIE" )
				hcap = max_cookie_values;
			if ( ! add_hdr_value(d$hdr_values, uname, stored, hcap) )
				d$hdr_values_truncated = T;
			}
		}

	d$hdr_written += 1;

	local v = value;
	local cut = F;
	if ( |v| > max_header_value_bytes )
		{
		v = sub_bytes(v, 0, max_header_value_bytes);
		cut = T;
		d$hdr_truncated = T;
		}

	local h: HeaderInfo;
	h$ts = network_time();
	h$uid = c$uid;
	h$trans_depth = c$http$trans_depth;
	h$tx_key = tx_key_for(c$http);
	h$sensor_id = sensor_id;
	h$is_orig = is_orig;
	h$entity_seq = seq;
	h$mime_depth = d$depth;
	h$phase = phase;
	h$part_seq = (d$depth >= 2) ? d$part_seq : 0;
	h$index = d$block_index;
	h$original_name = oname;
	h$name = uname;
	h$value = v;
	h$value_len = |value|;
	h$is_duplicate = dup > 1;
	h$dup_index = dup;
	h$canonicalization = "zeek-mime-v1";
	h$truncated = cut || name_cut;

	Log::write(LOG_HEADER, h);
	}

event http_entity_data(c: connection, is_orig: bool, length: count, data: string) &priority=0
	{
	if ( ! c?$http )
		return;

	local info = entity_info(c, is_orig);
	ensure_info_state(info);

	# 100/103 响应体（正常为空）不进入最终事务的哈希/前缀；101 是最终升级响应。
	if ( ! is_orig && info?$status_code && is_1xx(info$status_code) &&
	     info$status_code != 101 )
		return;

	if ( |data| == 0 )
		return;

	local d = dir_state_rec(info, is_orig);
	if ( d$hash_finished )
		return;

	# 兜底：若某些消息没有触发 http_content_type，body 起点也视为头结束，
	# 以便后续顶层头行被标为 trailer。headers_ts 用首块 body 时间近似。
	if ( d$depth <= 1 && ! d$headers_done )
		{
		d$headers_done = T;
		if ( ! d?$headers_ts )
			d$headers_ts = network_time();
		}

	d$body_seen = T;
	d$body_chunks += 1;

	if ( ! d?$hash )
		d$hash = sha256_hash_init();
	sha256_hash_update(d$hash, data);

	local cap = is_orig ? req_body_prefix_cap : resp_body_prefix_cap;
	if ( |d$prefix| < cap )
		{
		local room = cap - |d$prefix|;
		local piece = sub_bytes(data, 0, room);
		d$prefix += piece;
		if ( |data| > room )
			d$prefix_truncated = T;
		}
	else
		d$prefix_truncated = T;
	}

event http_event(c: connection, event_type: string, detail: string) &priority=0
	{
	if ( ! c?$http )
		return;

	if ( ! c$http?$http_events )
		c$http$http_events = vector();

	if ( |c$http$http_events| < max_events )
		{
		local det = detail;
		if ( |det| > max_event_detail_bytes )
			det = sub_bytes(det, 0, max_event_detail_bytes);
		c$http$http_events += fmt("%s: %s", event_type, det);
		}
	}

event http_message_done(c: connection, is_orig: bool, stat: http_message_stat) &priority=0
	{
	if ( ! ensure_state(c) )
		return;

	local st = c$http$galaxy_state;
	local d = dir_state(c, is_orig);

	d$body_done = T;
	d$body_done_ts = network_time();
	d$header_bytes = stat$header_length;
	d$body_len = stat$body_length;
	d$interrupted = stat$interrupted;
	d$content_gap = stat$content_gap_length;
	d$body_complete = ! stat$interrupted && stat$content_gap_length == 0;

	finish_hash(d);

	if ( is_orig )
		{
		# 服务器提前响应导致 ext 已写完时，请求方向可能在此后才 done；
		# 此时不再更新 ext，但可释放此前保留的请求侧状态。
		if ( st$ext_written )
			st$req = DirState();
		clear_entity_info(c, T);
		return;
		}

	if ( c$http?$status_code && is_1xx(c$http$status_code) &&
	     c$http$status_code != 101 )
		{
		# 100/103 结束：丢弃其响应侧累积，最终响应会重新开始。
		st$resp = DirState();
		clear_entity_info(c, F);
		return;
		}

	c$http$done_ts = network_time();
	write_txn(c$http);
	clear_entity_info(c, F);
	}

# ---------------------------------------------------------------------------
# 无响应/连接移除兜底
# ---------------------------------------------------------------------------
# v9.0.2 的 base finalize_http 会把 pending 记录直接 Log::write(HTTP::LOG)；
# 这里在它之前先写 ext/auth（priority=5 > base 的默认 0）。此外 HTTP::log_policy
# 覆盖 max_pending_requests 超限 flush 等所有 HTTP 主表写入路径。

hook HTTP::finalize_http(c: connection) &priority=5
	{
	if ( ! c?$http_state )
		return;

	for ( r, info in c$http_state$pending )
		{
		if ( r == 0 )
			next;
		write_txn(info);
		}

	clear_entity_info(c, T);
	clear_entity_info(c, F);
	}

hook HTTP::log_policy(rec: HTTP::Info, id: Log::ID, filter: Log::Filter) &priority=5
	{
	# 同步兜底：确保 L1 字段、http_ext、http_auth 在任何 HTTP 主表落盘前就绪。
	# write_txn 内部用 ext_written/auth_written/prepared 保证幂等。
	write_txn(rec);
	}

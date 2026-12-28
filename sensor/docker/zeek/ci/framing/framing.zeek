##! Zeek HTTP framing regression fixture (205/206/101/Content-Range).
##!
##! This drives the production site scripts directly through Zeek's HTTP
##! events; it does not need a pcap or an uploader socket.  It is executed by
##! sensor/docker/zeek/ci/framing/run.sh inside the CI image.

@load sensor

# Deterministic identities; the deployment normally injects GALAXY_SENSOR_ID.
redef GalaxyHTTP::sensor_id = "framing-ci";
redef GalaxyBody::sensor_id = "framing-ci";

function fx_conn(uid: string): connection
	{
	local c: connection;
	c$uid = uid;
	c$id = [$orig_h=192.0.2.10, $orig_p=40000/tcp,
	        $resp_h=192.0.2.20, $resp_p=80/tcp];
	# Base connection logging/removal expects these fields on a synthetic
	# connection; keep the connection accounting neutral.
	c$start_time = network_time();
	c$duration = 0secs;
	c$history = "";
	c$orig$state = TCP_ESTABLISHED;
	c$resp$state = TCP_ESTABLISHED;
	c$conn = Conn::Info($ts=c$start_time, $uid=uid, $id=c$id, $proto=tcp);
	return c;
	}

function fx_fill(n: count): string
	{
	local s = "";
	while ( |s| < n )
		s += "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
	return sub_bytes(s, 0, n);
	}

function fx_hdr(c: connection, is_orig: bool, name: string, value: string)
	{
	event http_header(c, is_orig, name, name, value);
	}

function fx_request(c: connection)
	{
	event http_request(c, "GET", "/framing", "/framing", "1.1");
	}

function fx_request_as(c: connection, method: string)
	{
	event http_request(c, method, "/framing", "/framing", "1.1");
	}

function fx_response(c: connection, code: count, reason: string)
	{
	event http_reply(c, "1.1", code, reason);
	event http_begin_entity(c, F);
	}

function fx_content_type(c: connection, main: string, sub: string)
	{
	event http_content_type(c, F, main, sub);
	}

function fx_body(c: connection, data: string, body_len: count,
              interrupted: bool, gap: count)
	{
	if ( |data| > 0 )
		event http_entity_data(c, F, |data|, data);
	event http_end_entity(c, F);
	local stat = http_message_stat($start=network_time(),
	                               $interrupted=interrupted,
	                               $finish_msg="framing fixture",
	                               $body_length=body_len,
	                               $content_gap_length=gap,
	                               $header_length=0);
	event http_message_done(c, F, stat);
	}

event zeek_init() &priority=-100
	{
	# Guard the 1-based sub_bytes contract used by MIME token extraction and
	# the body merge-buffer consumption (P3-24).
	if ( sub_bytes("0123456789", 4, 6) != "345678" )
		Reporter::error("framing fixture: sub_bytes start is not 1-based");

	# 205 CL:0: intentionally a zero-byte body object (P3-12).
	local c = fx_conn("C205CL0");
	fx_request(c);
	fx_response(c, 205, "Reset Content");
	fx_hdr(c, F, "CONTENT-LENGTH", "0");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, "", 0, F, 0);
	event connection_state_remove(c);

	# 205 CL:5, clean FIN, zero bytes delivered: declared-short.
	c = fx_conn("C205CL5");
	fx_request(c);
	fx_response(c, 205, "Reset Content");
	fx_hdr(c, F, "CONTENT-LENGTH", "5");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, "", 0, F, 0);
	event connection_state_remove(c);

	# 206 CL:100 + Content-Range 0-199/1000, 200 bytes delivered.
	c = fx_conn("C206CL100R200");
	fx_request(c);
	fx_response(c, 206, "Partial Content");
	fx_hdr(c, F, "CONTENT-LENGTH", "100");
	fx_hdr(c, F, "CONTENT-RANGE", "bytes 0-199/1000");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(200), 200, F, 0);
	event connection_state_remove(c);

	# 206 CL == range (200), 200 bytes delivered.
	c = fx_conn("C206CLEQR200");
	fx_request(c);
	fx_response(c, 206, "Partial Content");
	fx_hdr(c, F, "CONTENT-LENGTH", "200");
	fx_hdr(c, F, "CONTENT-RANGE", "bytes 0-199/1000");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(200), 200, F, 0);
	event connection_state_remove(c);

	# 206 no CL + Content-Range 0-199/1000, only 100 bytes delivered.
	c = fx_conn("C206NOCLSHORT");
	fx_request(c);
	fx_response(c, 206, "Partial Content");
	fx_hdr(c, F, "CONTENT-RANGE", "bytes 0-199/1000");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(100), 100, F, 0);
	event connection_state_remove(c);

	# 206 invalid Content-Range ("bytes */1000"), CL:100, 50 bytes.
	c = fx_conn("C206INVALID");
	fx_request(c);
	fx_response(c, 206, "Partial Content");
	fx_hdr(c, F, "CONTENT-LENGTH", "100");
	fx_hdr(c, F, "CONTENT-RANGE", "bytes */1000");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(50), 50, F, 0);
	event connection_state_remove(c);

	# 100 -> 101: only the 101 header names may remain.
	c = fx_conn("C100TO101");
	fx_request(c);
	fx_response(c, 100, "Continue");
	fx_hdr(c, F, "X-EARLY", "1");
	fx_content_type(c, "application", "octet-stream");
	event http_end_entity(c, F);
	fx_response(c, 101, "Switching Protocols");
	fx_hdr(c, F, "UPGRADE", "websocket");
	fx_hdr(c, F, "SEC-WEBSOCKET-ACCEPT", "fixture");
	fx_content_type(c, "application", "octet-stream");
	event http_end_entity(c, F);
	event connection_state_remove(c);

	# 103 -> 101.
	c = fx_conn("C103TO101");
	fx_request(c);
	fx_response(c, 103, "Early Hints");
	fx_hdr(c, F, "X-EARLY", "1");
	fx_content_type(c, "application", "octet-stream");
	event http_end_entity(c, F);
	fx_response(c, 101, "Switching Protocols");
	fx_hdr(c, F, "UPGRADE", "websocket");
	fx_content_type(c, "application", "octet-stream");
	event http_end_entity(c, F);
	event connection_state_remove(c);

	# Lone 101 keeps its own header names.
	c = fx_conn("C101ONLY");
	fx_request(c);
	fx_response(c, 101, "Switching Protocols");
	fx_hdr(c, F, "UPGRADE", "websocket");
	fx_hdr(c, F, "SEC-WEBSOCKET-ACCEPT", "fixture");
	fx_content_type(c, "application", "octet-stream");
	event http_end_entity(c, F);
	event connection_state_remove(c);

	# 100 -> 200: early hints must not leak into the final 200 row.
	c = fx_conn("C100TO200");
	fx_request(c);
	fx_response(c, 100, "Continue");
	fx_hdr(c, F, "X-EARLY", "1");
	fx_content_type(c, "application", "octet-stream");
	event http_end_entity(c, F);
	fx_response(c, 200, "OK");
	fx_hdr(c, F, "CONTENT-LENGTH", "5");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, "hello", 5, F, 0);
	event connection_state_remove(c);

	# P3-11: http_content_type is missing; body must start on entity data.
	c = fx_conn("CNOCT200");
	fx_request(c);
	fx_response(c, 200, "OK");
	fx_body(c, fx_fill(100), 100, F, 0);
	event connection_state_remove(c);

	# P3-32: no http_content_type, but a valid CL exists and body starts on data.
	c = fx_conn("CNOCT200CL");
	fx_request(c);
	fx_response(c, 200, "OK");
	fx_hdr(c, F, "CONTENT-LENGTH", "100");
	fx_body(c, fx_fill(100), 100, F, 0);
	event connection_state_remove(c);

	# P2-15: Content-Range followed by malformed Content-Length.
	c = fx_conn("C206CRBADCL");
	fx_request(c);
	fx_response(c, 206, "Partial Content");
	fx_hdr(c, F, "CONTENT-RANGE", "bytes 0-199/1000");
	fx_hdr(c, F, "CONTENT-LENGTH", "abc");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(200), 200, F, 0);
	event connection_state_remove(c);

	# P2-15: malformed Content-Length followed by Content-Range.
	c = fx_conn("C206BADCLCR");
	fx_request(c);
	fx_response(c, 206, "Partial Content");
	fx_hdr(c, F, "CONTENT-LENGTH", "abc");
	fx_hdr(c, F, "CONTENT-RANGE", "bytes 0-199/1000");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(200), 200, F, 0);
	event connection_state_remove(c);

	# P3-23: tab between the byte unit and range is invalid on both senders.
	c = fx_conn("C206TABCR");
	fx_request(c);
	fx_response(c, 206, "Partial Content");
	fx_hdr(c, F, "CONTENT-RANGE", "bytes\t0-199/1000");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(100), 100, F, 0);
	event connection_state_remove(c);

	# P3-24: body larger than the 64 KiB chunk flush boundary.
	c = fx_conn("C206BIG100K");
	fx_request(c);
	fx_response(c, 206, "Partial Content");
	fx_hdr(c, F, "CONTENT-LENGTH", "100000");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(100000), 100000, F, 0);
	event connection_state_remove(c);

	# P3-11 exclusions: multipart header and no-body status must not fall back.
	c = fx_conn("CNOCTMULTIPART");
	fx_request(c);
	fx_response(c, 200, "OK");
	fx_hdr(c, F, "CONTENT-LENGTH", "100");
	fx_hdr(c, F, "CONTENT-TYPE", "multipart/form-data; boundary=x");
	fx_body(c, fx_fill(100), 100, F, 0);
	event connection_state_remove(c);

	c = fx_conn("CNOCT204");
	fx_request(c);
	fx_response(c, 204, "No Content");
	fx_body(c, fx_fill(100), 100, F, 0);
	event connection_state_remove(c);

	# P2-3: body and HTTP tokenizers agree on MIME comments/tokens.
	c = fx_conn("C206COMMENTCL");
	fx_request(c);
	fx_response(c, 206, "Partial Content");
	fx_hdr(c, F, "CONTENT-LENGTH", "(comment) 100");
	fx_hdr(c, F, "CONTENT-RANGE", "bytes 0-199/1000");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(200), 200, F, 0);
	event connection_state_remove(c);

	c = fx_conn("C206COMMENTCR");
	fx_request(c);
	fx_response(c, 206, "Partial Content");
	fx_hdr(c, F, "CONTENT-RANGE", "(comment) bytes 0-199/1000");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(200), 200, F, 0);
	event connection_state_remove(c);

	c = fx_conn("C206TOKENCL");
	fx_request(c);
	fx_response(c, 206, "Partial Content");
	fx_hdr(c, F, "CONTENT-LENGTH", "1000junk");
	fx_hdr(c, F, "CONTENT-RANGE", "bytes 0-199/1000");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(1000), 1000, F, 0);
	event connection_state_remove(c);

	c = fx_conn("C206NEGZEROCL");
	fx_request(c);
	fx_response(c, 206, "Partial Content");
	fx_hdr(c, F, "CONTENT-LENGTH", "-0");
	fx_hdr(c, F, "CONTENT-RANGE", "bytes 0-199/1000");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(200), 200, F, 0);
	event connection_state_remove(c);

	c = fx_conn("C200COMMENTCL");
	fx_request(c);
	fx_response(c, 200, "OK");
	fx_hdr(c, F, "CONTENT-LENGTH", "(comment)");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(100), 100, F, 0);
	event connection_state_remove(c);

	# P2-1: comment-prefixed exact token + short body must be declared-short.
	c = fx_conn("C200COMMENTSHORT");
	fx_request(c);
	fx_response(c, 200, "OK");
	fx_hdr(c, F, "CONTENT-LENGTH", "(comment) 100");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(50), 50, F, 0);
	event connection_state_remove(c);

	# P2-2: numeric-prefix token ("1000junk") must compare like http_ext.
	c = fx_conn("C200TOKENSHORT");
	fx_request(c);
	fx_response(c, 200, "OK");
	fx_hdr(c, F, "CONTENT-LENGTH", "1000junk");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(400), 400, F, 0);
	event connection_state_remove(c);

	# Over-delivery and CL:0/-0 + non-empty body align with http_ext (no short).
	c = fx_conn("C200OVERDELIVERY");
	fx_request(c);
	fx_response(c, 200, "OK");
	fx_hdr(c, F, "CONTENT-LENGTH", "100");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(200), 200, F, 0);
	event connection_state_remove(c);

	c = fx_conn("C200CL0BODY");
	fx_request(c);
	fx_response(c, 200, "OK");
	fx_hdr(c, F, "CONTENT-LENGTH", "0");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(100), 100, F, 0);
	event connection_state_remove(c);

	c = fx_conn("C200NEGZEROBODY");
	fx_request(c);
	fx_response(c, 200, "OK");
	fx_hdr(c, F, "CONTENT-LENGTH", "-0");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(100), 100, F, 0);
	event connection_state_remove(c);

	# Additional numeric-prefix tokens.
	c = fx_conn("C200DECIMALCL");
	fx_request(c);
	fx_response(c, 200, "OK");
	fx_hdr(c, F, "CONTENT-LENGTH", "1000.5");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(1000), 1000, F, 0);
	event connection_state_remove(c);

	c = fx_conn("C200DASHCL");
	fx_request(c);
	fx_response(c, 200, "OK");
	fx_hdr(c, F, "CONTENT-LENGTH", "1000-34");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(1000), 1000, F, 0);
	event connection_state_remove(c);

	# P2-2: duplicate tokenless CL must not overwrite a previous valid CL.
	c = fx_conn("C200CLTHENCOMMENT");
	fx_request(c);
	fx_response(c, 200, "OK");
	fx_hdr(c, F, "CONTENT-LENGTH", "100");
	fx_hdr(c, F, "CONTENT-LENGTH", "(comment)");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(100), 100, F, 0);
	event connection_state_remove(c);

	# P3-33: tokenless CL followed by a valid CL must adopt the latter.
	c = fx_conn("C200COMMENTTHENCL");
	fx_request(c);
	fx_response(c, 200, "OK");
	fx_hdr(c, F, "CONTENT-LENGTH", "(comment)");
	fx_hdr(c, F, "CONTENT-LENGTH", "100");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(100), 100, F, 0);
	event connection_state_remove(c);

	# P2-2: valid range plus tokenless CL in both header orders.
	c = fx_conn("C206CRTHENCOMMENT");
	fx_request(c);
	fx_response(c, 206, "Partial Content");
	fx_hdr(c, F, "CONTENT-RANGE", "bytes 0-199/1000");
	fx_hdr(c, F, "CONTENT-LENGTH", "(comment)");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(200), 200, F, 0);
	event connection_state_remove(c);

	c = fx_conn("C206COMMENTTHENCR");
	fx_request(c);
	fx_response(c, 206, "Partial Content");
	fx_hdr(c, F, "CONTENT-LENGTH", "(comment)");
	fx_hdr(c, F, "CONTENT-RANGE", "bytes 0-199/1000");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(200), 200, F, 0);
	event connection_state_remove(c);

	# P2-2/P2-3: MIME punctuation/comments around the first token.
	c = fx_conn("C200COMMACL");
	fx_request(c);
	fx_response(c, 200, "OK");
	fx_hdr(c, F, "CONTENT-LENGTH", ",1000");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(1000), 1000, F, 0);
	event connection_state_remove(c);

	c = fx_conn("C200QUOTEDCL");
	fx_request(c);
	fx_response(c, 200, "OK");
	fx_hdr(c, F, "CONTENT-LENGTH", "\"1000\"");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(1000), 1000, F, 0);
	event connection_state_remove(c);

	c = fx_conn("C200NESTEDCL");
	fx_request(c);
	fx_response(c, 200, "OK");
	fx_hdr(c, F, "CONTENT-LENGTH", "(a(b)c)1000");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(1000), 1000, F, 0);
	event connection_state_remove(c);

	c = fx_conn("C200ESCAPEDCL");
	fx_request(c);
	fx_response(c, 200, "OK");
	fx_hdr(c, F, "CONTENT-LENGTH", "(a\\)b)1000");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(1000), 1000, F, 0);
	event connection_state_remove(c);

	c = fx_conn("C200UNCLOSEDCL");
	fx_request(c);
	fx_response(c, 200, "OK");
	fx_hdr(c, F, "CONTENT-LENGTH", "(gzip");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(100), 100, F, 0);
	event connection_state_remove(c);

	# P2-2: int64 overflow CL and range.
	c = fx_conn("C200OVERFLOWCL");
	fx_request(c);
	fx_response(c, 200, "OK");
	fx_hdr(c, F, "CONTENT-LENGTH", "9223372036854775808");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(100), 100, F, 0);
	event connection_state_remove(c);

	c = fx_conn("C206OVERRANGECR");
	fx_request(c);
	fx_response(c, 206, "Partial Content");
	fx_hdr(c, F, "CONTENT-RANGE", "bytes 0-9223372036854775807/1000");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(100), 100, F, 0);
	event connection_state_remove(c);

	# P2-2: negative instance is valid-range but conservative-invalid.
	c = fx_conn("C206NEGINSTANCE");
	fx_request(c);
	fx_response(c, 206, "Partial Content");
	fx_hdr(c, F, "CONTENT-RANGE", "bytes 0-199/-1");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(200), 200, F, 0);
	event connection_state_remove(c);

	# Method matching is case-insensitive: lowercase head/connect are no-body.
	c = fx_conn("CNOBODYHEAD");
	fx_request_as(c, "head");
	fx_response(c, 200, "OK");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(100), 100, F, 0);
	event connection_state_remove(c);

	c = fx_conn("CNOBODYCONNECT");
	fx_request_as(c, "connect");
	fx_response(c, 200, "Connection Established");
	fx_content_type(c, "application", "octet-stream");
	fx_body(c, fx_fill(100), 100, F, 0);
	event connection_state_remove(c);
	}

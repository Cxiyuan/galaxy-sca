##! Galaxy SCA full-body capture (M1 Zeek side).
##!
##! This script streams HTTP/1.0/1.1 entity data to the Galaxy body uploader
##! over the UNIX domain socket /run/galaxy-sca/body.sock.  It is deliberately
##! independent from galaxy-http.zeek (P0): no Files::ANALYZER_EXTRACT, no
##! local body files, no Kafka body path, no S3 credentials, no H2/h2c/gRPC/
##! WebSocket frame parsing.
##!
##! Data source is http_entity_data, i.e. the HTTP analyzer's delivered view:
##! chunked framing removed, gzip/deflate decompressed, MIME transfer-encoding
##! decoded, and only leaf multipart parts delivered (the top-level multipart
##! body is never reassembled).  "br" and other content encodings are passed
##! through as-is and marked decoded=F.
##!
##! Wire protocol (frozen M1, see doc/开发/2026-12-27-Body上传契约.md):
##!   32-byte big-endian header, magic GSCB, type 1..7, header_len =
##!   32 + body_id_len, body_id <= 128 bytes, payload <= 1 MiB, seq starts at 1
##!   on every connection.  CHUNK payload = offset u64 | data_len u32 | data.
##!
##! body_id = hex(sha256("gscb1|" + sensor_id + "|" + uid + "|" +
##!                    trans_depth + "|" + is_orig + "|" + part_seq))
##! is_orig is rendered as "T"/"F".  M1 has no stream_id.
##!
##! body_meta is an append-only log with an explicit pending/final handshake:
##!   pending row: upload_status=pending, final=F (only after BODY_START)
##!   final row:   exactly one per body_id, final=T; Flink uses these rows.
##! A pending row is followed by exactly one final row on ACK, ACK timeout,
##! transport failure, queue pressure or shutdown.  Failures are never silent.
##!
##! size_decoded/body_sha256 cover the bytes actually handed to the uploader
##! (BODY_END uses the same offset/hash), so stored/partial rows match the S3
##! object.  Declared HTTP bodies (including CL:0 / zero-chunk) produce
##! START/END even when empty; bodyless messages (HEAD/1xx/204/304/CONNECT 2xx)
##! produce no row.

@load base/protocols/http
@load base/protocols/conn/removal-hooks
@load base/frameworks/cluster

module GalaxyBody;

export {
	## body_meta stream.  The short names requested by the M1 task are kept
	## next to the contract §5 names (body_*) so both Flink schema revisions
	## can read the same rows.
	redef enum Log::ID += { LOG };

	type Info: record {
		ts: time &log;
		schema_version: string &log;
		body_id: string &log;
		sensor_id: string &log;
		uid: string &log;
		trans_depth: count &log;
		tx_key: string &log;
		is_orig: bool &log;
		http_version: string &log;
		# Flink contract extension fields (not all are in the core §5 table).
		method: string &log;
		uri_raw: string &log;
		status_code: count &log &optional;
		part_seq: count &log;
		# Reserved for M3 H2/gRPC; M1 leaves them unset.
		stream_id: count &log &optional;
		message_index: count &log &optional;
		has_content_length: bool &log;
		body_scope: string &log;
		decoded: bool &log;
		content_type: string &log;
		content_encoding: string &log;
		charset: string &log;
		fuid: string &log &optional;
		filename: string &log &optional;
		declared_mime: string &log &optional;

		# Contract §5 canonical names. The short aliases declared_len/size_decoded/
		# size_wire/sha256/complete are deprecated but retained for older rows.
		# P1-1: declared length is optional.  Tokenless CL (e.g. "(comment)")
		# keeps has_content_length=true but omits these fields; CL:0 writes 0.
		body_len_declared: count &log &optional;
		declared_len: count &log &optional;   # deprecated alias of body_len_declared
		# P2-12: body_len_declared is the analyzer-effective 206 length
		# (max(CL, range_length) or range-only).  has_content_length below
		# still reflects CL header presence.
		body_size_decoded: count &log;
		size_decoded: count &log;   # deprecated alias of body_size_decoded
		body_size_wire: count &log &optional;
		size_wire: count &log &optional;   # deprecated alias of body_size_wire
		body_sha256: string &log;
		sha256: string &log;   # deprecated alias of body_sha256
		body_complete: bool &log;
		complete: bool &log;   # deprecated alias of body_complete
		truncated: bool &log;
		gap: count &log;

		started_ts: time &log;
		done_ts: time &log &optional;

		upload_status: string &log;
		upload_error: string &log &optional;
		retryable: bool &log;
		warnings: vector of string &log &default=vector();

		body_ref: string &log &optional;
		body_bucket: string &log &optional;
		body_key: string &log &optional;
		body_version: string &log &optional;
		body_etag: string &log &optional;
		etag: string &log &optional;
		manifest_bucket: string &log &optional;
		manifest_key: string &log &optional;
		upload_attempts: count &log &optional;
		upload_ts: time &log &optional;
		ack_ts: string &log &optional;
		encryption: string &log &optional;
		retention_class: string &log &optional;

		final: bool &log;
	};

	global log_body_meta: event(rec: Info);

	## Configuration.  Environment variables override these defaults in
	## zeek_init (GALAXY_BODY_*); the globals remain redef-able for site
	## policy when the environment is unset.
	global enabled: bool = T &redef;
	global socket_path: string = "/run/galaxy-sca/body.sock" &redef;
	## Must stay <= uploader --max-body-bytes (default 16 MiB).  Larger values
	## make the uploader truncate first and fail BODY_END offset validation.
	global max_body_bytes: count = 16 * 1024 * 1024 &redef;
	global chunk_bytes: count = 64 * 1024 &redef;
	global queue_bytes: count = 8 * 1024 * 1024 &redef;
	global queue_frames: count = 64 &redef;
	## BODY_END -> final ACK deadline.  Default 660s covers the uploader's
	## default 10m body timeout plus margin (a shorter deadline would abort
	## valid slow S3 work, especially after P2-9 closes the socket on timeout).
	## Deployment should raise this when uploader body-timeout is larger.
	global ack_timeout_seconds: count = 660 &redef;
	global max_tracked_bodies: count = 1024 &redef;
	## Per-message multipart leaf cap.  Bounds log/body_id work for malicious
	## multipart bombs; only the first capped part triggers a warning.
	global max_bodies_per_message: count = 4096 &redef;
	## Metadata only (never credentials): used to fill body_bucket and
	## manifest_bucket on ACK timeout when the uploader's ACK is lost.
	global s3_bucket: string = "" &redef;
	## Must match GalaxyHTTP::sensor_id: tx_key is sensor_id:uid:trans_depth.
	## Prefer GALAXY_SENSOR_ID for both; if site policy redefines the value,
	## redefine GalaxyBody::sensor_id and GalaxyHTTP::sensor_id identically.
	global sensor_id: string = getenv("GALAXY_SENSOR_ID") &redef;
}

# ---------------------------------------------------------------------------
# Types and state
# ---------------------------------------------------------------------------

## BODY_START JSON is produced with to_json() from this record so field names,
## types and escaping match the uploader's Go struct exactly.
type StartMeta: record {
	body_id: string;
	tx_key: string;
	sensor_id: string;
	uid: string;
	trans_depth: count;
	is_orig: bool;
	part_seq: count;
	http_version: string;
	method: string;
	uri_raw: string;
	status_code: count &optional;
	content_type: string;
	content_encoding: string;
	charset: string;
	body_scope: string;
	started_ts: double;
	capture_policy: string;
	declared_len: count;
	decoded: bool;
};

type EndMeta: record {
	offset: count;
	body_sha256: string;
	decoded_size: count;
	complete: bool;
	truncated: bool;
	gap: count;
	error: string &optional;
};

type AckExtras: record {
	body_bucket: string &default="";
	body_key: string &default="";
	body_version: string &default="";
	body_etag: string &default="";
	manifest_bucket: string &default="";
	manifest_key: string &default="";
	upload_attempts: count &default=0;
	upload_ts: string &default="";
	encryption: string &default="";
	retention_class: string &default="";
};

## Per-body runtime.  The Info row lives in body_meta; hashes live in
## body_hashes so per-chunk updates do not copy the (string-heavy) Info record.
type Runtime: record {
	start_accepted: bool &default=F;
	end_accepted: bool &default=F;
	entity_ended: bool &default=F;
	local_status: string &default="";
	local_error: string &default="";
	retryable: bool &default=F;
	produced_size: count &default=0;
	sent_size: count &default=0;
	truncated: bool &default=F;
	cap: count &default=0;
	initial_scope: string &default="full";
	## P2-6/P2-2: declared_len is compared with produced_size (delivered bytes)
	## for a top-level, non-truncated, non-TE entity whose Content-Encoding is
	## passthrough and whose CL token parsed as a non-negative numeric prefix
	## ("1000junk" included), or whose 206 Content-Range is valid.
	cl_comparable: bool &default=F;
	declared_len: count &default=0;
	## P2-12: malformed/unsupported 206 Content-Range.  Keeps framing
	## unverified even if the delivered bytes match the CL.
	range_invalid: bool &default=F;
	## P2-15: valid range plus a bad (non-empty) CL is header-order dependent.
	range_ambiguous: bool &default=F;
	merge_buf: string &default="";
	started_ts: time;
	done_ts: time &optional;
};

## Bounded final=true uniqueness tombstone (P2-5).  body_meta/body_rt are
## deleted on final; this keeps the body_id reserved for a TTL so a duplicate
## START/entity event cannot write a second pending/final pair.
type CompletedMark: record {
	id: string;
	expires: time;
};

## P2-12: 206 effective declared length.  Content-Range parsing mirrors the
## HTTP-side calculation: range_length = last-first+1; effective length is
## max(CL, range_length) when CL is positive, otherwise range_length.
type BodyUint: record {
	ok: bool &default=F;
	negative: bool &default=F;
	value: count &default=0;
};

type BodyContentRange: record {
	valid: bool &default=F;
	invalid: bool &default=F;
	length: count &default=0;
};

type Entity: record {
	depth: count;
	begin_ts: time;
	ct_main: string &default="";
	ct_sub: string &default="";
	content_type: string &default="";
	content_encoding: string &default="";
	charset: string &default="";
	cl: count &default=0;
	has_cl: bool &default=F;
	## P2-15: last non-empty CL token was invalid; with a valid 206 range this
	## is the same header-order-dependent ambiguity as HTTP.cc.
	cl_last_bad: bool &default=F;
	## Effective declared length accumulated in header order (CL/CR).
	eff_seen: bool &default=F;
	eff_len: count &default=0;
	## P2-12: 206 Content-Range evidence (response only).
	cr_seen: bool &default=F;
	cr_valid: bool &default=F;
	cr_invalid: bool &default=F;
	cr_length: count &default=0;
	has_te: bool &default=F;
	headers_done: bool &default=F;
	container: bool &default=F;
	no_body: bool &default=F;
	## Top-level request without CL/TE: Zeek may still deliver close-delimited
	## bytes; start the body lazily on the first data event.
	deferred: bool &default=F;
	part_seq: count &default=0;
	body_id: string &default="";
};

type MsgState: record {
	is_orig: bool;
	trans_depth: count;
	tx_key: string;
	method: string;
	uri_raw: string;
	req_version: string;
	resp_version: string;
	status_code: count &optional;
	skip: bool &default=F;
	started: time;
	leaf_seq: count &default=0;
	depth: count &default=0;
	entities: vector of Entity &default=vector();
	body_ids: vector of string &default=vector();
	ended: bool &default=F;
};

type ReqMeta: record {
	method: string &default="";
	uri_raw: string &default="";
	version: string &default="";
	tx_key: string &default="";
};

type DirState: record {
	current: MsgState &optional;
};

type ConnState: record {
	req: DirState &default=DirState();
	resp: DirState &default=DirState();
	req_meta: table[count] of ReqMeta &default=table();
};

redef record connection += {
	galaxy_body_state: ConnState &optional;
};

global finalize_conn: Conn::RemovalHook;

# Global tables: one entry per tracked (not yet final) body.
global body_meta: table[string] of Info;
global body_rt: table[string] of Runtime;
global body_hashes: table[string] of opaque of sha256;
global ack_ext: table[string] of AckExtras;

## P2-5 tombstone state.  completed_marks is an append-order queue with a
## moving head (amortized O(1) pruning); entries whose table value is newer
## (same id re-added after eviction) are skipped, not deleted.
global completed_bodies: table[string] of time;
global completed_marks: vector of CompletedMark = vector();
global completed_mark_head: count = 0;

global body_active: bool = T;
global plugin_ok: bool = F;
global empty_sha: string = "";
global parts_cap_warned: bool = F;
## P3-11: warn once when a response body is started from http_entity_data
## because http_content_type was not raised.
global deferred_start_warned: bool = F;

const max_warnings: count = 16 &redef;
## max int64_t for Content-Range first/last parsing (same bound as HTTP.cc).
const body_int64_max: count = 9223372036854775807;
## P2-5: keep completed body_ids for at most this long / this many entries.
## TTL and count are both bounds; eviction is by append order (oldest first).
const completed_body_ttl: interval = 10 min &redef;
const max_completed_bodies: count = 4096 &redef;
const max_uri_bytes: count = 8192 &redef;
const max_content_type_bytes: count = 2048 &redef;
const max_content_encoding_bytes: count = 512 &redef;
const max_charset_bytes: count = 256 &redef;
## Bound per-connection request metadata kept for response body rows.  Normal
## request/response traffic deletes entries at response completion; this cap
## protects long-lived one-way/pipelined connections.
const max_req_meta_entries: count = 256 &redef;

const ack_statuses: set[string] = { "stored", "partial", "failed", "dropped" };

# ---------------------------------------------------------------------------
# Configuration helpers
# ---------------------------------------------------------------------------

function parse_env_count(name: string, fallback: count): count
	{
	local value = getenv(name);
	if ( value == "" )
		return fallback;
	local text = strip(value);
	if ( text == "" || |text| > 19 || ! (/^[0-9]+$/ in text) )
		{
		Reporter::warning(fmt("GalaxyBody: ignoring invalid %s=%s", name, value));
		return fallback;
		}
	return to_count(text);
	}

function parse_env_string(name: string, fallback: string): string
	{
	local value = getenv(name);
	if ( value == "" )
		return fallback;
	return value;
	}

function parse_env_bool(name: string, fallback: bool): bool
	{
	local value = to_lower(strip(getenv(name)));
	if ( value == "" )
		return fallback;
	if ( value == "0" || value == "false" || value == "no" || value == "off" )
		return F;
	if ( value == "1" || value == "true" || value == "yes" || value == "on" )
		return T;
	Reporter::warning(fmt("GalaxyBody: ignoring invalid %s=%s", name, value));
	return fallback;
	}

# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------

function is_informational(code: count): bool
	{
	return code >= 100 && code <= 199;
	}

function norm_http_version(version: string): string
	{
	if ( version == "" )
		return "";
	if ( strstr(version, "HTTP/") == 1 )
		return version;
	return fmt("HTTP/%s", version);
	}

function tx_key_for(uid: string, trans_depth: count): string
	{
	return fmt("%s:%s:%d", sensor_id, uid, trans_depth);
	}

function current_trans_depth(c: connection): count
	{
	if ( c?$http )
		return c$http$trans_depth;
	return 0;
	}

## M1 body_id.  is_orig uses the Zeek bool rendering "T"/"F"; this is part of
## the frozen formula and must be kept in sync with any Flink-side derivation.
function make_body_id(uid: string, trans_depth: count, is_orig: bool, part_seq: count): string
	{
	local src = fmt("gscb1|%s|%s|%d|%s|%d", sensor_id, uid, trans_depth,
	                is_orig ? "T" : "F", part_seq);
	return sha256_hash(src);
	}

function cap_str(value: string, cap: count): string
	{
	if ( |value| <= cap )
		return value;
	return sub_bytes(value, 0, cap);
	}

function add_warning(warnings: vector of string, warning: string): vector of string
	{
	if ( warning == "" )
		return warnings;
	for ( i in warnings )
		if ( warnings[i] == warning )
			return warnings;
	if ( |warnings| >= max_warnings )
		return warnings;
	warnings += warning;
	return warnings;
	}

function add_warning_list(warnings: vector of string, csv: string): vector of string
	{
	if ( csv == "" )
		return warnings;
	local parts = split_string(csv, /,/);
	for ( i in parts )
		warnings = add_warning(warnings, strip(parts[i]));
	return warnings;
	}

## P2-3 scope note: only CL/Content-Range use the MIME tokenizer below; CE
## stays split/strip and is not part of the tokenizer-equivalence guard.
function ce_is_decoded(ce: string): bool
	{
	# Zeek's HTTP analyzer picks the FIRST Content-Encoding token and only
	# decompresses gzip/x-gzip/deflate, one layer.  Mirror that decision:
	# a leading identity/br token means the delivered bytes stay encoded.
	if ( ce == "" )
		return T;
	local parts = split_string(ce, /,/);
	local first = to_lower(strip(parts[0]));
	local non_identity = 0;
	for ( i in parts )
		{
		local token = to_lower(strip(parts[i]));
		if ( token == "" || token == "identity" )
			next;
		non_identity += 1;
		}
	if ( non_identity == 0 )
		return T;
	if ( first != "gzip" && first != "x-gzip" && first != "deflate" )
		return F;
	return non_identity == 1;
	}

## Content-Encoding values where Zeek delivers bytes with unchanged length:
## no CE, identity, or br.  gzip/x-gzip/deflate are decompressed by the HTTP
## analyzer, and other/parameterised values are treated conservatively.
function ce_is_passthrough(ce: string): bool
	{
	if ( ce == "" )
		return T;
	local parts = split_string(ce, /,/);
	if ( |parts| == 0 )
		return T;
	local first = to_lower(strip(parts[0]));
	return first == "identity" || first == "br";
	}

# ---------------------------------------------------------------------------
# MIME token / Content-Range parsing (P2-3)
#
# Keep these helpers semantically identical to galaxy-http.zeek's MIME port:
# skip LWS/comments (nested/escaped), take the first maximal token, and apply
# std::from_chars<int64_t> decimal-prefix semantics.  The body script remains
# independent of GalaxyHTTP, so the helpers are duplicated deliberately.
# ---------------------------------------------------------------------------

function body_mime_is_lws(ch: string): bool
	{
	return ch == " " || ch == "\t";
	}

function body_mime_is_tspecial(ch: string): bool
	{
	return ch == "(" || ch == ")" || ch == "<" || ch == ">" || ch == "@" ||
	       ch == "," || ch == ";" || ch == ":" || ch == "\\" || ch == "\"" ||
	       ch == "/" || ch == "[" || ch == "]" || ch == "?" || ch == "=";
	}

function body_mime_is_token_char(ch: string): bool
	{
	return ch >= "!" && ch <= "~" && ! body_mime_is_tspecial(ch);
	}

function body_mime_skip_comments(value: string, start: count): count
	{
	local end = |value|;
	if ( start >= end || value[start] != "(" )
		return start;

	local par = 0;
	local i = start;
	while ( i < end )
		{
		local ch = value[i];
		if ( ch == "(" )
			par += 1;
		else if ( ch == ")" )
			{
			par -= 1;
			if ( par == 0 )
				return i + 1;
			}
		else if ( ch == "\\" )
			i += 1;
		i += 1;
		}
	return end;
	}

function body_mime_skip_lws_comments(value: string, start: count): count
	{
	local end = |value|;
	local i = start;
	while ( i < end )
		{
		if ( body_mime_is_lws(value[i]) )
			i += 1;
		else if ( value[i] == "(" )
			i = body_mime_skip_comments(value, i);
		else
			return i;
		}
	return end;
	}

function body_mime_first_token(value: string): string
	{
	local end = |value|;
	local i = body_mime_skip_lws_comments(value, 0);
	while ( i < end )
		{
		if ( body_mime_is_token_char(value[i]) )
			{
			local j = i + 1;
			while ( j < end && body_mime_is_token_char(value[j]) )
				j += 1;
			return sub_bytes(value, i + 1, j - i);
			}
		local skipped = body_mime_skip_lws_comments(value, i);
		i = ( skipped > i ) ? skipped : i + 1;
		}
	return "";
	}

function body_mime_after_first_token(value: string): string
	{
	local end = |value|;
	local i = body_mime_skip_lws_comments(value, 0);
	while ( i < end )
		{
		if ( body_mime_is_token_char(value[i]) )
			{
			local j = i + 1;
			while ( j < end && body_mime_is_token_char(value[j]) )
				j += 1;
			return sub_bytes(value, j + 1, end - j);
			}
		local skipped = body_mime_skip_lws_comments(value, i);
		i = ( skipped > i ) ? skipped : i + 1;
		}
	return "";
	}

## std::from_chars<int64_t> decimal prefix; negative sign is recorded for
## callers.  Overflow/no-digit/non-decimal prefix returns ok=false.
function body_parse_int64(tok: string): BodyUint
	{
	local out: BodyUint;
	local end = |tok|;
	if ( end == 0 )
		return out;

	local i: count = 0;
	local neg = F;
	if ( tok[0] == "-" )
		{
		neg = T;
		i = 1;
		if ( i >= end )
			return out;
		}
	if ( tok[i] < "0" || tok[i] > "9" )
		return out;

	local acc: count = 0;
	while ( i < end )
		{
		local ch = tok[i];
		if ( ch < "0" || ch > "9" )
			break;
		local d = to_count(ch);
		if ( acc > (body_int64_max - d) / 10 )
			return out;
		acc = acc * 10 + d;
		i += 1;
		}
	out$ok = T;
	out$value = acc;
	out$negative = neg && acc != 0;
	return out;
	}

## P2-12/P2-3: body-side mirror of HTTP.cc 206 Content-Range handling,
## including the same MIME token/LWS/comment semantics as galaxy-http.zeek.
## range_length = last-first+1; invalid range/instance/overflow marks invalid.
function parse_body_content_range(value: string): BodyContentRange
	{
	local out: BodyContentRange;
	if ( body_mime_first_token(value) != "bytes" )
		{
		out$invalid = T;
		return out;
		}

	local rest = gsub(body_mime_after_first_token(value), / /, "");
	local slash = split_string1(rest, /\//);
	if ( |slash| < 2 )
		{
		out$invalid = T;
		return out;
		}
	local spec = slash[0];
	local instance = slash[1];
	local dash = split_string1(spec, /-/);
	if ( |dash| < 2 )
		{
		out$invalid = T;
		return out;
		}

	local first = body_parse_int64(dash[0]);
	local last = body_parse_int64(dash[1]);
	if ( ! first$ok || ! last$ok || first$negative || last$negative ||
	     last$value < first$value )
		{
		out$invalid = T;
		return out;
		}
	local span = last$value - first$value;
	if ( span > body_int64_max - 1 )
		{
		out$invalid = T;
		return out;
		}

	out$valid = T;
	out$length = span + 1;

	if ( instance != "*" )
		{
		local inst = body_parse_int64(instance);
		# Like galaxy-http.zeek: a negative instance is stricter than Zeek.
		if ( ! inst$ok || inst$negative )
			out$invalid = T;
		}
	return out;
	}

## P2-12: effective declared length accumulated in header order.  A valid
## 206 Content-Range supplies range_length when CL is absent/0; otherwise the
## analyzer effective length is max(CL, range_length).  P2-15: a later invalid
## non-empty CL resets the effective length to 0, matching HTTP.cc.
function body_effective_declared_len(e: Entity): count
	{
	if ( e$eff_seen )
		return e$eff_len;
	return 0;
	}

## P2-6/P2-12/P2-2: explicit declared-vs-delivered comparison is safe for any
## successfully parsed non-negative CL token (including numeric prefixes like
## "1000junk"), or a valid 206 Content-Range; still requires top-level, no TE
## and no decompression.  This keeps body_meta aligned with http_ext.
function body_declared_comparable(e: Entity): bool
	{
	if ( e$has_te || e$part_seq != 0 || ! ce_is_passthrough(e$content_encoding) )
		return F;
	if ( e$cr_valid )
		return T;
	return e$eff_seen && ! e$cl_last_bad;
	}

## P2-15: valid range plus bad CL is header-order dependent in HTTP.cc; make
## both body_meta and http_ext conservative rather than divergent.
function body_range_ambiguous(e: Entity): bool
	{
	return e$cr_valid && e$cl_last_bad;
	}

## P3-11: multipart/message top-level entities must never be treated as a
## single body when the http_content_type event is missing.
function body_is_container_ct(ct: string): bool
	{
	if ( ct == "" )
		return F;
	local semi = split_string1(to_lower(strip(ct)), /;/);
	local slash = split_string1(semi[0], /\//);
	if ( |slash| < 2 )
		return F;
	return slash[0] == "multipart" || slash[0] == "message";
	}

function charset_from_content_type(ct: string): string
	{
	local parts = split_string(ct, /;/);
	for ( i in parts )
		{
		local pair = split_string1(strip(parts[i]), /=/);
		if ( |pair| > 1 && to_lower(strip(pair[0])) == "charset" )
			return cap_str(strip(pair[1]), max_charset_bytes);
		}
	return "";
	}

function empty_stat(): http_message_stat
	{
	return http_message_stat($start=network_time(), $interrupted=T,
	                         $finish_msg="message state reset", $body_length=0,
	                         $content_gap_length=0, $header_length=0);
	}

function plugin_error_status(err: string): string
	{
	if ( err == "queue_full" || err == "oversize" )
		return "dropped";
	return "failed";
	}

function plugin_error_retryable(err: string): bool
	{
	return err == "transport_error" || err == "ack_timeout";
	}

function normalize_plugin_error(err: string): string
	{
	# Keep the frozen Zeek-side error vocabulary; configuration/socket
	# problems surface as transport_error, framing/state bugs as bad_frame.
	if ( err == "queue_full" || err == "oversize" || err == "ack_timeout" ||
	     err == "transport_error" )
		return err;
	if ( err == "" || err == "not_configured" || err == "bad_socket_path" ||
	     err == "thread_start_failed" || err == "already_configured" ||
	     err == "shutdown" )
		return "transport_error";
	return "bad_frame";
	}

function take_sha(id: string): string
	{
	if ( id in body_hashes )
		{
		local hex = sha256_hash_finish(body_hashes[id]);
		delete body_hashes[id];
		return hex;
		}
	return empty_sha;
	}

# P2-5: bound the tombstone state by TTL and count while keeping eviction and
# lookup amortized O(1).  A mark is only allowed to delete the table entry it
# created (same expires value); this preserves a newer reservation when an id
# was evicted and re-added before the old mark reached the head.
function prune_completed_bodies(now: time)
	{
	local cap = max_completed_bodies > 0 ? max_completed_bodies : 1;
	while ( completed_mark_head < |completed_marks| )
		{
		local mark = completed_marks[completed_mark_head];
		if ( mark$expires > now && |completed_bodies| < cap )
			break;

		completed_mark_head += 1;
		if ( mark$id in completed_bodies &&
		     completed_bodies[mark$id] == mark$expires )
			delete completed_bodies[mark$id];
		}

	if ( completed_mark_head > 0 &&
	     completed_mark_head * 2 >= |completed_marks| )
		{
		# Compact the consumed prefix.  Without this, a steady state at
		# max_completed_bodies would advance the head but keep every mark in
		# the vector forever.  The remaining tail is bounded by the table cap.
		local remaining: vector of CompletedMark = vector();
		local i: count = completed_mark_head;
		while ( i < |completed_marks| )
			{
			remaining += completed_marks[i];
			i += 1;
			}
		completed_marks = remaining;
		completed_mark_head = 0;
		}
	}

function body_is_completed(id: string): bool
	{
	prune_completed_bodies(network_time());
	return id in completed_bodies;
	}

function remember_completed_body(id: string)
	{
	if ( id in completed_bodies )
		return;

	local now = network_time();
	prune_completed_bodies(now);
	local expires = now + completed_body_ttl;
	completed_bodies[id] = expires;
	completed_marks += CompletedMark($id=id, $expires=expires);
	}

# ---------------------------------------------------------------------------
# Plugin wrappers.  @ifdef keeps the script loadable when the dynamic plugin
# is absent (for example in a reduced test image); every body is then logged
# as failed rather than crashing the sensor.
# ---------------------------------------------------------------------------

@ifdef ( galaxy_body_configure )
function plugin_configure(path: string, sensor: string, qbytes: count, qframes: count,
                          ack_timeout: interval): bool
	{
	return galaxy_body_configure(path, sensor, qbytes, qframes, ack_timeout);
	}

function plugin_start(id: string, meta_json: string): bool
	{
	return galaxy_body_start(id, meta_json);
	}

function plugin_chunk(id: string, offset: count, data: string): bool
	{
	return galaxy_body_chunk(id, offset, data);
	}

function plugin_end(id: string, meta_json: string): bool
	{
	return galaxy_body_end(id, meta_json);
	}

function plugin_abort(id: string, reason: string): bool
	{
	return galaxy_body_abort(id, reason);
	}

function plugin_last_error(): string
	{
	return galaxy_body_last_error();
	}
@else
function plugin_configure(path: string, sensor: string, qbytes: count, qframes: count,
                          ack_timeout: interval): bool
	{
	return F;
	}

function plugin_start(id: string, meta_json: string): bool
	{
	return F;
	}

function plugin_chunk(id: string, offset: count, data: string): bool
	{
	return F;
	}

function plugin_end(id: string, meta_json: string): bool
	{
	return F;
	}

function plugin_abort(id: string, reason: string): bool
	{
	return F;
	}

function plugin_last_error(): string
	{
	return "not_configured";
	}
@endif

# ---------------------------------------------------------------------------
# State helpers
# ---------------------------------------------------------------------------

function conn_state(c: connection): ConnState
	{
	if ( ! c?$galaxy_body_state )
		{
		c$galaxy_body_state = ConnState();
		Conn::register_removal_hook(c, finalize_conn);
		}
	return c$galaxy_body_state;
	}

function msg_http_version(m: MsgState): string
	{
	return m$is_orig ? m$req_version : m$resp_version;
	}

function body_expected(m: MsgState, e: Entity): bool
	{
	if ( m$is_orig )
		# RFC 9112: request bodies are signalled by Content-Length or
		# Transfer-Encoding.  A CL:0 request is an explicit empty body.
		return e$has_cl || e$has_te;

	if ( m?$method && to_lower(m$method) == "head" )
		return F;
	if ( m?$status_code )
		{
		local code = m$status_code;
		if ( is_informational(code) || code == 204 || code == 304 )
			return F;
		if ( to_lower(m$method) == "connect" && code >= 200 && code <= 299 )
			return F;
		}
	# P3-12: 205 is body-expected (Zeek ExpectReplyMessageBody); a 205 with
	# Content-Length: 0 intentionally produces a zero-byte body object.  Drop
	# at the policy layer if undesired; do not reintroduce 205 no-body here.
	# A response without CL/TE is close-delimited; an empty one is still a
	# zero-length body and must produce START/END per M1.
	return T;
	}

function build_info(c: connection, m: MsgState, e: Entity, id: string,
                    scope: string): Info
	{
	local uri = cap_str(m$uri_raw, max_uri_bytes);
	local ctype = cap_str(e$content_type, max_content_type_bytes);
	local cenc = cap_str(e$content_encoding, max_content_encoding_bytes);
	local cs = cap_str(e$charset, max_charset_bytes);

	local x: Info;
	local decl = body_effective_declared_len(e);
	x$ts = network_time();
	x$schema_version = "galaxy-body-m1";
	x$body_id = id;
	x$sensor_id = sensor_id;
	x$uid = c$uid;
	x$trans_depth = m$trans_depth;
	x$tx_key = m$tx_key;
	x$is_orig = m$is_orig;
	x$http_version = msg_http_version(m);
	x$method = cap_str(m$method, 64);
	x$uri_raw = uri;
	if ( m?$status_code )
		x$status_code = m$status_code;
	x$part_seq = e$part_seq;
	x$has_content_length = e$has_cl;
	x$body_scope = scope;
	x$decoded = ce_is_decoded(e$content_encoding);
	x$content_type = ctype;
	x$content_encoding = cenc;
	x$charset = cs;
	# P2-12/P1-1: body_len_declared is the analyzer-effective length (206
	# max(CL, range_length)); has_content_length still reflects CL header
	# presence.  Tokenless CL keeps has_content_length=true but leaves declared
	# and wire fields absent, so no-CL / CL:0 / tokenless-CL stay distinct.
	if ( e$eff_seen )
		{
		x$declared_len = decl;
		x$body_len_declared = decl;
		}
	x$size_decoded = 0;
	x$body_size_decoded = 0;
	if ( e$eff_seen && ! e$has_te )
		{
		x$size_wire = decl;
		x$body_size_wire = decl;
		}
	x$sha256 = "";
	x$body_sha256 = "";
	x$complete = F;
	x$body_complete = F;
	x$truncated = F;
	x$gap = 0;
	x$started_ts = e$begin_ts;
	x$upload_status = "";
	x$retryable = F;
	x$warnings = vector();
	x$final = F;

	if ( |m$uri_raw| > max_uri_bytes )
		x$warnings = add_warning(x$warnings, "uri_truncated");
	if ( |e$content_type| > max_content_type_bytes )
		x$warnings = add_warning(x$warnings, "content_type_truncated");
	if ( |e$content_encoding| > max_content_encoding_bytes )
		x$warnings = add_warning(x$warnings, "content_encoding_truncated");
	if ( |e$charset| > max_charset_bytes )
		x$warnings = add_warning(x$warnings, "charset_truncated");
	return x;
	}

function build_start_meta(c: connection, m: MsgState, e: Entity, id: string,
                          scope: string): StartMeta
	{
	local s: StartMeta;
	s$body_id = id;
	s$tx_key = m$tx_key;
	s$sensor_id = sensor_id;
	s$uid = c$uid;
	s$trans_depth = m$trans_depth;
	s$is_orig = m$is_orig;
	s$part_seq = e$part_seq;
	s$http_version = msg_http_version(m);
	s$method = cap_str(m$method, 64);
	s$uri_raw = cap_str(m$uri_raw, max_uri_bytes);
	# The Go uploader only accepts 100..599; omit nonstandard codes instead of
	# forcing a bad_body_start abort.  body_meta keeps the raw value.
	if ( m?$status_code && m$status_code >= 100 && m$status_code <= 599 )
		s$status_code = m$status_code;
	s$content_type = cap_str(e$content_type, max_content_type_bytes);
	s$content_encoding = cap_str(e$content_encoding, max_content_encoding_bytes);
	s$charset = cap_str(e$charset, max_charset_bytes);
	s$body_scope = scope;
	s$started_ts = time_to_double(e$begin_ts);
	s$capture_policy = scope;
	s$declared_len = body_effective_declared_len(e);
	s$decoded = ce_is_decoded(e$content_encoding);
	return s;
	}

function build_end_meta(offset: count, sha: string, size: count, complete: bool,
                        truncated: bool, gap: count, err: string): EndMeta
	{
	local e: EndMeta;
	e$offset = offset;
	e$body_sha256 = sha;
	e$decoded_size = size;
	e$complete = complete;
	e$truncated = truncated;
	e$gap = gap;
	if ( err != "" )
		e$error = err;
	return e;
	}

function log_final(id: string, m: Info)
	{
	# P2-5: reserve the id before deleting the live state, so a duplicate
	# BODY_START/entity event cannot produce a second pending/final pair.
	remember_completed_body(id);

	m$ts = network_time();
	m$upload_ts = network_time();
	m$final = T;
	if ( m$body_scope != "none" )
		{
		if ( ! m?$manifest_key )
			m$manifest_key = fmt("v1/manifests/%s.json", id);
		if ( s3_bucket != "" )
			{
			if ( ! m?$body_bucket )
				m$body_bucket = s3_bucket;
			if ( ! m?$manifest_bucket )
				m$manifest_bucket = s3_bucket;
			}
		}
	Log::write(LOG, m);
	delete body_meta[id];
	delete body_rt[id];
	if ( id in body_hashes )
		{
		# Defensive: normally finish_hash ran before log_final.
		sha256_hash_finish(body_hashes[id]);
		delete body_hashes[id];
		}
	delete ack_ext[id];
	}

function mark_local_failure(rt: Runtime, err: string): Runtime
	{
	local token = normalize_plugin_error(err);
	rt$local_status = plugin_error_status(token);
	rt$local_error = token;
	rt$retryable = plugin_error_retryable(token);
	rt$merge_buf = "";
	return rt;
	}

# ---------------------------------------------------------------------------
# Body allocation
# ---------------------------------------------------------------------------

function start_body(c: connection, m: MsgState, e: Entity): Entity
	{
	local id = make_body_id(c$uid, m$trans_depth, m$is_orig, e$part_seq);
	if ( body_is_completed(id) )
		{
		# P2-5: final=true is unique per body_id.  Never restart a body after
		# its final row was written; report the anomaly instead of emitting a
		# second pending/final pair.
		Reporter::warning(fmt("GalaxyBody: duplicate body_id %s after final; ignoring", id));
		return e;
		}
	if ( id in body_rt )
		{
		# Formula collision / duplicate event.  Never emit a second final row
		# for an existing body_id; the first body continues to completion.
		Reporter::warning(fmt("GalaxyBody: duplicate body_id %s for %s:%d", id,
		                      c$uid, m$trans_depth));
		return e;
		}

	# P2-4: prefix is a property of what was actually delivered, not of the
	# declared CL.  A declared-oversize body that ends short is stored as a
	# full (but incomplete) object; only real cap truncation sets prefix.
	local scope = "full";
	if ( ! enabled )
		scope = "none";
	else if ( max_body_bytes == 0 )
		scope = "none";

	local x = build_info(c, m, e, id, scope);

	# Bound Zeek-side state.  This is an explicit accounting drop, not a
	# silent loss: a final row is written immediately.
	if ( |body_rt| >= max_tracked_bodies )
		{
		x$body_scope = scope;
		x$upload_status = "dropped";
		x$upload_error = "queue_full";
		x$retryable = F;
		x$sha256 = empty_sha;
		x$body_sha256 = empty_sha;
		x$size_decoded = 0;
		x$body_size_decoded = 0;
		x$complete = F;
		x$body_complete = F;
		x$truncated = F;
		x$gap = 0;
		x$done_ts = network_time();
		x$warnings = add_warning(x$warnings, "tracking_limit");
		log_final(id, x);
		return e;
		}

	local rt: Runtime;
	rt$cap = max_body_bytes;
	rt$initial_scope = scope;
	rt$started_ts = e$begin_ts;
	rt$declared_len = body_effective_declared_len(e);
	rt$cl_comparable = body_declared_comparable(e);
	rt$range_invalid = e$cr_invalid;
	rt$range_ambiguous = body_range_ambiguous(e);

	body_meta[id] = x;
	body_rt[id] = rt;
	if ( scope != "none" )
		body_hashes[id] = sha256_hash_init();

	e$body_id = id;

	if ( scope == "none" )
		{
		rt$local_status = "dropped";
		rt$local_error = "body_scope_none";
		rt$retryable = F;
		body_rt[id] = rt;
		return e;
		}

	if ( ! plugin_ok )
		{
		rt = mark_local_failure(rt, plugin_last_error());
		body_rt[id] = rt;
		return e;
		}

	local sm = build_start_meta(c, m, e, id, scope);
	local json = to_json(sm);
	if ( |json| > 1024 * 1024 )
		{
		rt = mark_local_failure(rt, "oversize");
		body_rt[id] = rt;
		return e;
		}

	if ( plugin_start(id, json) )
		{
		rt$start_accepted = T;
		x$upload_status = "pending";
		x$final = F;
		x$ts = network_time();
		Log::write(LOG, x);
		body_meta[id] = x;
		body_rt[id] = rt;
		}
	else
		{
		rt = mark_local_failure(rt, plugin_last_error());
		body_rt[id] = rt;
		}
	return e;
	}

function flush_chunks(id: string, rt: Runtime): Runtime
	{
	while ( rt$start_accepted && rt$local_status == "" &&
	        |rt$merge_buf| >= chunk_bytes )
		{
		local block = sub_bytes(rt$merge_buf, 0, chunk_bytes);
		if ( ! plugin_chunk(id, rt$sent_size, block) )
			{
			rt = mark_local_failure(rt, plugin_last_error());
			plugin_abort(id, rt$local_error);
			return rt;
			}
		if ( id in body_hashes )
			sha256_hash_update(body_hashes[id], block);
		rt$sent_size += |block|;
		rt$merge_buf = sub_bytes(rt$merge_buf, chunk_bytes + 1,
		                         |rt$merge_buf| - chunk_bytes);
		}
	return rt;
	}

function flush_remainder(id: string, rt: Runtime): Runtime
	{
	if ( rt$start_accepted && rt$local_status == "" && |rt$merge_buf| > 0 )
		{
		local block = rt$merge_buf;
		if ( ! plugin_chunk(id, rt$sent_size, block) )
			{
			rt = mark_local_failure(rt, plugin_last_error());
			plugin_abort(id, rt$local_error);
			return rt;
			}
		if ( id in body_hashes )
			sha256_hash_update(body_hashes[id], block);
		rt$sent_size += |block|;
		rt$merge_buf = "";
		}
	return rt;
	}

# ---------------------------------------------------------------------------
# Finalization
# ---------------------------------------------------------------------------

function finalize_body(c: connection, id: string, stat: http_message_stat,
                       have_stat: bool)
	{
	if ( id !in body_meta || id !in body_rt )
		return;

	local m = body_meta[id];
	local rt = body_rt[id];

	# BODY_END was accepted; the uploader owns the outcome now.  Final rows
	# are produced by galaxy_body_ack, the ACK-timeout event or zeek_done.
	if ( rt$end_accepted )
		return;

	local now = network_time();
	if ( ! rt?$done_ts )
		rt$done_ts = now;

	if ( rt$start_accepted && rt$local_status == "" )
		{
		rt = flush_chunks(id, rt);
		rt = flush_remainder(id, rt);
		}
	if ( rt$start_accepted && rt$local_status == "" &&
	     rt$sent_size != rt$produced_size )
		{
		# Do not send BODY_END with an offset/hash that the uploader would
		# reject.  This should not happen with a single-threaded event loop.
		rt = mark_local_failure(rt, "transport_error");
		plugin_abort(id, rt$local_error);
		}

	local complete = F;
	local gap: count = 0;
	if ( have_stat )
		{
		if ( m$part_seq == 0 )
			{
			complete = rt$entity_ended && ! stat$interrupted &&
			           stat$content_gap_length == 0;
			gap = stat$content_gap_length;
			}
		else
			{
			# For multipart leaves we cannot tell which part was open when a
			# capture gap occurred (MIME closes the current child on abort).
			# Stay conservative: any interrupted/gapped outer message makes
			# every leaf of that message partial, so a truncated final part is
			# never reported as a complete object.  P2-6: do not zero the gap
			# evidence on entity_ended; flag it as unattributed instead.
			complete = rt$entity_ended && ! stat$interrupted &&
			           stat$content_gap_length == 0;
			gap = stat$content_gap_length;
			if ( gap > 0 )
				m$warnings = add_warning(m$warnings, "gap_unattributed");
			}
		}

	# P2-12: malformed 206 Content-Range keeps framing unverified even when
	# the delivered bytes look complete.  The comparison below still records
	# byte-gap/declared_short evidence; http_ext suppresses short in favor of
	# resp_body_framing_unverified, which is intentional (body keeps the byte
	# evidence, ext keeps the framing verdict).
	if ( rt$range_invalid )
		{
		complete = F;
		m$warnings = add_warning(m$warnings, "content_range_invalid");
		}
	if ( rt$range_ambiguous )
		{
		complete = F;
		m$warnings = add_warning(m$warnings, "content_range_ambiguous");
		}

	# P2-6/P2-12: stat alone does not prove a short declared body on a clean
	# FIN.  Compare declared length with the bytes actually delivered by Zeek
	# (produced_size, not the uploader-queue sent_size: body_complete is a
	# protocol-layer verdict and must not change when the uploader is down).
	# Only the short direction is flagged, matching http_ext; no synthetic
	# declared_exceeded verdict is produced for CL:0/-0 cases.
	if ( ! rt$truncated && rt$cl_comparable )
		{
		local delivered = rt$produced_size;
		if ( delivered < rt$declared_len )
			{
			local missing = rt$declared_len - delivered;
			complete = F;
			if ( missing > gap )
				gap = missing;
			m$warnings = add_warning(m$warnings, "declared_short");
			}
		}

	local sha = take_sha(id);
	local truncated = rt$truncated;
	local scope = truncated ? "prefix" : rt$initial_scope;

	m$size_decoded = rt$sent_size;
	m$body_size_decoded = rt$sent_size;
	m$sha256 = sha;
	m$body_sha256 = sha;
	m$complete = complete;
	m$body_complete = complete;
	m$truncated = truncated;
	m$gap = gap;
	m$body_scope = scope;
	if ( rt?$done_ts )
		m$done_ts = rt$done_ts;
	m$warnings = add_warning(m$warnings, truncated ? "truncated" : "");
	m$warnings = add_warning(m$warnings, gap > 0 ? "gap" : "");
	m$warnings = add_warning(m$warnings, complete ? "" : "incomplete");
	m$declared_mime = m$content_type;

	# Upload/file correlation.  The body is per leaf part; the HTTP file
	# vectors are per direction, so use the most recent entries and let Flink
	# treat fuid/filename as correlation hints.
	if ( c?$http )
		{
		if ( m$is_orig )
			{
			if ( c$http?$orig_fuids && |c$http$orig_fuids| > 0 )
				m$fuid = c$http$orig_fuids[|c$http$orig_fuids| - 1];
			if ( c$http?$orig_filenames && |c$http$orig_filenames| > 0 )
				m$filename = c$http$orig_filenames[|c$http$orig_filenames| - 1];
			}
		else
			{
			if ( c$http?$resp_fuids && |c$http$resp_fuids| > 0 )
				m$fuid = c$http$resp_fuids[|c$http$resp_fuids| - 1];
			if ( c$http?$resp_filenames && |c$http$resp_filenames| > 0 )
				m$filename = c$http$resp_filenames[|c$http$resp_filenames| - 1];
			}
		}

	if ( rt$start_accepted && rt$local_status == "" )
		{
		local err = "";
		if ( ! complete )
			err = "interrupted";
		local end = build_end_meta(rt$sent_size, sha, rt$sent_size, complete,
		                           truncated, gap, err);
		local json = to_json(end);
		if ( |json| > 1024 * 1024 )
			{
			rt = mark_local_failure(rt, "oversize");
			plugin_abort(id, rt$local_error);
			}
		else if ( plugin_end(id, json) )
			{
			rt$end_accepted = T;
			m$upload_status = "pending";
			m$final = F;
			body_meta[id] = m;
			body_rt[id] = rt;
			return;
			}
		else
			{
			rt = mark_local_failure(rt, plugin_last_error());
			plugin_abort(id, rt$local_error);
			}
		}

	# No uploader involved or a local/transport failure: write the one final
	# row now.
	local status = rt$local_status != "" ? rt$local_status : "failed";
	local error = rt$local_error;
	if ( error == "" )
		error = "transport_error";
	m$upload_status = status;
	m$upload_error = error;
	m$retryable = rt$retryable;
	log_final(id, m);
	}

function finalize_msg(c: connection, is_orig: bool, stat: http_message_stat,
                      have_stat: bool)
	{
	if ( ! c?$galaxy_body_state )
		return;
	local cs = c$galaxy_body_state;
	local d: DirState;
	if ( is_orig )
		d = cs$req;
	else
		d = cs$resp;

	if ( ! d?$current )
		return;

	local m = d$current;
	if ( ! m$skip )
		for ( i in m$body_ids )
			finalize_body(c, m$body_ids[i], stat, have_stat);

	if ( ! is_orig && ! m$skip && m$trans_depth in cs$req_meta )
		delete cs$req_meta[m$trans_depth];

	delete d$current;
	if ( is_orig )
		cs$req = d;
	else
		cs$resp = d;
	c$galaxy_body_state = cs;
	}

hook finalize_conn(c: connection)
	{
	if ( ! body_active )
		return;
	if ( ! c?$galaxy_body_state )
		return;

	local stat = empty_stat();
	finalize_msg(c, T, stat, F);
	if ( c?$galaxy_body_state )
		finalize_msg(c, F, stat, F);
	delete c$galaxy_body_state;
	}

# ---------------------------------------------------------------------------
# zeek_init
# ---------------------------------------------------------------------------

event zeek_init() &priority=5
	{
	Log::create_stream(LOG, Log::Stream($columns=Info, $ev=log_body_meta,
	                                    $path="http_body_meta",
	                                    $max_field_string_bytes=65536,
	                                    $max_total_string_bytes=1048576,
	                                    $max_field_container_elements=32,
	                                    $max_total_container_elements=64));
	empty_sha = sha256_hash("");
	}

event galaxy_body_sensor_id_missing()
	{
	# Outside zeek_init so Reporter::error is non-fatal: HTTP/base logs continue,
	# while body capture stays disabled.
	Reporter::error("GalaxyBody: GALAXY_SENSOR_ID is required; body capture disabled");
	}

event zeek_init() &priority=4
	{
	if ( sensor_id == "" )
		{
		# Never derive body_id from hostname/Cluster::node: that changes across
		# container restarts and creates duplicate body_id/S3 keys in Flink.
		# Fail closed for body capture; deployment must inject GALAXY_SENSOR_ID.
		body_active = F;
		schedule 0 sec { galaxy_body_sensor_id_missing() };
		}

	# body_id 以 '|' 分隔、tx_key 以 ':' 分隔，sensor_id 中不能出现这两个字符。
	# 环境变量误配时做确定性替换；必须与 galaxy-http.zeek 的规范化完全一致，
	# 否则 HTTP/body 两侧的 sensor_id 会分叉。
	if ( /:/ in sensor_id || /\|/ in sensor_id )
		{
		sensor_id = gsub(sensor_id, /:/, "-");
		sensor_id = gsub(sensor_id, /\|/, "-");
		}

	enabled = parse_env_bool("GALAXY_BODY_ENABLE", enabled);
	socket_path = parse_env_string("GALAXY_BODY_SOCKET", socket_path);
	max_body_bytes = parse_env_count("GALAXY_BODY_MAX_BYTES", max_body_bytes);
	chunk_bytes = parse_env_count("GALAXY_BODY_CHUNK_BYTES", chunk_bytes);
	queue_bytes = parse_env_count("GALAXY_BODY_QUEUE_BYTES", queue_bytes);
	queue_frames = parse_env_count("GALAXY_BODY_QUEUE_FRAMES", queue_frames);
	ack_timeout_seconds = parse_env_count("GALAXY_BODY_ACK_TIMEOUT",
	                                      ack_timeout_seconds);
	max_tracked_bodies = parse_env_count("GALAXY_BODY_MAX_TRACKED_BODIES",
	                                     max_tracked_bodies);
	max_bodies_per_message = parse_env_count("GALAXY_BODY_MAX_PARTS_PER_MESSAGE",
	                                         max_bodies_per_message);
	s3_bucket = parse_env_string("GALAXY_BODY_S3_BUCKET", s3_bucket);

	if ( chunk_bytes == 0 )
		chunk_bytes = 64 * 1024;
	if ( chunk_bytes > 1024 * 1024 - 12 )
		chunk_bytes = 1024 * 1024 - 12;
	if ( ack_timeout_seconds < 1 )
		ack_timeout_seconds = 1;
	if ( ack_timeout_seconds > 1800 )
		ack_timeout_seconds = 1800;
	if ( max_tracked_bodies == 0 )
		max_tracked_bodies = 1;
	if ( max_bodies_per_message == 0 )
		max_bodies_per_message = max_tracked_bodies;

	# Only workers analyze traffic; do not start a UDS connection from the
	# manager/logger/proxy nodes (standalone Zeek is not a cluster).
	if ( Cluster::is_enabled() &&
	     Cluster::local_node_type() != Cluster::WORKER )
		body_active = F;

	# An explicitly disabled capture reports nothing; this is an intentional
	# policy choice, not a failure path.
	if ( ! enabled )
		body_active = F;

	# skip_http_data=T suppresses http_entity_data, so every body would look
	# like an empty body.  Refuse to publish false zero-length objects.
	if ( skip_http_data )
		{
		Reporter::warning("GalaxyBody: skip_http_data=T suppresses http_entity_data; full-body capture disabled");
		body_active = F;
		}
	if ( http_entity_data_delivery_size == 0 )
		{
		Reporter::warning("GalaxyBody: http_entity_data_delivery_size=0 yields no body data; full-body capture disabled");
		body_active = F;
		}
	}

event zeek_init() &priority=3
	{
	if ( ! body_active )
		return;

	plugin_ok = plugin_configure(socket_path, sensor_id, queue_bytes, queue_frames,
	                             double_to_interval(count_to_double(ack_timeout_seconds)));
	if ( ! plugin_ok )
		Reporter::warning(fmt("GalaxyBody: uploader plugin unavailable (%s); bodies will be logged as failed",
		                      plugin_last_error()));
	}

# ---------------------------------------------------------------------------
# HTTP transaction and entity tracking
# ---------------------------------------------------------------------------

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string) &priority=0
	{
	if ( ! body_active )
		return;

	local cs = conn_state(c);

	# A new request line while the previous request message is still open is
	# an analyzer anomaly.  Flush the old bodies as incomplete rather than
	# mixing their state.
	if ( cs$req?$current )
		{
		finalize_msg(c, T, empty_stat(), F);
		cs = conn_state(c);
		}

	local m: MsgState;
	m$is_orig = T;
	m$trans_depth = current_trans_depth(c);
	m$method = method;
	m$uri_raw = original_URI;
	m$req_version = norm_http_version(version);
	m$resp_version = "";
	m$tx_key = tx_key_for(c$uid, m$trans_depth);
	m$started = network_time();
	cs$req$current = m;

	if ( |cs$req_meta| < max_req_meta_entries )
		{
		local rm: ReqMeta;
		rm$method = cap_str(method, 64);
		rm$uri_raw = cap_str(original_URI, max_uri_bytes);
		rm$version = m$req_version;
		rm$tx_key = m$tx_key;
		cs$req_meta[m$trans_depth] = rm;
		}
	c$galaxy_body_state = cs;
	}

event http_reply(c: connection, version: string, code: count, reason: string) &priority=0
	{
	if ( ! body_active )
		return;

	local cs = conn_state(c);
	if ( cs$resp?$current )
		{
		finalize_msg(c, F, empty_stat(), F);
		cs = conn_state(c);
		}

	local m: MsgState;
	m$is_orig = F;
	m$trans_depth = current_trans_depth(c);
	m$method = "";
	m$uri_raw = "";
	m$req_version = "";
	m$resp_version = norm_http_version(version);
	m$tx_key = "";
	m$status_code = code;
	m$started = network_time();
	m$skip = is_informational(code);

	if ( m$trans_depth in cs$req_meta )
		{
		local rm = cs$req_meta[m$trans_depth];
		m$method = rm$method;
		m$uri_raw = rm$uri_raw;
		m$tx_key = rm$tx_key;
		}
	else
		{
		if ( c?$http )
			{
			if ( c$http?$method )
				m$method = c$http$method;
			if ( c$http?$uri )
				m$uri_raw = c$http$uri;
			}
		m$tx_key = tx_key_for(c$uid, m$trans_depth);
		}
	cs$resp$current = m;
	c$galaxy_body_state = cs;
	}

function fallback_msg(c: connection, is_orig: bool): MsgState
	{
	local m: MsgState;
	m$is_orig = is_orig;
	m$trans_depth = 0;
	m$method = "";
	m$uri_raw = "";
	m$req_version = "";
	m$resp_version = "";
	m$tx_key = "";
	m$started = network_time();
	if ( c?$http )
		{
		m$trans_depth = c$http$trans_depth;
		if ( c$http?$method )
			m$method = c$http$method;
		if ( c$http?$uri )
			m$uri_raw = c$http$uri;
		if ( c$http?$status_code )
			m$status_code = c$http$status_code;
		if ( c$http?$version )
			{
			if ( is_orig )
				m$req_version = norm_http_version(c$http$version);
			else
				m$resp_version = norm_http_version(c$http$version);
			}
		}
	m$tx_key = tx_key_for(c$uid, m$trans_depth);
	m$started = network_time();
	if ( ! is_orig && m?$status_code && is_informational(m$status_code) )
		m$skip = T;
	return m;
	}

event http_begin_entity(c: connection, is_orig: bool) &priority=0
	{
	if ( ! body_active )
		return;

	local cs = conn_state(c);
	local d: DirState;
	if ( is_orig )
		d = cs$req;
	else
		d = cs$resp;

	if ( ! d?$current || d$current$ended )
		{
		if ( d?$current )
			finalize_msg(c, is_orig, empty_stat(), F);
		cs = conn_state(c);
		if ( is_orig )
			d = cs$req;
		else
			d = cs$resp;
		d$current = fallback_msg(c, is_orig);
		}

	local m = d$current;
	m$depth += 1;

	local e: Entity;
	e$depth = m$depth;
	e$begin_ts = network_time();
	if ( |m$entities| < m$depth )
		m$entities += e;
	else
		m$entities[m$depth - 1] = e;

	d$current = m;
	if ( is_orig )
		cs$req = d;
	else
		cs$resp = d;
	c$galaxy_body_state = cs;
	}

event http_header(c: connection, is_orig: bool, original_name: string, name: string,
                  value: string) &priority=0
	{
	if ( ! body_active || ! c?$galaxy_body_state )
		return;

	local cs = c$galaxy_body_state;
	local d: DirState;
	if ( is_orig )
		d = cs$req;
	else
		d = cs$resp;
	if ( ! d?$current )
		return;

	local m = d$current;
	if ( m$depth == 0 )
		return;

	local idx = m$depth - 1;
	local e = m$entities[idx];
	if ( e$headers_done )
		# Chunk trailers (and any post-body header events) are not entity
		# framing headers.
		return;

	if ( name == "CONTENT-TYPE" )
		e$content_type = value;
	else if ( name == "CONTENT-ENCODING" )
		e$content_encoding = value;
	else if ( name == "CONTENT-LENGTH" )
		{
		e$has_cl = T;
		local tok = body_mime_first_token(value);
		if ( tok != "" )
			{
			local parsed = body_parse_int64(tok);
			if ( parsed$ok && ! parsed$negative )
				{
				e$cl = parsed$value;
				e$cl_last_bad = F;
				e$eff_seen = T;
				e$eff_len = e$cl;
				if ( e$cr_valid && e$cr_length > e$eff_len )
					e$eff_len = e$cr_length;
				}
			else
				{
				# HTTP.cc bad-CL branch: content_length=0 and the range
				# maximum is not re-applied.
				e$cl = 0;
				e$cl_last_bad = T;
				e$eff_seen = T;
				e$eff_len = 0;
				}
			}
		}
	else if ( name == "CONTENT-RANGE" )
		{
		# P2-12: only 206 responses use Content-Range for body length.
		if ( ! is_orig && m?$status_code && m$status_code == 206 )
			{
			e$cr_seen = T;
			local cr = parse_body_content_range(value);
			if ( cr$valid )
				{
				e$cr_valid = T;
				e$cr_length = cr$length;
				if ( e$eff_seen && e$eff_len > 0 )
					{
					if ( cr$length > e$eff_len )
						e$eff_len = cr$length;
					}
				else
					{
					e$eff_seen = T;
					e$eff_len = cr$length;
					}
				}
			if ( cr$invalid )
				e$cr_invalid = T;
			}
		}
	else if ( name == "TRANSFER-ENCODING" )
		e$has_te = T;

	m$entities[idx] = e;
	d$current = m;
	if ( is_orig )
		cs$req = d;
	else
		cs$resp = d;
	c$galaxy_body_state = cs;
	}

event http_content_type(c: connection, is_orig: bool, ty: string, subty: string) &priority=0
	{
	if ( ! body_active || ! c?$galaxy_body_state )
		return;

	local cs = c$galaxy_body_state;
	local d: DirState;
	if ( is_orig )
		d = cs$req;
	else
		d = cs$resp;
	if ( ! d?$current )
		return;

	local m = d$current;
	if ( m$depth == 0 )
		return;

	local idx = m$depth - 1;
	local e = m$entities[idx];
	if ( e$headers_done )
		return;
	e$ct_main = to_lower(ty);
	e$ct_sub = to_lower(subty);
	e$headers_done = T;
	e$charset = charset_from_content_type(e$content_type);

	local ver = msg_http_version(m);
	if ( ver != "" && ver != "HTTP/1.0" && ver != "HTTP/1.1" )
		{
		# M1 is HTTP/1.x only; never capture accidental h2c/0.9 payloads.
		e$no_body = T;
		}
	else if ( m$skip )
		{
		e$container = T;
		e$no_body = T;
		}
	else if ( e$ct_main == "multipart" || e$ct_main == "message" )
		{
		# Never reassemble a top-level multipart or embedded message.  Its
		# leaf children produce their own body_ids.
		e$container = T;
		}
	else
		{
		local expected = T;
		if ( e$depth == 1 )
			expected = body_expected(m, e);
		if ( ! expected )
			{
			# A request without CL/TE is normally bodyless, but Zeek can still
			# deliver close-delimited/encoded bytes.  Decide on first data.
			if ( e$depth == 1 && m$is_orig )
				e$deferred = T;
			else
				e$no_body = T;
			}
		else if ( e$depth > 1 && m$leaf_seq >= max_bodies_per_message )
			{
			# Multipart bomb guard.  Keep the event loop and log volume
			# bounded; the outer malformed/large message is visible in HTTP
			# logs, and we warn once here.
			e$no_body = T;
			if ( ! parts_cap_warned )
				{
				parts_cap_warned = T;
				Reporter::warning(fmt("GalaxyBody: per-message leaf cap %d reached; dropping further parts",
				                      max_bodies_per_message));
				}
			}
		else
			{
			if ( e$depth == 1 )
				e$part_seq = 0;
			else
				{
				m$leaf_seq += 1;
				e$part_seq = m$leaf_seq;
				}
			e = start_body(c, m, e);
			if ( e$body_id != "" )
				m$body_ids += e$body_id;
			}
		}

	m$entities[idx] = e;
	d$current = m;
	if ( is_orig )
		cs$req = d;
	else
		cs$resp = d;
	c$galaxy_body_state = cs;
	}

event http_entity_data(c: connection, is_orig: bool, length: count, data: string) &priority=0
	{
	if ( ! body_active || |data| == 0 || ! c?$galaxy_body_state )
		return;

	local cs = c$galaxy_body_state;
	local d: DirState;
	if ( is_orig )
		d = cs$req;
	else
		d = cs$resp;
	if ( ! d?$current )
		return;

	local m = d$current;
	if ( m$depth == 0 )
		return;

	local idx = m$depth - 1;
	local e = m$entities[idx];
	if ( e$no_body || e$container )
		return;

	if ( e$body_id == "" )
		{
		if ( e$depth != 1 )
			return;

		local from_missing_event = F;
		local allowed = e$deferred;
		if ( ! allowed )
			{
			# P3-11: http_content_type normally starts the body.  If that event
			# was missing, start a top-level response body on first data, but
			# only after excluding known no-body states and multipart/message
			# containers (using the Content-Type header when available).
			if ( m$is_orig || e$no_body || e$container ||
			     body_is_container_ct(e$content_type) ||
			     ! body_expected(m, e) )
				return;
			from_missing_event = T;
			allowed = T;
			}
		if ( ! allowed )
			return;

		e$part_seq = 0;
		e$deferred = F;
		e = start_body(c, m, e);
		if ( e$body_id != "" )
			{
			m$body_ids += e$body_id;
			if ( from_missing_event )
				{
				if ( e$body_id in body_meta )
					{
					local x = body_meta[e$body_id];
					x$warnings = add_warning(x$warnings, "deferred_start");
					body_meta[e$body_id] = x;
					}
				if ( ! deferred_start_warned )
					{
					deferred_start_warned = T;
					Reporter::warning("GalaxyBody: http_content_type missing; response body started from http_entity_data");
					}
				}
			}
		m$entities[idx] = e;
		d$current = m;
		if ( is_orig )
			cs$req = d;
		else
			cs$resp = d;
		c$galaxy_body_state = cs;
		if ( e$body_id == "" )
			return;
		}

	local id = e$body_id;
	if ( id !in body_rt || id !in body_meta )
		return;

	local rt = body_rt[id];
	if ( rt$cap == 0 )
		return;

	local room: count = rt$produced_size < rt$cap ? rt$cap - rt$produced_size : 0;
	if ( room == 0 )
		{
		rt$truncated = T;
		body_rt[id] = rt;
		return;
		}

	local take: count = |data|;
	if ( take > room )
		take = room;
	if ( take > 0 )
		{
		local piece = sub_bytes(data, 0, take);
		# SHA256 is updated only when a chunk is accepted into the plugin
		# queue (see flush_chunks/flush_remainder), i.e. over bytes actually
		# sent toward the uploader, matching BODY_END and S3 for stored bodies.
		rt$produced_size += take;
		if ( rt$start_accepted && rt$local_status == "" )
			{
			rt$merge_buf += piece;
			rt = flush_chunks(id, rt);
			}
		}
	if ( take < |data| )
		rt$truncated = T;

	body_rt[id] = rt;
	}

event http_end_entity(c: connection, is_orig: bool) &priority=0
	{
	if ( ! body_active || ! c?$galaxy_body_state )
		return;

	local cs = c$galaxy_body_state;
	local d: DirState;
	if ( is_orig )
		d = cs$req;
	else
		d = cs$resp;
	if ( ! d?$current )
		return;

	local m = d$current;
	if ( m$depth == 0 )
		return;

	local idx = m$depth - 1;
	local e = m$entities[idx];
	m$depth -= 1;

	if ( e$body_id != "" && e$body_id in body_rt )
		{
		local rt = body_rt[e$body_id];
		rt$entity_ended = T;
		rt$done_ts = network_time();
		body_rt[e$body_id] = rt;
		}
	if ( m$depth == 0 )
		m$ended = T;

	d$current = m;
	if ( is_orig )
		cs$req = d;
	else
		cs$resp = d;
	c$galaxy_body_state = cs;
	}

event http_message_done(c: connection, is_orig: bool, stat: http_message_stat) &priority=0
	{
	if ( ! body_active || ! c?$galaxy_body_state )
		return;

	local cs = c$galaxy_body_state;
	local d: DirState;
	if ( is_orig )
		d = cs$req;
	else
		d = cs$resp;
	if ( ! d?$current )
		return;

	local m = d$current;
	if ( m$skip )
		{
		# 1xx informational response: no body_meta, never a failure.
		delete d$current;
		if ( is_orig )
			cs$req = d;
		else
			cs$resp = d;
		c$galaxy_body_state = cs;
		return;
		}

	finalize_msg(c, is_orig, stat, T);
	}

# ---------------------------------------------------------------------------
# ACK handling
# ---------------------------------------------------------------------------

@ifdef ( galaxy_body_ack )
event galaxy_body_ack_ext(body_id: string, body_bucket: string, body_key: string,
                          body_version: string, body_etag: string,
                          manifest_bucket: string, manifest_key: string,
                          upload_attempts: count, upload_ts: string,
                          encryption: string, retention_class: string)
	{
	if ( ! body_active )
		return;
	if ( body_id !in body_rt )
		return;

	local x: AckExtras;
	x$body_bucket = body_bucket;
	x$body_key = body_key;
	x$body_version = body_version;
	x$body_etag = body_etag;
	x$manifest_bucket = manifest_bucket;
	x$manifest_key = manifest_key;
	x$upload_attempts = upload_attempts;
	x$upload_ts = upload_ts;
	x$encryption = encryption;
	x$retention_class = retention_class;
	ack_ext[body_id] = x;
	}

event galaxy_body_ack(body_id: string, status: string, body_ref: string,
                      sha256: string, size: count, error: string,
                      retryable: bool, warnings: string)
	{
	if ( ! body_active )
		return;
	if ( body_id !in body_rt || body_id !in body_meta )
		{
		delete ack_ext[body_id];
		return;
		}

	local rt = body_rt[body_id];
	local m = body_meta[body_id];

	# The plugin can fail while the entity is still streaming (connection
	# loss / uploader ABORT / queue pressure on another body).  Remember the
	# failure and let message_done / connection removal produce the final row
	# with the complete byte counters.
	if ( ! rt$end_accepted )
		{
		if ( status == "stored" || status == "partial" )
			{
			rt$local_status = "failed";
			rt$local_error = "unexpected_ack";
			rt$retryable = F;
			}
		else
			{
			rt$local_status = status == "dropped" ? "dropped" : "failed";
			rt$local_error = error != "" ? error : "upload_failed";
			rt$retryable = retryable;
			}
		rt$merge_buf = "";
		body_rt[body_id] = rt;
		delete ack_ext[body_id];
		return;
		}

	local final_status = status;
	local final_error = error;
	local final_retryable = retryable;
	local final_ref = body_ref;
	local final_warnings = add_warning_list(m$warnings, warnings);

	if ( final_status !in ack_statuses )
		{
		final_status = "failed";
		final_error = "bad_ack_status";
		final_retryable = F;
		final_ref = "";
		}
	else if ( final_status == "stored" || final_status == "partial" )
		{
		# ACK is the final S3 result: validate it against the bytes Zeek
		# actually sent (BODY_END).  A mismatch is a hard failure.
		if ( sha256 != m$sha256 || size != m$size_decoded )
			{
			final_status = "failed";
			final_error = sha256 != m$sha256 ? "sha256_mismatch" : "size_mismatch";
			final_retryable = F;
			final_ref = "";
			final_warnings = add_warning(final_warnings, "ack_mismatch");
			}
		else if ( final_ref == "" )
			{
			final_status = "failed";
			final_error = "bad_ack_body_ref";
			final_retryable = F;
			}
		}
	else
		{
		final_ref = "";
		if ( final_error == "" )
			final_error = final_status == "dropped" ? "uploader_dropped" : "uploader_failed";
		}

	if ( body_id in ack_ext )
		{
		local x = ack_ext[body_id];
		if ( x$body_bucket != "" )
			m$body_bucket = x$body_bucket;
		if ( x$body_key != "" )
			m$body_key = x$body_key;
		if ( x$body_version != "" )
			m$body_version = x$body_version;
		if ( x$body_etag != "" )
			{
			m$body_etag = x$body_etag;
			m$etag = x$body_etag;
			}
		if ( x$manifest_bucket != "" )
			m$manifest_bucket = x$manifest_bucket;
		if ( x$manifest_key != "" )
			m$manifest_key = x$manifest_key;
		if ( x$upload_attempts > 0 )
			m$upload_attempts = x$upload_attempts;
		if ( x$upload_ts != "" )
			m$ack_ts = x$upload_ts;
		if ( x$encryption != "" )
			m$encryption = x$encryption;
		if ( x$retention_class != "" )
			m$retention_class = x$retention_class;
		}

	m$upload_status = final_status;
	if ( final_status == "stored" || final_status == "partial" )
		{
		m$body_ref = final_ref;
		m$retryable = F;
		}
	else
		{
		m$upload_error = final_error;
		m$retryable = final_retryable;
		}
	m$warnings = final_warnings;

	log_final(body_id, m);
	}
@endif

# ---------------------------------------------------------------------------
# Shutdown
# ---------------------------------------------------------------------------

event zeek_done() &priority=0
	{
	if ( ! body_active )
		return;

	local ids: vector of string = vector();
	for ( bid in body_rt )
		ids += bid;

	for ( i in ids )
		{
		local id = ids[i];
		if ( id !in body_rt || id !in body_meta )
			next;

		local rt = body_rt[id];
		local m = body_meta[id];

		if ( rt$end_accepted )
			{
			# ACK did not arrive before shutdown.  Flink reconciles through
			# v1/manifests/<body_id>.json.
			m$upload_status = "failed";
			m$upload_error = "ack_timeout";
			m$retryable = T;
			m$warnings = add_warning(m$warnings, "shutdown");
			log_final(id, m);
			next;
			}

		local sha = m$body_sha256;
		if ( id in body_hashes )
			sha = take_sha(id);
		if ( sha == "" )
			sha = empty_sha;

		if ( ! rt$entity_ended )
			{
			m$complete = F;
			m$body_complete = F;
			m$gap = 0;
			m$done_ts = network_time();
			m$warnings = add_warning(m$warnings, "incomplete");
			}
		if ( rt$range_invalid )
			{
			m$complete = F;
			m$body_complete = F;
			m$warnings = add_warning(m$warnings, "content_range_invalid");
			}
		if ( rt$range_ambiguous )
			{
			m$complete = F;
			m$body_complete = F;
			m$warnings = add_warning(m$warnings, "content_range_ambiguous");
			}

		# P2-6/P2-12: shutdown/removal path has no http_message_stat; a
		# comparable short declared body is still explicit gap evidence.
		if ( ! rt$truncated && rt$cl_comparable &&
		     rt$produced_size < rt$declared_len )
			{
			local missing = rt$declared_len - rt$produced_size;
			if ( missing > m$gap )
				m$gap = missing;
			m$warnings = add_warning(m$warnings, "declared_short");
			}
		m$size_decoded = rt$sent_size;
		m$body_size_decoded = rt$sent_size;
		m$sha256 = sha;
		m$body_sha256 = sha;
		m$truncated = rt$truncated;
		m$body_scope = rt$truncated ? "prefix" : rt$initial_scope;
		if ( rt$truncated )
			m$warnings = add_warning(m$warnings, "truncated");

		if ( rt$local_status != "" )
			{
			m$upload_status = rt$local_status;
			m$upload_error = rt$local_error;
			m$retryable = rt$retryable;
			}
		else
			{
			m$upload_status = "failed";
			m$upload_error = "transport_error";
			m$retryable = T;
			}
		m$warnings = add_warning(m$warnings, "shutdown");
		log_final(id, m);
		}
	}

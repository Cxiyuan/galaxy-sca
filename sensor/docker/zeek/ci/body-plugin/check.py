#!/usr/bin/env python3
"""Static checks for the M1 Zeek body plugin / galaxy-body.zeek.

This script never runs Zeek, Docker, CMake or a compiler.  It verifies the
frozen wire contract, the BIF/event surface, the body_meta schema and the
isolation rules that can be checked from source text.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ZEEK_ROOT = Path(__file__).resolve().parents[2]  # sensor/docker/zeek
REPO_ROOT = ZEEK_ROOT.parents[2]

FILES = {
    "dockerfile": ZEEK_ROOT / "Dockerfile",
    "sensor_zeek": ZEEK_ROOT / "scripts" / "sensor.zeek",
    "body_zeek": ZEEK_ROOT / "scripts" / "galaxy-body.zeek",
    "http_zeek": ZEEK_ROOT / "scripts" / "galaxy-http.zeek",
    "cmake": ZEEK_ROOT / "body-plugin" / "CMakeLists.txt",
    "bif": ZEEK_ROOT / "body-plugin" / "src" / "body.bif",
    "plugin_cc": ZEEK_ROOT / "body-plugin" / "src" / "Plugin.cc",
    "pump_cc": ZEEK_ROOT / "body-plugin" / "src" / "BodyPump.cc",
    "writer_h": ZEEK_ROOT / "body-plugin" / "src" / "BodyWriter.h",
    "writer_cc": ZEEK_ROOT / "body-plugin" / "src" / "BodyWriter.cc",
}

failures: list[str] = []


def read(path: Path) -> str:
    if not path.is_file():
        failures.append(f"missing file: {path}")
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def require(cond: bool, msg: str) -> None:
    if not cond:
        failures.append(msg)


def require_in(text: str, needle: str, msg: str) -> None:
    require(needle in text, f"{msg}: missing {needle!r}")


def require_re(text: str, pattern: str, msg: str, flags: int = 0) -> None:
    require(re.search(pattern, text, flags) is not None, f"{msg}: pattern {pattern!r} not found")


_REGEX_PREV_CHARS = set("=(,[{:;!&|?+-*%<>~^")
_REGEX_PREV_WORDS = {"return", "if", "while", "for", "in", "and", "or", "not",
                     "case", "switch"}


def _lex(text: str):
    """Yield (kind, value, start, end) for Zeek-ish code.

    kind is code/word/punct/space/string/regex/comment.  Slash is treated as a
    regex start only in expression position; division after an operand stays
    code.  This is intentionally a small lexer for the MIME helper subset.
    """
    i = 0
    n = len(text)
    prev_char = ""
    prev_word = ""
    while i < n:
        ch = text[i]
        if ch == "#":
            end = text.find("\n", i)
            if end < 0:
                end = n
            yield ("comment", text[i:end], i, end)
            i = end
            continue
        if ch == '"':
            j = i + 1
            escaped = False
            while j < n:
                cur = text[j]
                if escaped:
                    escaped = False
                elif cur == "\\":
                    escaped = True
                elif cur == '"':
                    j += 1
                    break
                j += 1
            yield ("string", text[i:j], i, j)
            prev_char, prev_word = "S", ""
            i = j
            continue
        if ch == "/" and (prev_char == "" or prev_char in _REGEX_PREV_CHARS or
                          prev_word in _REGEX_PREV_WORDS):
            j = i + 1
            escaped = False
            closed = False
            while j < n:
                cur = text[j]
                if escaped:
                    escaped = False
                elif cur == "\\":
                    escaped = True
                elif cur == "/":
                    j += 1
                    closed = True
                    break
                elif cur == "\n":
                    break
                j += 1
            if closed:
                yield ("regex", text[i:j], i, j)
                prev_char, prev_word = "R", ""
                i = j
                continue
        if ch.isspace():
            yield ("space", ch, i, i + 1)
            i += 1
            continue
        if ch.isalnum() or ch == "_":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            word = text[i:j]
            yield ("word", word, i, j)
            prev_char, prev_word = word[-1], word
            i = j
            continue
        yield ("punct", ch, i, i + 1)
        prev_char, prev_word = ch, ""
        i += 1


def masked_code(text: str) -> str:
    """Blank out strings/regex/comments while preserving offsets."""
    mask = list(text)
    for kind, _value, start, end in _lex(text):
        if kind in ("string", "regex", "comment"):
            for i in range(start, end):
                mask[i] = " "
    return "".join(mask)


def record_block(text: str, name: str) -> str:
    """Return the body of `type <name>: record { ... }` via brace counting."""
    masked = masked_code(text)
    match = re.search(rf"type\s+{re.escape(name)}\s*:\s*record\s*\{{", masked)
    if match is None:
        return ""
    start = match.end() - 1
    depth = 0
    for i in range(start, len(masked)):
        ch = masked[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
    return ""


def function_block(text: str, name: str) -> str:
    """Return the `{ ... }` body of `function <name>(...)` via brace counting."""
    masked = masked_code(text)
    match = re.search(rf"function\s+{re.escape(name)}\s*\(", masked)
    if match is None:
        return ""
    start = masked.find("{", match.end())
    if start < 0:
        return ""
    depth = 0
    for i in range(start, len(masked)):
        ch = masked[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
    return ""


def normalized_body_impl(block: str) -> str:
    """Normalize a body MIME helper for equality with its GalaxyHTTP twin.

    Comments/whitespace are dropped only in code; strings and regex literals
    are protected verbatim so `" "` vs `""` and `/ /` vs `/  /` cannot be
    masked.  body_* names/types are normalized to the GalaxyHTTP spelling.
    """
    literals: list[str] = []
    code: list[str] = []
    for kind, value, _start, _end in _lex(block):
        if kind in ("comment", "space"):
            continue
        if kind in ("string", "regex"):
            literals.append(value)
            code.append(f"\x00{len(literals) - 1}\x00")
        else:
            code.append(value)
    normalized = "".join(code)
    for old, new in (
        ("body_mime_", "mime_"),
        ("body_parse_int64", "mime_parse_int64"),
        ("BodyUint", "AtoiInt64"),
        ("body_int64_max", "mime_int64_max"),
        ("parse_body_content_range", "parse_content_range_length"),
        ("BodyContentRange", "ContentRangeParse"),
    ):
        normalized = normalized.replace(old, new)
    for index, literal in enumerate(literals):
        normalized = normalized.replace(f"\x00{index}\x00", literal)
    return normalized


def main() -> int:
    src = {name: read(path) for name, path in FILES.items()}

    # --- Dockerfile ---------------------------------------------------------
    dockerfile = src["dockerfile"]
    require_in(dockerfile, "FROM zeek/zeek:9.0.2 AS body-plugin-builder",
               "Dockerfile builder stage")
    require(dockerfile.count("FROM zeek/zeek:9.0.2") >= 2,
            "Dockerfile must keep the final image on zeek/zeek:9.0.2")
    require_re(dockerfile, r"apt-get install[^\n]*build-essential[^\n]*cmake|"
                           r"apt-get install[^\n]*cmake[^\n]*build-essential",
               "Dockerfile builder toolchain")
    require_in(dockerfile, "cmake --build", "Dockerfile CMake build")
    require_in(dockerfile, "cmake --install", "Dockerfile CMake install")
    require_in(dockerfile, "BRO_PLUGIN_INSTALL_ROOT", "Dockerfile plugin staging")
    require_in(dockerfile, "--plugin_dir", "Dockerfile zeek-config plugin dir")
    require_in(dockerfile, "COPY scripts/ /usr/local/zeek/share/zeek/site/",
               "Dockerfile site scripts copy")

    # --- CMake --------------------------------------------------------------
    cmake = src["cmake"]
    require_in(cmake, "include(ZeekPlugin)", "CMake ZeekPlugin include")
    require_in(cmake, "zeek_add_plugin(", "CMake zeek_add_plugin")
    require_in(cmake, "Galaxy Body", "CMake plugin name")
    require_in(cmake, "src/body.bif", "CMake BIF source")
    for source in ("src/Plugin.cc", "src/BodyWriter.cc", "src/BodyPump.cc"):
        require_in(cmake, source, f"CMake source {source}")

    # --- BIF surface --------------------------------------------------------
    bif = src["bif"]
    for fn in (
        "galaxy_body_configure",
        "galaxy_body_start",
        "galaxy_body_chunk",
        "galaxy_body_end",
        "galaxy_body_abort",
        "galaxy_body_last_error",
    ):
        require_re(bif, rf"function\s+{fn}%", f"BIF function {fn}")
    require_re(bif, r"event\s+galaxy_body_ack%\(body_id: string, status: string, body_ref: string,"
                    r"\s*sha256: string,\s*size: count, error: string, retryable: bool,"
                    r"\s*warnings: string%\);", "BIF galaxy_body_ack signature", re.S)
    require_re(bif, r"event\s+galaxy_body_ack_ext%\(.*?upload_attempts: count,.*?upload_ts: string,"
                    r"\s*encryption: string,\s*retention_class: string%\);",
               "BIF galaxy_body_ack_ext signature", re.S)
    for arg in ("path: string", "sensor_id: string", "queue_bytes: count",
                "queue_frames: count", "ack_timeout: interval"):
        require_in(bif, arg, f"BIF configure args ({arg})")
    # bifcl uses %( ... %) around the parameter list.  A zero-argument BIF is
    # %(%): (not %()), and `timeout` is a Zeek keyword.
    require("%(): " not in bif, "zero-argument BIF must use %(%): syntax, not %()")
    require(re.search(r"(?<![\w])timeout\s*:\s*interval", src["body_zeek"]) is None,
            "galaxy-body must not use reserved word 'timeout' as an identifier")
    require(re.search(r"(?m)^\s*continue\s*;", src["body_zeek"]) is None,
            "Zeek loops use 'next;', not 'continue;'")

    # --- C++ wire contract --------------------------------------------------
    writer_h = src["writer_h"]
    writer_cc = src["writer_cc"]
    for needle in ("kHeaderSize = 32", "kMaxBodyIdLen = 128",
                   "kMaxPayloadLen = 1u << 20", "kChunkHeaderLen = 12"):
        require_in(writer_h, needle, "BodyWriter constants")
    for member, value in (("FRAME_HELLO", 1), ("FRAME_BODY_START", 2),
                          ("FRAME_CHUNK", 3), ("FRAME_BODY_END", 4),
                          ("FRAME_ABORT", 5), ("FRAME_ACK", 6),
                          ("FRAME_HEARTBEAT", 7)):
        require_re(writer_h, rf"{member}\s*=\s*{value}\b", f"frame type {member}={value}")
    for needle in ("'G'", "'S'", "'C'", "'B'", "frame[4] = static_cast<char>(kFrameVersion)",
                   "PutU16(frame, 6, 0)", "PutU16(frame, 8,",
                   "PutU32(frame, 10,", "PutU64(frame, 14,", "PutU16(frame, 22,",
                   "PutU16(frame, 24, 0)", "frame += body_id", "frame += payload"):
        require_in(writer_cc, needle, "BodyWriter frame layout")
    require_in(writer_cc, "PutU64(payload, 0, offset)", "CHUNK offset u64")
    require_in(writer_cc, "PutU32(payload, 8,", "CHUNK data_len u32")
    require_in(writer_cc, "AF_UNIX", "UDS-only socket family")
    require("AF_INET" not in writer_cc and "AF_INET6" not in writer_cc,
            "M1 must not implement a TCP transport")
    for forbidden in ("fopen(", "std::ofstream", "open(", "O_CREAT"):
        require(forbidden not in writer_cc, f"body writer must not write files ({forbidden})")
    require_in(writer_cc, "ack_timeout", "ACK timeout handling")
    require_in(writer_cc, "ack_timeout\"", "ack_timeout result token")
    require_in(writer_cc, "transport_error", "transport_error result token")
    require_in(writer_cc, "queue_full", "queue_full result token")
    require("event_mgr" not in writer_cc, "writer thread must not call event_mgr")
    require_in(src["pump_cc"], "event_mgr.Enqueue", "main-thread event enqueue")
    require_in(src["pump_cc"], "DrainResults", "pump drains writer results")
    require_in(src["pump_cc"], "RegisterFd", "pump wakeup fd registration")
    require_in(src["pump_cc"], "::pipe(", "pump wakeup pipe")
    require_in(src["plugin_cc"], "pump_.Register()", "IOSource pump registration")
    require_in(src["plugin_cc"], "SetNotifyFd", "writer wakeup fd wiring")
    require_in(src["writer_h"], "SetNotifyFd(int fd)", "writer notify fd API")

    # --- galaxy-body.zeek ---------------------------------------------------
    body = src["body_zeek"]
    for load in ("@load base/protocols/http", "@load base/protocols/conn/removal-hooks",
                 "@load base/frameworks/cluster"):
        require_in(body, load, "galaxy-body @load")
    require_in(body, 'module GalaxyBody;', "galaxy-body module")
    require_in(body, '"/run/galaxy-sca/body.sock"', "default UDS path")
    for env in (
        "GALAXY_BODY_SOCKET",
        "GALAXY_BODY_MAX_BYTES",
        "GALAXY_BODY_CHUNK_BYTES",
        "GALAXY_BODY_QUEUE_BYTES",
        "GALAXY_BODY_QUEUE_FRAMES",
        "GALAXY_BODY_ACK_TIMEOUT",
        "GALAXY_BODY_ENABLE",
        "GALAXY_BODY_MAX_TRACKED_BODIES",
        "GALAXY_BODY_MAX_PARTS_PER_MESSAGE",
    ):
        require_in(body, env, f"env config {env}")
    require_in(body, 'fmt("gscb1|%s|%s|%d|%s|%d"', "body_id formula prefix/separators")
    require_in(body, 'is_orig ? "T" : "F"', "body_id is_orig canonicalization")
    require_in(body, "return sha256_hash(src);", "body_id uses Zeek hex sha256")
    require("bytestring_to_hexstr(sha256_hash" not in body,
            "sha256_hash already returns hex; do not double-encode body_id")
    require("bytestring_to_hexstr(raw)" not in body,
            "sha256_hash_finish already returns hex; do not double-encode")
    require_in(body, "sha256_hash_init()", "streaming SHA256 init")
    require_in(body, "sha256_hash_update", "streaming SHA256 update")
    require_in(body, "sha256_hash_finish", "streaming SHA256 finish")
    require_in(body, 'Log::Stream($columns=Info', "Log::Stream creation")
    require_in(body, '$path="http_body_meta"', "body_meta log path")
    require_in(body, "$max_field_string_bytes=65536", "Log::Stream field limit")
    require_in(body, "$max_total_string_bytes=1048576", "Log::Stream total limit")
    require_in(body, "$max_field_container_elements=32", "Log::Stream container limit")
    require_in(body, "$max_total_container_elements=64", "Log::Stream total container limit")
    require_in(body, "type Info: record", "body_meta record")
    info_block = record_block(body, "Info")
    require(bool(info_block), "body_meta Info record block not found")
    for field in (
        "schema_version", "body_id", "tx_key", "sensor_id", "uid", "trans_depth", "is_orig",
        "part_seq", "http_version", "method", "uri_raw", "status_code",
        "content_type", "content_encoding", "charset", "decoded",
        "started_ts", "done_ts", "declared_len", "size_decoded", "size_wire",
        "sha256", "body_scope", "complete", "truncated", "gap",
        "upload_status", "body_ref", "upload_error", "retryable", "warnings",
        "body_size_decoded", "body_sha256", "body_complete", "body_len_declared",
        "ack_ts", "encryption", "retention_class", "fuid", "filename",
        "declared_mime", "has_content_length", "final",
    ):
        require_re(info_block, rf"(?m)^\s*{field}:", f"body_meta Info field {field}")
    # P1-1 aliases are optional and must live in Info, not StartMeta/Runtime.
    for field in ("body_len_declared", "declared_len", "body_size_wire", "size_wire"):
        require_re(info_block,
                   rf"(?m)^\s*{field}:\s*count\s+&log\s+&optional;",
                   f"body_meta Info optional field {field}")
    for event in (
        "event http_request(",
        "event http_reply(",
        "event http_begin_entity(",
        "event http_end_entity(",
        "event http_entity_data(",
        "event http_header(",
        "event http_content_type(",
        "event http_message_done(",
    ):
        require_in(body, event, f"HTTP event handler {event}")
    for token in ("queue_full", "ack_timeout", "transport_error",
                  "body_scope_none", "not_configured", "oversize"):
        require_in(body, token, f"failure token {token}")
    require_in(body, "final = T;", "final row flag")
    require_in(body, "final = F;", "pending row flag")
    require_in(body, "manifest_key", "manifest key field")
    require_in(body, "x$body_scope = scope;", "body_scope in bodymeta/start meta")

    # --- P2/P3 regression invariants ---------------------------------------
    # P2-4: prefix is only set from real cap truncation, not declared CL.
    require("e$cl > max_body_bytes" not in body,
            "P2-4: declared CL must not set scope=prefix before real truncation")
    require_in(body, 'local scope = truncated ? "prefix" : rt$initial_scope;',
               "P2-4: final scope follows actual truncation")
    # P2-5: bounded completed body_id tombstone.
    for needle in ("completed_bodies", "completed_marks", "completed_body_ttl",
                   "max_completed_bodies", "duplicate body_id %s after final"):
        require_in(body, needle, "P2-5 completed body_id tombstone")
    # P2-6: explicit CL/gap evidence for top-level bodies and multipart leaves.
    for needle in ("declared_short", "gap_unattributed",
                   "rt$cl_comparable", "ce_is_passthrough"):
        require_in(body, needle, "P2-6 declared/gap evidence")
    # P2-12/P3-11: 206 effective length and response-side data fallback.
    for needle in ("parse_body_content_range", "body_effective_declared_len",
                   "body_declared_comparable", "content_range_invalid",
                   "body_is_container_ct", "deferred_start"):
        require_in(body, needle, "P2-12/P3-11 body framing")
    for needle in ("body_mime_first_token", "body_mime_after_first_token",
                   "body_parse_int64", "body_mime_skip_comments"):
        require_in(body, needle, "P2-3 MIME tokenizer alignment")
    require_in(body, "local tok = body_mime_first_token(value);",
               "P2-3 CL branch must use the MIME first token")
    require_in(body, "local rest = gsub(body_mime_after_first_token(value)",
               "P2-3 Content-Range must use the MIME remainder")
    require("parse_body_uint" not in body,
            "P2-3 old non-MIME CL/CR parser must stay removed")
    cl_branch = re.search(
        r'else if \( name == "CONTENT-LENGTH" \).*?'
        r'else if \( name == "CONTENT-RANGE" \)', body, re.S)
    require(cl_branch is not None, "P2-3 CONTENT-LENGTH branch not found")
    require("strip(value)" not in cl_branch.group(0),
            "P2-3 CL parsing must not fall back to raw strip()")
    require_in(body, "return e$eff_seen && ! e$cl_last_bad;",
               "P2-2 comparable includes parsed numeric-prefix CL tokens")

    # P2-3 drift guard: body MIME helpers must stay function-equivalent to
    # GalaxyHTTP's implementation (comments/whitespace/type names normalized).
    # Negative self-test: whitespace inside string/regex literals must be
    # preserved, comments must be removed before literal handling, and braces
    # inside literals must not affect block extraction.
    require(normalized_body_impl('{ return ch == " "; }') !=
            normalized_body_impl('{ return ch == ""; }'),
            "P2-3 drift guard normalizes inside string literals")
    require(normalized_body_impl('{ x == / /; }') !=
            normalized_body_impl('{ x == /  /; }'),
            "P2-3 drift guard normalizes inside regex literals")
    require(normalized_body_impl('{ x; } # "comment') ==
            normalized_body_impl('{ x; }'),
            "P2-3 drift guard mishandles quotes inside comments")
    require(normalized_body_impl('{ x = "#"; }') !=
            normalized_body_impl('{ x = ""; }'),
            "P2-3 drift guard treats '#' inside strings as a comment")
    sample_block = function_block(
        'function x() { local s = "}"; return s; }', "x")
    require(sample_block == '{ local s = "}"; return s; }',
            "P2-3 function_block counts braces inside string literals")
    http = src["http_zeek"]
    for body_name, http_name in (
        ("body_mime_is_lws", "mime_is_lws"),
        ("body_mime_is_tspecial", "mime_is_tspecial"),
        ("body_mime_is_token_char", "mime_is_token_char"),
        ("body_mime_skip_comments", "mime_skip_comments"),
        ("body_mime_skip_lws_comments", "mime_skip_lws_comments"),
        ("body_mime_first_token", "mime_first_token"),
        ("body_mime_after_first_token", "mime_after_first_token"),
        ("body_parse_int64", "mime_parse_int64"),
        ("parse_body_content_range", "parse_content_range_length"),
    ):
        body_impl = normalized_body_impl(function_block(body, body_name))
        http_impl = normalized_body_impl(function_block(http, http_name))
        require(bool(body_impl) and bool(http_impl),
                f"P2-3 tokenizer function missing ({body_name}/{http_name})")
        require(body_impl == http_impl,
                f"P2-3 tokenizer drift: {body_name} != {http_name}")

    for body_type, http_type in (("BodyUint", "AtoiInt64"),
                                 ("BodyContentRange", "ContentRangeParse")):
        body_def = normalized_body_impl(record_block(body, body_type))
        http_def = normalized_body_impl(record_block(http, http_type))
        require(bool(body_def) and bool(http_def),
                f"P2-3 record type missing ({body_type}/{http_type})")
        require(body_def == http_def,
                f"P2-3 record drift: {body_type} != {http_type}")
    require_in(body, "rt$produced_size < rt$declared_len",
               "P2-12 complete comparison uses delivered bytes")
    require_in(body, 'to_lower(m$method) == "head"',
               "HEAD method matching must be case-insensitive")
    require_in(body, 'to_lower(m$method) == "connect"',
               "CONNECT method matching must be case-insensitive")
    require_in(body, "global ack_timeout_seconds: count = 660",
               "P3-6 ACK timeout default must cover uploader body-timeout")
    require_in(writer_cc, "std::min(1800.0", "P3-6 ACK timeout maximum")
    for needle in ("kStartupGrace", "rt.preconnect = true",
                   "connected_once_", "P3-7"):
        require_in(writer_cc, needle, "P3-7 startup preconnect grace")
    require_in(writer_h, "GALAXY_BODY_TEST", "P3-7 test accessor hook")
    require_in(cmake, "galaxy_body_writer_test", "P3-7 BodyWriter behavior test")
    require_in(cmake, "GALAXY_BODY_TEST", "P3-7 test compile definition")
    require_in(dockerfile, "ctest --test-dir /build/body-plugin",
               "P3-7 BodyWriter tests must run during the image build")
    require_in(body, "sub_bytes(rt$merge_buf, chunk_bytes + 1",
               "P3-24 merge buffer uses 1-based sub_bytes offset")
    # P3-4: both sensors normalize '|' so the body_id separator cannot collide.
    require_in(body, r'gsub(sensor_id, /\|/, "-")',
               "P3-4 sensor_id '|' normalization")
    require_in(writer_cc, "Keep the wire slot until the uploader ACKs",
               "P2-9 wire slot held until ACK")
    require_in(writer_cc, "Do NOT release active_ here",
               "P2-9 BODY_END does not release active")
    require_re(writer_cc,
               r"void BodyWriter::CheckAckTimeouts\(\)\s*\{.*?DisconnectLocked\(\);",
               "P2-9 ACK timeout closes the connection instead of starting another body",
               re.S)

    code_lines = [
        line for line in body.splitlines()
        if not line.lstrip().startswith(("#", "##"))
    ]
    body_code = "\n".join(code_lines)
    require("Files::ANALYZER_EXTRACT" not in body_code,
            "M1 must not enable Files::ANALYZER_EXTRACT")
    require("http_body_chunk" not in body_code,
            "M1 full body must not be double-written through http_body_chunk")
    require("Files::" not in body_code, "body path must not use the Files framework")
    require_in(body, "Cluster::local_node_type() != Cluster::WORKER",
               "cluster worker gate")
    require_in(body, '"HTTP/1.0"', "HTTP/1.0 version gate")
    require_in(body, '"HTTP/1.1"', "HTTP/1.1 version gate")

    # --- sensor.zeek --------------------------------------------------------
    sensor = src["sensor_zeek"]
    require_re(sensor, r"(?m)^@load\s+\./galaxy-body\s*$", "sensor.zeek @load ./galaxy-body")

    # --- optional cross-check against the uploader contract -----------------
    go_proto = REPO_ROOT / "sensor" / "console" / "internal" / "uploader" / "protocol.go"
    if go_proto.is_file():
        gp = go_proto.read_text(encoding="utf-8", errors="replace")
        require_in(gp, '"GSCB"', "Go uploader magic")
        require_in(gp, "FrameHeaderSize = 32", "Go uploader header size")
        for member, value in (("FrameHello", 1), ("FrameBodyStart", 2),
                              ("FrameChunk", 3), ("FrameBodyEnd", 4),
                              ("FrameAbort", 5), ("FrameAck", 6),
                              ("FrameHeartbeat", 7)):
            require_re(gp, rf"{member}\s+FrameType\s*=\s*{value}\b",
                       f"Go uploader frame type {member}={value}")

    if failures:
        print("galaxy-body static check: FAIL", file=sys.stderr)
        for failure in failures:
            print(f"  - {failure}", file=sys.stderr)
        return 1

    print("galaxy-body static check: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())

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
        require_re(body, rf"(?m)^\s*{field}:", f"body_meta field {field}")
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
    for needle in ("declared_short", "declared_exceeded", "gap_unattributed",
                   "rt$cl_comparable", "ce_is_passthrough", "cl_is_exact"):
        require_in(body, needle, "P2-6 declared/gap evidence")
    # P2-12/P3-11: 206 effective length and response-side data fallback.
    for needle in ("parse_body_content_range", "body_effective_declared_len",
                   "body_declared_comparable", "content_range_invalid",
                   "body_is_container_ct", "deferred_start"):
        require_in(body, needle, "P2-12/P3-11 body framing")
    for needle in ("body_mime_first_token", "body_mime_after_first_token",
                   "body_parse_int64", "body_mime_skip_comments"):
        require_in(body, needle, "P2-3 MIME tokenizer alignment")
    require_in(body, "rt$produced_size < rt$declared_len",
               "P2-12 complete comparison uses delivered bytes")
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

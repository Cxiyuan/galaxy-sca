#!/usr/bin/env python3
"""Fake Galaxy body uploader for the Zeek->UDS integration fixture.

Implements the frozen GSCB protocol (32-byte header, HELLO/START/CHUNK/END/
ABORT/ACK) over a UNIX socket.  It records every completed body as JSONL so
the integration check can compare body_meta against bytes actually received.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import socket
import struct
import sys
import time

HEADER = struct.Struct(">4sBBHHIQHH6s")
MAGIC = b"GSCB"
VERSION = 1
TYPE_HELLO = 1
TYPE_START = 2
TYPE_CHUNK = 3
TYPE_END = 4
TYPE_ABORT = 5
TYPE_ACK = 6
TYPE_HEARTBEAT = 7

stop = False


def on_signal(_signum, _frame):
    global stop
    stop = True


def read_exact(conn: socket.socket, n: int) -> bytes | None:
    data = bytearray()
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            return None
        data.extend(chunk)
    return bytes(data)


def read_frame(conn: socket.socket):
    header = read_exact(conn, HEADER.size)
    if header is None:
        return None
    magic, version, ftype, flags, header_len, payload_len, seq, body_id_len, reserved, reserved2 = (
        HEADER.unpack(header)
    )
    if magic != MAGIC or version != VERSION:
        raise ValueError("bad frame magic/version")
    if header_len != HEADER.size + body_id_len or body_id_len > 128 or payload_len > (1 << 20):
        raise ValueError("bad frame lengths")
    body_id = read_exact(conn, body_id_len)
    payload = read_exact(conn, payload_len)
    if body_id is None or payload is None:
        return None
    return ftype, seq, body_id, payload


def build_frame(ftype: int, seq: int, body_id: bytes, payload: bytes) -> bytes:
    header = HEADER.pack(
        MAGIC, VERSION, ftype, 0, HEADER.size + len(body_id), len(payload),
        seq, len(body_id), 0, b"\0" * 6,
    )
    return header + body_id + payload


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("socket_path")
    parser.add_argument("summary_path")
    args = parser.parse_args()

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    try:
        os.unlink(args.socket_path)
    except FileNotFoundError:
        pass
    os.makedirs(os.path.dirname(args.socket_path) or ".", exist_ok=True)

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(args.socket_path)
    os.chmod(args.socket_path, 0o660)
    srv.listen(4)
    srv.settimeout(0.5)

    summary = open(args.summary_path, "a", encoding="utf-8", buffering=1)
    connections = 0

    def record(record: dict) -> None:
        record["ts"] = time.time()
        summary.write(json.dumps(record, separators=(",", ":")) + "\n")
        summary.flush()

    try:
        while not stop:
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue

            connections += 1
            conn.settimeout(0.5)
            reply_seq = 0
            bodies: dict[bytes, dict] = {}
            last_seq = 0
            try:
                while not stop:
                    try:
                        frame = read_frame(conn)
                    except socket.timeout:
                        continue
                    if frame is None:
                        break
                    ftype, seq, body_id, payload = frame
                    if last_seq and seq != last_seq + 1:
                        record({"event": "bad_seq", "seq": seq, "expected": last_seq + 1})
                    last_seq = seq

                    if ftype == TYPE_HELLO:
                        continue
                    if ftype == TYPE_START:
                        try:
                            meta = json.loads(payload)
                        except json.JSONDecodeError:
                            meta = {}
                        bodies[body_id] = {
                            "data": bytearray(),
                            "chunks": 0,
                            "meta": meta,
                        }
                        continue
                    if ftype == TYPE_CHUNK:
                        if body_id not in bodies:
                            record({"event": "chunk_without_start",
                                    "body_id": body_id.decode("ascii", "replace")})
                            continue
                        if len(payload) < 12:
                            record({"event": "short_chunk",
                                    "body_id": body_id.decode("ascii", "replace")})
                            continue
                        offset = struct.unpack(">Q", payload[:8])[0]
                        data_len = struct.unpack(">I", payload[8:12])[0]
                        data = payload[12:]
                        session = bodies[body_id]
                        if data_len != len(data):
                            record({"event": "chunk_len_mismatch",
                                    "body_id": body_id.decode("ascii", "replace"),
                                    "data_len": data_len, "payload": len(data)})
                        if offset != len(session["data"]):
                            record({"event": "offset_mismatch",
                                    "body_id": body_id.decode("ascii", "replace"),
                                    "offset": offset, "expected": len(session["data"])})
                        session["data"].extend(data)
                        session["chunks"] += 1
                        continue
                    if ftype == TYPE_END:
                        session = bodies.pop(body_id, None)
                        if session is None:
                            record({"event": "end_without_start",
                                    "body_id": body_id.decode("ascii", "replace")})
                            continue
                        try:
                            end = json.loads(payload)
                        except json.JSONDecodeError:
                            end = {}
                        data = bytes(session["data"])
                        sha = hashlib.sha256(data).hexdigest()
                        status = "stored"
                        error = ""
                        if end.get("offset") != len(data) or end.get("decoded_size") != len(data):
                            status = "failed"
                            error = "end_size_mismatch"
                        elif end.get("body_sha256") != sha:
                            status = "failed"
                            error = "end_sha256_mismatch"
                        elif (not end.get("complete") or end.get("truncated") or
                              int(end.get("gap", 0)) > 0 or end.get("error")):
                            status = "partial"
                            error = str(end.get("error") or "incomplete")
                        body_ref = f"s3://test-bucket/{body_id.decode('ascii', 'replace')}.bin"
                        ack = {
                            "body_id": body_id.decode("ascii", "replace"),
                            "status": status,
                            "body_ref": body_ref,
                            "sha256": sha,
                            "size": len(data),
                            "error": error,
                            "retryable": False,
                            "warnings": "",
                            "body_bucket": "test-bucket",
                            "body_key": body_id.decode("ascii", "replace") + ".bin",
                            "manifest_bucket": "test-bucket",
                            "manifest_key": "v1/manifests/" + body_id.decode("ascii", "replace") + ".json",
                            "upload_ts": time.strftime("%Y-%m-%dT%H:%M:%S.000000000Z", time.gmtime()),
                        }
                        payload_out = json.dumps(ack, separators=(",", ":")).encode()
                        reply_seq += 1
                        conn.sendall(build_frame(TYPE_ACK, reply_seq, body_id, payload_out))
                        record({
                            "event": "body",
                            "body_id": ack["body_id"],
                            "size": len(data),
                            "sha256": sha,
                            "chunks": session["chunks"],
                            "status": status,
                            "error": error,
                            "end_complete": bool(end.get("complete")),
                            "end_truncated": bool(end.get("truncated")),
                            "end_gap": int(end.get("gap", 0)),
                            "end_error": str(end.get("error") or ""),
                        })
                        continue
                    if ftype == TYPE_ABORT:
                        reason = ""
                        try:
                            reason = json.loads(payload).get("reason", "")
                        except json.JSONDecodeError:
                            pass
                        bodies.pop(body_id, None)
                        record({"event": "abort",
                                "body_id": body_id.decode("ascii", "replace"),
                                "reason": str(reason)})
                        continue
                    if ftype == TYPE_HEARTBEAT:
                        continue
                    record({"event": "unknown_type", "type": ftype})
            except Exception as exc:  # noqa: BLE001 - report and keep accepting
                record({"event": "connection_error", "error": repr(exc)})
            finally:
                conn.close()
    finally:
        srv.close()
        try:
            os.unlink(args.socket_path)
        except FileNotFoundError:
            pass
        summary.close()

    print(f"fake_uploader: connections={connections}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

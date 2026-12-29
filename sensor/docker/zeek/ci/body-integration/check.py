#!/usr/bin/env python3
"""Assertions for the live-loopback Zeek -> fake uploader integration test."""

from __future__ import annotations

import json
import sys
from pathlib import Path

PREFIX = "/galaxy-body"


def load_jsonl(path: Path) -> list[dict]:
    rows: list[dict] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        rows.append(json.loads(line))
    return rows


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def flags(row: dict) -> list[str]:
    return [str(v) for v in (row.get("suspicious_flags") or [])]


def row_uri(row: dict) -> str:
    # body_meta rows carry uri_raw; http_ext rows only carry uri_path_raw.
    return str(row.get("uri_raw") or row.get("uri_path_raw") or "")


def body_final(body: list[dict]) -> list[dict]:
    return [r for r in body if r.get("final") is True and
            row_uri(r).startswith(PREFIX)]


def one_uri(rows: list[dict], uri: str, is_orig: bool | None = None,
            part_seq: int | None = None) -> dict:
    matches = [r for r in rows if row_uri(r) == uri]
    if is_orig is not None:
        matches = [r for r in matches if bool(r.get("is_orig")) is is_orig]
    if part_seq is not None:
        matches = [r for r in matches if int(r.get("part_seq", -1)) == part_seq]
    require(len(matches) == 1, f"{uri}: expected one row, got {len(matches)}")
    return matches[0]


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: check.py <workdir>", file=sys.stderr)
        return 2
    root = Path(sys.argv[1])
    out = root / "out"
    http = load_jsonl(out / "http.log")
    ext = load_jsonl(out / "http_ext.log")
    body = body_final(load_jsonl(out / "http_body_meta.log"))
    uploads = load_jsonl(root / "uploader.jsonl")

    # Fake uploader protocol/transport must be clean.
    for record in uploads:
        event = record.get("event")
        require(event in ("body", "abort"),
                f"uploader unexpected event: {record}")
        if event == "abort":
            raise AssertionError(f"uploader saw ABORT: {record}")
    bodies = {r["body_id"]: r for r in uploads if r.get("event") == "body"}
    require(len(bodies) == len(body),
            f"uploader bodies {len(bodies)} != body_meta final rows {len(body)}")

    # Every final body must have a matching uploader record and vice versa.
    for row in body:
        bid = row.get("body_id")
        require(bid in bodies, f"{bid}: no uploader record")
        up = bodies[bid]
        require(up["status"] in ("stored", "partial"),
                f"{bid}: uploader status {up['status']}")
        require(up["status"] == row.get("upload_status"),
                f"{bid}: uploader {up['status']} != body_meta {row.get('upload_status')}")
        require(int(up["size"]) == int(row.get("body_size_decoded", -1)),
                f"{bid}: uploader size {up['size']} != body_meta {row.get('body_size_decoded')}")
        require(up["sha256"] == row.get("body_sha256"),
                f"{bid}: uploader sha != body_meta sha")
        require(row.get("schema_version") == "galaxy-body-m1",
                f"{bid}: bad schema_version")

    # Empty response body.
    row = one_uri(body, PREFIX + "/empty", is_orig=False)
    require(row.get("body_len_declared") == 0 and row.get("body_size_decoded") == 0,
            "/empty: expected zero declared/decoded")
    require(row.get("body_complete") is True and row.get("upload_status") == "stored",
            "/empty: expected complete stored")

    # Clean FIN short Content-Length.
    row = one_uri(body, PREFIX + "/short", is_orig=False)
    require(row.get("body_len_declared") == 100, "/short: declared != 100")
    require(row.get("body_size_decoded") == 40, "/short: decoded != 40")
    require(row.get("body_complete") is False, "/short: complete != false")
    require(row.get("gap") == 60, f"/short: gap {row.get('gap')} != 60")
    require("declared_short" in (row.get("warnings") or []), "/short: missing declared_short")
    require(row.get("upload_status") == "partial", "/short: upload != partial")
    e = one_uri(ext, PREFIX + "/short")
    require("resp_body_declared_short" in flags(e), "/short: ext short missing")
    require(e.get("resp_body_complete") is False, "/short: ext complete != false")

    # gzip: decoded body stored, CE recorded.
    row = one_uri(body, PREFIX + "/gzip", is_orig=False)
    require(row.get("decoded") is True, "/gzip: decoded != true")
    require("gzip" in str(row.get("content_encoding", "")).lower(),
            "/gzip: content_encoding missing")
    require(row.get("body_size_decoded") == 1000, "/gzip: decoded size != 1000")
    require(row.get("body_complete") is True and row.get("upload_status") == "stored",
            "/gzip: expected complete stored")

    # >64KiB body exercises flush_chunks with multiple CHUNK frames.
    row = one_uri(body, PREFIX + "/big", is_orig=False)
    require(row.get("body_size_decoded") == 100000, "/big: size != 100000")
    require(row.get("body_complete") is True and row.get("upload_status") == "stored",
            "/big: expected complete stored")
    up = bodies[row["body_id"]]
    require(int(up.get("chunks", 0)) >= 2,
            f"/big: expected >=2 CHUNK frames, got {up.get('chunks')}")

    # 206 short body: effective declared 100, delivered 50.
    row = one_uri(body, PREFIX + "/partial", is_orig=False)
    require(row.get("body_len_declared") == 100, "/partial: declared != 100")
    require(row.get("body_size_decoded") == 50, "/partial: decoded != 50")
    require(row.get("body_complete") is False, "/partial: complete != false")
    require(row.get("gap") == 50, f"/partial: gap {row.get('gap')} != 50")
    require(row.get("upload_status") == "partial", "/partial: upload != partial")
    e = one_uri(ext, PREFIX + "/partial")
    require("resp_body_declared_short" in flags(e), "/partial: ext short missing")

    # Normal response body.
    row = one_uri(body, PREFIX + "/normal", is_orig=False)
    require(row.get("body_size_decoded") == 5 and row.get("body_complete") is True,
            "/normal: expected size5 complete")

    # Multipart request: two leaf part bodies.
    for part_seq, size in ((1, 8), (2, 10)):
        row = one_uri(body, PREFIX + "/multipart", is_orig=True, part_seq=part_seq)
        require(row.get("body_size_decoded") == size,
                f"/multipart part{part_seq}: size != {size}")
        require(row.get("body_complete") is True and row.get("upload_status") == "stored",
                f"/multipart part{part_seq}: expected complete stored")
    row = one_uri(body, PREFIX + "/multipart", is_orig=False)
    require(row.get("body_size_decoded") == 2, "/multipart response: size != 2")

    # Early 413: request body short, response body stored.
    row = one_uri(body, PREFIX + "/early", is_orig=True)
    require(row.get("body_len_declared") == 1000, "/early req: declared != 1000")
    require(row.get("body_size_decoded") == 100, "/early req: decoded != 100")
    require(row.get("body_complete") is False, "/early req: complete != false")
    require(row.get("gap") == 900, f"/early req: gap {row.get('gap')} != 900")
    require(row.get("upload_status") == "partial", "/early req: upload != partial")
    row = one_uri(body, PREFIX + "/early", is_orig=False)
    require(row.get("body_size_decoded") == 5 and row.get("body_complete") is True,
            "/early resp: expected size5 complete")

    # HTTP transactions must exist for all fixture routes.
    uris = {str(r.get("uri_raw")) for r in http}
    for suffix in ("/empty", "/short", "/gzip", "/big", "/partial", "/normal",
                   "/multipart", "/early"):
        require(PREFIX + suffix in uris, f"missing http.log row for {suffix}")

    print("body integration: OK")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except AssertionError as exc:
        print(f"body integration: FAIL: {exc}", file=sys.stderr)
        sys.exit(1)

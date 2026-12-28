#!/usr/bin/env python3
"""Assertions for the Zeek HTTP framing fixture (205/206/101/Content-Range)."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def load(path: Path) -> list[dict]:
    rows: list[dict] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        rows.append(json.loads(line))
    return rows


def by_uid(rows: list[dict], uid: str, final: bool | None = None) -> list[dict]:
    out = [r for r in rows if r.get("uid") == uid]
    if final is not None:
        out = [r for r in out if bool(r.get("final")) is final]
    return out


def one(rows: list[dict], uid: str, what: str, final: bool | None = None) -> dict:
    matches = by_uid(rows, uid, final)
    if len(matches) != 1:
        raise AssertionError(f"{uid}: expected one {what}, got {len(matches)}")
    return matches[0]


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def header_names(row: dict) -> list[str]:
    return [str(v).upper() for v in (row.get("server_header_names") or [])]


def flags(row: dict) -> list[str]:
    return [str(v) for v in (row.get("suspicious_flags") or [])]


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: check.py <out-dir>", file=sys.stderr)
        return 2
    out = Path(sys.argv[1])
    http = load(out / "http.log")
    ext = load(out / "http_ext.log")
    body = load(out / "http_body_meta.log")

    # 205 CL:0: zero-byte body object, protocol complete.
    e = one(ext, "C205CL0", "http_ext row")
    b = one(body, "C205CL0", "body_meta final", final=True)
    require(e.get("resp_body_len_declared") == 0, "205 CL:0 ext declared != 0")
    require(e.get("resp_body_complete") is True, "205 CL:0 ext complete != true")
    require(b.get("body_len_declared") == 0, "205 CL:0 body declared != 0")
    require(b.get("body_complete") is True, "205 CL:0 body complete != true")

    # 205 CL:5, zero delivered: declared-short on both sides.
    e = one(ext, "C205CL5", "http_ext row")
    b = one(body, "C205CL5", "body_meta final", final=True)
    require(e.get("resp_body_len_declared") == 5, "205 CL:5 ext declared != 5")
    require("resp_body_declared_short" in flags(e), "205 CL:5 ext not declared_short")
    require(e.get("resp_body_complete") is False, "205 CL:5 ext complete != false")
    require(b.get("body_len_declared") == 5, "205 CL:5 body declared != 5")
    require(b.get("body_complete") is False, "205 CL:5 body complete != false")
    require(b.get("gap") == 5, f"205 CL:5 body gap {b.get('gap')} != 5")

    # 206 CL:100 + range 0-199/1000, 200 delivered: effective 200 on both sides.
    e = one(ext, "C206CL100R200", "http_ext row")
    b = one(body, "C206CL100R200", "body_meta final", final=True)
    require(e.get("resp_body_len_declared") == 200, "206 CL<range ext declared != 200")
    require(e.get("resp_body_complete") is True, "206 CL<range ext complete != true")
    require(b.get("body_len_declared") == 200, "206 CL<range body declared != 200")
    require(b.get("has_content_length") is True, "206 CL<range body has_cl != true")
    require(b.get("body_complete") is True, "206 CL<range body complete != true")

    # 206 CL == range.
    e = one(ext, "C206CLEQR200", "http_ext row")
    b = one(body, "C206CLEQR200", "body_meta final", final=True)
    require(e.get("resp_body_len_declared") == 200, "206 CL==range ext declared != 200")
    require(e.get("resp_body_complete") is True, "206 CL==range ext complete != true")
    require(b.get("body_len_declared") == 200, "206 CL==range body declared != 200")
    require(b.get("body_complete") is True, "206 CL==range body complete != true")

    # 206 no CL + range 200, 100 delivered: effective 200, short on both sides.
    e = one(ext, "C206NOCLSHORT", "http_ext row")
    b = one(body, "C206NOCLSHORT", "body_meta final", final=True)
    require(e.get("resp_body_len_declared") == 200, "206 no-CL ext declared != 200")
    require("resp_body_declared_short" in flags(e), "206 no-CL ext not declared_short")
    require(e.get("resp_body_complete") is False, "206 no-CL ext complete != false")
    require(b.get("body_len_declared") == 200, "206 no-CL body declared != 200")
    require(b.get("has_content_length") is False, "206 no-CL has_cl != false")
    require(b.get("body_complete") is False, "206 no-CL body complete != false")
    require(b.get("gap") == 100, f"206 no-CL body gap {b.get('gap')} != 100")
    require("declared_short" in (b.get("warnings") or []),
            "206 no-CL body missing declared_short warning")

    # 206 invalid range: framing unverified + body incomplete.
    e = one(ext, "C206INVALID", "http_ext row")
    b = one(body, "C206INVALID", "body_meta final", final=True)
    require("resp_body_framing_unverified" in flags(e),
            "206 invalid ext framing_unverified missing")
    require(e.get("resp_body_complete") is False, "206 invalid ext complete != false")
    require(b.get("body_complete") is False, "206 invalid body complete != false")
    require("content_range_invalid" in (b.get("warnings") or []),
            "206 invalid body missing content_range_invalid warning")

    # 100/103 -> 101: final header-name vector only contains 101 headers.
    for uid in ("C100TO101", "C103TO101"):
        row = one([r for r in http if r.get("uid") == uid], uid, "http.log row")
        names = header_names(row)
        require(any("UPGRADE" in n for n in names), f"{uid}: UPGRADE missing")
        require(not any("X-EARLY" in n for n in names), f"{uid}: X-EARLY leaked")
    row = one(http, "C101ONLY", "http.log row")
    names = header_names(row)
    require(any("UPGRADE" in n for n in names), "C101ONLY: UPGRADE missing")
    require(any("SEC-WEBSOCKET-ACCEPT" in n for n in names),
            "C101ONLY: Sec-WebSocket-Accept missing")

    # 100 -> 200: final row must not contain early-hint headers.
    row = one(http, "C100TO200", "http.log row")
    require(not any("X-EARLY" in n for n in header_names(row)),
            "C100TO200: X-EARLY leaked into final row")

    # P3-11: missing http_content_type still yields a body.
    b = one(body, "CNOCT200", "body_meta final", final=True)
    require(b.get("body_complete") is True, "CNOCT200: body complete != true")
    require("deferred_start" in (b.get("warnings") or []),
            "CNOCT200: missing deferred_start warning")

    print("framing fixture: OK")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except AssertionError as exc:
        print(f"framing fixture: FAIL: {exc}", file=sys.stderr)
        sys.exit(1)

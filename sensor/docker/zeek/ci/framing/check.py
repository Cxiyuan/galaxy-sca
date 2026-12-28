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

    # P3-11 exclusions: neither a multipart Content-Type header nor a no-body
    # status may start a fallback body.
    for uid in ("CNOCTMULTIPART", "CNOCT204"):
        require(by_uid(body, uid, final=True) == [],
                f"{uid}: unexpected body_meta row")

    # P3-25: L1 keeps raw CL while ext uses the effective 206 length.
    row = one(http, "C206CL100R200", "http.log row")
    require(row.get("content_length_resp") == 100,
            "C206CL100R200: L1 content_length_resp != raw 100")
    e = one(ext, "C206CL100R200", "http_ext row")
    require(e.get("resp_body_len_declared") == 200,
            "C206CL100R200: ext declared != effective 200")
    require("resp_content_range_mismatch" in flags(e),
            "C206CL100R200: missing resp_content_range_mismatch")
    row = one(http, "C206NOCLSHORT", "http.log row")
    require("content_length_resp" not in row,
            "C206NOCLSHORT: L1 raw CL unexpectedly present")
    e = one(ext, "C206CLEQR200", "http_ext row")
    require("resp_content_range_mismatch" not in flags(e),
            "C206CLEQR200: unexpected resp_content_range_mismatch")

    # P2-15: valid range + malformed CL is order-dependent on HTTP.cc; both
    # sides must be conservative and agree.
    for uid, declared in (("C206CRBADCL", 0), ("C206BADCLCR", 200)):
        e = one(ext, uid, "http_ext row")
        b = one(body, uid, "body_meta final", final=True)
        row = one(http, uid, "http.log row")
        require(row.get("content_length_resp") == 0,
                f"{uid}: L1 content_length_resp != 0 for bad CL")
        require(e.get("resp_body_len_declared") == declared,
                f"{uid}: ext declared {e.get('resp_body_len_declared')} != {declared}")
        require(b.get("body_len_declared") == declared,
                f"{uid}: body declared {b.get('body_len_declared')} != {declared}")
        require(e.get("resp_body_complete") is False,
                f"{uid}: ext complete != false")
        require(b.get("body_complete") is False,
                f"{uid}: body complete != false")
        require("resp_content_range_ambiguous" in flags(e),
                f"{uid}: ext missing resp_content_range_ambiguous")
        require("content_range_ambiguous" in (b.get("warnings") or []),
                f"{uid}: body missing content_range_ambiguous warning")

    # P3-23: tab between byte unit and range is invalid on both sides.
    e = one(ext, "C206TABCR", "http_ext row")
    b = one(body, "C206TABCR", "body_meta final", final=True)
    require("resp_body_framing_unverified" in flags(e),
            "C206TABCR: ext framing_unverified missing")
    require(e.get("resp_body_complete") is False,
            "C206TABCR: ext complete != false")
    require(b.get("body_complete") is False,
            "C206TABCR: body complete != false")
    require("content_range_invalid" in (b.get("warnings") or []),
            "C206TABCR: body content_range_invalid missing")

    # P3-24: >64 KiB body still completes with the effective declared length.
    e = one(ext, "C206BIG100K", "http_ext row")
    b = one(body, "C206BIG100K", "body_meta final", final=True)
    require(e.get("resp_body_len_declared") == 100000,
            "C206BIG100K: ext declared != 100000")
    require(e.get("resp_body_complete") is True,
            "C206BIG100K: ext complete != true")
    require(b.get("body_len_declared") == 100000,
            "C206BIG100K: body declared != 100000")
    require(b.get("body_complete") is True,
            "C206BIG100K: body complete != true")

    # P2-3: body and HTTP tokenizers agree on MIME comments/tokens.
    for uid, declared in (("C206COMMENTCL", 200),
                          ("C206COMMENTCR", 200),
                          ("C206TOKENCL", 1000),
                          ("C206NEGZEROCL", 200)):
        e = one(ext, uid, "http_ext row")
        b = one(body, uid, "body_meta final", final=True)
        require(e.get("resp_body_len_declared") == declared,
                f"{uid}: ext declared {e.get('resp_body_len_declared')} != {declared}")
        require(b.get("body_len_declared") == declared,
                f"{uid}: body declared {b.get('body_len_declared')} != {declared}")
        require(e.get("resp_body_complete") is True,
                f"{uid}: ext complete != true")
        require(b.get("body_complete") is True,
                f"{uid}: body complete != true")
        require("resp_content_range_ambiguous" not in flags(e),
                f"{uid}: unexpected ambiguous flag")

    # Token-less CL: absent from L1/ext; body sees no declared length.
    row = one(http, "C200COMMENTCL", "http.log row")
    require("content_length_resp" not in row,
            "C200COMMENTCL: L1 raw CL unexpectedly present")
    e = one(ext, "C200COMMENTCL", "http_ext row")
    require("resp_body_len_declared" not in e,
            "C200COMMENTCL: ext declared unexpectedly present")
    b = one(body, "C200COMMENTCL", "body_meta final", final=True)
    require(b.get("body_len_declared") == 0,
            "C200COMMENTCL: body declared != 0")
    require(b.get("has_content_length") is True,
            "C200COMMENTCL: has_content_length != true")
    require(b.get("body_complete") is True,
            "C200COMMENTCL: body complete != true")

    print("framing fixture: OK")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except AssertionError as exc:
        print(f"framing fixture: FAIL: {exc}", file=sys.stderr)
        sys.exit(1)

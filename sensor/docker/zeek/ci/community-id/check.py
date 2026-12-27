#!/usr/bin/env python3
"""Community ID v1 checks for the Zeek sensor image.

The checker has two independent jobs:

1. Fixture/reference validation (always runs):
   - verify SHA-256 of every fixture file;
   - verify a small standard-library reimplementation of Community ID v1
     against *every* row of the upstream baselines (seed 0 and seed 1);
   - select the v1 strict-support set from the baselines and from
     expected_seed7.json: TCP/UDP with distinct endpoints plus bidirectional
     ICMPv4/ICMPv6 echo, exactly 5 unique flows / 10 directional rows.

2. Zeek output validation (when RUN_DIR is given):
   - seed 0/1/7 conn.log rows must match the official baseline / derived
     expected values for the strict set, matched by unordered endpoint pair
     plus protocol;
   - with community_id disabled, no conn.log row may contain the field.

Usage:
    check.py FIXTURE_DIR                 # fixtures + reference only
    check.py FIXTURE_DIR RUN_DIR         # also validate Zeek conn.log files
                                         # in RUN_DIR/{seed0,seed1,seed7,off}

RUN_DIR layout (produced by run.sh):
    seed0/conn.log seed1/conn.log seed7/conn.log off/conn.log
"""

import base64
import hashlib
import ipaddress
import json
import os
import re
import struct
import sys

# "1:" + 28 base64 characters (27 data characters + one "=" pad) = 30 chars.
COMMUNITY_ID_RE = re.compile(r"1:[A-Za-z0-9+/]{27}=")

FIXTURE_SHA256 = {
    "combined.pcap.gz": "d4b34207d16524477970b0581149ccad1921a7d7150529665222ba99f5307fdc",
    "baseline_deflt.json": "bf2a59debb5c10866fa2dbeeb93d960576dc150ea96564c37143a439402ab573",
    "baseline_seed1.json": "e6c4bde1cf774a7bd464379be90941638c546798d5b304ae54c5ff91f4c55062",
    "expected_seed7.json": "9320ece23255af4d3c5237a982b7e8fc2eaf8fc341b829e14fb408569d91b18d",
    "COPYING": "b6e27e3172626378bef2898de29e2a27c28222c7f82d6774eb2d8c155f84a0ea",
}

# Zeek 9.0.2 ICMP counterpart tables (src/packet_analysis/protocol/icmp/ICMP.cc
# ICMP4_counterpart/ICMP6_counterpart). Used only to know whether a row is a
# bidirectional message that the reference implementation should normalize.
ICMP_COUNTERPART = {
    1: {8: 0, 0: 8, 13: 14, 14: 13, 15: 16, 16: 15, 9: 10, 10: 9, 17: 18, 18: 17},
    58: {
        128: 129, 129: 128,
        133: 134, 134: 133,
        135: 136, 136: 135,
        130: 131, 131: 130,
        139: 140, 140: 139,
        144: 145, 145: 144,
    },
}
PORT_PROTOCOLS = {1, 6, 17, 58, 132}  # ICMP, TCP, UDP, ICMPv6, SCTP

# v1 strict-support set: TCP/UDP (IPv4/IPv6, distinct endpoints) plus
# bidirectional ICMPv4/ICMPv6 echo. Exactly 5 unique flows in combined.pcap.
EXPECTED_STRICT_FLOWS = [
    (6, "2001:470:e5bf:dead:4957:2174:e82c:4887", 63943, "2607:f8b0:400c:c03::1a", 25),
    (6, "128.232.110.120", 34855, "66.35.250.204", 80),
    (17, "192.168.1.52", 54585, "8.8.8.8", 53),
    (1, "192.168.0.89", 8, "192.168.0.1", 0),
    (58, "3ffe:507:0:1:200:86ff:fe05:80da", 128, "3ffe:501:0:1001::2", 129),
]

failures = []


def fail(msg):
    failures.append(msg)


def note(msg):
    print(msg)


def flow_key(proto, saddr, sport, daddr, dport):
    """Unordered flow key: protocol plus the two (address bytes, port) pairs."""
    endpoints = sorted(
        [
            (ipaddress.ip_address(saddr).packed, int(sport)),
            (ipaddress.ip_address(daddr).packed, int(dport)),
        ]
    )
    return (int(proto), endpoints[0], endpoints[1])


EXPECTED_KEYS = {
    flow_key(proto, saddr, sport, daddr, dport)
    for proto, saddr, sport, daddr, dport in EXPECTED_STRICT_FLOWS
}


def format_key(key):
    """Human-readable rendering of a flow_key for CI failure output."""
    proto, ep1, ep2 = key
    return "proto=%d %s:%d <-> %s:%d" % (
        proto,
        ipaddress.ip_address(ep1[0]),
        ep1[1],
        ipaddress.ip_address(ep2[0]),
        ep2[1],
    )


def reference_cid(proto, saddr, sport, daddr, dport, seed):
    """Community ID v1, from the corelight/community-id-spec pseudo code."""
    sa = ipaddress.ip_address(saddr).packed
    da = ipaddress.ip_address(daddr).packed
    proto = int(proto)
    if proto in PORT_PROTOCOLS:
        sport = int(sport)
        dport = int(dport)
    else:
        sport = dport = 0

    if proto in (6, 17, 132):
        do_swap = (sa, sport) > (da, dport)
    elif proto in (1, 58):
        # Bidirectional ICMP messages are normalized like TCP/UDP. One-way
        # messages (no counterpart for the type) keep packet direction, as in
        # the upstream reference implementation.
        do_swap = sport in ICMP_COUNTERPART[proto] and (sa, sport) > (da, dport)
    else:
        do_swap = sa > da
    if do_swap:
        sa, da, sport, dport = da, sa, dport, sport

    digest = hashlib.sha1()
    digest.update(struct.pack("!H", seed & 0xFFFF))
    digest.update(sa)
    digest.update(da)
    digest.update(bytes([proto, 0]))
    if proto in PORT_PROTOCOLS:
        digest.update(struct.pack("!HH", sport, dport))
    return "1:" + base64.b64encode(digest.digest()).decode("ascii")


def check_fixture_hashes(fixture_dir):
    for name, want in FIXTURE_SHA256.items():
        path = os.path.join(fixture_dir, name)
        try:
            with open(path, "rb") as fh:
                got = hashlib.sha256(fh.read()).hexdigest()
        except OSError as exc:
            fail("fixture %s: cannot read: %s" % (path, exc))
            continue
        if got != want:
            fail("fixture %s: SHA256 mismatch: got %s want %s" % (path, got, want))
        else:
            note("ok: fixture sha256 %s" % name)


def load_json_rows(path):
    with open(path, "r", encoding="utf-8") as fh:
        rows = json.load(fh)
    if not isinstance(rows, list):
        raise ValueError("%s: expected a JSON list" % path)
    for index, row in enumerate(rows):
        for field in ("proto", "saddr", "daddr", "sport", "dport", "communityid"):
            if field not in row:
                raise ValueError("%s row %d: missing field %s" % (path, index, field))
    return rows


def row_key(row):
    return flow_key(row["proto"], row["saddr"], row["sport"], row["daddr"], row["dport"])


def is_strict_row(row):
    proto = int(row["proto"])
    sport = row["sport"]
    dport = row["dport"]
    if proto in (6, 17):
        return ipaddress.ip_address(row["saddr"]) != ipaddress.ip_address(row["daddr"])
    if proto == 1:
        return sport is not None and dport is not None and {sport, dport} == {8, 0}
    if proto == 58:
        return sport is not None and dport is not None and {sport, dport} == {128, 129}
    return False


def validate_reference(name, rows, seed):
    """The reference must reproduce every upstream row for this seed."""
    for index, row in enumerate(rows):
        got = reference_cid(
            row["proto"], row["saddr"], row["sport"], row["daddr"], row["dport"], seed
        )
        if got != row["communityid"]:
            fail(
                "%s row %d: reference seed %d produced %s, upstream baseline has %s (%s)"
                % (name, index, seed, got, row["communityid"], json.dumps(row, sort_keys=True))
            )
    note("ok: reference matches all %d rows of %s (seed %d)" % (len(rows), name, seed))


def validate_strict_expected(name, rows, seed):
    """Check strict-set shape and values; return dict key -> community_id."""
    strict = [row for row in rows if is_strict_row(row)]
    grouped = {}
    for row in strict:
        grouped.setdefault(row_key(row), []).append(row)

    keys = set(grouped)
    if keys != EXPECTED_KEYS:
        missing = EXPECTED_KEYS - keys
        unexpected = keys - EXPECTED_KEYS
        fail(
            "%s: strict flow set mismatch (missing=%s unexpected=%s)"
            % (name, sorted(format_key(k) for k in missing), sorted(format_key(k) for k in unexpected))
        )
    if len(strict) != 10:
        fail("%s: expected 10 strict directional rows, got %d" % (name, len(strict)))

    expected = {}
    for key in sorted(keys & EXPECTED_KEYS):
        group = grouped[key]
        if len(group) != 2:
            fail("%s: strict flow %s has %d rows, expected both directions (2)"
                 % (name, format_key(key), len(group)))
        ids = {row["communityid"] for row in group}
        if len(ids) != 1:
            fail("%s: strict flow %s has differing ids across directions: %s"
                 % (name, format_key(key), sorted(ids)))
            continue
        cid = ids.pop()
        if not COMMUNITY_ID_RE.fullmatch(cid):
            fail("%s: strict flow %s has malformed community id %r"
                 % (name, format_key(key), cid))
        want = reference_cid(group[0]["proto"], group[0]["saddr"], group[0]["sport"],
                             group[0]["daddr"], group[0]["dport"], seed)
        if cid != want:
            fail("%s: strict flow %s community id %s != reference seed %d %s"
                 % (name, format_key(key), cid, seed, want))
        expected[key] = cid
    note("ok: %s strict set: %d rows / %d flows (seed %d)"
         % (name, len(strict), len(grouped), seed))
    return expected


def nested_or_flat(obj, name):
    flat = "id." + name
    if flat in obj:
        return obj[flat]
    idobj = obj.get("id")
    if isinstance(idobj, dict) and name in idobj:
        return idobj[name]
    return None


def zeek_flow_key(obj):
    saddr = nested_or_flat(obj, "orig_h")
    daddr = nested_or_flat(obj, "resp_h")
    sport = nested_or_flat(obj, "orig_p")
    dport = nested_or_flat(obj, "resp_p")
    if any(value is None for value in (saddr, daddr, sport, dport)):
        return None

    raw_proto = obj.get("proto")
    if raw_proto in ("tcp", "udp"):
        proto = {"tcp": 6, "udp": 17}[raw_proto]
        if ipaddress.ip_address(saddr) == ipaddress.ip_address(daddr):
            return None  # v1 excludes same-IP TCP/UDP flows (Zeek #6248).
    elif raw_proto in ("icmp", "icmp6", "icmpv6"):
        # Zeek 9.0.2 has a single transport_proto value "icmp" for both
        # ICMPv4 and ICMPv6; the address family disambiguates them.
        proto = 1 if ipaddress.ip_address(saddr).version == 4 else 58
        ports = {int(sport), int(dport)}
        if proto == 1 and ports != {8, 0}:
            return None  # Not bidirectional ICMPv4 echo; outside v1.
        if proto == 58 and ports != {128, 129}:
            return None  # Not bidirectional ICMPv6 echo; outside v1.
    else:
        return None

    try:
        return flow_key(proto, saddr, sport, daddr, dport)
    except ValueError:
        return None


def load_conn_log(path):
    rows = []
    try:
        fh = open(path, "r", encoding="utf-8", errors="replace")
    except OSError as exc:
        fail("%s: cannot read conn.log: %s" % (path, exc))
        return rows
    with fh:
        for lineno, line in enumerate(fh, 1):
            line = line.rstrip("\n")
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                fail("%s:%d: invalid JSON: %s: %s" % (path, lineno, exc, line))
                continue
            if not isinstance(obj, dict):
                fail("%s:%d: expected a JSON object: %s" % (path, lineno, line))
                continue
            rows.append((obj, line, lineno))
    return rows


def validate_seed_run(name, log_path, expected):
    rows = load_conn_log(log_path)
    if not rows:
        fail("%s: %s is empty" % (name, log_path))
        return

    seen = {}
    for obj, raw, lineno in rows:
        if "community_id" not in obj:
            fail("%s:%d: conn.log row missing community_id: %s" % (name, lineno, raw))
            continue
        cid = obj["community_id"]
        if not isinstance(cid, str) or not COMMUNITY_ID_RE.fullmatch(cid):
            fail("%s:%d: malformed community_id %r: %s" % (name, lineno, cid, raw))
            continue
        key = zeek_flow_key(obj)
        if key is None:
            continue
        if key not in expected:
            fail("%s:%d: strict-eligible flow not in expected set: %s: %s"
                 % (name, lineno, format_key(key), raw))
            continue
        seen.setdefault(key, []).append((cid, raw, lineno))

    for key in sorted(expected):
        want = expected[key]
        if key not in seen:
            fail("%s: missing strict flow %s; expected %s" % (name, format_key(key), want))
            continue
        for cid, raw, lineno in seen[key]:
            if cid != want:
                fail("%s:%d: community_id mismatch for %s: expected %s, actual %s, raw=%s"
                     % (name, lineno, format_key(key), want, cid, raw))
    note("ok: %s: %d conn.log rows, %d/%d strict flows matched seed expectations"
         % (name, len(rows), len(set(seen)), len(expected)))


def validate_off_run(name, log_path):
    rows = load_conn_log(log_path)
    if not rows:
        fail("%s: %s is empty" % (name, log_path))
        return
    for obj, raw, lineno in rows:
        if "community_id" in obj:
            fail("%s:%d: community_id present with community_id disabled: %s"
                 % (name, lineno, raw))
    note("ok: %s: %d conn.log rows, no community_id field" % (name, len(rows)))


def main(argv):
    if len(argv) < 2 or len(argv) > 3:
        sys.stderr.write(__doc__)
        return 2
    fixture_dir = argv[1]
    runs_dir = argv[2] if len(argv) == 3 else None

    check_fixture_hashes(fixture_dir)

    baseline_deflt = load_json_rows(os.path.join(fixture_dir, "baseline_deflt.json"))
    baseline_seed1 = load_json_rows(os.path.join(fixture_dir, "baseline_seed1.json"))
    expected_seed7_rows = load_json_rows(os.path.join(fixture_dir, "expected_seed7.json"))

    validate_reference("baseline_deflt.json", baseline_deflt, 0)
    validate_reference("baseline_seed1.json", baseline_seed1, 1)
    validate_reference("expected_seed7.json", expected_seed7_rows, 7)

    expected_seed0 = validate_strict_expected("baseline_deflt.json", baseline_deflt, 0)
    expected_seed1 = validate_strict_expected("baseline_seed1.json", baseline_seed1, 1)
    expected_seed7 = validate_strict_expected("expected_seed7.json", expected_seed7_rows, 7)

    for key in sorted(EXPECTED_KEYS):
        values = {expected_seed0.get(key), expected_seed1.get(key), expected_seed7.get(key)}
        if len(values) != 3:
            fail("seed 0/1/7 do not produce three distinct ids for flow %s: %s"
                 % (format_key(key), sorted(values)))
    note("ok: seed 0/1/7 produce distinct community ids for all strict flows")

    if runs_dir is not None:
        validate_seed_run("seed0", os.path.join(runs_dir, "seed0", "conn.log"), expected_seed0)
        validate_seed_run("seed1", os.path.join(runs_dir, "seed1", "conn.log"), expected_seed1)
        validate_seed_run("seed7", os.path.join(runs_dir, "seed7", "conn.log"), expected_seed7)
        validate_off_run("off", os.path.join(runs_dir, "off", "conn.log"))

    if failures:
        print("")
        for msg in failures:
            print("FAIL: %s" % msg)
        print("community-id checks FAILED (%d failures)" % len(failures))
        return 1

    print("community-id checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

#!/usr/bin/env python3
"""Verify Suricata EVE alerts against Community ID v1 baselines.

Modes
-----
compare (default):
    verify_eve.py --eve eve.json --baseline baseline_deflt.json --seed 0
    Only the Galaxy SCA strict support set is compared: TCP/UDP (IPv4/IPv6)
    and bidirectional ICMPv4 echo (types 8/0) / ICMPv6 echo (types 128/129).
    Every strict baseline record must have exactly one matching observed key
    with the same community_id; unexpected strict keys and conflicting IDs for
    the same key are failures.

format-only:
    verify_eve.py --eve eve.json --format-only
    Only checks that every alert carries a syntactically valid v1 Community ID
    (``^1:[A-Za-z0-9+/]{27}=$``, 30 characters). Used for seed boundary runs.

In both modes any EVE record whose event_type is not ``alert`` is rejected.
Alerts outside the strict support set are counted per exclusion reason and
reported, so nothing is silently ignored. Standard library only; runs with
``python3 -I``.
"""

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

PROTO_TCP = 6
PROTO_UDP = 17
PROTO_ICMP = 1
PROTO_ICMPV6 = 58

PROTO_NUMBERS = {
    "TCP": PROTO_TCP,
    "UDP": PROTO_UDP,
    "ICMP": PROTO_ICMP,
    "IPV6-ICMP": PROTO_ICMPV6,
}
PROTO_NAMES = {
    PROTO_TCP: "TCP",
    PROTO_UDP: "UDP",
    PROTO_ICMP: "ICMP",
    PROTO_ICMPV6: "IPv6-ICMP",
}

STRICT_ICMP4_TYPES = {0, 8}
STRICT_ICMP6_TYPES = {128, 129}
STRICT_ICMP4_PAIRS = {(8, 0), (0, 8)}
STRICT_ICMP6_PAIRS = {(128, 129), (129, 128)}

COMMUNITY_ID_RE = re.compile(r"^1:[A-Za-z0-9+/]{27}=$")

EXCLUSION_REASONS = (
    "same-ip",
    "mapped-ipv6",
    "one-way-icmp",
    "other-icmpv6",
    "other-protocol",
)


class VerifyError(Exception):
    """Raised for any verification failure."""


def fail(message):
    raise VerifyError(message)


def fail_details(header, details):
    lines = [header]
    lines.extend(f"  - {detail}" for detail in details)
    raise VerifyError("\n".join(lines))


def valid_community_id(value):
    return isinstance(value, str) and COMMUNITY_ID_RE.fullmatch(value) is not None


def load_eve(path):
    try:
        handle = path.open(encoding="utf-8")
    except OSError as exc:
        fail(f"cannot read EVE file {path}: {exc}")

    entries = []
    with handle:
        for lineno, line in enumerate(handle, 1):
            text = line.strip()
            if not text:
                continue
            try:
                record = json.loads(text)
            except json.JSONDecodeError as exc:
                fail(f"EVE line {lineno}: invalid JSON: {exc}")
            if not isinstance(record, dict):
                fail(f"EVE line {lineno}: expected a JSON object, got {type(record).__name__}")
            entries.append({"line": lineno, "text": text, "record": record})
    return entries


def validate_alert_only(entries):
    for entry in entries:
        event_type = entry["record"].get("event_type")
        if event_type != "alert":
            fail(
                f"EVE line {entry['line']}: event_type {event_type!r} is not 'alert'; "
                f"raw record: {entry['text']}"
            )
    if not entries:
        fail("no alert events found in EVE file")


def parse_ip(value, context):
    if not isinstance(value, str):
        fail(f"{context}: missing or non-string IP address: {value!r}")
    try:
        return ipaddress.ip_address(value)
    except ValueError as exc:
        fail(f"{context}: invalid IP address {value!r}: {exc}")


def is_ipv4_mapped(addr):
    return addr.version == 6 and addr.ipv4_mapped is not None


def key_text(key):
    proto, src, dst = key[0], key[1], key[2]
    name = PROTO_NAMES.get(proto, str(proto))
    if proto in (PROTO_TCP, PROTO_UDP):
        return f"{name} {src}:{key[3]} -> {dst}:{key[4]}"
    return f"{name} {src} -> {dst} icmp_type={key[3]}"


def baseline_is_strict(record, context):
    proto = record.get("proto")
    src = parse_ip(record.get("saddr"), f"{context}: saddr")
    dst = parse_ip(record.get("daddr"), f"{context}: daddr")
    if is_ipv4_mapped(src) or is_ipv4_mapped(dst):
        return False
    if src.version != dst.version:
        return False
    if src == dst:
        return False

    sport = record.get("sport")
    dport = record.get("dport")
    if proto in (PROTO_TCP, PROTO_UDP):
        if not isinstance(sport, int) or not isinstance(dport, int):
            return False
        return 0 <= sport <= 65535 and 0 <= dport <= 65535
    if proto == PROTO_ICMP:
        return (sport, dport) in STRICT_ICMP4_PAIRS
    if proto == PROTO_ICMPV6:
        return (sport, dport) in STRICT_ICMP6_PAIRS
    return False


def baseline_key(record):
    proto = record["proto"]
    src = ipaddress.ip_address(record["saddr"])
    dst = ipaddress.ip_address(record["daddr"])
    if proto in (PROTO_TCP, PROTO_UDP):
        return (proto, src, dst, record["sport"], record["dport"])
    # For strict ICMP echo pairs baseline ``sport`` is the packet ICMP type.
    return (proto, src, dst, record["sport"])


def load_expected(path):
    try:
        with path.open(encoding="utf-8") as handle:
            records = json.load(handle)
    except OSError as exc:
        fail(f"cannot read baseline {path}: {exc}")
    except json.JSONDecodeError as exc:
        fail(f"baseline {path}: invalid JSON: {exc}")
    if not isinstance(records, list):
        fail(f"baseline {path}: expected a JSON array")

    expected = {}
    for index, record in enumerate(records):
        context = f"baseline {path}: record {index}"
        if not isinstance(record, dict):
            fail(f"{context}: expected an object")
        if not baseline_is_strict(record, context):
            continue
        community_id = record.get("communityid")
        if not valid_community_id(community_id):
            fail(f"{context}: invalid strict communityid: {community_id!r}")
        key = baseline_key(record)
        if key in expected:
            fail(f"{context}: duplicate strict baseline key: {key_text(key)}")
        expected[key] = record
    if not expected:
        fail(f"baseline {path}: no strict records found")
    return expected


def classify_alert(entry):
    """Return (key, exclusion_reason) for one EVE alert.

    Exactly one of key and exclusion_reason is non-None.
    """
    record = entry["record"]
    context = f"EVE line {entry['line']}"
    src = parse_ip(record.get("src_ip"), f"{context}: src_ip")
    dst = parse_ip(record.get("dest_ip"), f"{context}: dest_ip")

    # Mapped IPv6 is a known v1 exclusion. Check it before the version
    # mismatch so a mixed mapped/native EVE record is counted, not fatal.
    if is_ipv4_mapped(src) or is_ipv4_mapped(dst):
        return None, "mapped-ipv6"
    if src.version != dst.version:
        fail(f"{context}: src_ip and dest_ip use different IP versions")
    if src == dst:
        return None, "same-ip"

    raw_proto = record.get("proto")
    if not isinstance(raw_proto, str):
        fail(f"{context}: missing or non-string proto: {raw_proto!r}")
    proto = PROTO_NUMBERS.get(raw_proto.upper())
    if proto is None:
        return None, "other-protocol"

    if proto in (PROTO_TCP, PROTO_UDP):
        sport = record.get("src_port")
        dport = record.get("dest_port")
        if not isinstance(sport, int) or not isinstance(dport, int):
            fail(f"{context}: {raw_proto} alert missing src_port/dest_port: {entry['text']}")
        if not 0 <= sport <= 65535 or not 0 <= dport <= 65535:
            fail(f"{context}: {raw_proto} port out of range: {entry['text']}")
        return (proto, src, dst, sport, dport), None

    icmp_type = record.get("icmp_type")
    if not isinstance(icmp_type, int):
        fail(f"{context}: {raw_proto} alert missing icmp_type: {entry['text']}")

    if proto == PROTO_ICMP:
        if icmp_type in STRICT_ICMP4_TYPES:
            return (proto, src, dst, icmp_type), None
        return None, "one-way-icmp"

    if icmp_type in STRICT_ICMP6_TYPES:
        return (proto, src, dst, icmp_type), None
    return None, "other-icmpv6"


def observed_entry(entry, key):
    community_id = entry["record"].get("community_id")
    if not valid_community_id(community_id):
        fail(
            f"EVE line {entry['line']}: strict alert {key_text(key)} has missing or "
            f"invalid community_id {community_id!r}; raw record: {entry['text']}"
        )
    return community_id


def run_format_only(entries):
    for entry in entries:
        community_id = entry["record"].get("community_id")
        if not valid_community_id(community_id):
            fail(
                f"EVE line {entry['line']}: invalid community_id {community_id!r}; "
                f"raw record: {entry['text']}"
            )
    print(
        f"format-only: {len(entries)} alert record(s); every community_id matches "
        "^1:[A-Za-z0-9+/]{27}=$"
    )
    return 0


def run_compare(entries, baseline_path, seed):
    if not 0 <= seed <= 65535:
        fail(f"--seed must be in 0..65535, got {seed}")

    expected = load_expected(baseline_path)
    observed = {}
    strict_alerts = 0
    excluded = {reason: 0 for reason in EXCLUSION_REASONS}

    for entry in entries:
        key, reason = classify_alert(entry)
        if reason is not None:
            excluded[reason] += 1
            continue
        strict_alerts += 1
        community_id = observed_entry(entry, key)
        bucket = observed.setdefault(key, {"ids": set(), "entries": []})
        bucket["ids"].add(community_id)
        bucket["entries"].append(entry)

    conflict_details = []
    for key, bucket in observed.items():
        if len(bucket["ids"]) > 1:
            samples = "; ".join(
                f"line {item['line']}: {item['text']}" for item in bucket["entries"]
            )
            conflict_details.append(
                f"conflicting community_ids for {key_text(key)}: "
                f"{sorted(bucket['ids'])}; {samples}"
            )
    if conflict_details:
        fail_details("observed strict key has conflicting community_ids", conflict_details)

    missing = [key for key in expected if key not in observed]
    unexpected = [key for key in observed if key not in expected]
    if missing or unexpected:
        details = []
        for key in sorted(missing, key=key_text):
            details.append(
                f"missing observed alert for baseline record {key_text(key)}: "
                f"{json.dumps(expected[key], sort_keys=True)}"
            )
        for key in sorted(unexpected, key=key_text):
            samples = "; ".join(
                f"line {item['line']}: {item['text']}"
                for item in observed[key]["entries"]
            )
            details.append(f"unexpected strict EVE alert {key_text(key)}: {samples}")
        fail_details(
            f"strict observed key set does not match baseline {baseline_path}",
            details,
        )

    mismatch_details = []
    matched = 0
    for key, record in expected.items():
        bucket = observed[key]
        observed_id = next(iter(bucket["ids"]))
        if observed_id != record["communityid"]:
            samples = "; ".join(
                f"line {item['line']}: {item['text']}" for item in bucket["entries"]
            )
            mismatch_details.append(
                f"community_id mismatch for {key_text(key)}: "
                f"baseline={record['communityid']} observed={observed_id}; "
                f"baseline record={json.dumps(record, sort_keys=True)}; "
                f"EVE records: {samples}"
            )
        else:
            matched += 1
    if mismatch_details:
        fail_details("community_id values differ from the baseline", mismatch_details)

    unique_ids = len({record["communityid"] for record in expected.values()})
    excluded_total = sum(excluded.values())
    print(
        f"seed {seed}: baseline {baseline_path} has {len(expected)} strict directed "
        f"record(s) / {unique_ids} unique flow ID(s)"
    )
    print(
        f"  EVE alerts: {len(entries)} total, {strict_alerts} strict, "
        f"{excluded_total} excluded"
    )
    print(
        "  excluded by reason: "
        + ", ".join(f"{reason}={excluded[reason]}" for reason in EXCLUSION_REASONS)
    )
    print(
        f"  strict observed keys: {len(observed)}; "
        f"baseline keys matched: {len(expected)}/{len(expected)}; "
        f"community IDs matched: {matched}/{len(expected)}"
    )
    print(
        f"OK: seed {seed} strict Community ID support set matches "
        f"{baseline_path.name}"
    )
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        description="Verify Suricata EVE alerts against Community ID v1 baselines.",
    )
    parser.add_argument("--eve", type=Path, required=True, help="Suricata EVE JSON path")
    parser.add_argument("--baseline", type=Path, help="baseline JSON path (compare mode)")
    parser.add_argument("--seed", type=int, help="expected Community ID seed (compare mode)")
    parser.add_argument(
        "--format-only",
        action="store_true",
        help="only validate community_id syntax for every alert",
    )
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.format_only and (args.baseline is None or args.seed is None):
        parser.error("--baseline and --seed are required unless --format-only is used")

    try:
        entries = load_eve(args.eve)
        validate_alert_only(entries)
        if args.format_only:
            return run_format_only(entries)
        return run_compare(entries, args.baseline, args.seed)
    except VerifyError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

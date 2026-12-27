#!/usr/bin/env python3
"""Generate the strict-set Community ID v1 seed-7 baseline.

Inputs are the two official Corelight baselines vendored next to this script
(community-id spec commit b1fe530faa0c6edc56fad01abf0bfe71f01134ed). The
script filters both files to the Galaxy SCA strict support set, recomputes
the Community ID from the raw tuple for seeds 0 and 1, and asserts that every
strict directed record matches the official value exactly. Only after that
check passes does it emit baseline_seed7.json for seed 7.

ICMP/ICMPv6 note: for the strict echo pairs the official baseline already
stores the ICMP type in ``sport`` and the counterpart type in ``dport`` (for
example 8/0 and 0/8, or 128/129 and 129/128). Feeding those two values into
the v1 hash as the transport ports, after the normal endpoint ordering,
reproduces the official values. Strict ICMP echo codes are always 0 and are
not part of the community ID tuple.

The script uses only the Python standard library and runs with ``python3 -I``.
"""

import argparse
import base64
import hashlib
import ipaddress
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_DEFLT = HERE / "baseline_deflt.json"
DEFAULT_SEED1 = HERE / "baseline_seed1.json"
DEFAULT_OUTPUT = HERE / "baseline_seed7.json"

PROTO_TCP = 6
PROTO_UDP = 17
PROTO_ICMP = 1
PROTO_ICMPV6 = 58

# Strict support set: TCP/UDP (IPv4/IPv6), bidirectional ICMPv4 echo (8/0) and
# ICMPv6 echo (128/129). Everything else stays out of baseline_seed7.json.
STRICT_TCP_UDP = {PROTO_TCP, PROTO_UDP}
STRICT_ICMP4 = {(8, 0), (0, 8)}
STRICT_ICMP6 = {(128, 129), (129, 128)}

# The pinned combined.pcap has 5 strict flows, observed in both directions.
EXPECTED_DIRECTED_RECORDS = 10
EXPECTED_UNIQUE_FLOWS = 5


def fail(message):
    print(f"ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def parse_address(value, context):
    try:
        return ipaddress.ip_address(value)
    except (TypeError, ValueError) as exc:
        fail(f"{context}: invalid IP address {value!r}: {exc}")


def is_ipv4_mapped(addr):
    return addr.version == 6 and addr.ipv4_mapped is not None


def is_strict(record, context):
    """Return True only for records in the Galaxy SCA strict support set."""
    src = parse_address(record.get("saddr"), context)
    dst = parse_address(record.get("daddr"), context)
    if src.version != dst.version:
        return False
    if src == dst or is_ipv4_mapped(src) or is_ipv4_mapped(dst):
        return False

    proto = record.get("proto")
    sport = record.get("sport")
    dport = record.get("dport")
    if proto in STRICT_TCP_UDP:
        if not isinstance(sport, int) or not isinstance(dport, int):
            return False
        return 0 <= sport <= 65535 and 0 <= dport <= 65535
    if proto == PROTO_ICMP:
        return (sport, dport) in STRICT_ICMP4
    if proto == PROTO_ICMPV6:
        return (sport, dport) in STRICT_ICMP6
    return False


def raw_tuple(record):
    return (
        record["proto"],
        record["saddr"],
        record["daddr"],
        record["sport"],
        record["dport"],
    )


def community_id_v1(record, seed):
    """Compute a Community ID v1 for one directed baseline record."""
    if not 0 <= seed <= 65535:
        fail(f"seed out of range: {seed}")

    src = ipaddress.ip_address(record["saddr"]).packed
    dst = ipaddress.ip_address(record["daddr"]).packed
    sport = record["sport"]
    dport = record["dport"]

    # Canonical endpoint order: lower address first, ports break ties.
    if (src, sport) > (dst, dport):
        src, dst, sport, dport = dst, src, dport, sport

    payload = (
        struct.pack("!H", seed)
        + src
        + dst
        + struct.pack("!BBHH", record["proto"], 0, sport, dport)
    )
    return "1:" + base64.b64encode(hashlib.sha1(payload).digest()).decode("ascii")


def load_baseline(path):
    try:
        with path.open(encoding="utf-8") as handle:
            data = json.load(handle)
    except OSError as exc:
        fail(f"cannot read {path}: {exc}")
    except json.JSONDecodeError as exc:
        fail(f"{path}: invalid JSON: {exc}")
    if not isinstance(data, list):
        fail(f"{path}: expected a JSON array")
    return data


def strict_records(records, path):
    result = []
    seen = set()
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            fail(f"{path}: record {index} is not an object")
        if not is_strict(record, f"{path}: record {index}"):
            continue
        key = raw_tuple(record)
        if key in seen:
            fail(f"{path}: duplicate strict directed tuple: {key}")
        seen.add(key)
        result.append(record)
    return result


def validate_official(deflt, seed1):
    if len(deflt) != len(seed1):
        fail(
            "official baselines have different strict record counts: "
            f"{len(deflt)} != {len(seed1)}"
        )
    if len(deflt) != EXPECTED_DIRECTED_RECORDS:
        fail(
            f"expected {EXPECTED_DIRECTED_RECORDS} strict directed records, "
            f"found {len(deflt)}"
        )

    for index, (record0, record1) in enumerate(zip(deflt, seed1)):
        if raw_tuple(record0) != raw_tuple(record1):
            fail(
                f"strict record {index} differs between baselines: "
                f"{raw_tuple(record0)} != {raw_tuple(record1)}"
            )
        recomputed0 = community_id_v1(record0, 0)
        recomputed1 = community_id_v1(record0, 1)
        if recomputed0 != record0.get("communityid"):
            fail(
                f"seed 0 mismatch at strict record {index} "
                f"{raw_tuple(record0)}: {recomputed0} != "
                f"{record0.get('communityid')}"
            )
        if recomputed1 != record1.get("communityid"):
            fail(
                f"seed 1 mismatch at strict record {index} "
                f"{raw_tuple(record0)}: {recomputed1} != "
                f"{record1.get('communityid')}"
            )

    unique_flows = {record["communityid"] for record in deflt}
    if len(unique_flows) != EXPECTED_UNIQUE_FLOWS:
        fail(
            f"expected {EXPECTED_UNIQUE_FLOWS} unique strict flow IDs, "
            f"found {len(unique_flows)}"
        )


def build_seed7(strict):
    output = []
    for record in strict:
        item = {
            "proto": record["proto"],
            "saddr": record["saddr"],
            "daddr": record["daddr"],
            "sport": record["sport"],
            "dport": record["dport"],
            "communityid": community_id_v1(record, 7),
        }
        if item["communityid"] == record["communityid"]:
            fail(f"seed 7 unexpectedly equals seed 0 for {raw_tuple(record)}")
        output.append(item)
    return output


def render(records):
    # Same one-line JSON array shape as the official baseline files.
    return json.dumps(records) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Derive the strict-set Community ID v1 seed-7 baseline.",
    )
    parser.add_argument(
        "--deflt",
        type=Path,
        default=DEFAULT_DEFLT,
        help="official seed-0 baseline (default: next to this script)",
    )
    parser.add_argument(
        "--seed1",
        type=Path,
        default=DEFAULT_SEED1,
        help="official seed-1 baseline (default: next to this script)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="seed-7 baseline to write (default: next to this script)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="do not write; fail unless --output already matches",
    )
    args = parser.parse_args(argv)

    deflt = strict_records(load_baseline(args.deflt), args.deflt)
    seed1 = strict_records(load_baseline(args.seed1), args.seed1)
    validate_official(deflt, seed1)

    output = build_seed7(deflt)
    text = render(output)

    if args.check:
        try:
            existing = args.output.read_text(encoding="utf-8")
        except OSError as exc:
            fail(f"cannot read {args.output}: {exc}")
        if existing != text:
            fail(f"{args.output} is out of date; rerun without --check to regenerate")
        print(
            f"OK: {len(output)} strict directed records, "
            f"{len({rec['communityid'] for rec in output})} unique seed-7 IDs; "
            "official seed 0/1 values and seed-7 output verified"
        )
        return 0

    try:
        args.output.write_text(text, encoding="utf-8")
    except OSError as exc:
        fail(f"cannot write {args.output}: {exc}")
    print(
        f"wrote {args.output}: {len(output)} strict directed records, "
        f"{len({rec['communityid'] for rec in output})} unique seed-7 IDs; "
        "official seed 0/1 values verified"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

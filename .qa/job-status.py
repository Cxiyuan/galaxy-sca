#!/usr/bin/env python3
"""Print a galaxy-console job status from a JSON detail response."""

import json
import sys


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: job-status.py <job-detail.json>", file=sys.stderr)
        return 2

    try:
        with open(sys.argv[1], encoding="utf-8") as source:
            payload = json.load(source)
    except Exception as error:  # noqa: BLE001 - report the parse failure verbatim
        print(f"invalid job JSON: {error}", file=sys.stderr)
        return 1

    status = payload.get("job", {}).get("status")
    if status not in {"running", "succeeded", "failed", "canceled"}:
        print(f"invalid job status: {status!r}", file=sys.stderr)
        return 1

    print(status)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

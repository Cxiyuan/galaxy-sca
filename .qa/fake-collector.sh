#!/usr/bin/env bash
set -euo pipefail

action="${1:?missing action}"
shift || true

if [ -n "${FAKE_CALLS:-}" ]; then
  printf '%s %s\n' "$action" "$*" >>"$FAKE_CALLS"
fi

case "$action" in
  check)
    echo "fake collector check start"
    sleep "${FAKE_CHECK_SLEEP:-0.1}"
    echo "check ok"
    ;;
  render)
    echo "render stdout"
    echo "render stderr" >&2
    exit 7
    ;;
  restart)
    echo "restart started"
    exec sleep 30
    ;;
  rules)
    # Deliberately exceed the 1 MiB job output cap.
    head -c 1258291 /dev/zero | tr '\0' x
    ;;
  prepare|up|down)
    echo "fake collector $action ok"
    ;;
  *)
    echo "unexpected action: $action" >&2
    exit 2
    ;;
esac

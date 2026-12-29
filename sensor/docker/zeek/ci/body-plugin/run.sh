#!/bin/sh
# Static M1 checks for the Zeek body plugin and galaxy-body.zeek.
#
# This does not build the plugin or run Zeek/Docker.  Wire-level execution and
# the first plugin compile happen in CI only (project rule: no local builds).
set -eu

HERE=$(CDPATH= cd "$(dirname "$0")" && pwd)
exec python3 -I "$HERE/check.py"

#!/bin/sh
# Sync the packaged ET Open rules into a target directory, then exit.
#
# RULES_TARGET_DIR defaults to /rules. Existing target contents are removed
# before the new tree is copied. RULESET_VERSION is published last (atomically)
# so a rules watcher can detect a completed sync. Arbitrary target directories,
# including paths with spaces, are supported. The script always exits 0 after a
# successful sync.
set -eu

SOURCE_DIR="/opt/suricata-rules"
TARGET_DIR="${RULES_TARGET_DIR:-/rules}"

fail() {
    echo "sync-rules: $*" >&2
    exit 1
}

[ -d "$SOURCE_DIR" ] || fail "source directory not found: $SOURCE_DIR"
[ -s "$SOURCE_DIR/RULESET_VERSION" ] || fail "source RULESET_VERSION not found or empty"
[ -s "$SOURCE_DIR/suricata.rules" ] || fail "source suricata.rules not found or empty"
[ -s "$SOURCE_DIR/classification.config" ] || fail "source classification.config not found or empty"
[ -s "$SOURCE_DIR/CVE-INDEX.json" ] || fail "source CVE-INDEX.json not found or empty"
[ -s "$SOURCE_DIR/CVE-INDEX.md" ] || fail "source CVE-INDEX.md not found or empty"

# Suricata runs as a passive AF_PACKET IDS and cannot enforce pass/drop/reject.
# Refuse to publish a payload that contains a blocking rule action.
if grep -Eq '^[[:space:]]*(pass|drop|reject|rejectsrc|rejectdst|rejectboth)[[:space:]]' \
    "$SOURCE_DIR/suricata.rules"; then
    fail "suricata.rules contains blocking rule actions; this is an alert-only passive IDS payload"
fi

# Make relative targets absolute first so option-like names cannot be mistaken
# for mkdir flags and so all later paths are anchored.
case "$TARGET_DIR" in
    /*) ;;
    *) TARGET_DIR="$PWD/$TARGET_DIR" ;;
esac

mkdir -p "$TARGET_DIR" || fail "cannot create target directory: $TARGET_DIR"

# Canonicalize both paths so destructive targets such as "/", "/.", or a
# symlink pointing at the source directory are refused.
SOURCE_REAL="$(cd "$SOURCE_DIR" && pwd -P)"
TARGET_REAL="$(cd "$TARGET_DIR" && pwd -P)"
[ "$TARGET_REAL" != "/" ] || fail "refusing to clear the filesystem root"
[ "$TARGET_REAL" != "$SOURCE_REAL" ] || fail "target must differ from source directory"
case "$TARGET_REAL/" in
    "$SOURCE_REAL"/*) fail "target must not be inside the source directory" ;;
esac
case "$SOURCE_REAL/" in
    "$TARGET_REAL"/*) fail "target must not contain the source directory" ;;
esac

# Clear old contents, including hidden entries, before copying. Unmatched glob
# patterns stay literal and are skipped by the existence tests.
for entry in "$TARGET_REAL"/* "$TARGET_REAL"/.[!.]* "$TARGET_REAL"/..?*; do
    if [ -e "$entry" ] || [ -L "$entry" ]; then
        rm -rf "$entry"
    fi
done

# Copy everything except RULESET_VERSION. The packaged tree contains only
# regular files and directories; cp -a preserves the mode and timestamps.
for entry in "$SOURCE_DIR"/* "$SOURCE_DIR"/.[!.]* "$SOURCE_DIR"/..?*; do
    if [ -e "$entry" ] || [ -L "$entry" ]; then
        case "${entry##*/}" in
            RULESET_VERSION) continue ;;
        esac
        cp -a "$entry" "$TARGET_REAL"/
    fi
done

# Publish the completion marker last. A plain cp (not cp -a) gives the marker a
# fresh mtime on every sync, and rename makes the final name appear atomically.
TMP_VERSION="$TARGET_REAL/.RULESET_VERSION.tmp.$$"
trap 'rm -f "$TMP_VERSION"' EXIT
cp "$SOURCE_DIR/RULESET_VERSION" "$TMP_VERSION"
chmod 0644 "$TMP_VERSION"
mv -f "$TMP_VERSION" "$TARGET_REAL/RULESET_VERSION"

[ -s "$TARGET_REAL/RULESET_VERSION" ] || fail "RULESET_VERSION was not written"

echo "Synced Suricata rules to $TARGET_REAL ($(cat "$TARGET_REAL/RULESET_VERSION"))"
exit 0

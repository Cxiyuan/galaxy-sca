#!/usr/bin/env bash
set -euo pipefail

: "${WORK:?WORK is required}"
: "${EVIDENCE:?EVIDENCE is required}"
: "${MINIO_ENDPOINT:?MINIO_ENDPOINT is required}"
: "${MINIO_BUCKET:?MINIO_BUCKET is required}"
: "${MINIO_ACCESS_KEY:?MINIO_ACCESS_KEY is required}"
: "${MINIO_SECRET_KEY:?MINIO_SECRET_KEY is required}"
: "${MINIO_CA_FILE:?MINIO_CA_FILE is required}"

mkdir -p "$WORK" "$EVIDENCE"
SOURCE_DIR="${SOURCE_DIR:-.}"

log="$EVIDENCE/minio-integration.log"
(
  cd "$SOURCE_DIR/sensor"
  GALAXY_BODY_TEST_S3_ENDPOINT="$MINIO_ENDPOINT" \
  GALAXY_BODY_TEST_S3_BUCKET="$MINIO_BUCKET" \
  GALAXY_BODY_TEST_S3_ACCESS_KEY="$MINIO_ACCESS_KEY" \
  GALAXY_BODY_TEST_S3_SECRET_KEY="$MINIO_SECRET_KEY" \
  GALAXY_BODY_TEST_S3_CA_FILE="$MINIO_CA_FILE" \
  GALAXY_BODY_TEST_S3_TIMEOUT=60s \
  GALAXY_BODY_TEST_REQUIRE_TLS=1 \
  GALAXY_BODY_TEST_REQUIRE_PATH_STYLE=1 \
  go test ./console/internal/uploader -run '^TestMinIOIntegration' -count=1 -v
) 2>&1 | tee "$log"

passes=$(grep -c '^--- PASS: TestMinIOIntegration' "$log" || true)
skips=$(grep -c '^--- SKIP: TestMinIOIntegration' "$log" || true)
if [ "$skips" -ne 0 ]; then
  echo "FAIL: MinIO integration tests were skipped despite env being set" >&2
  exit 1
fi
if [ "$passes" -lt 6 ]; then
  echo "FAIL: expected at least 6 passing TestMinIOIntegration cases, got $passes" >&2
  exit 1
fi

# Hermetic check: the same tests must skip when the MinIO env is absent.
skip_log="$EVIDENCE/minio-integration-skip.log"
(
  cd "$SOURCE_DIR/sensor"
  env -u GALAXY_BODY_TEST_S3_ENDPOINT \
      -u GALAXY_BODY_TEST_S3_BUCKET \
      -u GALAXY_BODY_TEST_S3_ACCESS_KEY \
      -u GALAXY_BODY_TEST_S3_SECRET_KEY \
      -u GALAXY_BODY_TEST_S3_CA_FILE \
      go test ./console/internal/uploader -run '^TestMinIOIntegration' -count=1 -v
) 2>&1 | tee "$skip_log"

if ! grep -q '^--- SKIP: TestMinIOIntegration' "$skip_log"; then
  echo "FAIL: MinIO integration tests did not skip without env" >&2
  exit 1
fi

echo "uploader S3 integration smoke passed"

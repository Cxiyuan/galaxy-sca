#!/usr/bin/env bash
# Contract smoke for the galaxy-body-uploader binary and container image.
#
# The script never builds or pushes anything: it consumes the artifacts built
# by sensor-console and checks the frozen runtime contract (version, config
# fail-closed rules, socket permissions, and graceful shutdown).
#
# Usage:
#   MODE=binary BIN=/path/to/galaxy-body-uploader .qa/uploader-smoke.sh
#   MODE=image IMAGE_DIR=/path/with/body-uploader-image.tar .qa/uploader-smoke.sh
#
# Runs on Linux (GNU stat). Docker is required for MODE=image.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:?set MODE to binary or image}"
WORK="${WORK:-$(mktemp -d)}"
EVIDENCE="${EVIDENCE:-$WORK/evidence}"
EXPECTED_VERSION="0.1.0-m1"

mkdir -p "$WORK" "$EVIDENCE"
: >"$EVIDENCE/smoke.log"

CONTAINER=""

log() {
  printf '%s\n' "$*" | tee -a "$EVIDENCE/smoke.log"
}

fail() {
  log "FAIL: $*"
  exit 1
}

cleanup() {
  local status=$?
  if [ -n "$CONTAINER" ]; then
    docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  fi
  exit "$status"
}
trap cleanup EXIT

wait_for_path() {
  local path="$1"
  local i
  for i in $(seq 1 100); do
    if [ -e "$path" ]; then
      return 0
    fi
    sleep 0.1
  done
  return 1
}

assert_mode() {
  local path="$1"
  local want="$2"
  local got
  got="$(stat -c '%a' "$path")"
  if [ "$got" != "$want" ]; then
    fail "$path mode $got, want $want"
  fi
}

expect_version() {
  local got
  got="$("$@" 2>>"$EVIDENCE/smoke.log")" || fail "version command failed: $*"
  if [ "$got" != "$EXPECTED_VERSION" ]; then
    fail "version $got, want $EXPECTED_VERSION"
  fi
  log "version ok: $got"
}

expect_failure() {
  local name="$1"
  local pattern="$2"
  shift 2

  local out="$WORK/$name.out"
  local rc
  set +e
  "$@" >"$out" 2>&1
  rc=$?
  set -e
  cp "$out" "$EVIDENCE/$name.log"
  if [ "$rc" -eq 0 ]; then
    fail "$name exited 0, want a configuration failure"
  fi
  if ! grep -Fq -- "$pattern" "$out"; then
    fail "$name output does not contain '$pattern' (see $EVIDENCE/$name.log)"
  fi
  log "rejected as expected: $name (exit $rc)"
}

secret="$WORK/secret"
printf 'qa-secret\n' >"$secret"
chmod 0600 "$secret"

secret_0644="$WORK/secret-0644"
printf 'qa-secret\n' >"$secret_0644"
chmod 0644 "$secret_0644"

base_env=(
  "GALAXY_BODY_S3_ENDPOINT=https://minio.example:9000"
  "GALAXY_BODY_S3_BUCKET=qa-bodies"
  "GALAXY_BODY_S3_ACCESS_KEY=qa-access"
  "GALAXY_BODY_S3_SECRET_KEY_FILE=$secret"
  "GALAXY_BODY_S3_SSE=AES256"
)

run_binary_contract() {
  local bin="${BIN:?set BIN to the galaxy-body-uploader binary}"
  test -x "$bin" || fail "binary is not executable: $bin"

  expect_version env -i "$bin" --version

  expect_failure missing-env "S3 endpoint is required" \
    env -i "$bin" --socket "$WORK/missing.sock"
  expect_failure insecure-http "must use https" \
    env -i "GALAXY_BODY_S3_ENDPOINT=http://minio.example:9000" \
      "GALAXY_BODY_S3_BUCKET=qa-bodies" \
      "GALAXY_BODY_S3_ACCESS_KEY=qa-access" \
      "GALAXY_BODY_S3_SECRET_KEY_FILE=$secret" \
      "GALAXY_BODY_S3_SSE=AES256" \
      "$bin" --socket "$WORK/http.sock"
  expect_failure missing-sse "sse is required" \
    env -i "GALAXY_BODY_S3_ENDPOINT=https://minio.example:9000" \
      "GALAXY_BODY_S3_BUCKET=qa-bodies" \
      "GALAXY_BODY_S3_ACCESS_KEY=qa-access" \
      "GALAXY_BODY_S3_SECRET_KEY_FILE=$secret" \
      "$bin" --socket "$WORK/no-sse.sock"
  expect_failure secret-world-readable "group/other accessible" \
    env -i "GALAXY_BODY_S3_ENDPOINT=https://minio.example:9000" \
      "GALAXY_BODY_S3_BUCKET=qa-bodies" \
      "GALAXY_BODY_S3_ACCESS_KEY=qa-access" \
      "GALAXY_BODY_S3_SECRET_KEY_FILE=$secret_0644" \
      "GALAXY_BODY_S3_SSE=AES256" \
      "$bin" --socket "$WORK/secret.sock"
  expect_failure secret-missing "stat secret key file" \
    env -i "GALAXY_BODY_S3_ENDPOINT=https://minio.example:9000" \
      "GALAXY_BODY_S3_BUCKET=qa-bodies" \
      "GALAXY_BODY_S3_ACCESS_KEY=qa-access" \
      "GALAXY_BODY_S3_SECRET_KEY_FILE=$WORK/absent-secret" \
      "GALAXY_BODY_S3_SSE=AES256" \
      "$bin" --socket "$WORK/absent.sock"
  expect_failure relative-socket "socket path must be absolute" \
    env -i "${base_env[@]}" "$bin" --socket relative.sock
  expect_failure invalid-bool "GALAXY_BODY_ALLOW_INSECURE_HTTP" \
    env -i "${base_env[@]}" \
      "GALAXY_BODY_ALLOW_INSECURE_HTTP=not-a-bool" \
      "$bin" --socket "$WORK/bool.sock"

  local sockdir="$WORK/socket"
  env -i "${base_env[@]}" "$bin" --socket "$sockdir/body.sock" \
    >>"$EVIDENCE/server.log" 2>&1 &
  local pid=$!
  if ! wait_for_path "$sockdir/body.sock"; then
    fail "uploader did not create $sockdir/body.sock"
  fi
  assert_mode "$sockdir" 750
  assert_mode "$sockdir/body.sock" 660

  kill -TERM "$pid"
  local rc=0
  wait "$pid" || rc=$?
  [ "$rc" -eq 0 ] || fail "uploader exited $rc on SIGTERM"
  [ ! -e "$sockdir/body.sock" ] || fail "uploader left a stale socket"
  log "socket permissions and SIGTERM shutdown ok"
}

run_image_contract() {
  local image_dir="${IMAGE_DIR:?set IMAGE_DIR to the downloaded image artifact}"
  local tag_file="$image_dir/image-tag.txt"
  local id_file="$image_dir/image-id.txt"
  local tar_file="$image_dir/body-uploader-image.tar"
  test -f "$tar_file" || fail "missing $tar_file"
  test -f "$tag_file" || fail "missing $tag_file"
  test -f "$id_file" || fail "missing $id_file"

  local tag
  tag="$(tr -d '\r\n' <"$tag_file")"
  test -n "$tag" || fail "empty image tag"
  log "loading image $tag"
  docker load -i "$tar_file" | tee -a "$EVIDENCE/smoke.log"

  local want_id got_id
  want_id="$(tr -d '\r\n' <"$id_file")"
  got_id="$(docker image inspect --format '{{.Id}}' "$tag")"
  [ "$got_id" = "$want_id" ] || fail "loaded image id $got_id, want $want_id"
  log "image id matches artifact: $got_id"

  local user
  user="$(docker image inspect --format '{{.Config.User}}' "$tag")"
  case "$user" in
    ""|root|0|0:0)
      fail "image runs as root (Config.User=$user)"
      ;;
  esac
  log "image user: $user"

  local entrypoint
  entrypoint="$(docker image inspect --format '{{json .Config.Entrypoint}}' "$tag")"
  case "$entrypoint" in
    *galaxy-body-uploader*)
      ;;
    *)
      fail "image entrypoint does not reference galaxy-body-uploader: $entrypoint"
      ;;
  esac
  log "image entrypoint: $entrypoint"

  expect_version docker run --rm --read-only --user 65532:65532 "$tag" --version
  expect_failure image-missing-env "S3 endpoint is required" \
    docker run --rm "$tag"
  expect_failure image-insecure-http "must use https" \
    docker run --rm \
      -e GALAXY_BODY_S3_ENDPOINT=http://minio.example:9000 \
      -e GALAXY_BODY_S3_BUCKET=qa-bodies \
      -e GALAXY_BODY_S3_ACCESS_KEY=qa-access \
      -e GALAXY_BODY_S3_SECRET_KEY=qa-secret \
      -e GALAXY_BODY_S3_SSE=AES256 \
      "$tag" --socket /tmp/http.sock
  expect_failure image-missing-sse "sse is required" \
    docker run --rm \
      -e GALAXY_BODY_S3_ENDPOINT=https://minio.example:9000 \
      -e GALAXY_BODY_S3_BUCKET=qa-bodies \
      -e GALAXY_BODY_S3_ACCESS_KEY=qa-access \
      -e GALAXY_BODY_S3_SECRET_KEY=qa-secret \
      "$tag" --socket /tmp/no-sse.sock
  expect_failure image-secret-world-readable "group/other accessible" \
    docker run --rm \
      -e GALAXY_BODY_S3_ENDPOINT=https://minio.example:9000 \
      -e GALAXY_BODY_S3_BUCKET=qa-bodies \
      -e GALAXY_BODY_S3_ACCESS_KEY=qa-access \
      -e GALAXY_BODY_S3_SECRET_KEY_FILE=/secret \
      -e GALAXY_BODY_S3_SSE=AES256 \
      -v "$secret_0644:/secret:ro" \
      "$tag" --socket /tmp/secret.sock

  local sockdir="$WORK/sock"
  mkdir -p "$sockdir"
  chmod 0777 "$sockdir"
  local docker_env=()
  local kv
  for kv in "${base_env[@]}"; do
    case "$kv" in
      GALAXY_BODY_S3_SECRET_KEY_FILE=*)
        continue
        ;;
    esac
    docker_env+=(-e "$kv")
  done
  docker_env+=(-e "GALAXY_BODY_S3_SECRET_KEY=qa-secret")
  CONTAINER="qa-uploader-$$"
  docker run -d --name "$CONTAINER" \
    --read-only \
    --user 65532:65532 \
    --security-opt "no-new-privileges:true" \
    --cap-drop ALL \
    -v "$sockdir:/run/galaxy-sca" \
    "${docker_env[@]}" \
    "$tag" --socket /run/galaxy-sca/body.sock >/dev/null
  if ! wait_for_path "$sockdir/body.sock"; then
    docker logs "$CONTAINER" >"$EVIDENCE/container.log" 2>&1 || true
    fail "container did not create $sockdir/body.sock"
  fi
  assert_mode "$sockdir/body.sock" 660

  docker stop --time 20 "$CONTAINER" >/dev/null
  local rc
  rc="$(docker inspect --format '{{.State.ExitCode}}' "$CONTAINER")"
  [ "$rc" = "0" ] || fail "container exited $rc on SIGTERM"
  [ ! -e "$sockdir/body.sock" ] || fail "container left a stale socket"
  docker rm -f "$CONTAINER" >/dev/null
  CONTAINER=""
  log "image socket permissions and SIGTERM shutdown ok"
}

case "$MODE" in
  binary)
    run_binary_contract
    ;;
  image)
    run_image_contract
    ;;
  *)
    fail "MODE must be binary or image, got $MODE"
    ;;
esac

log "uploader $MODE contract passed"

# syntax=docker/dockerfile:1

# Galaxy SCA Suricata rules image.
#
# This image is independent from the Suricata sensor image. It downloads the
# current Emerging Threats Open tarball during the build, verifies its MD5,
# keeps only active non-informational threat-detection rules, and organizes
# them into Chinese scenario folders under /opt/suricata-rules.
#
# RULES_BUILD_DATE is intentionally used below: changing it (for example in a
# daily scheduled workflow) invalidates the download layer so a new ET Open
# tarball is fetched instead of being served from the Docker build cache.
#
# Build arguments:
#   ET_OPEN_URL          tarball URL (MD5/version URLs are derived from it)
#   ET_OPEN_MD5_URL      optional MD5 URL override
#   ET_OPEN_VERSION_URL  optional version.txt URL override
#   RULES_BUILD_DATE     cache-busting build/refresh date

FROM python:3.13-slim-bookworm AS builder

ARG ET_OPEN_URL="https://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz"
ARG ET_OPEN_MD5_URL=""
ARG ET_OPEN_VERSION_URL=""
ARG RULES_BUILD_DATE=""

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY build_rules.py /build/build_rules.py

# Download, verify, and generate in one layer. The echo is also the explicit
# RULES_BUILD_DATE cache-busting use for daily refreshes.
RUN set -eu; \
    echo "ET Open rules build date: ${RULES_BUILD_DATE:-unspecified}"; \
    md5_url="${ET_OPEN_MD5_URL:-${ET_OPEN_URL}.md5}"; \
    version_url="${ET_OPEN_VERSION_URL:-${ET_OPEN_URL%/*}/version.txt}"; \
    printf 'Downloading tarball: %s\n' "$ET_OPEN_URL"; \
    curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 20 \
        --user-agent "galaxy-sca-rules-builder/1.0" \
        -o /build/emerging.rules.tar.gz "$ET_OPEN_URL"; \
    printf 'Downloading MD5: %s\n' "$md5_url"; \
    curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 20 \
        --user-agent "galaxy-sca-rules-builder/1.0" \
        -o /build/emerging.rules.tar.gz.md5 "$md5_url"; \
    printf 'Downloading version: %s\n' "$version_url"; \
    curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 20 \
        --user-agent "galaxy-sca-rules-builder/1.0" \
        -o /build/et-version.txt "$version_url"; \
    checksum="$(md5sum /build/emerging.rules.tar.gz)"; \
    actual_md5="${checksum%% *}"; \
    expected_md5="$(head -n 1 /build/emerging.rules.tar.gz.md5 | cut -c 1-32 | tr 'A-F' 'a-f')"; \
    if ! printf '%s\n' "$expected_md5" | grep -Eq '^[0-9a-f]{32}$'; then \
        echo "Invalid MD5 file for ET Open tarball" >&2; \
        exit 1; \
    fi; \
    if [ "$actual_md5" != "$expected_md5" ]; then \
        echo "ET Open MD5 mismatch: expected $expected_md5, got $actual_md5" >&2; \
        exit 1; \
    fi; \
    printf 'ET Open MD5 verified: %s\n' "$actual_md5"; \
    python3 /build/build_rules.py \
        --tarball /build/emerging.rules.tar.gz \
        --version-file /build/et-version.txt \
        --output /opt/suricata-rules \
        --source-url "$ET_OPEN_URL" \
        --build-date "$RULES_BUILD_DATE"

# Runtime image stays minimal: no curl, no tarball, no build scripts.
FROM alpine:3.22

LABEL org.opencontainers.image.title="Galaxy SCA Suricata ET Open rules" \
      org.opencontainers.image.description="Emerging Threats Open Suricata threat-detection rules filtered and grouped into Chinese scenario categories for Galaxy SCA sensors" \
      org.opencontainers.image.source="https://github.com/Cxiyuan/galaxy-sca" \
      org.opencontainers.image.vendor="galaxy-sca" \
      org.opencontainers.image.licenses="BSD-3-Clause AND GPL-2.0-only" \
      org.opencontainers.image.base.name="docker.io/library/alpine:3.22"

ENV RULES_TARGET_DIR=/rules

COPY --from=builder /opt/suricata-rules /opt/suricata-rules
COPY sync-rules.sh /usr/local/bin/sync-rules.sh

RUN chmod 0755 /usr/local/bin/sync-rules.sh \
    && mkdir -p /rules \
    && chmod 0755 /opt/suricata-rules

# Sync packaged rules into RULES_TARGET_DIR (default /rules), then exit 0.
# The target is normally a shared named volume/PVC that the sensor image mounts
# at /var/lib/suricata/rules.
VOLUME ["/rules"]
ENTRYPOINT ["/usr/local/bin/sync-rules.sh"]

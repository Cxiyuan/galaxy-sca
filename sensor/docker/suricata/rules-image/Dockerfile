# syntax=docker/dockerfile:1

# Galaxy SCA Suricata rules image.
#
# This image is independent from the Suricata sensor image. ET Open rules are
# downloaded, filtered and classified by maintainers into the local payload
# directory:
#
#   sensor/docker/suricata/payload/
#
# The Docker build only copies that committed payload. It does not download
# rules, call Python, classify files or synthesize the aggregate ruleset.
#
# Build context:
#   sensor/docker/suricata
# Dockerfile:
#   sensor/docker/suricata/rules-image/Dockerfile
#
# The runtime syncs the packaged payload into RULES_TARGET_DIR (default
# /rules), then exits. The sensor image mounts the same volume at
# /var/lib/suricata/rules. RULESET_VERSION is published last so the sensor's
# watcher can trigger a hot reload only after a complete sync.

FROM alpine:3.22

LABEL org.opencontainers.image.title="Galaxy SCA Suricata ET Open rules" \
      org.opencontainers.image.description="Locally maintained Emerging Threats Open Suricata threat-detection rules grouped into Chinese scenario categories for Galaxy SCA passive sensors" \
      org.opencontainers.image.source="https://github.com/Cxiyuan/galaxy-sca" \
      org.opencontainers.image.vendor="galaxy-sca" \
      org.opencontainers.image.licenses="BSD-3-Clause AND GPL-2.0-only" \
      org.opencontainers.image.base.name="docker.io/library/alpine:3.22"

ENV RULES_TARGET_DIR=/rules

# The payload is pre-generated under the build context root. Copying it
# verbatim keeps the image build deterministic and independent of the ET Open
# website.
COPY payload/ /opt/suricata-rules/
COPY rules-image/sync-rules.sh /usr/local/bin/sync-rules.sh

RUN set -eu; \
    test -s /opt/suricata-rules/suricata.rules; \
    test -s /opt/suricata-rules/classification.config; \
    test -s /opt/suricata-rules/RULESET_VERSION; \
    test -s /opt/suricata-rules/manifest.json; \
    test -s /opt/suricata-rules/README.md; \
    test -s /opt/suricata-rules/CVE-INDEX.json; \
    test -s /opt/suricata-rules/CVE-INDEX.md; \
    if grep -Eq '^[[:space:]]*(pass|drop|reject|rejectsrc|rejectdst|rejectboth)[[:space:]]' \
        /opt/suricata-rules/suricata.rules; then \
        echo "ERROR: rules payload contains blocking actions; sensor is a passive IDS" >&2; \
        exit 1; \
    fi; \
    chmod 0755 /usr/local/bin/sync-rules.sh; \
    chmod -R a+rX /opt/suricata-rules; \
    mkdir -p /rules; \
    chmod 0755 /rules

# Sync packaged rules into RULES_TARGET_DIR (default /rules), then exit 0.
# The target is normally a shared named volume/PVC that the sensor image mounts
# at /var/lib/suricata/rules.
VOLUME ["/rules"]
ENTRYPOINT ["/usr/local/bin/sync-rules.sh"]

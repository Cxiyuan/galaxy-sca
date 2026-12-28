# galaxy-body-uploader (M1)

Receives the Zeek full-body stream over a Unix domain socket and writes it
directly to MinIO/S3 with bounded memory. It is the only component that holds
S3 credentials; Zeek never does. Body bytes never pass through Kafka.

Contract: `doc/开发/2026-12-27-Body上传契约.md` (M1-final-2026-12-27).

## Build

Builds happen in GitHub Actions, never on a developer laptop. The binary is
built from the `sensor/` module root:

```sh
go build -trimpath -o galaxy-body-uploader ./console/cmd/galaxy-body-uploader
```

The container image is built from `sensor/console/deploy/uploader/Dockerfile`
with `sensor/` as the build context.

## Configuration

All settings are environment variables (flags exist for development). See
`body-uploader.env.example`. The S3 secret must come from
`GALAXY_BODY_S3_SECRET_KEY` or a 0600 file via
`GALAXY_BODY_S3_SECRET_KEY_FILE`; it is deliberately not a command-line
argument.

Key defaults:

- socket: `/run/galaxy-sca/body.sock`
- part size: 8 MiB, body cap: 16 MiB
- max connections: 8
- body timeout: 10m, idle timeout: 5m
- S3: path-style, HTTPS required, SSE required (`AES256` or `aws:kms`)

Development-only flags `--allow-insecure-http` and `--allow-unencrypted`
(environment equivalents `GALAXY_BODY_ALLOW_INSECURE_HTTP` and
`GALAXY_BODY_ALLOW_UNENCRYPTED`) relax those two production checks. Do not set
them in a deployed sensor. The secret file must be 0600; group/other-readable
files are rejected.

MinIO bucket must already exist. The uploader only needs:
`PutObject`, `AbortMultipartUpload`, `ListMultipartUploadParts`, `HeadObject`,
`GetObject`. Do not give it bucket-administration permissions. Configure
lifecycle expiration and `AbortIncompleteMultipartUpload` (for example, one
day) on the bucket.

## Deployment shapes

- **Kubernetes**: `k8s-sidecar.yaml`. The Zeek and uploader containers share an
  `emptyDir` at `/run/galaxy-sca`; both must be in the same `fsGroup` so the
  0660 socket is reachable. The uploader creates the socket.
- **Compose**: `compose.fragment.yaml`. The shared named volume carries only the
  socket; a one-shot init service makes the volume writable by the uploader's
  UID, and the Zeek service needs the uploader's group as a supplementary
  group. The Zeek plugin must retry connecting until the socket exists.
- **systemd**: `galaxy-body-uploader.service`. `RuntimeDirectory=galaxy-sca`
  creates the directory; the Zeek process must be in the `galaxy-sca` group.

## Object layout

- body: `v1/date=YYYY-MM-DD/sensor=<sensor>/tx=<tx>/dir=<req|resp>/part=<n>/<body_id>.bin`
- manifest: `v1/manifests/<body_id>.json` (written before the final ACK)
  - `final=false` while a multipart Complete is in flight; `final=true` only
    after the object is durable and the manifest is complete. A legacy
    manifest without `final` is treated as final; `final=false` is not
    sufficient for `object_available` without sha256/size reconciliation.
  - Multipart recovery uses the pending manifest plus the object size, then
    rewrites the final manifest before returning `stored`/`partial`.
- S3 object metadata carries body-id and body context. Single-PUT objects also
  carry final sha256/size/status; for multipart objects the manifest is
  authoritative for the final hash, size, and status.

## Failure behaviour

- `stored`/`partial` mean the object is durable; `failed`/`dropped` do not.
- A clean prefix is `partial` with `truncated=true`; a transport gap is
  `partial` with `gap>0`.
- Bodies exceeding `GALAXY_BODY_MAX_BODY` are rejected with `oversize`; Zeek's
  cap must be at or below the uploader cap.
- If the manifest cannot be written, the ACK is `failed`/retryable with
  `meta_sidecar_failed`; the object may still be durable, and a body_id replay
  rewrites the final manifest before returning success.
- If the final ACK is lost, the manifest allows the reader to reconcile by
  `body_id`.
- The uploader never writes body bytes to local disk and aborts incomplete
  multipart uploads on failure; bucket lifecycle cleans up leftovers.

## Tests

Unit tests live next to the package and run with the rest of
`./console/...` in the sensor-manager CI gate. They cover the 32-byte frame,
object key sanitization, SigV4 canonicalization, S3 single PUT/multipart,
session hashing/idempotency/partial behaviour, manifest failure/replay, and
multipart Complete response loss.

#!/usr/bin/env python3
"""Download ET Open and atomically refresh the committed local rule payload.

The rules image build does not access the network for rules. Maintainers run
this script when they want to refresh ``sensor/docker/suricata/payload``,
review the diff and commit the generated files.

The ET tarball is downloaded to a temporary directory, its upstream MD5 is
verified, and ``build_rules.py`` writes a new payload into a staging directory.
Only after a successful build is the existing payload replaced.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

DEFAULT_URL = "https://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz"
USER_AGENT = "galaxy-sca-rules-updater/1.0"
MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024
MD5_RE = re.compile(r"^[0-9a-f]{32}$")

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_OUTPUT = SCRIPT_DIR.parent / "payload"
BUILD_SCRIPT = SCRIPT_DIR / "build_rules.py"


class UpdateError(RuntimeError):
    """Raised when the local payload cannot be refreshed safely."""


def download(url: str, destination: Path) -> None:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            if response.status != 200:
                raise UpdateError(f"download failed with HTTP {response.status}: {url}")
            total = 0
            with open(destination, "wb") as handle:
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_DOWNLOAD_BYTES:
                        raise UpdateError(
                            f"download exceeds {MAX_DOWNLOAD_BYTES} bytes: {url}"
                        )
                    handle.write(chunk)
    except (urllib.error.URLError, OSError) as exc:
        raise UpdateError(f"cannot download {url}: {exc}") from exc


def read_md5(path: Path) -> str:
    try:
        first_line = path.read_text(encoding="utf-8").splitlines()[0]
    except (OSError, UnicodeError, IndexError) as exc:
        raise UpdateError(f"cannot read ET Open MD5 file: {exc}") from exc
    value = first_line.strip().split()[0].lower() if first_line.strip() else ""
    if not MD5_RE.fullmatch(value):
        raise UpdateError(f"invalid ET Open MD5 file: {path}")
    return value


def file_md5(path: Path) -> str:
    digest = hashlib.md5()
    try:
        with open(path, "rb") as handle:
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
    except OSError as exc:
        raise UpdateError(f"cannot hash {path}: {exc}") from exc
    return digest.hexdigest()


def replace_directory(staging: Path, output: Path) -> None:
    """Replace output with staging, restoring the old tree on failure."""
    if output.is_symlink():
        raise UpdateError(f"payload path must not be a symlink: {output}")
    backup: Path | None = None
    if output.exists():
        if not output.is_dir():
            raise UpdateError(f"payload path is not a directory: {output}")
        backup = output.with_name(f".{output.name}.backup.{os.getpid()}")
        if backup.exists():
            raise UpdateError(f"stale payload backup exists: {backup}")
        output.rename(backup)
    try:
        staging.rename(output)
    except OSError:
        if backup is not None and backup.exists() and not output.exists():
            backup.rename(output)
        raise
    if backup is not None:
        shutil.rmtree(backup, ignore_errors=True)


def validate_output_dir(path: Path) -> Path:
    resolved = path.expanduser().resolve()
    if str(resolved) == "/":
        raise UpdateError("refusing to use the filesystem root as payload directory")
    if resolved == SCRIPT_DIR or SCRIPT_DIR in resolved.parents:
        raise UpdateError("payload directory must not be inside rules-image/")
    if resolved.name != "payload":
        raise UpdateError(
            f"refusing unexpected payload directory name: {resolved.name!r}"
        )
    return resolved


def update(args: argparse.Namespace) -> None:
    output = validate_output_dir(args.output)
    parent = output.parent
    parent.mkdir(parents=True, exist_ok=True)
    if not BUILD_SCRIPT.is_file():
        raise UpdateError(f"build script not found: {BUILD_SCRIPT}")

    with tempfile.TemporaryDirectory(prefix="galaxy-sca-et-open-") as temp_dir:
        temp = Path(temp_dir)
        tarball = temp / "emerging.rules.tar.gz"
        md5_file = temp / "emerging.rules.tar.gz.md5"
        version_file = temp / "version.txt"

        print(f"Downloading {args.url}", flush=True)
        download(args.url, tarball)
        download(f"{args.url}.md5", md5_file)
        base_url = args.url.rsplit("/", 1)[0]
        download(f"{base_url}/version.txt", version_file)

        expected_md5 = read_md5(md5_file)
        actual_md5 = file_md5(tarball)
        if actual_md5 != expected_md5:
            raise UpdateError(
                "ET Open MD5 mismatch: "
                f"expected {expected_md5}, got {actual_md5}"
            )
        print(f"Verified ET Open MD5: {actual_md5}", flush=True)

        staging = Path(tempfile.mkdtemp(prefix=".payload.", dir=parent))
        try:
            command = [
                sys.executable,
                "-I",
                str(BUILD_SCRIPT),
                "--tarball",
                str(tarball),
                "--version-file",
                str(version_file),
                "--output",
                str(staging),
                "--source-url",
                args.url,
                "--source-md5",
                actual_md5,
            ]
            if args.build_date:
                command.extend(["--build-date", args.build_date])
            print("Building classified payload", flush=True)
            subprocess.run(command, check=True)
            print("Validating generated payload", flush=True)
            subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(SCRIPT_DIR / "validate_payload.py"),
                    str(staging),
                ],
                check=True,
            )
            replace_directory(staging, output)
        finally:
            if staging.exists():
                shutil.rmtree(staging, ignore_errors=True)

    print(f"Updated local payload: {output}", flush=True)
    print("Review `git diff`, then commit the payload changes.", flush=True)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Download ET Open and refresh the local Suricata rules payload.",
    )
    parser.add_argument(
        "--url",
        default=DEFAULT_URL,
        help="ET Open tarball URL (default: %(default)s)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="payload directory (default: sensor/docker/suricata/payload)",
    )
    parser.add_argument(
        "--build-date",
        default="",
        help="override the manifest build timestamp",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        update(args)
    except (UpdateError, subprocess.CalledProcessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

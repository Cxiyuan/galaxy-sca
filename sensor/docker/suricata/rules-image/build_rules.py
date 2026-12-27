#!/usr/bin/env python3
"""Build the local ET Open rule payload consumed by the rules image.

This is a maintainer tool. It is run locally by ``update_payload.py`` and the
result is committed under ``sensor/docker/suricata/payload``. The Docker build
only copies that payload; it must never download, classify or aggregate rules.

Input is an Emerging Threats Open tarball with the public layout
(``rules/`` at the archive root). The tarball is treated as untrusted: only
regular files and directories are extracted, absolute paths, ``..`` components
and backslash paths are rejected.

Filtering and layout:
  * Keep only active rules with the ``alert`` action. The sensor is a passive
    AF_PACKET IDS and cannot block or reject traffic, so active ``pass``,
    ``drop``, ``reject``, ``rejectsrc``, ``rejectdst`` and ``rejectboth`` rules
    are discarded.
  * Drop active rules whose metadata contains
    ``signature_severity Informational``.
  * Keep Major/Critical/Minor/Unknown and rules without a severity field.
  * Keep only source files listed in CATEGORY_MAP; all other .rules files are
    excluded.
  * Group rules into Chinese scenario directories, preserving rule bytes.
  * Build a single aggregate ``suricata.rules`` with unique SIDs.

Output files: suricata.rules, classification.config, RULESET_VERSION,
manifest.json, README.md, CVE-INDEX.json, CVE-INDEX.md, LICENSE,
BSD-License.txt, gpl-2.0.txt and the category folders.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Iterable, Sequence

AGGREGATE_NAME = "suricata.rules"
VERSION_NAME = "RULESET_VERSION"
MANIFEST_NAME = "manifest.json"
README_NAME = "README.md"
CVE_INDEX_NAME = "CVE-INDEX.json"
CVE_INDEX_MD_NAME = "CVE-INDEX.md"
REQUIRED_ASSETS = (
    "classification.config",
    "LICENSE",
    "BSD-License.txt",
    "gpl-2.0.txt",
)

# Stable scenario mapping. Source filenames are the exact ET Open filenames.
CATEGORY_MAP: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "01-恶意软件",
        (
            "emerging-malware.rules",
            "emerging-adware_pup.rules",
            "emerging-worm.rules",
        ),
    ),
    ("02-移动恶意软件", ("emerging-mobile_malware.rules",)),
    (
        "03-漏洞利用",
        (
            "emerging-exploit.rules",
            "emerging-exploit_kit.rules",
            "emerging-activex.rules",
            "emerging-shellcode.rules",
        ),
    ),
    ("04-攻击响应", ("emerging-attack_response.rules",)),
    (
        "05-Web应用攻击",
        (
            "emerging-web_server.rules",
            "emerging-web_specific_apps.rules",
            "emerging-sql.rules",
        ),
    ),
    (
        "06-Web客户端攻击",
        ("emerging-web_client.rules", "emerging-user_agents.rules"),
    ),
    ("07-钓鱼攻击", ("emerging-phishing.rules",)),
    ("08-命令与控制", ("emerging-dns.rules", "emerging-ja3.rules")),
    (
        "09-僵尸网络与恶意IP",
        (
            "botcc.rules",
            "ciarmy.rules",
            "compromised.rules",
            "dshield.rules",
            "drop.rules",
            "threatview_CS_c2.rules",
        ),
    ),
    ("10-扫描探测", ("emerging-scan.rules",)),
    ("11-拒绝服务", ("emerging-dos.rules",)),
    (
        "12-协议与服务攻击",
        (
            "emerging-ftp.rules",
            "emerging-imap.rules",
            "emerging-netbios.rules",
            "emerging-pop3.rules",
            "emerging-rpc.rules",
            "emerging-smtp.rules",
            "emerging-snmp.rules",
            "emerging-telnet.rules",
            "emerging-tftp.rules",
            "emerging-voip.rules",
        ),
    ),
    ("13-工控系统攻击", ("emerging-scada.rules",)),
    ("14-挖矿与加密货币滥用", ("emerging-coinminer.rules",)),
    (
        "15-其他威胁",
        ("emerging-current_events.rules", "emerging-hunting.rules"),
    ),
)

MAPPED_SOURCE_FILES: frozenset[str] = frozenset(
    filename for _category, filenames in CATEGORY_MAP for filename in filenames
)

# Informational / non-threat categories are never packaged. Any .rules file
# not listed in CATEGORY_MAP is also excluded automatically.
CONFIGURED_EXCLUDED_FILES: tuple[str, ...] = (
    "emerging-info.rules",
    "emerging-icmp_info.rules",
    "emerging-policy.rules",
    "emerging-chat.rules",
    "emerging-games.rules",
    "emerging-p2p.rules",
    "emerging-inappropriate.rules",
    "emerging-retired.rules",
    "emerging-deleted.rules",
    "emerging-misc.rules",
    "emerging-icmp.rules",
    "tor.rules",
    "botcc.portgrouped.rules",
)

INFO_RE = re.compile(rb"signature_severity\s+Informational\b", re.IGNORECASE)
SID_RE = re.compile(rb"\bsid\s*:\s*(\d+)\s*;")
VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._-]*$")
MD5_RE = re.compile(r"^[0-9a-f]{32}$")
# Suricata actions that require inline/IPS capability. The sensor captures
# traffic passively through AF_PACKET, so these rules can never take effect.
NON_ALERT_ACTION_RE = re.compile(
    rb"^(?:pass|drop|reject|rejectsrc|rejectdst|rejectboth)[ \t]+",
    re.IGNORECASE,
)
EXCLUDED_RULE_ACTIONS = (
    "pass",
    "drop",
    "reject",
    "rejectsrc",
    "rejectdst",
    "rejectboth",
)
CVE_REFERENCE_RE = re.compile(
    rb"reference\s*:\s*cve\s*,\s*((?:CVE[-_])?\d{4}[-_]\d{4,})",
    re.IGNORECASE,
)
CVE_METADATA_RE = re.compile(
    rb"\bcve[\s=]+((?:CVE[-_])?\d{4}[-_]\d{4,})\b",
    re.IGNORECASE,
)
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")

DEFAULT_SOURCE_URL = (
    "https://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz"
)


class BuildError(RuntimeError):
    """Raised for input or output problems that should fail the build."""


@dataclass
class SourceFileResult:
    name: str
    rules: list[bytes] = field(default_factory=list)
    active_alert_rules: int = 0
    informational_removed: int = 0
    non_alert_rules_removed: int = 0
    duplicate_sids_removed: int = 0
    missing_sid_rules: int = 0
    unexpected_lines: int = 0


@dataclass
class CategoryResult:
    name: str
    files: list[SourceFileResult] = field(default_factory=list)

    @property
    def rule_count(self) -> int:
        return sum(len(source.rules) for source in self.files)

    @property
    def written_file_count(self) -> int:
        return sum(1 for source in self.files if source.rules)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build the local ET Open payload committed for the rules image.",
    )
    parser.add_argument(
        "--tarball",
        required=True,
        type=Path,
        help="path to a verified emerging.rules.tar.gz",
    )
    parser.add_argument(
        "--output",
        required=True,
        type=Path,
        help="empty output directory (normally sensor/docker/suricata/payload)",
    )
    version_group = parser.add_mutually_exclusive_group(required=True)
    version_group.add_argument(
        "--version",
        help="ET Open version string (e.g. 11363)",
    )
    version_group.add_argument(
        "--version-file",
        type=Path,
        help="file containing the ET Open version (version.txt)",
    )
    parser.add_argument(
        "--source-url",
        default=DEFAULT_SOURCE_URL,
        help="ET Open tarball URL recorded in manifest.json",
    )
    parser.add_argument(
        "--source-md5",
        default="",
        help="verified ET Open tarball MD5 recorded in manifest.json",
    )
    parser.add_argument(
        "--build-date",
        default="",
        help="build timestamp recorded in manifest.json (default: current UTC time)",
    )
    return parser.parse_args(argv)


def read_et_version(args: argparse.Namespace) -> str:
    if args.version is not None:
        version = args.version.strip()
    else:
        try:
            text = args.version_file.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise BuildError(f"cannot read version file: {exc}") from exc
        candidates = [line.strip() for line in text.splitlines() if line.strip()]
        if not candidates:
            raise BuildError("version file contains no version")
        version = candidates[0]

    if len(version) > 64 or not VERSION_RE.fullmatch(version):
        raise BuildError(f"invalid ET Open version: {version!r}")
    return version


def read_build_date(raw: str) -> str:
    value = raw.strip()
    if not value:
        return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if len(value) > 128 or any(ord(char) < 32 for char in value):
        raise BuildError("invalid --build-date value")
    return value


def read_source_md5(raw: str) -> str:
    value = raw.strip().lower()
    if value and not MD5_RE.fullmatch(value):
        raise BuildError("invalid --source-md5 value; expected 32 hex characters")
    return value


def file_md5(path: Path) -> str:
    digest = hashlib.md5()
    try:
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        raise BuildError(f"cannot hash tarball {path}: {exc}") from exc
    return digest.hexdigest()


def validate_category_map() -> None:
    seen_files: set[str] = set()
    seen_categories: set[str] = set()
    for category, filenames in CATEGORY_MAP:
        if category in seen_categories:
            raise BuildError(f"duplicate category name in mapping: {category}")
        if not category or "/" in category or "\\" in category or " " in category:
            raise BuildError(f"invalid category directory name: {category!r}")
        seen_categories.add(category)
        for filename in filenames:
            if filename in seen_files:
                raise BuildError(f"source file mapped twice: {filename}")
            if "/" in filename or filename in (".", ".."):
                raise BuildError(f"invalid source filename in mapping: {filename!r}")
            seen_files.add(filename)


def prepare_output_dir(path: Path) -> Path:
    try:
        output = path.expanduser().resolve()
    except OSError as exc:
        raise BuildError(f"cannot resolve output directory: {exc}") from exc

    if str(output) == "/":
        raise BuildError("refusing to use the filesystem root as output directory")
    if output.exists():
        if not output.is_dir():
            raise BuildError(f"output path is not a directory: {output}")
        try:
            existing = list(output.iterdir())
        except OSError as exc:
            raise BuildError(f"cannot inspect output directory: {exc}") from exc
        if existing:
            raise BuildError(f"output directory must be empty: {output}")
    else:
        try:
            output.mkdir(parents=True)
        except OSError as exc:
            raise BuildError(f"cannot create output directory: {exc}") from exc
    os.chmod(output, 0o755)
    return output


def safe_extract(tarball: Path, destination: Path) -> Path:
    """Extract an ET tarball without trusting member names or types.

    Only regular files and directories are accepted. Absolute paths, empty or
    ``..`` components and backslashes are rejected. Files are written with
    exclusive creation so duplicate members cannot overwrite earlier data.
    """
    if not tarball.is_file():
        raise BuildError(f"tarball does not exist: {tarball}")

    try:
        archive = tarfile.open(tarball, mode="r:gz")
    except (tarfile.TarError, OSError) as exc:
        raise BuildError(f"cannot open tarball: {exc}") from exc

    with archive:
        for member in archive:
            raw_name = member.name
            if not raw_name or "\x00" in raw_name or "\\" in raw_name:
                raise BuildError(f"refusing unsafe tar member name: {raw_name!r}")

            member_path = PurePosixPath(raw_name)
            parts = member_path.parts
            if member_path.is_absolute() or any(
                part in ("", ".", "..") for part in parts
            ):
                raise BuildError(f"refusing unsafe tar member path: {raw_name!r}")
            if not parts:
                if member.isdir():
                    continue
                raise BuildError(f"refusing unsafe tar member path: {raw_name!r}")

            target = destination.joinpath(*parts)
            if member.isdir():
                try:
                    target.mkdir(parents=True, exist_ok=True)
                except OSError as exc:
                    raise BuildError(
                        f"cannot create extracted directory {raw_name!r}: {exc}"
                    ) from exc
                os.chmod(target, 0o755)
                continue

            if not member.isfile():
                raise BuildError(
                    f"refusing non-regular tar member: {raw_name!r}"
                )

            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                source = archive.extractfile(member)
                if source is None:
                    raise BuildError(
                        f"cannot read tar member payload: {raw_name!r}"
                    )
                with source, open(target, "xb") as handle:
                    shutil.copyfileobj(source, handle, length=1024 * 1024)
            except FileExistsError as exc:
                raise BuildError(
                    f"duplicate tar member path: {raw_name!r}"
                ) from exc
            except OSError as exc:
                raise BuildError(
                    f"cannot extract tar member {raw_name!r}: {exc}"
                ) from exc
            os.chmod(target, 0o644)

    rules_dir = destination / "rules"
    if not rules_dir.is_dir():
        raise BuildError("tarball does not contain the expected rules/ directory")
    return rules_dir


def filter_source_file(
    path: Path,
    name: str,
    seen_sids: set[bytes],
) -> SourceFileResult:
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise BuildError(f"cannot read source rule file {name}: {exc}") from exc
    if b"\x00" in data:
        raise BuildError(f"source rule file contains NUL bytes: {name}")

    result = SourceFileResult(name=name)
    # ET Open uses LF; handle CRLF defensively while keeping rule text intact.
    for raw_line in data.split(b"\n"):
        body = raw_line[:-1] if raw_line.endswith(b"\r") else raw_line
        if not body.strip():
            continue
        if not body.startswith(b"alert "):
            if body.lstrip(b" \t").startswith(b"#"):
                continue
            if NON_ALERT_ACTION_RE.match(body):
                # Passive AF_PACKET IDS: pass/drop/reject actions cannot be
                # enforced, so they are deliberately omitted from the payload.
                result.non_alert_rules_removed += 1
                continue
            result.unexpected_lines += 1
            continue

        result.active_alert_rules += 1
        if INFO_RE.search(body):
            result.informational_removed += 1
            continue

        sid_match = SID_RE.search(body)
        if sid_match is not None:
            sid = sid_match.group(1)
            if sid in seen_sids:
                result.duplicate_sids_removed += 1
                continue
            seen_sids.add(sid)
        else:
            result.missing_sid_rules += 1

        result.rules.append(body)

    return result


def write_bytes(path: Path, data: bytes) -> None:
    try:
        with open(path, "wb") as handle:
            handle.write(data)
    except OSError as exc:
        raise BuildError(f"cannot write {path}: {exc}") from exc
    os.chmod(path, 0o644)


def category_file_header(
    category: str,
    source_name: str,
    et_version: str,
    rule_count: int,
) -> bytes:
    return (
        f"# ET Open threat detection rules - {category}\n"
        f"# Source: {source_name}\n"
        f"# ET Open version: {et_version}\n"
        f"# Included active alert rules: {rule_count}\n"
        "# Passive IDS payload: only alert rules; pass/drop/reject actions are excluded.\n"
        "# Disabled rules and rules with informational severity are excluded.\n"
        "# Rule text is unmodified from the ET Open source distribution.\n"
    ).encode("utf-8")


def write_category_results(
    output: Path,
    category_results: Sequence[CategoryResult],
    et_version: str,
) -> None:
    for category in category_results:
        for source in category.files:
            if not source.rules:
                # Empty files are omitted; empty scenario folders stay absent.
                continue
            category_dir = output / category.name
            try:
                category_dir.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise BuildError(
                    f"cannot create category directory {category.name!r}: {exc}"
                ) from exc
            os.chmod(category_dir, 0o755)

            header = category_file_header(
                category.name,
                source.name,
                et_version,
                len(source.rules),
            )
            payload = header + b"".join(rule + b"\n" for rule in source.rules)
            write_bytes(category_dir / source.name, payload)


def build_aggregate(
    category_results: Sequence[CategoryResult],
    et_version: str,
) -> tuple[bytes, int]:
    total = sum(category.rule_count for category in category_results)
    if total == 0:
        raise BuildError("no active threat rules were produced")

    chunks: list[bytes] = [
        (
            "# galaxy-sca Suricata ruleset - Emerging Threats Open threat detection rules\n"
            f"# ET Open version: {et_version}\n"
            f"# Included active alert rules: {total}\n"
            "# Passive IDS payload: only alert rules; pass/drop/reject actions are excluded.\n"
            "# Disabled rules, informational rules, non-threat categories and\n"
            "# duplicate SIDs are excluded. Rule text is unmodified from ET Open.\n"
        ).encode("utf-8")
    ]

    for category in category_results:
        if category.rule_count == 0:
            continue
        chunks.append(f"\n# ===== {category.name} =====\n".encode("utf-8"))
        for source in category.files:
            for rule in source.rules:
                chunks.append(rule)
                chunks.append(b"\n")

    aggregate = b"".join(chunks)

    # Defensive checks that make the watcher-facing ruleset guarantees explicit.
    aggregate_sids: list[bytes] = []
    aggregate_rule_count = 0
    for line in aggregate.split(b"\n"):
        if NON_ALERT_ACTION_RE.match(line):
            raise BuildError(
                "aggregate suricata.rules contains a non-alert rule action; "
                "the sensor is a passive IDS"
            )
        if not line.startswith(b"alert "):
            continue
        aggregate_rule_count += 1
        sid_match = SID_RE.search(line)
        if sid_match is not None:
            aggregate_sids.append(sid_match.group(1))
    if aggregate_rule_count != total:
        raise BuildError(
            f"aggregate rule count {aggregate_rule_count} does not match {total}"
        )
    if len(aggregate_sids) != len(set(aggregate_sids)):
        raise BuildError("aggregate suricata.rules contains duplicate SIDs")

    return aggregate, total


def normalize_cve(raw: bytes) -> str | None:
    value = raw.decode("ascii", "ignore").upper().replace("_", "-")
    if not value.startswith("CVE-"):
        value = f"CVE-{value}"
    if not CVE_ID_RE.fullmatch(value):
        return None
    return value


def extract_cve_ids(rule: bytes) -> set[str]:
    cves: set[str] = set()
    for pattern in (CVE_REFERENCE_RE, CVE_METADATA_RE):
        for match in pattern.finditer(rule):
            cve = normalize_cve(match.group(1))
            if cve is not None:
                cves.add(cve)
    return cves


def build_cve_index(
    category_results: Sequence[CategoryResult],
) -> tuple[dict[str, dict[str, object]], int, int]:
    """Map CVE IDs to the SIDs and scenario folders that detect them.

    CVE-tagged rules stay in their scenario folders; the index avoids
    duplicating rule text just to make CVE coverage searchable.
    """
    raw_index: dict[str, dict[str, set[str]]] = {}
    rules_with_cve = 0
    cve_rule_relations = 0
    for category in category_results:
        for source in category.files:
            for rule in source.rules:
                cves = extract_cve_ids(rule)
                if not cves:
                    continue
                sid_match = SID_RE.search(rule)
                if sid_match is None:
                    raise BuildError(f"CVE-tagged rule without sid in {source.name}")
                sid = sid_match.group(1).decode("ascii")
                rules_with_cve += 1
                for cve in cves:
                    entry = raw_index.setdefault(
                        cve,
                        {"sids": set(), "categories": set(), "files": set()},
                    )
                    entry["sids"].add(sid)
                    entry["categories"].add(category.name)
                    entry["files"].add(source.name)
                    cve_rule_relations += 1

    index: dict[str, dict[str, object]] = {}
    for cve in sorted(raw_index):
        entry = raw_index[cve]
        index[cve] = {
            "rule_count": len(entry["sids"]),
            "sids": sorted(entry["sids"], key=int),
            "categories": sorted(entry["categories"]),
            "files": sorted(entry["files"]),
        }
    return index, rules_with_cve, cve_rule_relations


def build_cve_markdown(
    cve_index: dict[str, dict[str, object]],
    *,
    et_version: str,
    build_timestamp: str,
    total_rules: int,
    rules_with_cve: int,
    cve_rule_relations: int,
) -> bytes:
    year_stats: dict[str, dict[str, int]] = {}
    for cve, entry in cve_index.items():
        year = cve.split("-")[1]
        stats = year_stats.setdefault(year, {"cves": 0, "rules": 0})
        stats["cves"] += 1
        stats["rules"] += int(entry["rule_count"])

    lines = [
        "# CVE 漏洞检测规则索引",
        "",
        "本索引由本地规则载荷生成，用于检索 ET Open 中带 CVE 引用的检测规则。",
        "CVE 规则仍保留在原有中文场景目录中，索引不复制规则文本，避免重复加载。",
        "索引统计 `reference:cve` 和 `metadata` 中的 `cve` 字段；仅出现在 URL",
        "或消息文本中的 CVE 字符串不纳入索引。",
        "",
        f"- ET Open 版本：`{et_version}`",
        f"- 生成时间：`{build_timestamp}`",
        f"- 规则总数：{total_rules}",
        f"- 带 CVE 引用规则数：{rules_with_cve}",
        f"- 唯一 CVE 数：{len(cve_index)}",
        f"- CVE-规则关联数：{cve_rule_relations}",
        "",
        "## 按年份统计",
        "",
        "| 年份 | 唯一 CVE 数 | 关联规则数 |",
        "| --- | ---: | ---: |",
    ]
    for year in sorted(year_stats):
        stats = year_stats[year]
        lines.append(
            f"| {year} | {stats['cves']} | {stats['rules']} |"
        )
    lines.extend(
        [
            "",
            "## CVE 明细",
            "",
            "完整 SID 列表和源文件映射见 `CVE-INDEX.json`。",
            "",
            "| CVE | 关联规则数 | 场景分类 |",
            "| --- | ---: | --- |",
        ]
    )
    for cve, entry in cve_index.items():
        categories = "、".join(str(name) for name in entry["categories"])
        lines.append(f"| {cve} | {entry['rule_count']} | {categories} |")
    lines.append("")
    return "\n".join(lines).encode("utf-8")


def build_action_summary(aggregate: bytes) -> dict[str, int]:
    counts: dict[str, int] = {}
    for line in aggregate.split(b"\n"):
        if not line or line.startswith(b"#"):
            continue
        action = line.split(None, 1)[0].decode("ascii", "replace").lower()
        counts[action] = counts.get(action, 0) + 1
    return dict(sorted(counts.items()))


def excluded_category_entries(
    rules_dir: Path,
    source_rule_files: Sequence[str],
) -> list[dict[str, object]]:
    entries: list[dict[str, object]] = []
    configured = set(CONFIGURED_EXCLUDED_FILES)
    for name in CONFIGURED_EXCLUDED_FILES:
        entries.append(
            {
                "file": name,
                "reason": "informational or non-threat category",
                "present_in_tarball": (rules_dir / name).is_file(),
            }
        )
    for name in source_rule_files:
        if name in MAPPED_SOURCE_FILES or name in configured:
            continue
        entries.append(
            {
                "file": name,
                "reason": "source file is not mapped to a scenario category",
                "present_in_tarball": True,
            }
        )
    return entries


def category_manifest(
    category_results: Sequence[CategoryResult],
) -> dict[str, object]:
    categories: dict[str, object] = {}
    for category in category_results:
        if category.written_file_count == 0:
            continue
        files: dict[str, object] = {}
        for source in category.files:
            files[source.name] = {
                "rules": len(source.rules),
                "active_alert_rules": source.active_alert_rules,
                "informational_removed": source.informational_removed,
                "non_alert_rules_removed": source.non_alert_rules_removed,
                "duplicate_sids_removed": source.duplicate_sids_removed,
                "missing_sid_rules": source.missing_sid_rules,
                "unexpected_lines": source.unexpected_lines,
                "written": bool(source.rules),
            }
        categories[category.name] = {
            "total_rules": category.rule_count,
            "files_total": len(category.files),
            "files_written": category.written_file_count,
            "files": files,
        }
    return categories


def build_readme(
    *,
    et_version: str,
    build_timestamp: str,
    ruleset_version: str,
    source_url: str,
    source_md5: str,
    total_rules: int,
    rules_with_cve: int,
    unique_cve_count: int,
    action_summary: dict[str, int],
    category_results: Sequence[CategoryResult],
    categories: dict[str, object],
) -> bytes:
    source_md5_line = source_md5 or "未记录"
    action_text = "、".join(
        f"{action} {count}" for action, count in action_summary.items()
    )
    lines = [
        "# Suricata 规则载荷（本地提供）",
        "",
        "本目录由 `sensor/docker/suricata/rules-image/update_payload.py` 下载、",
        "过滤并分类生成，请勿手工修改。规则镜像构建时只复制本目录，不再联网",
        "下载、过滤、分类或合成规则。",
        "",
        "## 规则来源",
        "",
        f"- 来源地址：{source_url}",
        f"- ET Open 版本：`{et_version}`",
        f"- 源包 MD5：`{source_md5_line}`",
        f"- 生成时间：`{build_timestamp}`",
        f"- 规则集版本：`{ruleset_version}`",
        f"- 聚合规则数：{total_rules}",
        f"- 带 CVE 引用规则数：{rules_with_cve}",
        f"- 唯一 CVE 数：{unique_cve_count}",
        f"- 规则动作统计：{action_text}",
        f"- 中文分类数：{len(categories)}",
        "",
        "## 运行模式",
        "",
        "Suricata 以 AF_PACKET 旁路 IDS 模式运行，不具备阻断或拒绝能力。本载荷",
        "只保留 `alert` 动作，`pass`、`drop`、`reject`、`rejectsrc`、",
        "`rejectdst`、`rejectboth` 动作规则以及 `signature_severity Informational`",
        "规则均已剔除。所有规则动作均为 `alert`，不存在 IPS 阻断动作。",
        "注意：`drop.rules` 等只是 ET Open 的源文件名，载荷规则动作仍为 `alert`，",
        "不会执行阻断。",
        "",
        "## CVE 漏洞检测",
        "",
        "ET Open 的 CVE 规则并未单独拆成一个规则文件，而是分散在漏洞利用、",
        "Web 应用攻击、恶意软件等场景文件中。本载荷已包含带 CVE 引用的威胁",
        "检测规则，并提供独立索引便于检索：",
        "",
        "- `CVE-INDEX.json`：CVE 到 SID、场景分类和源文件的完整映射。",
        "- `CVE-INDEX.md`：按年份统计和 CVE 明细表。",
        "",
        "索引统计规则中的 `reference:cve` 和 `metadata` 的 `cve` 字段；仅在 URL",
        "或消息文本中出现 CVE 字符串的规则不纳入索引。`emerging-info`、",
        "`emerging-policy`、`emerging-deleted`、`emerging-retired`、`emerging-misc`",
        "等信息类或退役文件中的 CVE 文本不进入威胁载荷。",
        "",
        "CVE 规则不会重复复制到索引目录，索引只引用原始聚合规则，避免重复加载。",
        "",
        "## 加载文件",
        "",
        "- `suricata.rules`：聚合规则，主镜像通过 `rule-files` 加载。",
        "- `classification.config`：分类配置，主镜像通过 `classification-file` 加载。",
        "- `RULESET_VERSION`：同步完成标记，热加载监视器据此触发规则重载。",
        "- `manifest.json`：来源、哈希、规则数量、动作和 CVE 统计。",
        "- `CVE-INDEX.json` / `CVE-INDEX.md`：CVE 检索索引，不被 Suricata 直接加载。",
        "- 中文分类目录：按安全威胁场景归档，供审计维护，不被 Suricata 直接加载。",
        "",
        "## 更新流程",
        "",
        "在仓库根目录执行：",
        "",
        "```sh",
        "python3 sensor/docker/suricata/rules-image/update_payload.py",
        "```",
        "",
        "检查 `git diff` 后提交 `payload/`；规则镜像工作流会随载荷变更自动构建。",
        "",
        "## 中文分类",
        "",
        "| 分类目录 | 规则数 | 文件数 |",
        "| --- | ---: | ---: |",
    ]
    for category in category_results:
        if category.rule_count == 0:
            continue
        lines.append(
            f"| {category.name} | {category.rule_count} | "
            f"{category.written_file_count} |"
        )
    lines.append("")
    return "\n".join(lines).encode("utf-8")


def build(args: argparse.Namespace) -> None:
    validate_category_map()
    et_version = read_et_version(args)
    build_timestamp = read_build_date(args.build_date)
    source_md5 = read_source_md5(args.source_md5)
    if source_md5:
        actual_md5 = file_md5(args.tarball)
        if actual_md5 != source_md5:
            raise BuildError(
                "ET Open tarball MD5 does not match --source-md5: "
                f"expected {source_md5}, got {actual_md5}"
            )
    output = prepare_output_dir(args.output)

    with tempfile.TemporaryDirectory(prefix="et-open-rules-") as temp_dir:
        rules_dir = safe_extract(args.tarball, Path(temp_dir))

        missing_assets = [
            name for name in REQUIRED_ASSETS if not (rules_dir / name).is_file()
        ]
        if missing_assets:
            raise BuildError(
                "tarball is missing required files: " + ", ".join(missing_assets)
            )

        source_rule_files = sorted(
            path.name
            for path in rules_dir.iterdir()
            if path.is_file() and path.name.endswith(".rules")
        )
        known_source_files = set(source_rule_files)

        seen_sids: set[bytes] = set()
        category_results: list[CategoryResult] = []
        missing_mapped: list[str] = []
        for category_name, filenames in CATEGORY_MAP:
            category = CategoryResult(name=category_name)
            for filename in filenames:
                if filename not in known_source_files:
                    missing_mapped.append(filename)
                    continue
                category.files.append(
                    filter_source_file(
                        rules_dir / filename,
                        filename,
                        seen_sids,
                    )
                )
            category_results.append(category)

        for category in category_results:
            for source in category.files:
                if source.unexpected_lines:
                    raise BuildError(
                        f"{source.name}: {source.unexpected_lines} non-comment, "
                        "non-active-rule lines found; refusing to silently truncate "
                        "the ruleset"
                    )
                if source.missing_sid_rules:
                    raise BuildError(
                        f"{source.name}: {source.missing_sid_rules} active rules "
                        "without a sid; refusing to build an unreliable ruleset"
                    )

        write_category_results(output, category_results, et_version)

        aggregate, total_rules = build_aggregate(category_results, et_version)
        aggregate_sha256 = hashlib.sha256(aggregate).hexdigest()
        action_summary = build_action_summary(aggregate)
        if action_summary != {"alert": total_rules}:
            raise BuildError(
                "payload contains non-alert actions; passive IDS rules must be alert-only"
            )
        cve_index, rules_with_cve, cve_rule_relations = build_cve_index(
            category_results
        )
        classification_bytes = (rules_dir / "classification.config").read_bytes()
        classification_sha256 = hashlib.sha256(classification_bytes).hexdigest()
        # Include the classification file in the completion marker: the main
        # container loads it alongside suricata.rules, so a classification-only
        # update must also trigger the hot-reload watcher.
        ruleset_version = (
            f"et-open-{et_version}-{aggregate_sha256[:12]}-"
            f"{classification_sha256[:8]}"
        )
        write_bytes(output / AGGREGATE_NAME, aggregate)
        cve_index_document = {
            "schema_version": 1,
            "et_open_version": et_version,
            "build_timestamp": build_timestamp,
            "ruleset_version": ruleset_version,
            "rules_total": total_rules,
            "rules_with_cve": rules_with_cve,
            "unique_cve_count": len(cve_index),
            "cve_rule_relations": cve_rule_relations,
            "cves": cve_index,
        }
        write_bytes(
            output / CVE_INDEX_NAME,
            (
                json.dumps(
                    cve_index_document,
                    ensure_ascii=False,
                    indent=2,
                    sort_keys=True,
                )
                + "\n"
            ).encode("utf-8"),
        )
        write_bytes(
            output / CVE_INDEX_MD_NAME,
            build_cve_markdown(
                cve_index,
                et_version=et_version,
                build_timestamp=build_timestamp,
                total_rules=total_rules,
                rules_with_cve=rules_with_cve,
                cve_rule_relations=cve_rule_relations,
            ),
        )

        for asset in REQUIRED_ASSETS:
            try:
                if asset == "classification.config":
                    write_bytes(output / asset, classification_bytes)
                else:
                    shutil.copyfile(rules_dir / asset, output / asset)
            except OSError as exc:
                raise BuildError(f"cannot copy {asset}: {exc}") from exc
            os.chmod(output / asset, 0o644)

        categories = category_manifest(category_results)
        skipped_empty_source_files = [
            source.name
            for category in category_results
            for source in category.files
            if not source.rules
        ]
        skipped_empty_categories = [
            category.name
            for category in category_results
            if category.written_file_count == 0
        ]
        excluded = excluded_category_entries(rules_dir, source_rule_files)
        non_alert_rules_removed_total = sum(
            source.non_alert_rules_removed
            for category in category_results
            for source in category.files
        )

        manifest = {
            "schema_version": 3,
            "name": "galaxy-sca-suricata-rules",
            "source_url": args.source_url,
            "source_md5": source_md5,
            "et_open_version": et_version,
            "build_timestamp": build_timestamp,
            "ruleset_version": ruleset_version,
            "aggregate": {
                "file": AGGREGATE_NAME,
                "sha256": aggregate_sha256,
                "bytes": len(aggregate),
                "rule_count": total_rules,
            },
            "classification": {
                "file": "classification.config",
                "sha256": classification_sha256,
            },
            "rule_actions": action_summary,
            "cve": {
                "index_json": CVE_INDEX_NAME,
                "index_markdown": CVE_INDEX_MD_NAME,
                "rules_with_cve": rules_with_cve,
                "unique_cve_count": len(cve_index),
                "cve_rule_relations": cve_rule_relations,
            },
            "total_rules": total_rules,
            "non_alert_rules_removed": non_alert_rules_removed_total,
            "category_count": len(categories),
            "total_files_written": sum(
                category.written_file_count for category in category_results
            ),
            "categories": categories,
            "excluded_categories": excluded,
            "skipped_empty_categories": skipped_empty_categories,
            "skipped_empty_source_files": skipped_empty_source_files,
            "missing_mapped_source_files": missing_mapped,
            "filters": {
                "mode": "passive-ids",
                "allowed_rule_actions": ["alert"],
                "excluded_rule_actions": list(EXCLUDED_RULE_ACTIONS),
                "blocking_actions_reason": (
                    "Suricata captures through AF_PACKET as a passive IDS and "
                    "cannot block or reject traffic"
                ),
                "active_rule_prefix": "alert ",
                "disabled_rules_included": False,
                "excluded_signature_severity": ["Informational"],
                "kept_signature_severity": [
                    "Major",
                    "Critical",
                    "Minor",
                    "Unknown",
                    "absent",
                ],
                "excluded_source_files": [
                    str(entry["file"]) for entry in excluded
                ],
                "duplicate_sid_policy": (
                    "first occurrence kept in scenario mapping order; "
                    "later duplicates removed"
                ),
                "criteria": (
                    "Only active rule lines beginning with 'alert ' are included. "
                    "Active pass/drop/reject rules are removed because the sensor "
                    "runs as a passive AF_PACKET IDS. Active rules whose "
                    "signature_severity metadata value is Informational are removed. "
                    "Disabled or commented rules and all source files outside the "
                    "scenario mapping are excluded. Rule text is otherwise unchanged."
                ),
            },
        }
        manifest_bytes = (
            json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
        ).encode("utf-8")
        write_bytes(output / MANIFEST_NAME, manifest_bytes)
        write_bytes(
            output / README_NAME,
            build_readme(
                et_version=et_version,
                build_timestamp=build_timestamp,
                ruleset_version=ruleset_version,
                source_url=args.source_url,
                source_md5=source_md5,
                total_rules=total_rules,
                rules_with_cve=rules_with_cve,
                unique_cve_count=len(cve_index),
                action_summary=action_summary,
                category_results=category_results,
                categories=categories,
            ),
        )

        # RULESET_VERSION is written last so a local consumer can use the same
        # completion marker that sync-rules.sh provides at runtime.
        write_bytes(
            output / VERSION_NAME,
            f"{ruleset_version}\n".encode("utf-8"),
        )

    print(f"ET Open version: {et_version}")
    print(f"Ruleset version: {ruleset_version}")
    print(f"Removed non-alert (passive IDS) rules: {non_alert_rules_removed_total}")
    print(
        f"CVE coverage: {rules_with_cve} rules, {len(cve_index)} unique CVEs, "
        f"{cve_rule_relations} CVE-rule relations"
    )
    print(
        f"Included {total_rules} rules in {sum(category.written_file_count for category in category_results)} "
        f"files across {len(categories)} categories"
    )
    for category in category_results:
        if category.rule_count:
            print(
                f"  {category.name}: {category.rule_count} rules "
                f"({category.written_file_count} files)"
            )
    if skipped_empty_source_files:
        print(
            "Skipped empty source files: " + ", ".join(skipped_empty_source_files)
        )
    if missing_mapped:
        print(
            "Warning: mapped source files missing from tarball: "
            + ", ".join(missing_mapped),
            file=sys.stderr,
        )
    print(f"Output: {args.output.expanduser().resolve()}")


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        build(args)
    except BuildError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

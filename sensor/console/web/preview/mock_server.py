#!/usr/bin/env python3
"""Local-only UI preview for galaxy-console.

This is NOT a production server and must never be exposed beyond loopback.

The real frontend is built in GitHub Actions. Download the
``galaxy-console-web-dist`` artifact from the ``sensor-interface`` workflow,
extract it into ``sensor/console/web/dist``, then run:

    python3 sensor/console/web/preview/mock_server.py --open

It serves that CI-built dist and a small in-memory implementation of the
``/api/v1`` contract, so the pages, actions, polling and dialogs work without
npm, Vite, Go or Docker on this machine. Any non-empty bearer token works
(the login page hint suggests ``demo``).

No third-party Python packages are required.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import mimetypes
import os
import threading
import time
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

VERSION = "preview"
CONFIG_PATH = "/etc/galaxy-sca/collector.yaml"
DEFAULT_DIST = Path(__file__).resolve().parent.parent / "dist"
MAX_BODY = 1 << 20
JOB_ACTIONS = {"check", "prepare", "render", "rules", "up", "down", "restart"}
LOG_SERVICES = {"zeek", "suricata", "rules-sync"}
CONFIG_TEMPLATE = Path(__file__).resolve().parents[3] / "interface" / "deploy" / "collector.yaml.example"

CONFIG: dict[str, Any] = {
    "version": 1,
    "sensor": {
        "name": "edge-01",
        "monitor_interface": "mon0",
        "management_interface": "mgmt0",
        "mtu": 9000,
        "promisc": True,
        "disable_offloads": True,
    },
    "capture": {
        "workers": 4,
        "memory_budget_pct": 50,
        "bpf": "",
        "snaplen": 0,
        "community_id": True,
        "defrag": True,
        "fanout": {"zeek_id": 2301, "suricata_id": 5902},
        "cpu": {
            "management": [0, 1],
            "zeek": [2, 4, 6, 8],
            "suricata": [3, 5, 7, 9],
        },
        "irq_cpus": [0, 1],
    },
    "engines": {
        "zeek": {
            "image": "ghcr.io/cxiyuan/sensor-zeek:latest",
            "buffer_size": 134217728,
        },
        "suricata": {
            "image": "ghcr.io/cxiyuan/sensor-suricata:latest",
            "rules_image": "ghcr.io/cxiyuan/sensor-suricata-rules:latest",
            "ring_size": 65536,
            "block_size": 32768,
            "buffer_size": 32768,
            "checksum_checks": "kernel",
        },
    },
    "logs": {
        "root": "/var/log/galaxy-sca",
        "zeek": "/var/log/galaxy-sca/zeek",
        "suricata": "/var/log/galaxy-sca/suricata",
        "state": "/var/lib/galaxy-sca",
    },
    "runtime": {"engine": "docker", "project_name": "galaxy-sca"},
    "health": {"capture_loss_warn_pct": 0.01, "capture_loss_crit_pct": 0.1},
}

FALLBACK_YAML = """\
version: 1

sensor:
  name: edge-01
  monitor_interface: mon0
  management_interface: mgmt0
  mtu: 9000
  promisc: true
  disable_offloads: true

capture:
  workers: 4
  memory_budget_pct: 50
  bpf: ""
  snaplen: 0
  community_id: true
  defrag: true
  fanout:
    zeek_id: 2301
    suricata_id: 5902
  cpu:
    management: [0, 1]
    zeek: [2, 4, 6, 8]
    suricata: [3, 5, 7, 9]
  irq_cpus: [0, 1]

engines:
  zeek:
    image: ghcr.io/cxiyuan/sensor-zeek:latest
    buffer_size: 134217728
  suricata:
    image: ghcr.io/cxiyuan/sensor-suricata:latest
    rules_image: ghcr.io/cxiyuan/sensor-suricata-rules:latest
    ring_size: 65536
    block_size: 32768
    buffer_size: 32768
    checksum_checks: kernel

logs:
  root: /var/log/galaxy-sca
  zeek: /var/log/galaxy-sca/zeek
  suricata: /var/log/galaxy-sca/suricata
  state: /var/lib/galaxy-sca

runtime:
  engine: docker
  project_name: galaxy-sca

health:
  capture_loss_warn_pct: 0.01
  capture_loss_crit_pct: 0.1
"""


def utcnow() -> str:
    return (
        dt.datetime.now(dt.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def config_summary() -> dict[str, Any]:
    return {
        "sensor_name": CONFIG["sensor"]["name"],
        "monitor_interface": CONFIG["sensor"]["monitor_interface"],
        "management_interface": CONFIG["sensor"]["management_interface"],
        "mtu": CONFIG["sensor"]["mtu"],
        "workers": CONFIG["capture"]["workers"],
        "zeek_fanout_id": CONFIG["capture"]["fanout"]["zeek_id"],
        "suricata_fanout_id": CONFIG["capture"]["fanout"]["suricata_id"],
        "zeek_image": CONFIG["engines"]["zeek"]["image"],
        "suricata_image": CONFIG["engines"]["suricata"]["image"],
        "state_dir": CONFIG["logs"]["state"],
        "log_root": CONFIG["logs"]["root"],
        "capture_loss_warn_pct": CONFIG["health"]["capture_loss_warn_pct"],
        "capture_loss_crit_pct": CONFIG["health"]["capture_loss_crit_pct"],
    }


def health_report() -> dict[str, Any]:
    return {
        "timestamp": utcnow(),
        "zeek": {
            "available": True,
            "percent_lost": 0.0023,
            "gaps": 2,
            "acks": 18432,
            "source": "/var/log/galaxy-sca/zeek/capture_loss.log",
            "err": "",
        },
        "suricata": {
            "available": True,
            "kernel_packets": 12893422,
            "kernel_drops": 0,
            "errors": 0,
            "trunc_pkt": 0,
            "reassembly_gaps": 1,
            "err": "",
        },
        "nic": {
            "interface": "mon0",
            "drops": {
                "rx_dropped": 0,
                "rx_missed_errors": 0,
                "rx_fifo_errors": 0,
                "rx_over_errors": 0,
                "tx_dropped": 12,
            },
            "err": "",
        },
        "healthy": True,
        "problems": [],
        "errors": [],
    }


def containers() -> list[dict[str, Any]]:
    return [
        {
            "service": "zeek",
            "name": "galaxy-sca-zeek-1",
            "state": "running",
            "health": "healthy",
            "exit_code": 0,
        },
        {
            "service": "suricata",
            "name": "galaxy-sca-suricata-1",
            "state": "running",
            "health": "healthy",
            "exit_code": 0,
        },
    ]


def logs_for(service: str, tail: int) -> str:
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    if service == "zeek":
        lines = [
            f"{stamp} preview zeek worker-1 starting (af_packet fanout 2301)",
            f"{stamp} preview zeek loaded local.zeek, community_id enabled",
            f"{stamp} preview zeek capture_loss percent_lost=0.0023 gaps=2 acks=18432",
            f"{stamp} preview zeek http request GET /api/v1/overview uid=Cpreview1",
            f"{stamp} preview zeek conn flow 10.0.0.12:49152 -> 10.0.0.8:443 proto=tcp",
            f"{stamp} preview zeek worker-1 alive",
        ]
    elif service == "suricata":
        lines = [
            f"{stamp} preview suricata starting in AF_PACKET mode",
            f"{stamp} preview suricata engine started, 4 workers",
            f"{stamp} preview suricata kernel_packets=12893422 kernel_drops=0",
            f"{stamp} preview suricata rules loaded=48211",
            f"{stamp} preview suricata alert http GET /admin/ (mock signature)",
            f"{stamp} preview suricata stats interval complete",
        ]
    else:
        lines = [
            f"{stamp} preview rules-sync starting",
            f"{stamp} preview rules-sync downloading suricata rules image",
            f"{stamp} preview rules-sync validated 48211 rules",
            f"{stamp} preview rules-sync published to shared volume",
            f"{stamp} preview rules-sync completed in 1.8s",
        ]
    return "\n".join(lines[-(tail or 200) :]) + "\n"


class JobStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: list[dict[str, Any]] = []
        self._seq = 0

    def _summary(self, job: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in job.items() if k != "output" and not k.startswith("_")}

    def list(self) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
        with self._lock:
            summaries = [self._summary(job) for job in self._jobs]
            running = next((s for s in summaries if s["status"] == "running"), None)
            return summaries, running

    def get(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            job = next((j for j in self._jobs if j["id"] == job_id), None)
            return dict(job) if job else None

    def start(self, action: str) -> tuple[dict[str, Any], str]:
        if action not in JOB_ACTIONS:
            return {}, "unknown_action"
        with self._lock:
            if any(j["status"] == "running" for j in self._jobs):
                return {}, "busy"
            self._seq += 1
            job: dict[str, Any] = {
                "id": f"preview-{self._seq:04d}",
                "action": action,
                "status": "running",
                "started_at": utcnow(),
                "finished_at": None,
                "exit_code": None,
                "error": "",
                "output": f"[preview] {action} started\n",
                "_cancel": threading.Event(),
            }
            self._jobs.insert(0, job)
            del self._jobs[50:]
            summary = self._summary(job)
        threading.Thread(target=self._finish, args=(job,), daemon=True).start()
        return summary, ""

    def _finish(self, job: dict[str, Any]) -> None:
        cancel = job["_cancel"]
        # A short delay makes the running state visible in the UI.
        cancel.wait(4.0)
        with self._lock:
            if job["status"] != "running":
                return
            if cancel.is_set():
                job["status"] = "canceled"
                job["error"] = "canceled by request"
                job["output"] += "[preview] canceled by request\n"
            else:
                job["status"] = "succeeded"
                job["error"] = ""
                job["output"] += (
                    f"[preview] mock collector ran `{job['action']}`\n"
                    f"[preview] {job['action']}: OK\n"
                )
            job["finished_at"] = utcnow()
            job["exit_code"] = 0

    def cancel(self, job_id: str) -> tuple[dict[str, Any] | None, str]:
        with self._lock:
            job = next((j for j in self._jobs if j["id"] == job_id), None)
            if job is None:
                return None, "not_found"
            if job["status"] != "running":
                return self._summary(job), "not_running"
            job["_cancel"].set()
            job["status"] = "canceled"
            job["error"] = "canceled by request"
            job["output"] += "[preview] canceled by request\n"
            job["finished_at"] = utcnow()
            job["exit_code"] = 0
            return self._summary(job), ""


class PreviewState:
    def __init__(self) -> None:
        self.jobs = JobStore()
        self.yaml = self._load_yaml()
        self.updated_at = utcnow()
        self.backup_available = False

    @staticmethod
    def _load_yaml() -> str:
        try:
            return CONFIG_TEMPLATE.read_text(encoding="utf-8")
        except OSError:
            return FALLBACK_YAML

    def config_view(self) -> dict[str, Any]:
        return {
            "path": CONFIG_PATH,
            "yaml": self.yaml,
            "config": CONFIG,
            "valid": True,
            "error": "",
            "updated_at": self.updated_at,
            "backup_available": self.backup_available,
        }

    def validate(self, yaml_text: str) -> tuple[bool, str, list[str]]:
        if not yaml_text.strip():
            return False, "configuration is empty", ["config: empty configuration"]
        if "INVALID_PREVIEW" in yaml_text:
            return (
                False,
                "configuration is invalid",
                ["sensor.mtu: preview injected validation error"],
            )
        return True, "", []

    def render(self) -> dict[str, Any]:
        return {
            "valid": True,
            "error": "",
            "artifacts": [
                {
                    "path": "zeek/node.cfg",
                    "mode": 420,
                    "content": "[worker-1]\ntype=worker\ninterface=af_packet::mon0\nlb_procs=4\naf_packet_fanout_id=2301\n",
                },
                {
                    "path": "zeek/zeekctl.cfg",
                    "mode": 420,
                    "content": "LogDir = /var/log/zeek\nSpoolDir = /var/lib/zeek/spool\nZeekPort = 27760\n",
                },
                {
                    "path": "zeek/local.zeek",
                    "mode": 420,
                    "content": "@load base/protocols/conn\n@load base/protocols/http\nredef CommunityID::enabled = T;\n",
                },
                {
                    "path": "suricata/run-suricata.sh",
                    "mode": 493,
                    "content": "#!/bin/sh\nexec suricata -c /etc/suricata/suricata.yaml --af-packet=mon0\n",
                },
            ],
            "compose": (
                "services:\n"
                "  zeek:\n"
                "    image: ghcr.io/cxiyuan/sensor-zeek:latest\n"
                "  suricata:\n"
                "    image: ghcr.io/cxiyuan/sensor-suricata:latest\n"
            ),
        }


class PreviewHandler(BaseHTTPRequestHandler):
    server_version = "GalaxyConsolePreview/1.0"
    protocol_version = "HTTP/1.1"

    # -- helpers ---------------------------------------------------------
    @property
    def state(self) -> PreviewState:
        return self.server.state  # type: ignore[attr-defined]

    @property
    def dist(self) -> Path:
        return self.server.dist  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: Any) -> None:
        print(f"[preview] {self.address_string()} {fmt % args}")

    def _send(self, status: int, body: bytes, content_type: str, cache: str = "no-store") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def send_error_json(self, status: int, code: str, message: str, details: list[str] | None = None) -> None:
        error: dict[str, Any] = {"code": code, "message": message}
        if details:
            error["details"] = details
        self.send_json(status, {"error": error})

    def authorized(self) -> bool:
        header = self.headers.get("Authorization", "").strip()
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            self.send_error_json(401, "unauthorized", "authentication required")
            return False
        return True

    def read_json(self) -> Any:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length > MAX_BODY:
            self.send_error_json(413, "request_too_large", "request body exceeds 1 MiB")
            return None
        raw = self.rfile.read(length) if length else b""
        if not raw:
            self.send_error_json(400, "invalid_request", "request body is required")
            return None
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self.send_error_json(400, "invalid_request", f"invalid JSON body: {exc}")
            return None

    # -- routing ---------------------------------------------------------
    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/healthz":
            self._send(200, b"ok", "text/plain; charset=utf-8")
            return
        if path == "/api/v1/health":
            self.send_json(200, {"status": "ok", "version": VERSION, "time": utcnow()})
            return
        if path == "/api" or path.startswith("/api/"):
            if not self.authorized():
                return
            if path == "/api/v1/session":
                self.send_json(200, {
                    "authenticated": True,
                    "version": VERSION,
                    "read_only": False,
                    "actions_enabled": True,
                    "collector_bin": "/usr/local/bin/galaxy-collector (mock)",
                    "collector_available": True,
                    "config_path": CONFIG_PATH,
                })
                return
            if path == "/api/v1/overview":
                _, running = self.state.jobs.list()
                report = health_report()
                self.send_json(200, {
                    "version": VERSION,
                    "timestamp": utcnow(),
                    "config_path": CONFIG_PATH,
                    "config_valid": True,
                    "config_error": "",
                    "config_summary": config_summary(),
                    "status": report,
                    "status_error": "",
                    "containers": containers(),
                    "containers_error": "",
                    "actions_enabled": True,
                    "read_only": False,
                    "running_job": running,
                })
                return
            if path == "/api/v1/status":
                self.send_json(200, {"report": health_report(), "error": ""})
                return
            if path == "/api/v1/containers":
                self.send_json(200, {"containers": containers(), "error": ""})
                return
            if path == "/api/v1/logs":
                query = urllib.parse.parse_qs(parsed.query)
                service = (query.get("service") or [""])[0]
                if service not in LOG_SERVICES:
                    self.send_error_json(400, "invalid_parameter", "service must be zeek, suricata or rules-sync")
                    return
                try:
                    tail = int((query.get("tail") or ["200"])[0])
                except ValueError:
                    tail = 0
                if tail < 1 or tail > 10000:
                    self.send_error_json(400, "invalid_parameter", "tail must be between 1 and 10000")
                    return
                self.send_json(200, {
                    "service": service,
                    "tail": tail,
                    "content": logs_for(service, tail),
                    "error": "",
                })
                return
            if path == "/api/v1/config":
                self.send_json(200, self.state.config_view())
                return
            if path == "/api/v1/jobs":
                summaries, running = self.state.jobs.list()
                self.send_json(200, {"jobs": summaries, "running": running})
                return
            if path.startswith("/api/v1/jobs/"):
                job_id = path.rsplit("/", 1)[-1]
                job = self.state.jobs.get(job_id)
                if job is None:
                    self.send_error_json(404, "job_not_found", "job not found")
                    return
                job.pop("_cancel", None)
                self.send_json(200, {"job": job})
                return
            self.send_error_json(404, "not_found", "resource not found")
            return

        self.serve_static(path)

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if not path.startswith("/api/") and path != "/api":
            self.send_error_json(405, "method_not_allowed", "method not allowed")
            return
        if not self.authorized():
            return

        # Cancel is a bodyless POST in the real API; handle it before the
        # generic JSON-body read.
        if path.startswith("/api/v1/jobs/") and path.endswith("/cancel"):
            job_id = path[len("/api/v1/jobs/") : -len("/cancel")].strip("/")
            summary, err = self.state.jobs.cancel(job_id)
            if err == "not_found":
                self.send_error_json(404, "job_not_found", "job not found")
                return
            if err == "not_running":
                self.send_error_json(409, "conflict", "job is not running")
                return
            self.send_json(200, {"job": summary})
            return

        if path not in ("/api/v1/config/validate", "/api/v1/config/render", "/api/v1/jobs"):
            self.send_error_json(404, "not_found", "resource not found")
            return

        body = self.read_json()
        if body is None:
            return
        if path == "/api/v1/config/validate":
            yaml_text = str(body.get("yaml", "")) if isinstance(body, dict) else ""
            valid, error, details = self.state.validate(yaml_text)
            self.send_json(200, {"valid": valid, "error": error, "details": details})
            return
        if path == "/api/v1/config/render":
            yaml_text = str(body.get("yaml", "")) if isinstance(body, dict) else ""
            valid, error, details = self.state.validate(yaml_text)
            if not valid:
                self.send_json(200, {"valid": False, "error": error, "artifacts": [], "compose": ""})
                return
            self.send_json(200, self.state.render())
            return
        if path == "/api/v1/jobs":
            action = str(body.get("action", "")).strip() if isinstance(body, dict) else ""
            summary, err = self.state.jobs.start(action)
            if err == "unknown_action":
                self.send_error_json(400, "invalid_action", f"unknown action {action!r}")
                return
            if err == "busy":
                self.send_error_json(409, "conflict", "another job is already running")
                return
            self.send_json(202, {"job": summary})
            return

    def do_PUT(self) -> None:
        if urllib.parse.urlparse(self.path).path != "/api/v1/config":
            self.send_error_json(404, "not_found", "resource not found")
            return
        if not self.authorized():
            return
        body = self.read_json()
        if body is None:
            return
        yaml_text = str(body.get("yaml", "")) if isinstance(body, dict) else ""
        valid, error, details = self.state.validate(yaml_text)
        if not valid:
            self.send_error_json(422, "invalid_config", error, details)
            return
        self.state.yaml = yaml_text
        self.state.updated_at = utcnow()
        self.state.backup_available = True
        self.send_json(200, self.state.config_view())

    # -- static ----------------------------------------------------------
    def serve_static(self, url_path: str) -> None:
        index = self.dist / "index.html"
        if not index.is_file():
            body = (
                "galaxy-console preview: frontend dist is missing.\n\n"
                "1. Run the sensor-interface workflow in GitHub Actions.\n"
                "2. Download the galaxy-console-web-dist artifact.\n"
                "3. Extract index.html and assets/ into:\n"
                f"   {self.dist}\n\n"
                "Then reload this page. See doc/开发/2026-12-27-本地UI预览方案.md.\n"
            ).encode("utf-8")
            self._send(503, body, "text/plain; charset=utf-8")
            return

        rel = urllib.parse.unquote(url_path).lstrip("/")
        rel = os.path.normpath(rel) if rel else ""
        if rel in ("", "."):
            rel = "index.html"
        candidate = (self.dist / rel).resolve()
        try:
            candidate.relative_to(self.dist.resolve())
        except ValueError:
            self._send(404, b"not found", "text/plain; charset=utf-8")
            return

        if candidate.is_file():
            self._serve_file(candidate, rel)
            return
        # SPA history fallback: extensionless paths get index.html.
        if Path(rel).suffix == "":
            self._serve_file(index, "index.html")
            return
        self._send(404, b"not found", "text/plain; charset=utf-8")

    def _serve_file(self, path: Path, rel: str) -> None:
        try:
            data = path.read_bytes()
        except OSError:
            self._send(500, b"failed to read static asset", "text/plain; charset=utf-8")
            return
        content_type = mimetypes.guess_type(str(path))[0] or "application/octet-stream"
        if path.suffix == ".js" or path.suffix == ".mjs":
            content_type = "text/javascript; charset=utf-8"
        elif path.suffix == ".css":
            content_type = "text/css; charset=utf-8"
        elif path.suffix == ".html":
            content_type = "text/html; charset=utf-8"
        cache = "public, max-age=31536000, immutable" if rel.startswith("assets/") else "no-cache"
        self._send(200, data, content_type, cache)


def main() -> int:
    parser = argparse.ArgumentParser(description="Galaxy SCA console local UI preview (mock API).")
    parser.add_argument("--listen", default="127.0.0.1:4173", help="loopback listen address")
    parser.add_argument("--dist", type=Path, default=DEFAULT_DIST, help="CI-built frontend dist directory")
    parser.add_argument("--open", action="store_true", help="open the preview URL in a browser")
    args = parser.parse_args()

    host, _, port_text = args.listen.rpartition(":")
    if not host or not port_text.isdigit():
        parser.error("--listen must be HOST:PORT")
    if host not in {"127.0.0.1", "localhost"}:
        parser.error("the preview mock API must bind loopback (127.0.0.1 or localhost)")
    port = int(port_text)

    dist = args.dist.resolve()
    server = ThreadingHTTPServer((host, port), PreviewHandler)
    server.daemon_threads = True
    server.state = PreviewState()  # type: ignore[attr-defined]
    server.dist = dist  # type: ignore[attr-defined]

    index = dist / "index.html"
    url = f"http://{host}:{port}/"
    print(f"[preview] galaxy-console mock API + static preview at {url}")
    print(f"[preview] dist: {dist}")
    if index.is_file():
        print("[preview] dist found; use any non-empty token, e.g. demo")
    else:
        print("[preview] dist/index.html is missing.")
        print("[preview] Run the sensor-interface workflow, download galaxy-console-web-dist,")
        print(f"[preview] and extract it into {dist}.")
    print("[preview] loopback-only mock server; never expose it beyond this host")

    if args.open and index.is_file():
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[preview] stopping")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

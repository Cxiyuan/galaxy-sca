#!/usr/bin/env python3
"""Live-loopback HTTP fixture for the Zeek body integration test.

Starts a local HTTP server, sends controlled requests through it, and leaves
the traffic for Zeek (running with `-i lo`) to analyze.  No pcap needed.
"""

from __future__ import annotations

import gzip
import http.server
import socket
import sys
import threading
import time

HOST = "127.0.0.1"
BOUNDARY = "X-GALAXY-BOUNDARY"
PATH_PREFIX = "/galaxy-body"


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, _format, *_args):
        pass

    def _send(self, code: int, body: bytes, headers: dict[str, str] | None = None,
              declared_len: int | None = None, close: bool = True) -> None:
        self.send_response(code)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body) if declared_len is None else declared_len))
        if close:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == PATH_PREFIX + "/empty":
            self._send(200, b"")
        elif path == PATH_PREFIX + "/short":
            self._send(200, b"A" * 40, declared_len=100)
        elif path == PATH_PREFIX + "/gzip":
            payload = b"G" * 1000
            compressed = gzip.compress(payload)
            self._send(200, compressed, headers={"Content-Encoding": "gzip"},
                       declared_len=len(compressed))
        elif path == PATH_PREFIX + "/big":
            self._send(200, b"B" * 100000)
        elif path == PATH_PREFIX + "/partial":
            self._send(206, b"C" * 50,
                       headers={"Content-Range": "bytes 0-99/200"},
                       declared_len=50)
        elif path == PATH_PREFIX + "/normal":
            self._send(200, b"hello")
        else:
            self._send(404, b"")

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path == PATH_PREFIX + "/early":
            # Respond before consuming the declared request body.
            self._send(413, b"early")
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length else b""
        if path == PATH_PREFIX + "/multipart":
            _ = body
            self._send(200, b"ok")
        else:
            self._send(200, b"ok")


def send_request(path: str, method: str = "GET", headers: dict[str, str] | None = None,
                 body: bytes = b"", early: bool = False) -> bytes:
    sock = socket.create_connection((HOST, PORT), timeout=10)
    try:
        hdrs = dict(headers or {})
        hdrs.setdefault("Host", HOST)
        hdrs.setdefault("Connection", "close")
        if body or method == "POST":
            hdrs["Content-Length"] = str(len(body) if not early else 1000)
        head = f"{method} {path} HTTP/1.1\r\n" + "".join(
            f"{name}: {value}\r\n" for name, value in hdrs.items()) + "\r\n"
        sock.sendall(head.encode("ascii") + body)
        chunks = []
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        sock.close()


def multipart_body() -> bytes:
    part1 = b"part-one"
    part2 = b"binary-two"
    return (
        f"--{BOUNDARY}\r\n"
        f'Content-Disposition: form-data; name="f1"; filename="a.txt"\r\n'
        f"Content-Type: text/plain\r\n\r\n"
    ).encode() + part1 + (
        f"\r\n--{BOUNDARY}\r\n"
        f'Content-Disposition: form-data; name="f2"; filename="b.bin"\r\n'
        f"Content-Type: application/octet-stream\r\n\r\n"
    ).encode() + part2 + f"\r\n--{BOUNDARY}--\r\n".encode()


def main() -> int:
    global PORT
    server = http.server.ThreadingHTTPServer((HOST, 0), Handler)
    server.daemon_threads = True
    PORT = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        send_request(PATH_PREFIX + "/empty")
        send_request(PATH_PREFIX + "/short")
        send_request(PATH_PREFIX + "/gzip")
        send_request(PATH_PREFIX + "/big")
        send_request(PATH_PREFIX + "/partial")
        send_request(PATH_PREFIX + "/normal")
        send_request(PATH_PREFIX + "/multipart", method="POST",
                     headers={"Content-Type": f"multipart/form-data; boundary={BOUNDARY}"},
                     body=multipart_body())
        send_request(PATH_PREFIX + "/early", method="POST",
                     headers={"Content-Type": "application/octet-stream"},
                     body=b"C" * 100, early=True)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    print(f"http_fixture: sent requests on port {PORT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

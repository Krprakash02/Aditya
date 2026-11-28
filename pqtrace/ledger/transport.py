"""Transports: in-process peers (tests) and JSON-over-HTTP for the air-gapped LAN.

No TLS is required for integrity: every consensus message, transaction and
escrow response is ML-DSA-signed at the application layer and escrow shares
are ML-KEM-encrypted end to end, so the transport only needs to be reachable
(classical TLS would not be post-quantum anyway).
"""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 64 * 1024 * 1024


class LocalPeer:
    def __init__(self, node):
        self.node = node

    def call(self, method: str, payload: dict, timeout: float = 3.0) -> dict:
        if self.node.down:
            raise ConnectionError(f"{self.node.id} is down")
        # JSON round-trip: no shared mutable objects between "machines"
        return json.loads(json.dumps(self.node.handle(method, json.loads(json.dumps(payload)))))


class HttpPeer:
    def __init__(self, url: str):
        self.url = url.rstrip("/")

    def call(self, method: str, payload: dict, timeout: float = 3.0) -> dict:
        data = json.dumps(payload).encode()
        req = urllib.request.Request(f"{self.url}/rpc/{method}", data=data, headers={"Content-Type": "application/json"})
        # never route LAN traffic through any configured proxy
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=timeout) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            return json.loads(e.read() or b'{"error": "http error"}')


def serve(node, host: str, port: int) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):  # quiet
            pass

        def _send(self, code: int, obj, ctype="application/json"):
            body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if not self.path.startswith("/rpc/"):
                return self._send(404, {"error": "not found"})
            if node.down:
                return self._send(503, {"error": "node down"})
            n = int(self.headers.get("Content-Length", 0))
            if n > MAX_BODY:
                return self._send(413, {"error": "payload too large"})
            try:
                payload = json.loads(self.rfile.read(n) or b"{}")
            except json.JSONDecodeError:
                return self._send(400, {"error": "bad json"})
            self._send(200, node.handle(self.path[5:], payload))

        def do_GET(self):
            if self.path in ("/", "/status"):
                return self._send(200, node.handle("status", {}))
            if self.path == "/audit":
                return self._send(200, node.handle("audit", {}))
            self._send(404, {"error": "not found"})

    srv = ThreadingHTTPServer((host, port), Handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, name=f"http-{node.id}", daemon=True).start()
    return srv

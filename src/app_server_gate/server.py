"""A small HTTP API for agents. Standard library only.

    GET  /v1/allowed   -> what the caller's token may do
    POST /v1/run       -> {"project": "...", "action": "...", "params": {...}}
    GET  /healthz      -> {"ok": true} (no token)

Every other path and method is 404/405. The token travels as `Authorization: Bearer <token>`.
Put it behind TLS or keep it on a private network: the gate itself speaks plain HTTP.
"""
from __future__ import annotations

import json
import ipaddress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .gate import Gate

MAX_BODY = 64 * 1024
HTTP_STATUS = {"denied": 403, "busy": 409, "limit": 429}


def make_handler(gate: Gate, allow_nets: tuple = ()):
    """`allow_nets`: ipaddress networks a client must be in (empty = any client the socket accepts)."""
    class Handler(BaseHTTPRequestHandler):
        server_version = "app-server-gate"

        def parse_request(self):
            if not super().parse_request():
                return False
            if allow_nets:
                try:
                    client = ipaddress.ip_address(self.client_address[0])
                    client = getattr(client, "ipv4_mapped", None) or client
                except ValueError:
                    client = None
                if client is None or not any(client in net for net in allow_nets):
                    self._send(403, {"error": "this address may not use the gate"})
                    return False
            return True

        def log_message(self, *args):   # the audit log is the record; no access log on stderr
            pass

        def _send(self, code: int, body: dict) -> None:
            data = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _token(self) -> str:
            kind, _, value = self.headers.get("Authorization", "").partition(" ")
            return value.strip() if kind.lower() == "bearer" else ""

        def do_GET(self):
            if self.path == "/healthz":
                return self._send(200, {"ok": True})
            if self.path == "/v1/allowed":
                allowed = gate.allowed(self._token())
                if allowed is None:
                    return self._send(401, {"error": "unknown token"})
                return self._send(200, {"allowed": allowed})
            self._send(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/v1/run":
                return self._send(404, {"error": "not found"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if not 0 < length <= MAX_BODY:
                return self._send(400, {"error": f"send a JSON body of at most {MAX_BODY} bytes"})
            try:
                body = json.loads(self.rfile.read(length))
            except ValueError:
                return self._send(400, {"error": "the body is not JSON"})
            if not isinstance(body, dict) or not isinstance(body.get("project"), str) \
                    or not isinstance(body.get("action"), str):
                return self._send(400, {"error": "project and action are required"})
            if gate.allowed(self._token()) is None:
                gate.run(self._token(), body["project"], body["action"], None)   # audited as denied
                return self._send(401, {"error": "unknown token"})
            result = gate.run(self._token(), body["project"], body["action"], body.get("params"))
            self._send(HTTP_STATUS.get(result["status"], 200), result)

    return Handler


def serve(gate: Gate, host: str = "127.0.0.1", port: int = 8791, allow_nets: tuple = ()) -> ThreadingHTTPServer:
    nets = tuple(ipaddress.ip_network(n) if isinstance(n, str) else n for n in allow_nets)
    return ThreadingHTTPServer((host, port), make_handler(gate, nets))

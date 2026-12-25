"""An MCP server (stdio) for agents whose client speaks the Model Context Protocol. Standard library only.

It is a thin client of a running gate's HTTP API: it never loads a policy and never runs a step itself, so the
agent's machine holds no policy, SSH key or audit log. The token comes from APP_SERVER_GATE_TOKEN when it starts.

    app-server-gate mcp --url http://127.0.0.1:8791

Tools: `allowed` (what this token may do) and `run` (one named action). Messages are JSON-RPC 2.0, one per line.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request

from . import __version__

PROTOCOL = "2025-06-18"
TOOLS = [
    {
        "name": "allowed",
        "description": "List the projects and named actions this agent may run on the gate, with the parameter "
                       "names of each action. Call it first; nothing else can be run.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "run",
        "description": "Run one named action of a project on the gate, e.g. project 'shop', action 'ship', "
                       "params {'commit': '0123abc'}. The gate checks every parameter against its pattern, runs "
                       "the fixed steps, checks health and rolls back by itself. The result has a status: done, "
                       "failed, rolled_back, rollback_failed, denied, busy or limit.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {"type": "string"},
                "action": {"type": "string"},
                "params": {"type": "object", "additionalProperties": {"type": "string"}},
            },
            "required": ["project", "action"],
            "additionalProperties": False,
        },
    },
]


class Client:
    """Calls the gate's HTTP API with one token. `call` returns (HTTP status, JSON body) and never raises."""

    def __init__(self, url: str, token: str, timeout_s: float = 900):
        self.url, self.token, self.timeout_s = url.rstrip("/"), token, timeout_s

    def call(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        req = urllib.request.Request(self.url + path, method=method,
                                     data=json.dumps(body).encode("utf-8") if body is not None else None)
        req.add_header("Authorization", f"Bearer {self.token}")
        if body is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read() or b"{}")
            except ValueError:
                return e.code, {"error": f"HTTP {e.code}"}
        except (urllib.error.URLError, OSError, ValueError) as e:
            return 0, {"error": f"the gate at {self.url} did not answer ({type(e).__name__})"}


def _text(body: dict, is_error: bool) -> dict:
    return {"content": [{"type": "text", "text": json.dumps(body, indent=2)}], "isError": is_error}


def call_tool(client: Client, name: str, args: dict) -> dict:
    if name == "allowed":
        code, body = client.call("GET", "/v1/allowed")
        return _text(body, code != 200)
    if name == "run":
        project, action, params = args.get("project"), args.get("action"), args.get("params") or {}
        if not isinstance(project, str) or not isinstance(action, str) or not isinstance(params, dict):
            return _text({"error": "project and action are strings, params a table of strings"}, True)
        code, body = client.call("POST", "/v1/run", {"project": project, "action": action, "params": params})
        return _text(body, not body.get("ok", False))
    return _text({"error": f"no tool called {name!r}"}, True)


def handle(client: Client, msg: dict) -> dict | None:
    """One JSON-RPC message in, its answer out (None for a notification)."""
    mid, method = msg.get("id"), msg.get("method")
    if mid is None:
        return None
    def ok(result: dict) -> dict:
        return {"jsonrpc": "2.0", "id": mid, "result": result}
    if method == "initialize":
        asked = (msg.get("params") or {}).get("protocolVersion")
        return ok({"protocolVersion": asked if isinstance(asked, str) and asked else PROTOCOL,
                   "capabilities": {"tools": {}},
                   "serverInfo": {"name": "app-server-gate", "version": __version__}})
    if method == "ping":
        return ok({})
    if method == "tools/list":
        return ok({"tools": TOOLS})
    if method == "tools/call":
        p = msg.get("params") or {}
        args = p.get("arguments") or {}
        if not isinstance(args, dict):
            args = {}
        return ok(call_tool(client, str(p.get("name", "")), args))
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}}


def serve_stdio(client: Client, stdin=None, stdout=None) -> None:
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    for line in stdin:
        if not line.strip():
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            answer = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        else:
            answer = handle(client, msg) if isinstance(msg, dict) else \
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}}
        if answer is not None:
            stdout.write(json.dumps(answer) + "\n")
            stdout.flush()


def main_mcp(url: str) -> int:
    token = os.environ.get("APP_SERVER_GATE_TOKEN", "")
    if not token:
        print("set APP_SERVER_GATE_TOKEN to the agent's token", file=sys.stderr)
        return 2
    serve_stdio(Client(url, token))
    return 0

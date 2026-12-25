"""Command line: check a policy, see exactly what a request would run, serve the HTTP API or MCP, make a token."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import shlex
import sys

from .gate import Gate
from .policy import PolicyError, load
from .server import serve


def _params(pairs: list[str]) -> dict[str, str]:
    out = {}
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if not sep:
            raise SystemExit(f"parameter {pair!r} must look like name=value")
        out[key] = value
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="app-server-gate", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("check", help="load the policy and list who may do what")
    p.add_argument("policy")
    p = sub.add_parser("explain", help="would this request be allowed, and what exactly would run (nothing is run)")
    p.add_argument("policy"), p.add_argument("agent"), p.add_argument("project"), p.add_argument("action")
    p.add_argument("params", nargs="*", metavar="name=value")
    p = sub.add_parser("run", help="run one action; the token is read from APP_SERVER_GATE_TOKEN")
    p.add_argument("policy"), p.add_argument("project"), p.add_argument("action")
    p.add_argument("params", nargs="*", metavar="name=value")
    p = sub.add_parser("serve", help="serve the HTTP API")
    p.add_argument("policy"), p.add_argument("--host", default="127.0.0.1"), p.add_argument("--port", type=int, default=8791)
    p.add_argument("--allow-net", action="append", default=[], metavar="CIDR",
                   help="only clients in this network may call (repeatable), e.g. 192.168.1.0/24")
    sub.add_parser("token", help="make a new token and print it once with its sha256 for the policy")
    p = sub.add_parser("mcp", help="MCP server on stdio for an agent, a client of a running gate; "
                                   "the token is read from APP_SERVER_GATE_TOKEN")
    p.add_argument("--url", default="http://127.0.0.1:8791", help="the gate's HTTP API (default %(default)s)")
    args = ap.parse_args(argv)

    if args.cmd == "token":
        token = secrets.token_urlsafe(32)
        print(f"token (give it to the agent, shown once): {token}")
        print(f'token_sha256 = "{hashlib.sha256(token.encode()).hexdigest()}"')
        return 0
    if args.cmd == "mcp":
        from .mcp import main_mcp
        return main_mcp(args.url)
    try:
        policy = load(args.policy)
    except (PolicyError, OSError) as e:
        print(f"policy not loaded: {e}", file=sys.stderr)
        return 2
    if args.cmd == "check":
        print(f"policy ok: {len(policy.agents)} agent(s), {len(policy.projects)} project(s)")
        for agent in policy.agents.values():
            limit = f", {agent.daily_limit} changing actions a day" if agent.daily_limit else ""
            admin = " (admin: may replace this policy and read the audit)" if agent.admin else ""
            print(f"  {agent.name}{limit}{admin}")
            for project, actions in policy.allowed_actions(agent).items():
                print(f"    {project} ({policy.projects[project].host}): {', '.join(actions)}")
            if not agent.allow:
                print("    nothing")
        return 0
    if args.cmd == "explain":
        agent = policy.agents.get(args.agent)
        if agent is None:
            print(f"denied: no agent called {args.agent!r}")
            return 1
        d = policy.authorize(agent, args.project, args.action, _params(args.params), builtins={"previous": "<previous>"})
        if not d.allowed:
            print(f"denied: {d.reason}")
            return 1
        proj = policy.projects[args.project]
        print(f"allowed: on host {proj.host}, in {proj.cwd}, these steps would run in order:")
        for step in d.steps:
            print("  " + shlex.join(step))
        return 0
    gate = Gate(policy)
    if args.cmd == "run":
        result = gate.run(os.environ.get("APP_SERVER_GATE_TOKEN", ""), args.project, args.action, _params(args.params))
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 1
    try:
        httpd = serve(gate, args.host, args.port, tuple(args.allow_net))
    except ValueError as e:
        print(f"--allow-net: {e}", file=sys.stderr)
        return 2
    print(f"app-server-gate on http://{args.host}:{httpd.server_address[1]} (audit: {policy.audit_log})", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

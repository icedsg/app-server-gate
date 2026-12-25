import io
import json
import threading
from pathlib import Path

import pytest

from app_server_gate import Gate, load, parse
from app_server_gate.cli import main
from app_server_gate.mcp import Client, serve_stdio
from app_server_gate.server import serve

from test_gate import TOKEN, FakeRunner, audit, doc

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


@pytest.fixture
def gate_url(tmp_path):
    runner = FakeRunner()
    httpd = serve(Gate(parse(doc(tmp_path)), runner, sleep=lambda s: None), "127.0.0.1", 0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}", runner, tmp_path
    httpd.shutdown()


def talk(client, *messages):
    out = io.StringIO()
    serve_stdio(client, io.StringIO("".join(m if isinstance(m, str) else json.dumps(m) + "\n" for m in messages)), out)
    return [json.loads(x) for x in out.getvalue().splitlines()]


def tool(n, name, **arguments):
    return {"jsonrpc": "2.0", "id": n, "method": "tools/call", "params": {"name": name, "arguments": arguments}}


def result_body(answer):
    return json.loads(answer["result"]["content"][0]["text"])


def test_mcp_handshake_and_tool_list(gate_url):
    url, runner, _ = gate_url
    answers = talk(Client(url, TOKEN),
                   {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
                   {"jsonrpc": "2.0", "method": "notifications/initialized"},
                   {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                   {"jsonrpc": "2.0", "id": 3, "method": "shell/exec"})
    assert [a["id"] for a in answers] == [1, 2, 3]          # the notification gets no answer
    assert answers[0]["result"]["serverInfo"]["name"] == "app-server-gate"
    assert answers[0]["result"]["capabilities"] == {"tools": {}}
    assert [t["name"] for t in answers[1]["result"]["tools"]] == ["allowed", "run"]
    assert answers[2]["error"]["code"] == -32601
    assert not runner.calls


def test_mcp_tools_go_through_the_gate(gate_url):
    url, runner, tmp_path = gate_url
    answers = talk(Client(url, TOKEN),
                   tool(1, "allowed"),
                   tool(2, "run", project="shop", action="ship", params={"commit": "abc1234"}),
                   tool(3, "run", project="shop", action="wipe"),
                   tool(4, "run", project="shop", action="ship", params={"commit": "abc1234; rm -rf /"}),
                   tool(5, "run", project="shop"),
                   tool(6, "nope"))
    assert result_body(answers[0]) == {"allowed": {"shop": {"ship": ["commit"], "status": []}}}
    assert not answers[0]["result"]["isError"]
    assert result_body(answers[1])["status"] == "done" and not answers[1]["result"]["isError"]
    for a in answers[2:4]:
        assert result_body(a)["status"] == "denied" and a["result"]["isError"]
    assert answers[4]["result"]["isError"] and answers[5]["result"]["isError"]
    assert not any(c[2][0] == "rm" for c in runner.calls)
    assert [a["status"] for a in audit(tmp_path)].count("denied") == 2   # the call without an action never reaches the gate


def test_mcp_with_a_wrong_token_or_no_gate(gate_url):
    url, runner, _ = gate_url
    a = talk(Client(url, "wrong"), tool(1, "allowed"), tool(2, "run", project="shop", action="ship"))
    assert a[0]["result"]["isError"] and result_body(a[0]) == {"error": "unknown token"}
    assert a[1]["result"]["isError"]
    gone = talk(Client("http://127.0.0.1:9", TOKEN, timeout_s=2), tool(1, "allowed"))
    assert gone[0]["result"]["isError"] and "did not answer" in result_body(gone[0])["error"]
    assert talk(Client(url, TOKEN), "not json\n")[0]["error"]["code"] == -32700
    assert not runner.calls


def test_mcp_needs_a_token(monkeypatch, capsys):
    monkeypatch.delenv("APP_SERVER_GATE_TOKEN", raising=False)
    assert main(["mcp", "--url", "http://127.0.0.1:9"]) == 2
    assert "APP_SERVER_GATE_TOKEN" in capsys.readouterr().err


@pytest.mark.parametrize("path", sorted(EXAMPLES.glob("*.toml")), ids=lambda p: p.name)
def test_every_example_policy_loads(path):
    policy = load(str(path))
    assert policy.agents and policy.projects


def test_example_mcp_config_is_json():
    server = json.loads((EXAMPLES / "mcp.json").read_text())["mcpServers"]["app-server-gate"]
    assert server["args"][0] == "mcp" and "APP_SERVER_GATE_TOKEN" in server["env"]

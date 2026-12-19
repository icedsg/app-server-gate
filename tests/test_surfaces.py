import json
import threading
import urllib.error
import urllib.request

import pytest

from app_server_gate import Gate, parse
from app_server_gate.cli import main
from app_server_gate.server import serve

from test_gate import TOKEN, FakeRunner, audit, doc


def toml_policy(tmp_path):
    from test_gate import sha
    path = tmp_path / "policy.toml"
    path.write_text(f'''
[projects.blog]
cwd = "/srv/blog"
[projects.blog.actions.restart]
steps = [["pm2", "restart", "blog"]]
[projects.blog.actions.ship]
params = {{ commit = "[0-9a-f]{{7,40}}" }}
steps = [["git", "checkout", "--detach", "{{commit}}"], ["pm2", "restart", "blog"]]
[agents.one]
token_sha256 = "{sha(TOKEN)}"
allow = {{ blog = ["ship"] }}
''', encoding="utf-8")
    return str(path)


def test_cli_check_and_explain(tmp_path, capsys):
    policy = toml_policy(tmp_path)
    assert main(["check", policy]) == 0
    assert "blog (local): ship" in capsys.readouterr().out
    assert main(["explain", policy, "one", "blog", "ship", "commit=abc1234"]) == 0
    assert "git checkout --detach abc1234" in capsys.readouterr().out
    assert main(["explain", policy, "one", "blog", "restart"]) == 1
    assert "denied" in capsys.readouterr().out
    assert main(["explain", policy, "one", "blog", "ship", "commit=x;y"]) == 1


def test_cli_refuses_a_broken_policy(tmp_path, capsys):
    bad = tmp_path / "bad.toml"
    bad.write_text('[agents.one]\ntoken_sha256 = "x"\n', encoding="utf-8")
    assert main(["check", str(bad)]) == 2
    assert "policy not loaded" in capsys.readouterr().err


def test_cli_token_prints_a_matching_hash(capsys):
    import hashlib
    assert main(["token"]) == 0
    out = capsys.readouterr().out
    token = out.split("shown once): ")[1].splitlines()[0]
    assert hashlib.sha256(token.encode()).hexdigest() in out


@pytest.fixture
def api(tmp_path):
    runner = FakeRunner()
    httpd = serve(Gate(parse(doc(tmp_path)), runner, sleep=lambda s: None), "127.0.0.1", 0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"

    def call(method, path, token=None, body=None):
        req = urllib.request.Request(base + path, method=method,
                                     data=json.dumps(body).encode() if body is not None else None)
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    yield call, runner, tmp_path
    httpd.shutdown()


def test_http_api(api):
    call, runner, tmp_path = api
    assert call("GET", "/healthz") == (200, {"ok": True})
    assert call("GET", "/v1/allowed")[0] == 401
    assert call("GET", "/v1/allowed", TOKEN) == (200, {"allowed": {"shop": {"ship": ["commit"], "status": []}}})
    code, out = call("POST", "/v1/run", TOKEN, {"project": "shop", "action": "ship", "params": {"commit": "abc1234"}})
    assert code == 200 and out["status"] == "done"
    assert call("POST", "/v1/run", TOKEN, {"project": "shop", "action": "wipe"})[0] == 403
    assert call("POST", "/v1/run", "wrong", {"project": "shop", "action": "ship"})[0] == 401
    assert call("POST", "/v1/run", TOKEN, {"project": "shop"})[0] == 400
    assert call("POST", "/v1/shell", TOKEN, {"cmd": "id"})[0] == 404
    assert call("GET", "/v1/run", TOKEN)[0] == 404
    statuses = [a["status"] for a in audit(tmp_path)]
    assert statuses.count("denied") == 2 and "done" in statuses
    assert not any(c[2][0] == "rm" for c in runner.calls)


def test_allow_net_refuses_other_addresses_before_anything_else(tmp_path):
    runner = FakeRunner()
    gate = Gate(parse(doc(tmp_path)), runner, sleep=lambda s: None)
    for nets, want in ((("10.9.9.0/24",), 403), (("127.0.0.0/8", "10.9.9.0/24"), 200)):
        httpd = serve(gate, "127.0.0.1", 0, nets)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{httpd.server_address[1]}/healthz", timeout=10) as r:
                code = r.status
        except urllib.error.HTTPError as e:
            code = e.code
        httpd.shutdown()
        assert code == want
    assert not runner.calls

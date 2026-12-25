"""Admins: replace the policy over the API (checked, backed up, live at once) and read the audit; nobody else can."""
import json
import threading
import urllib.error
import urllib.request

import pytest

from app_server_gate import Gate, load
from app_server_gate.server import serve

from test_gate import OTHER, TOKEN, FakeRunner, sha

ADMIN = "admin-token"


def policy_text(tmp_path, blog_actions='["restart"]', admin_line="admin = true", audit=None):
    audit = audit or str(tmp_path / "audit.jsonl")
    return f'''
[gate]
audit_log = {json.dumps(audit)}

[projects.shop]
cwd = "/srv/shop"
[projects.shop.actions.ship]
params = {{ commit = "[0-9a-f]{{7,40}}" }}
steps = [["git", "checkout", "--detach", "{{commit}}"]]

[projects.blog]
cwd = "/srv/blog"
[projects.blog.actions.restart]
steps = [["pm2", "restart", "blog"]]
[projects.blog.actions.purge]
steps = [["blog-purge-cache"]]

[agents.boss]
token_sha256 = "{sha(ADMIN)}"
{admin_line}
allow = {{ shop = ["ship"] }}

[agents.one]
token_sha256 = "{sha(TOKEN)}"
allow = {{ blog = {blog_actions} }}

[agents.two]
token_sha256 = "{sha(OTHER)}"
allow = {{ shop = ["ship"] }}
'''


@pytest.fixture
def setup(tmp_path):
    path = tmp_path / "policy.toml"
    path.write_text(policy_text(tmp_path), encoding="utf-8")
    runner = FakeRunner()
    gate = Gate(load(path), runner, clock=lambda: 1767225600.0, sleep=lambda s: None)   # 2026-01-01 00:00 UTC
    return gate, runner, path, tmp_path


def rows(tmp_path):
    return [json.loads(x) for x in (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()]


def test_admin_replaces_the_policy_and_it_is_live_at_once(setup):
    gate, runner, path, tmp_path = setup
    old = path.read_text(encoding="utf-8")
    assert gate.allowed(TOKEN) == {"blog": {"restart": []}}
    new = policy_text(tmp_path, blog_actions='["restart", "purge"]')
    out = gate.put_policy(ADMIN, new)
    assert out["status"] == "policy_changed" and out["ok"], out
    assert "agents ~one" in out["reason"]
    assert gate.allowed(TOKEN) == {"blog": {"purge": [], "restart": []}}
    assert gate.run(TOKEN, "blog", "purge")["status"] == "done"
    assert path.read_text(encoding="utf-8") == new
    backups = list(tmp_path.glob("policy.toml.*.bak"))
    assert len(backups) == 1 and backups[0].name == "policy.toml.20260101T000000Z.bak"
    assert backups[0].read_text(encoding="utf-8") == old
    put = [r for r in rows(tmp_path) if r["action"] == "policy_put"]
    assert put[-1]["status"] == "policy_changed" and put[-1]["agent"] == "boss" and put[-1]["project"] == "_gate"
    # the same text again changes nothing and makes no second backup
    assert gate.put_policy(ADMIN, new)["status"] == "unchanged"
    assert len(list(tmp_path.glob("policy.toml.*.bak"))) == 1
    # a restarted gate loads the pushed file
    assert Gate(load(path), runner).allowed(TOKEN) == {"blog": {"purge": [], "restart": []}}


@pytest.mark.parametrize("token,status", [(TOKEN, "denied"), (OTHER, "denied"), ("nobody", "denied")])
def test_only_admins_may_replace_the_policy(setup, token, status):
    gate, runner, path, tmp_path = setup
    before = path.read_text(encoding="utf-8")
    out = gate.put_policy(token, policy_text(tmp_path, blog_actions='["restart", "purge"]'))
    assert out["status"] == status and not out["ok"]
    assert path.read_text(encoding="utf-8") == before
    assert not list(tmp_path.glob("*.bak"))
    assert rows(tmp_path)[-1]["status"] == "denied"


@pytest.mark.parametrize("make,why", [
    (lambda t: "this is [ not toml", "not valid TOML"),
    (lambda t: policy_text(t, blog_actions='["restart", "nuke"]'), "no action called 'nuke'"),
    (lambda t: policy_text(t, admin_line=""), "must keep boss as an admin"),
    (lambda t: policy_text(t, audit=str(t / "elsewhere.jsonl")), "audit_log can only be changed"),
    (lambda t: "", "send the whole policy file"),
])
def test_a_bad_policy_is_refused_and_nothing_changes(setup, make, why):
    gate, runner, path, tmp_path = setup
    before = path.read_text(encoding="utf-8")
    out = gate.put_policy(ADMIN, make(tmp_path))
    assert out["status"] == "invalid" and why in out["reason"], out
    assert path.read_text(encoding="utf-8") == before and not list(tmp_path.glob("*.bak"))
    assert gate.allowed(TOKEN) == {"blog": {"restart": []}}


def test_an_admin_needs_a_token(tmp_path):
    from app_server_gate import PolicyError, parse
    with pytest.raises(PolicyError, match="admin needs a token_sha256"):
        parse({"projects": {"p": {"cwd": "/x", "actions": {"a": {"steps": [["true"]]}}}},
               "agents": {"x": {"admin": True, "allow": {}}}})


def test_admin_reads_the_audit_with_filters(setup):
    gate, runner, path, tmp_path = setup
    gate.run(TOKEN, "blog", "restart")
    gate.run(TOKEN, "shop", "ship", {"commit": "abc1234"})        # denied
    gate.run(OTHER, "shop", "ship", {"commit": "x"})                # denied
    out = gate.audit(ADMIN, status="denied")
    assert out["status"] == "done" and out["count"] == 2
    assert [r["agent"] for r in out["rows"]] == ["one", "two"]
    assert gate.audit(ADMIN, status="done,denied")["count"] == 3
    assert gate.audit(ADMIN, status="denied", limit=1)["rows"][0]["agent"] == "two"
    assert gate.audit(ADMIN, since="2026-01-01")["count"] == 4   # started, done, denied, denied
    assert gate.audit(ADMIN, since="2026-01-02T00:00:00Z")["count"] == 0
    assert gate.audit(ADMIN, since="yesterday")["status"] == "invalid"
    assert gate.audit(ADMIN, limit=0)["status"] == "invalid"
    assert gate.audit(TOKEN)["status"] == "denied"
    assert rows(tmp_path)[-1]["action"] == "audit_read" and rows(tmp_path)[-1]["agent"] == "one"


def test_a_run_keeps_the_policy_it_started_with(setup):
    """A push while an action runs: the run finishes with the steps it was allowed; the next one sees the new policy."""
    gate, runner, path, tmp_path = setup
    started, release = threading.Event(), threading.Event()

    class SlowRunner(FakeRunner):
        def run(self, host, cwd, argv, timeout_s):
            started.set()
            release.wait(5)
            return super().run(host, cwd, argv, timeout_s)

    gate.runner = SlowRunner()
    result = {}
    t = threading.Thread(target=lambda: result.update(gate.run(TOKEN, "blog", "restart")))
    t.start()
    assert started.wait(5)
    assert gate.put_policy(ADMIN, policy_text(tmp_path, blog_actions='["purge"]'))["status"] == "policy_changed"
    release.set()
    t.join(5)
    assert result["status"] == "done"
    assert gate.run(TOKEN, "blog", "restart")["status"] == "denied"


def test_http_admin_routes(setup):
    gate, runner, path, tmp_path = setup
    httpd = serve(gate, "127.0.0.1", 0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"

    def call(method, url, token=None, data=None):
        req = urllib.request.Request(base + url, method=method, data=data)
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    try:
        new = policy_text(tmp_path, blog_actions='["restart", "purge"]').encode()
        assert call("PUT", "/v1/policy", "nobody", new)[0] == 401
        assert call("PUT", "/v1/policy", TOKEN, new)[0] == 403
        assert call("PUT", "/v1/policy", ADMIN, b"[broken")[0] == 400
        assert call("PUT", "/v1/policy", ADMIN, b"\xff\xfe")[0] == 400
        assert call("PUT", "/v1/elsewhere", ADMIN, new)[0] == 404
        code, out = call("PUT", "/v1/policy", ADMIN, new)
        assert code == 200 and out["status"] == "policy_changed"
        assert call("GET", "/v1/allowed", TOKEN) == (200, {"allowed": {"blog": {"purge": [], "restart": []}}})
        code, out = call("GET", "/v1/audit?status=denied", ADMIN)
        assert code == 200 and out["count"] == 2   # the unknown token and agent one
        assert call("GET", "/v1/audit", TOKEN)[0] == 403
        assert call("GET", "/v1/audit", "nobody")[0] == 401
        assert call("GET", "/v1/audit?since=soon", ADMIN)[0] == 400
        assert call("GET", "/v1/audit?limit=x", ADMIN)[0] == 400
    finally:
        httpd.shutdown()

import hashlib
import json

import pytest

from app_server_gate import Gate, PolicyError, StepResult, parse

TOKEN = "agent-one-token"
OTHER = "agent-two-token"


def sha(token):
    return hashlib.sha256(token.encode()).hexdigest()


def doc(tmp_path, **agent_extra):
    return {
        "gate": {"audit_log": str(tmp_path / "audit.jsonl"), "redact": ["sk-[A-Za-z0-9]+"]},
        "hosts": {"web1": {"ssh": ["ssh", "deploy@web1.example.com"]}},
        "projects": {
            "shop": {
                "host": "web1", "cwd": "/srv/shop", "version": ["git", "rev-parse", "HEAD"],
                "health": {"command": ["curl", "-fsS", "http://127.0.0.1:8080/healthz"], "retries": 2, "wait_s": 0},
                "actions": {
                    "ship": {
                        "params": {"commit": "[0-9a-f]{7,40}"},
                        "steps": [["git", "fetch", "origin"], ["git", "checkout", "--detach", "{commit}"],
                                  ["pm2", "restart", "shop"]],
                        "rollback": [["git", "checkout", "--detach", "{previous}"], ["pm2", "restart", "shop"]],
                        "check_health": True,
                    },
                    "status": {"steps": [["pm2", "describe", "shop"]], "changes": False},
                    "wipe": {"steps": [["rm", "-rf", "data"]]},
                },
            },
            "blog": {"cwd": "/srv/blog", "actions": {"restart": {"steps": [["pm2", "restart", "blog"]]}}},
        },
        "agents": {
            "one": {"token_sha256": sha(TOKEN), "allow": {"shop": ["ship", "status"]}, **agent_extra},
            "two": {"token_sha256": sha(OTHER), "allow": {"blog": ["restart"]}},
        },
    }


class FakeRunner:
    """Records every call; `fail` maps a program name to an exit code."""

    def __init__(self, fail=None, version="aaaaaaa1"):
        self.calls, self.fail, self.version = [], dict(fail or {}), version

    def run(self, host, cwd, argv, timeout_s):
        self.calls.append((host.name, cwd, tuple(argv)))
        if argv[:2] == ("git", "rev-parse"):
            return StepResult(0, self.version + "\n")
        key = " ".join(argv)
        for needle, code in self.fail.items():
            if needle in key:
                return StepResult(code, f"{needle} failed, key sk-SECRET123")
        return StepResult(0, "ok")


def gate(tmp_path, runner=None, **agent_extra):
    return Gate(parse(doc(tmp_path, **agent_extra)), runner or FakeRunner(), sleep=lambda s: None)


def audit(tmp_path):
    return [json.loads(x) for x in (tmp_path / "audit.jsonl").read_text().splitlines()]


def test_ship_runs_the_fixed_steps_in_order(tmp_path):
    r = FakeRunner()
    out = gate(tmp_path, r).run(TOKEN, "shop", "ship", {"commit": "abc1234"})
    assert out["status"] == "done" and out["ok"]
    assert [c[2] for c in r.calls] == [
        ("git", "rev-parse", "HEAD"), ("git", "fetch", "origin"), ("git", "checkout", "--detach", "abc1234"),
        ("pm2", "restart", "shop"), ("curl", "-fsS", "http://127.0.0.1:8080/healthz")]
    assert all(c[0] == "web1" and c[1] == "/srv/shop" for c in r.calls)
    assert [a["status"] for a in audit(tmp_path)] == ["started", "done"]


@pytest.mark.parametrize("token,project,action,params,why", [
    ("nope", "shop", "ship", {"commit": "abc1234"}, "unknown token"),
    (TOKEN, "blog", "restart", {}, "not allowed"),            # another agent's project
    (TOKEN, "shop", "wipe", {}, "not allowed"),               # exists, but not granted
    (TOKEN, "shop", "nothing", {}, "not allowed"),
    (TOKEN, "ghost", "ship", {}, "not allowed"),
    (TOKEN, "shop", "ship", {}, "missing parameter"),
    (TOKEN, "shop", "ship", {"commit": "abc1234", "extra": "x"}, "unknown parameter"),
    (TOKEN, "shop", "ship", {"commit": "abc1234; rm -rf /"}, "does not match"),
    (TOKEN, "shop", "ship", {"commit": "--upload-pack=evil"}, "may not start with '-'"),
    (TOKEN, "shop", "ship", {"commit": "abc1234\nrm"}, "control characters"),
    (TOKEN, "shop", "ship", {"commit": 1234567}, "must be a string"),
    (TOKEN, "shop", "ship", {"commit": "a" * 300}, "characters"),
    (TOKEN, "shop", "ship", {"previous": "abc1234", "commit": "abc1234"}, "unknown parameter"),
])
def test_everything_else_is_denied_and_nothing_runs(tmp_path, token, project, action, params, why):
    r = FakeRunner()
    out = gate(tmp_path, r).run(token, project, action, params)
    assert out["status"] == "denied" and why in out["reason"]
    assert r.calls == []
    assert audit(tmp_path)[-1]["status"] == "denied"


def test_failed_step_rolls_back_to_the_previous_version(tmp_path):
    r = FakeRunner(fail={"pm2 restart shop": 0, "checkout --detach abc1234": 1})
    out = gate(tmp_path, r).run(TOKEN, "shop", "ship", {"commit": "abc1234"})
    assert out["status"] == "rolled_back" and not out["ok"]
    assert ("git", "checkout", "--detach", "aaaaaaa1") in [c[2] for c in r.calls]
    assert "sk-SECRET123" not in json.dumps(out) and "[redacted]" in out["output"]


def test_failed_health_check_rolls_back(tmp_path):
    r = FakeRunner(fail={"curl": 22})
    out = gate(tmp_path, r).run(TOKEN, "shop", "ship", {"commit": "abc1234"})
    assert out["status"] == "rolled_back" and "health check failed" in out["reason"]
    assert [c[2][0] for c in r.calls].count("curl") == 2          # retries


def test_rollback_failure_is_reported(tmp_path):
    r = FakeRunner(fail={"pm2 restart shop": 1})
    out = gate(tmp_path, r).run(TOKEN, "shop", "ship", {"commit": "abc1234"})
    assert out["status"] == "rollback_failed"


def test_no_rollback_when_the_previous_version_is_unknown(tmp_path):
    r = FakeRunner(fail={"checkout --detach abc1234": 1}, version="")
    out = gate(tmp_path, r).run(TOKEN, "shop", "ship", {"commit": "abc1234"})
    assert out["status"] == "rollback_failed" and "not known" in out["reason"]
    assert ("git", "checkout", "--detach", "") not in [c[2] for c in r.calls]


def test_daily_limit_counts_changing_actions_only_and_survives_a_restart(tmp_path):
    g = gate(tmp_path, daily_limit=2)
    assert g.run(TOKEN, "shop", "status")["status"] == "done"
    assert g.run(TOKEN, "shop", "ship", {"commit": "abc1234"})["status"] == "done"
    assert g.run(TOKEN, "shop", "ship", {"commit": "abc1235"})["status"] == "done"
    assert g.run(TOKEN, "shop", "ship", {"commit": "abc1236"})["status"] == "limit"
    assert g.run(TOKEN, "shop", "status")["status"] == "done"
    again = gate(tmp_path, daily_limit=2)                          # a new process reads the audit log
    assert again.run(TOKEN, "shop", "ship", {"commit": "abc1237"})["status"] == "limit"


def test_one_changing_action_per_project_at_a_time(tmp_path):
    g = gate(tmp_path)

    class Reentrant(FakeRunner):
        def run(self, host, cwd, argv, timeout_s):
            if argv[0] == "pm2" and not getattr(self, "tried", False):
                self.tried = True
                self.inner = g.run(TOKEN, "shop", "ship", {"commit": "abc9999"})
            return super().run(host, cwd, argv, timeout_s)

    g.runner = r = Reentrant()
    assert g.run(TOKEN, "shop", "ship", {"commit": "abc1234"})["status"] == "done"
    assert r.inner["status"] == "busy"


def test_allowed_lists_only_the_callers_own_actions(tmp_path):
    g = gate(tmp_path)
    assert g.allowed(TOKEN) == {"shop": {"ship": ["commit"], "status": []}}
    assert g.allowed(OTHER) == {"blog": {"restart": []}}
    assert g.allowed("nope") is None


@pytest.mark.parametrize("change,why", [
    (lambda d: d["projects"]["shop"]["actions"]["ship"]["steps"].append(["{commit}", "x"]), "program itself"),
    (lambda d: d["projects"]["shop"]["actions"]["ship"]["steps"].append(["echo", "{nope}"]), "not in params"),
    (lambda d: d["projects"]["shop"]["actions"]["ship"]["steps"].append("pm2 restart shop"), "list of non-empty strings"),
    (lambda d: d["agents"]["one"]["allow"].update(shop=["*"]), "no wildcards"),
    (lambda d: d["agents"]["one"].update(token_sha256="plain-token"), "sha256"),
    (lambda d: d["agents"]["two"].update(token_sha256=sha(TOKEN)), "share one token"),
    (lambda d: d["projects"]["shop"].update(host="nowhere"), "no host"),
    (lambda d: d["projects"]["shop"].update(cwdd="/x"), "unknown key"),
    (lambda d: d["projects"]["blog"]["actions"]["restart"].update(check_health=True), "no health check"),
    (lambda d: d["projects"]["blog"]["actions"]["restart"].update(rollback=[["git", "checkout", "{previous}"]]), "version"),
    (lambda d: d["projects"]["shop"]["actions"]["ship"]["params"].update(commit="("), "bad regular expression"),
])
def test_a_wrong_policy_does_not_load(tmp_path, change, why):
    d = doc(tmp_path)
    change(d)
    with pytest.raises(PolicyError, match=why):
        parse(d)


def test_run_as_is_for_a_service_that_already_knows_the_agent(tmp_path):
    d = doc(tmp_path)
    name = next(iter(d["agents"]))
    d["agents"]["embedded"] = {"allow": {"shop": ["status"]}}      # no token: reachable only through run_as
    r = FakeRunner()
    g = Gate(parse(d), r, sleep=lambda s: None)
    assert g.run_as("embedded", "shop", "status")["status"] == "done"
    assert g.run_as("embedded", "shop", "ship", {"commit": "abc1234"})["status"] == "denied"
    assert g.run_as("nobody", "shop", "status")["reason"] == "unknown agent"
    assert g.run("", "shop", "status")["reason"] == "unknown token"   # an empty token never matches a tokenless agent
    assert g.allowed_as("embedded") == {"shop": {"status": []}}
    assert g.allowed_as("nobody") is None
    assert g.run_as(name, "shop", "status")["status"] == "done"

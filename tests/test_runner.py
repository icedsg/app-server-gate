import subprocess
import sys

from app_server_gate import Runner
from app_server_gate.policy import Host


def test_local_step_runs_without_a_shell(tmp_path):
    r = Runner().run(Host("local"), str(tmp_path), (sys.executable, "-c", "import sys; print(sys.argv[1])", "a; b && $(c)"), 30)
    assert r.code == 0 and r.output.strip() == "a; b && $(c)"


def test_missing_program_and_timeout_are_results_not_errors(tmp_path):
    assert Runner().run(Host("local"), str(tmp_path), ("no-such-program-xyz",), 5).code == -1
    assert Runner().run(Host("local"), str(tmp_path), (sys.executable, "-c", "import time; time.sleep(5)"), 0.5).code == -2


def test_ssh_host_gets_one_fully_quoted_line(monkeypatch):
    seen = {}

    def fake_run(command, **kw):
        seen["command"], seen["cwd"] = command, kw.get("cwd")
        return subprocess.CompletedProcess(command, 0, "ok", None)

    monkeypatch.setattr(subprocess, "run", fake_run)
    Runner().run(Host("web1", ("ssh", "deploy@web1")), "/srv/my app", ("git", "checkout", "x; rm -rf /"), 5)
    assert seen["command"] == ["ssh", "deploy@web1", "--", "cd '/srv/my app' && exec git checkout 'x; rm -rf /'"]
    assert seen["cwd"] is None

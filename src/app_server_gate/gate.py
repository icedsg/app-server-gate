"""The gate: takes a request from an agent, decides, runs the fixed steps, checks health, rolls back, writes the audit."""
from __future__ import annotations

import datetime as dt
import json
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

from .policy import Agent, Health, Policy, Project, fill
from .runner import Runner, StepResult


class Gate:
    def __init__(self, policy: Policy, runner: Runner | None = None, clock=time.time, sleep=time.sleep):
        self.policy = policy
        self.runner = runner or Runner()
        self.clock, self.sleep = clock, sleep
        self._locks = {name: threading.Lock() for name in policy.projects}
        self._audit_lock = threading.Lock()
        self._count_lock = threading.Lock()
        self._counts: dict[tuple[str, str], int] = self._counts_from_audit()

    # --- the one entry point ---------------------------------------------------------------------------------------
    def run(self, token: str, project: str, action: str, params: dict[str, str] | None = None) -> dict:
        """Run a named action for the agent that owns `token`. Always returns a result; `status` is one of
        denied, busy, limit, done, failed, rolled_back, rollback_failed."""
        agent = self.policy.agent_for_token(token or "")
        if agent is None:
            return self._end(uuid.uuid4().hex[:12], "?", project, action, params, "denied", "unknown token")
        return self._run(agent, project, action, params)

    def run_as(self, agent_name: str, project: str, action: str, params: dict[str, str] | None = None) -> dict:
        """The same as `run` for a caller your own service has already identified (it has its own sign-in and
        only needs the allowlist): the agent is named, not looked up by token. Never pass a name the agent chose."""
        agent = self.policy.agents.get(agent_name)
        if agent is None:
            return self._end(uuid.uuid4().hex[:12], "?", project, action, params, "denied", "unknown agent")
        return self._run(agent, project, action, params)

    def _run(self, agent: Agent, project: str, action: str, params: dict[str, str] | None) -> dict:
        rid = uuid.uuid4().hex[:12]
        if not isinstance(params, (dict, type(None))):
            return self._end(rid, agent.name, project, action, None, "denied", "params must be a table of strings")
        first = self.policy.authorize(agent, project, action, params, builtins={"previous": "0"})
        if not first.allowed:
            return self._end(rid, agent.name, project, action, params, "denied", first.reason)
        proj = self.policy.projects[project]
        act = proj.actions[action]
        host = self.policy.hosts[proj.host]
        if not act.changes:
            ran = self._steps(first.steps, proj, act.timeout_s)
            return self._end(rid, agent.name, project, action, params, "done" if ran["ok"] else "failed",
                             ran["why"], ran["output"])
        lock = self._locks[project]
        if not lock.acquire(blocking=False):
            return self._end(rid, agent.name, project, action, params, "busy",
                             f"another action is running on {project}; try again when it ends")
        try:
            if not self._take_slot(agent):
                return self._end(rid, agent.name, project, action, params, "limit",
                                 f"{agent.name} reached its daily limit of {agent.daily_limit}")
            previous = ""
            if proj.version:
                v = self.runner.run(host, proj.cwd, proj.version, 30)
                previous = v.output.strip().splitlines()[0].strip() if v.code == 0 and v.output.strip() else ""
            decision = self.policy.authorize(agent, project, action, params, builtins={"previous": previous or "0"})
            self._audit(rid, agent.name, project, action, params, "started", f"previous={previous or 'unknown'}")
            ran = self._steps(decision.steps, proj, act.timeout_s)
            why, output = ran["why"], ran["output"]
            if ran["ok"] and act.check_health and proj.health:
                healthy, note = self._healthy(proj, proj.health)
                if not healthy:
                    ran["ok"], why = False, f"health check failed: {note}"
            if ran["ok"]:
                return self._end(rid, agent.name, project, action, params, "done", "all steps ran", output)
            if not act.rollback:
                return self._end(rid, agent.name, project, action, params, "failed", why, output)
            needs_previous = any("{previous}" in a for s in act.rollback for a in s)
            if needs_previous and not previous:
                return self._end(rid, agent.name, project, action, params, "rollback_failed",
                                 why + "; no rollback: the version before the run is not known", output)
            values = {**(params or {}), "previous": previous}
            back = self._steps(tuple(fill(s, values) for s in act.rollback), proj, act.timeout_s)
            output = output + "\n--- rollback ---\n" + back["output"]
            if back["ok"]:
                return self._end(rid, agent.name, project, action, params, "rolled_back", why, output)
            return self._end(rid, agent.name, project, action, params, "rollback_failed",
                             f"{why}; then the rollback failed: {back['why']}", output)
        finally:
            lock.release()

    def allowed(self, token: str) -> dict | None:
        """What this token may do: {project: {action: [parameter names]}}; None for an unknown token."""
        agent = self.policy.agent_for_token(token or "")
        return None if agent is None else self._allowed(agent)

    def allowed_as(self, agent_name: str) -> dict | None:
        """`allowed` for an agent your own service has already identified; None for an unknown name."""
        agent = self.policy.agents.get(agent_name)
        return None if agent is None else self._allowed(agent)

    def _allowed(self, agent: Agent) -> dict:
        return {p: {a: sorted(self.policy.projects[p].actions[a].params) for a in actions}
                for p, actions in self.policy.allowed_actions(agent).items()}

    # --- pieces ------------------------------------------------------------------------------------------------------
    def _steps(self, steps, proj: Project, timeout_s: float) -> dict:
        host, parts = self.policy.hosts[proj.host], []
        for i, argv in enumerate(steps, 1):
            r: StepResult = self.runner.run(host, proj.cwd, argv, timeout_s)
            parts.append(f"$ {argv[0]} (step {i} of {len(steps)}, exit {r.code})\n{r.output.strip()}")
            if r.code != 0:
                return {"ok": False, "why": f"step {i} ({argv[0]}) ended with exit code {r.code}",
                        "output": "\n".join(parts)}
        return {"ok": True, "why": "all steps ran", "output": "\n".join(parts)}

    def _healthy(self, proj: Project, h: Health) -> tuple[bool, str]:
        note = "not checked"
        for attempt in range(h.retries):
            if attempt:
                self.sleep(h.wait_s)
            if h.command:
                r = self.runner.run(self.policy.hosts[proj.host], proj.cwd, h.command, h.timeout_s)
                if r.code == 0:
                    return True, "ok"
                note = f"exit code {r.code}"
                continue
            try:
                with urllib.request.urlopen(h.url, timeout=h.timeout_s) as resp:   # noqa: S310 (http/https checked at load)
                    code = resp.status
            except urllib.error.HTTPError as e:
                code = e.code
            except (OSError, ValueError) as e:
                note = f"no answer ({type(e).__name__})"
                continue
            if code == h.expect:
                return True, "ok"
            note = f"status {code}, expected {h.expect}"
        return False, note

    def _take_slot(self, agent: Agent) -> bool:
        if not agent.daily_limit:
            return True
        key = (agent.name, self._day())
        with self._count_lock:
            if self._counts.get(key, 0) >= agent.daily_limit:
                return False
            self._counts[key] = self._counts.get(key, 0) + 1
            return True

    def _day(self) -> str:
        return dt.datetime.fromtimestamp(self.clock(), dt.timezone.utc).strftime("%Y-%m-%d")

    def _counts_from_audit(self) -> dict[tuple[str, str], int]:
        counts: dict[tuple[str, str], int] = {}
        try:
            lines = Path(self.policy.audit_log).read_text(encoding="utf-8").splitlines()
        except OSError:
            return counts
        for line in lines:
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("status") == "started":
                key = (str(row.get("agent")), str(row.get("at", ""))[:10])
                counts[key] = counts.get(key, 0) + 1
        return counts

    def _clean(self, text: str) -> str:
        for pattern in self.policy.redact:
            text = pattern.sub("[redacted]", text)
        limit = self.policy.output_limit
        if limit and len(text) > limit:
            text = "[earlier output cut]\n" + text[-limit:]
        return text

    def _audit(self, rid, agent, project, action, params, status, reason) -> None:
        row = {"at": dt.datetime.fromtimestamp(self.clock(), dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
               "id": rid, "agent": agent, "project": project, "action": action,
               "params": params if isinstance(params, dict) else None, "status": status, "reason": self._clean(reason)}
        with self._audit_lock:
            path = Path(self.policy.audit_log)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")

    def _end(self, rid, agent, project, action, params, status, reason, output: str = "") -> dict:
        self._audit(rid, agent, project, action, params, status, reason)
        return {"id": rid, "status": status, "ok": status == "done", "reason": self._clean(reason),
                "output": self._clean(output)}

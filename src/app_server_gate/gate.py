"""The gate: takes a request from an agent, decides, runs the fixed steps, checks health, rolls back, writes the audit."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import shutil
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

from .policy import Agent, Health, Host, Policy, PolicyError, Project, fill, parse_text
from .runner import Runner, StepResult

GATE = "_gate"                 # the "project" of the gate's own actions in the audit (never a usable project name)
SINCE = re.compile(r"^\d{4}-\d{2}-\d{2}(T\d{2}(:\d{2}(:\d{2})?)?Z?)?$")
MAX_AUDIT_ROWS = 5000
OK_STATUSES = frozenset({"done", "policy_changed", "unchanged"})


class Gate:
    def __init__(self, policy: Policy, runner: Runner | None = None, clock=time.time, sleep=time.sleep):
        self.policy = policy
        self.runner = runner or Runner()
        self.clock, self.sleep = clock, sleep
        self._locks = {name: threading.Lock() for name in policy.projects}
        self._locks_lock = threading.Lock()
        self._policy_lock = threading.Lock()
        self._audit_lock = threading.Lock()
        self._count_lock = threading.Lock()
        self._counts: dict[tuple[str, str], int] = self._counts_from_audit()

    # --- the one entry point ---------------------------------------------------------------------------------------
    def run(self, token: str, project: str, action: str, params: dict[str, str] | None = None) -> dict:
        """Run a named action for the agent that owns `token`. Always returns a result; `status` is one of
        denied, busy, limit, done, failed, rolled_back, rollback_failed."""
        pol = self.policy
        agent = pol.agent_for_token(token or "")
        if agent is None:
            return self._end(uuid.uuid4().hex[:12], "?", project, action, params, "denied", "unknown token")
        return self._run(pol, agent, project, action, params)

    def run_as(self, agent_name: str, project: str, action: str, params: dict[str, str] | None = None) -> dict:
        """The same as `run` for a caller your own service has already identified (it has its own sign-in and
        only needs the allowlist): the agent is named, not looked up by token. Never pass a name the agent chose."""
        pol = self.policy
        agent = pol.agents.get(agent_name)
        if agent is None:
            return self._end(uuid.uuid4().hex[:12], "?", project, action, params, "denied", "unknown agent")
        return self._run(pol, agent, project, action, params)

    def _run(self, pol: Policy, agent: Agent, project: str, action: str, params: dict[str, str] | None) -> dict:
        rid = uuid.uuid4().hex[:12]
        if not isinstance(params, (dict, type(None))):
            return self._end(rid, agent.name, project, action, None, "denied", "params must be a table of strings")
        first = pol.authorize(agent, project, action, params, builtins={"previous": "0"})
        if not first.allowed:
            return self._end(rid, agent.name, project, action, params, "denied", first.reason)
        proj = pol.projects[project]
        act = proj.actions[action]
        host = pol.hosts[proj.host]
        if not act.changes:
            ran = self._steps(first.steps, proj, act.timeout_s, host)
            return self._end(rid, agent.name, project, action, params, "done" if ran["ok"] else "failed",
                             ran["why"], ran["output"])
        with self._locks_lock:
            lock = self._locks.setdefault(project, threading.Lock())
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
            decision = pol.authorize(agent, project, action, params, builtins={"previous": previous or "0"})
            self._audit(rid, agent.name, project, action, params, "started", f"previous={previous or 'unknown'}")
            ran = self._steps(decision.steps, proj, act.timeout_s, host)
            why, output = ran["why"], ran["output"]
            if ran["ok"] and act.check_health and proj.health:
                healthy, note = self._healthy(proj, proj.health, host)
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
            back = self._steps(tuple(fill(s, values) for s in act.rollback), proj, act.timeout_s, host)
            output = output + "\n--- rollback ---\n" + back["output"]
            if back["ok"]:
                return self._end(rid, agent.name, project, action, params, "rolled_back", why, output)
            return self._end(rid, agent.name, project, action, params, "rollback_failed",
                             f"{why}; then the rollback failed: {back['why']}", output)
        finally:
            lock.release()

    def allowed(self, token: str) -> dict | None:
        """What this token may do: {project: {action: [parameter names]}}; None for an unknown token."""
        pol = self.policy
        agent = pol.agent_for_token(token or "")
        return None if agent is None else self._allowed(pol, agent)

    def allowed_as(self, agent_name: str) -> dict | None:
        """`allowed` for an agent your own service has already identified; None for an unknown name."""
        pol = self.policy
        agent = pol.agents.get(agent_name)
        return None if agent is None else self._allowed(pol, agent)

    def _allowed(self, pol: Policy, agent: Agent) -> dict:
        # One policy for the whole run of _run and of this answer, even if an admin replaces it meanwhile.
        return {p: {a: sorted(pol.projects[p].actions[a].params) for a in actions}
                for p, actions in pol.allowed_actions(agent).items()}

    # --- admins: replace the policy, read the audit --------------------------------------------------------------------
    def _admin(self, token: str, rid: str, action: str) -> tuple[Agent | None, dict | None]:
        agent = self.policy.agent_for_token(token or "")
        if agent is None:
            return None, self._end(rid, "?", GATE, action, None, "denied", "unknown token")
        if not agent.admin:
            return None, self._end(rid, agent.name, GATE, action, None, "denied", f"{agent.name} is not an admin of this gate")
        return agent, None

    def put_policy(self, token: str, text: str) -> dict:
        """Replace the policy with `text` (the whole TOML file) for an admin token. The new policy is checked exactly
        like `app-server-gate check`; it may not move the audit log or drop the caller's own admin entry. The old
        file is kept beside it as `<name>.<UTC time>.bak` and the gate serves the new one at once, no restart.
        `status`: policy_changed, unchanged, invalid (nothing changed) or denied."""
        rid = uuid.uuid4().hex[:12]
        agent, refused = self._admin(token, rid, "policy_put")
        if refused:
            return refused
        def invalid(why: str) -> dict:
            return self._end(rid, agent.name, GATE, "policy_put", None, "invalid", why)
        with self._policy_lock:
            cur = self.policy
            if not cur.path:
                return invalid("this gate was not loaded from a file, so its policy cannot be replaced")
            if not isinstance(text, str) or not text.strip():
                return invalid("send the whole policy file as the body")
            try:
                new = parse_text(text, cur.path)
            except PolicyError as e:
                return invalid(f"policy not loaded: {e}")
            if new.audit_log != cur.audit_log:
                return invalid("[gate].audit_log can only be changed on the gate's own machine")
            me = new.agents.get(agent.name)
            if me is None or not me.admin or me.token_sha256 != agent.token_sha256:
                return invalid(f"the new policy must keep {agent.name} as an admin with the same token")
            path = Path(cur.path)
            old = path.read_bytes() if path.exists() else b""
            data = text.encode("utf-8")
            old_sha, new_sha = hashlib.sha256(old).hexdigest(), hashlib.sha256(data).hexdigest()
            if old_sha == new_sha:
                self.policy = new
                return self._end(rid, agent.name, GATE, "policy_put", None, "unchanged",
                                 f"the policy file is already this one (sha256 {new_sha[:12]})")
            stamp = dt.datetime.fromtimestamp(self.clock(), dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            backup = path.with_name(f"{path.name}.{stamp}.bak")
            if backup.exists():
                backup = path.with_name(f"{path.name}.{stamp}-{rid}.bak")
            tmp = path.with_name(f".{path.name}.{rid}.tmp")
            try:
                if path.exists():
                    shutil.copy2(path, backup)
                tmp.write_bytes(data)
                if path.exists():
                    os.chmod(tmp, path.stat().st_mode & 0o777)
                os.replace(tmp, path)
            except OSError as e:
                tmp.unlink(missing_ok=True)
                return invalid(f"could not write the policy file ({type(e).__name__}: {e.strerror or e}); nothing changed")
            self.policy = new
            with self._locks_lock:
                for name in new.projects:
                    self._locks.setdefault(name, threading.Lock())
            return self._end(rid, agent.name, GATE, "policy_put", None, "policy_changed",
                             f"sha256 {old_sha[:12]} -> {new_sha[:12]}; backup {backup.name if old else 'none'}; "
                             + _changes(cur, new))

    def audit(self, token: str, since: str = "", status: str = "", limit: int = 500) -> dict:
        """Audit rows for an admin token, oldest first: `since` = a UTC date or time (YYYY-MM-DD[THH[:MM[:SS]]][Z]),
        `status` = one status or several joined by commas, `limit` = the newest N matching rows (at most 5000).
        A refused read is audited; an admin's read is not (it would only add noise)."""
        rid = uuid.uuid4().hex[:12]
        agent, refused = self._admin(token, rid, "audit_read")
        if refused:
            return refused
        if since and not SINCE.fullmatch(since):
            return {"id": rid, "status": "invalid", "ok": False, "reason": "since must look like 2026-01-31 or 2026-01-31T14:05:00Z"}
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= MAX_AUDIT_ROWS:
            return {"id": rid, "status": "invalid", "ok": False, "reason": f"limit must be 1 to {MAX_AUDIT_ROWS}"}
        wanted = {s.strip() for s in (status or "").split(",") if s.strip()}
        since = since.rstrip("Z")
        rows = []
        try:
            lines = Path(self.policy.audit_log).read_text(encoding="utf-8").splitlines()
        except OSError:
            lines = []
        for line in lines:
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if not isinstance(row, dict) or str(row.get("at", "")) < since:
                continue
            if wanted and row.get("status") not in wanted:
                continue
            rows.append(row)
        return {"id": rid, "status": "done", "ok": True, "count": len(rows), "rows": rows[-limit:]}

    # --- pieces ------------------------------------------------------------------------------------------------------
    def _steps(self, steps, proj: Project, timeout_s: float, host: Host) -> dict:
        parts = []
        for i, argv in enumerate(steps, 1):
            r: StepResult = self.runner.run(host, proj.cwd, argv, timeout_s)
            parts.append(f"$ {argv[0]} (step {i} of {len(steps)}, exit {r.code})\n{r.output.strip()}")
            if r.code != 0:
                return {"ok": False, "why": f"step {i} ({argv[0]}) ended with exit code {r.code}",
                        "output": "\n".join(parts)}
        return {"ok": True, "why": "all steps ran", "output": "\n".join(parts)}

    def _healthy(self, proj: Project, h: Health, host: Host) -> tuple[bool, str]:
        note = "not checked"
        for attempt in range(h.retries):
            if attempt:
                self.sleep(h.wait_s)
            if h.command:
                r = self.runner.run(host, proj.cwd, h.command, h.timeout_s)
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
        return {"id": rid, "status": status, "ok": status in OK_STATUSES, "reason": self._clean(reason),
                "output": self._clean(output)}


def _changes(old: Policy, new: Policy) -> str:
    """One line on what a policy push changed, by name: agents and projects added (+), removed (-), changed (~)."""
    parts = []
    for what, a, b in (("agents", old.agents, new.agents), ("projects", old.projects, new.projects),
                       ("hosts", old.hosts, new.hosts)):
        added, gone = sorted(set(b) - set(a)), sorted(set(a) - set(b))
        changed = sorted(n for n in set(a) & set(b) if a[n] != b[n])
        bits = [f"+{n}" for n in added] + [f"-{n}" for n in gone] + [f"~{n}" for n in changed]
        if bits:
            parts.append(f"{what} " + " ".join(bits))
    if (old.redact, old.output_limit) != (new.redact, new.output_limit):
        parts.append("gate settings")
    return "changed: " + ("; ".join(parts) if parts else "comments or layout only")

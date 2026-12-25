"""The policy: which agent may run which named action on which project. Everything not written down is denied.

A policy is one TOML file. Agents never send commands; they name a project, an action and parameters. The steps of
an action are fixed argument lists written by the operator, and a parameter can only fill a `{placeholder}` inside
an argument after its value matched the pattern the operator gave for it.
"""
from __future__ import annotations

import dataclasses
import hashlib
import hmac
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
PARAM = re.compile(r"^[a-z_][a-z0-9_]{0,31}$")
PLACEHOLDER = re.compile(r"\{([a-z_][a-z0-9_]*)\}")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
BUILTIN_PARAMS = frozenset({"previous"})   # the project's version before the run (needs the project's `version`)
MAX_VALUE_LEN = 256


class PolicyError(ValueError):
    """The policy file is wrong. Raised at load time, so a bad policy never serves a request."""


@dataclass(frozen=True)
class Host:
    name: str
    ssh: tuple[str, ...] = ()          # () = run on the gate's own machine; else e.g. ("ssh", "deploy@web1")

    @property
    def local(self) -> bool:
        return not self.ssh


@dataclass(frozen=True)
class Health:
    url: str = ""                      # fetched from the gate's machine
    command: tuple[str, ...] = ()      # or run on the project's host; exit code 0 = healthy
    expect: int = 200
    timeout_s: float = 10.0
    retries: int = 5
    wait_s: float = 2.0


@dataclass(frozen=True)
class Action:
    name: str
    steps: tuple[tuple[str, ...], ...]
    params: dict[str, re.Pattern[str]] = field(default_factory=dict)
    rollback: tuple[tuple[str, ...], ...] = ()
    timeout_s: float = 300.0           # per step
    check_health: bool = False
    changes: bool = True               # False = a read-only action: no lock, not counted against the daily limit


@dataclass(frozen=True)
class Project:
    name: str
    host: str
    cwd: str
    actions: dict[str, Action]
    health: Health | None = None
    version: tuple[str, ...] = ()      # prints the deployed version, e.g. ("git", "rev-parse", "HEAD")


@dataclass(frozen=True)
class Agent:
    name: str
    token_sha256: str
    allow: dict[str, frozenset[str]]   # project -> action names
    daily_limit: int = 0               # changing actions per UTC day; 0 = no limit
    admin: bool = False                # may replace the policy (PUT /v1/policy) and read the audit (GET /v1/audit)


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    steps: tuple[tuple[str, ...], ...] = ()


@dataclass(frozen=True)
class Policy:
    agents: dict[str, Agent]
    projects: dict[str, Project]
    hosts: dict[str, Host]
    audit_log: str = "audit.jsonl"
    redact: tuple[re.Pattern[str], ...] = ()
    output_limit: int = 4000
    path: str = ""                     # the file it was loaded from ("" = built in code); a policy push rewrites it

    def agent_for_token(self, token: str) -> Agent | None:
        """The agent this bearer token belongs to. Compares hashes in constant time; never stores tokens."""
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        found = None
        for agent in self.agents.values():
            if agent.token_sha256 and hmac.compare_digest(agent.token_sha256, digest):
                found = agent
        return found

    def allowed_actions(self, agent: Agent) -> dict[str, list[str]]:
        return {p: sorted(a) for p, a in sorted(agent.allow.items())}

    def authorize(self, agent: Agent, project: str, action: str, params: dict[str, str] | None = None,
                  builtins: dict[str, str] | None = None) -> Decision:
        """May `agent` run `action` on `project` with these parameters? On yes, the exact argument lists to run."""
        params = dict(params or {})
        if project not in agent.allow or project not in self.projects:
            return Decision(False, f"project {project!r} is not allowed for {agent.name}")
        if action not in agent.allow[project]:
            return Decision(False, f"action {action!r} on {project!r} is not allowed for {agent.name}")
        act = self.projects[project].actions[action]
        unknown = sorted(set(params) - set(act.params))
        if unknown:
            return Decision(False, f"unknown parameter(s): {', '.join(unknown)}")
        missing = sorted(set(act.params) - set(params))
        if missing:
            return Decision(False, f"missing parameter(s): {', '.join(missing)}")
        for key, value in params.items():
            why = bad_value(value, act.params[key])
            if why:
                return Decision(False, f"parameter {key!r} {why}")
        values = {**params, **(builtins or {})}
        try:
            steps = tuple(fill(step, values) for step in act.steps)
        except KeyError as e:
            return Decision(False, f"value for {{{e.args[0]}}} is not known")
        return Decision(True, "allowed", steps)


def bad_value(value: object, pattern: re.Pattern[str]) -> str:
    """Why this parameter value is refused, or "" when it is fine."""
    if not isinstance(value, str):
        return "must be a string"
    if not value or len(value) > MAX_VALUE_LEN:
        return f"must be 1 to {MAX_VALUE_LEN} characters"
    if value.startswith("-"):
        return "may not start with '-' (it would be read as an option)"
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        return "may not contain control characters"
    if not pattern.fullmatch(value):
        return f"does not match {pattern.pattern!r}"
    return ""


def fill(step: tuple[str, ...], values: dict[str, str]) -> tuple[str, ...]:
    """Put values into the `{placeholders}` of one argument list. A value always stays inside its one argument."""
    return tuple(PLACEHOLDER.sub(lambda m: values[m.group(1)], arg) for arg in step)


# --- loading ----------------------------------------------------------------------------------------------------------
def load(path: str | Path) -> Policy:
    path = Path(path)
    return parse_text(path.read_text(encoding="utf-8"), path)


def parse_text(text: str, path: str | Path) -> Policy:
    """A policy from TOML text that is (or will be) the file at `path`: the same checks as `load`."""
    path = Path(path)
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise PolicyError(f"{path.name}: not valid TOML: {e}") from e
    return dataclasses.replace(parse(doc, base=path.parent), path=str(path))


def parse(doc: dict, base: Path | None = None) -> Policy:
    _only(doc, {"gate", "hosts", "projects", "agents"}, "the policy")
    gate = _table(doc.get("gate", {}), "gate")
    _only(gate, {"audit_log", "redact", "output_limit"}, "[gate]")
    hosts = {"local": Host("local")}
    for name, h in _table(doc.get("hosts", {}), "hosts").items():
        _name(name, "host")
        h = _table(h, f"hosts.{name}")
        _only(h, {"ssh"}, f"[hosts.{name}]")
        hosts[name] = Host(name, _argv(h.get("ssh"), f"hosts.{name}.ssh"))
    projects = {n: _project(n, p, hosts) for n, p in _table(doc.get("projects", {}), "projects").items()}
    agents = {n: _agent(n, a, projects) for n, a in _table(doc.get("agents", {}), "agents").items()}
    seen: dict[str, str] = {}
    for a in agents.values():
        if a.token_sha256 and a.token_sha256 in seen:
            raise PolicyError(f"agents {seen[a.token_sha256]} and {a.name} share one token")
        seen[a.token_sha256] = a.name
    audit = str(gate.get("audit_log", "audit.jsonl"))
    if base is not None and not Path(audit).is_absolute():
        audit = str(base / audit)
    redact = []
    for pat in gate.get("redact", []):
        redact.append(_regex(pat, "gate.redact"))
    limit = gate.get("output_limit", 4000)
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
        raise PolicyError("gate.output_limit must be a whole number, 0 or more")
    return Policy(agents, projects, hosts, audit, tuple(redact), limit)


def _project(name: str, p: object, hosts: dict[str, Host]) -> Project:
    _name(name, "project")
    where = f"projects.{name}"
    p = _table(p, where)
    _only(p, {"host", "cwd", "version", "health", "actions"}, f"[{where}]")
    host = p.get("host", "local")
    if host not in hosts:
        raise PolicyError(f"{where}.host: no host called {host!r}")
    cwd = p.get("cwd")
    if not isinstance(cwd, str) or not cwd or "{" in cwd:
        raise PolicyError(f"{where}.cwd must be a fixed folder path")
    version = _argv(p.get("version"), f"{where}.version")
    if any(PLACEHOLDER.search(a) for a in version):
        raise PolicyError(f"{where}.version may not use placeholders")
    health = _health(p.get("health"), f"{where}.health")
    actions = {}
    for aname, a in _table(p.get("actions", {}), f"{where}.actions").items():
        actions[aname] = _action(aname, a, f"{where}.actions.{aname}", bool(version), health is not None)
    if not actions:
        raise PolicyError(f"{where} has no actions")
    return Project(name, host, cwd, actions, health, version)


def _action(name: str, a: object, where: str, has_version: bool, has_health: bool) -> Action:
    _name(name, "action")
    a = _table(a, where)
    _only(a, {"steps", "params", "rollback", "timeout_s", "check_health", "changes"}, f"[{where}]")
    params = {}
    for key, pat in _table(a.get("params", {}), f"{where}.params").items():
        if not PARAM.fullmatch(key) or key in BUILTIN_PARAMS:
            raise PolicyError(f"{where}.params: {key!r} is not a usable parameter name")
        params[key] = _regex(pat, f"{where}.params.{key}")
    steps = _steps(a.get("steps"), f"{where}.steps", set(params), has_version)
    if not steps:
        raise PolicyError(f"{where}.steps is empty")
    rollback = _steps(a.get("rollback", []), f"{where}.rollback", set(params), has_version)
    timeout = a.get("timeout_s", 300)
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0:
        raise PolicyError(f"{where}.timeout_s must be a number above 0")
    check_health = _flag(a.get("check_health", False), f"{where}.check_health")
    if check_health and not has_health:
        raise PolicyError(f"{where}.check_health is on but the project has no health check")
    return Action(name, steps, params, rollback, float(timeout), check_health, _flag(a.get("changes", True), f"{where}.changes"))


def _steps(raw: object, where: str, params: set[str], has_version: bool) -> tuple[tuple[str, ...], ...]:
    if not isinstance(raw, list):
        raise PolicyError(f"{where} must be a list of argument lists")
    steps = []
    for i, step in enumerate(raw):
        argv = _argv(step, f"{where}[{i}]")
        if not argv:
            raise PolicyError(f"{where}[{i}] is empty")
        if PLACEHOLDER.search(argv[0]):
            raise PolicyError(f"{where}[{i}]: the program itself may not come from a parameter")
        for arg in argv:
            for used in PLACEHOLDER.findall(arg):
                if used in BUILTIN_PARAMS:
                    if not has_version:
                        raise PolicyError(f"{where}[{i}] uses {{{used}}} but the project has no `version` command")
                elif used not in params:
                    raise PolicyError(f"{where}[{i}] uses {{{used}}}, which is not in params")
        steps.append(argv)
    return tuple(steps)


def _health(raw: object, where: str) -> Health | None:
    if raw is None:
        return None
    h = _table(raw, where)
    _only(h, {"url", "command", "expect", "timeout_s", "retries", "wait_s"}, f"[{where}]")
    url, command = h.get("url", ""), _argv(h.get("command"), f"{where}.command")
    if bool(url) == bool(command):
        raise PolicyError(f"{where} needs exactly one of url and command")
    if url and not (isinstance(url, str) and re.match(r"^https?://", url)):
        raise PolicyError(f"{where}.url must start with http:// or https://")
    if any(PLACEHOLDER.search(a) for a in command):
        raise PolicyError(f"{where}.command may not use placeholders")
    return Health(url or "", command, int(h.get("expect", 200)), float(h.get("timeout_s", 10)),
                  max(1, int(h.get("retries", 5))), float(h.get("wait_s", 2)))


def _agent(name: str, a: object, projects: dict[str, Project]) -> Agent:
    _name(name, "agent")
    where = f"agents.{name}"
    a = _table(a, where)
    _only(a, {"token_sha256", "allow", "daily_limit", "admin"}, f"[{where}]")
    digest = a.get("token_sha256", "")   # left out: the agent has no token and exists only for Gate.run_as
    if not isinstance(digest, str) or (digest and not SHA256.fullmatch(digest)):
        raise PolicyError(f"{where}.token_sha256 must be the sha256 of the agent's token (64 hex characters)")
    allow = {}
    for project, actions in _table(a.get("allow", {}), f"{where}.allow").items():
        if project not in projects:
            raise PolicyError(f"{where}.allow: no project called {project!r}")
        if not isinstance(actions, list) or not actions or not all(isinstance(x, str) for x in actions):
            raise PolicyError(f"{where}.allow.{project} must be a list of action names")
        for action in actions:
            if action not in projects[project].actions:
                raise PolicyError(f"{where}.allow.{project}: no action called {action!r} (no wildcards: name each one)")
        allow[project] = frozenset(actions)
    limit = a.get("daily_limit", 0)
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
        raise PolicyError(f"{where}.daily_limit must be a whole number, 0 or more")
    admin = _flag(a.get("admin", False), f"{where}.admin")
    if admin and not digest:
        raise PolicyError(f"{where}.admin needs a token_sha256 (an admin signs in with its own token)")
    return Agent(name, digest, allow, limit, admin)


def _table(raw: object, where: str) -> dict:
    if not isinstance(raw, dict):
        raise PolicyError(f"{where} must be a table")
    return raw


def _only(table: dict, known: set[str], where: str) -> None:
    extra = sorted(set(table) - known)
    if extra:
        raise PolicyError(f"{where}: unknown key(s) {', '.join(extra)}")


def _name(name: str, what: str) -> None:
    if not NAME.fullmatch(name):
        raise PolicyError(f"{name!r} is not a usable {what} name")


def _argv(raw: object, where: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(x, str) and x for x in raw):
        raise PolicyError(f"{where} must be a list of non-empty strings (one per argument, no shell line)")
    return tuple(raw)


def _regex(pat: object, where: str) -> re.Pattern[str]:
    if not isinstance(pat, str) or not pat:
        raise PolicyError(f"{where} must be a regular expression")
    try:
        return re.compile(pat)
    except re.error as e:
        raise PolicyError(f"{where}: bad regular expression: {e}") from e


def _flag(raw: object, where: str) -> bool:
    if not isinstance(raw, bool):
        raise PolicyError(f"{where} must be true or false")
    return raw

# app-server-gate

**Let AI agents deploy, restart and run chores on your servers, without giving them a shell.**

An agent that can finish its own work is useful. An agent with SSH access is a risk: one wrong command, or one
prompt injection in a web page it read, and it can do anything the key can do.

app-server-gate sits between the agent and the server. You write a short policy file that lists **named actions**
(`ship`, `restart`, `publish`...) with their exact steps. The agent can call those actions by name, with parameters
you pattern-check. **Everything else is denied**, because there is no way to ask for anything else.

```
agent ──"ship shop, commit=0123abc"──▶ app-server-gate ──fixed steps──▶ server
                                        │  is this agent allowed this action?
                                        │  does every parameter match its pattern?
                                        │  one change per project at a time, daily limit
                                        │  health check, rollback on failure
                                        └▶ audit log (every request, denied ones too)
```

- **Allowlist, not blocklist.** There is no "dangerous command" list to outsmart: the agent never sends a command.
- **No shell.** Steps are argument lists. A parameter fills one `{placeholder}` inside one argument and can never
  become a second argument, an option or shell syntax.
- **Guard rails built in.** Per-project lock, per-agent daily limit, health check, automatic rollback, secret
  masking, JSON audit log.
- **Small and boring.** Python 3.11+, standard library only, about 600 lines you can read in one sitting.

The database half of the same idea is [db-server-gate](https://github.com/icedsg/db-server-gate): named SQL
statement kinds on named tables and columns.

## Install

```bash
pip install git+https://github.com/icedsg/app-server-gate
```

## Quick start

**1. Write a policy.** Start from [examples/policy.toml](examples/policy.toml):

```toml
[projects.shop]
cwd = "/srv/shop"
version = ["git", "rev-parse", "HEAD"]
health = { url = "https://shop.example.com/healthz" }

[projects.shop.actions.ship]
params = { commit = "[0-9a-f]{7,40}" }
steps = [
  ["git", "fetch", "--quiet", "origin"],
  ["git", "merge-base", "--is-ancestor", "{commit}", "origin/main"],
  ["git", "checkout", "--quiet", "--detach", "{commit}"],
  ["pm2", "restart", "shop"],
]
rollback = [["git", "checkout", "--quiet", "--detach", "{previous}"], ["pm2", "restart", "shop"]]
check_health = true

[agents.builder]
token_sha256 = "…"            # from: app-server-gate token
daily_limit = 10
allow = { shop = ["ship"] }
```

**2. Check it, and see exactly what a request would run** (nothing is executed):

```console
$ app-server-gate check policy.toml
policy ok: 1 agent(s), 1 project(s)
  builder, 10 changing actions a day
    shop (local): ship

$ app-server-gate explain policy.toml builder shop ship commit=0123abc
allowed: on host local, in /srv/shop, these steps would run in order:
  git fetch --quiet origin
  git merge-base --is-ancestor 0123abc origin/main
  git checkout --quiet --detach 0123abc
  pm2 restart shop

$ app-server-gate explain policy.toml builder shop ship "commit=0123abc; rm -rf /"
denied: parameter 'commit' does not match '[0-9a-f]{7,40}'
```

**3. Serve it** and give the agent its token:

```bash
app-server-gate serve policy.toml --port 8791
```

To accept calls only from your own network, add `--host 0.0.0.0 --allow-net 192.168.1.0/24 --allow-net 127.0.0.0/8`:
any other address gets 403 before its token is looked at.

```bash
curl -s http://127.0.0.1:8791/v1/allowed -H "Authorization: Bearer $TOKEN"
curl -s http://127.0.0.1:8791/v1/run -H "Authorization: Bearer $TOKEN" \
     -d '{"project": "shop", "action": "ship", "params": {"commit": "0123abc"}}'
```

```json
{"id": "5f0c1d2e3a4b", "status": "done", "ok": true, "reason": "all steps ran", "output": "…"}
```

Tell the agent, in its instructions, that these two calls are how it ships. `GET /v1/allowed` returns what its
token may do, so it can discover its own actions.

## Use it from an MCP client

If the agent's client speaks the Model Context Protocol, give it the gate as two tools instead of curl calls:
`allowed` (what its token may do) and `run` (one named action). `app-server-gate mcp` is a small stdio server that
calls a running gate's HTTP API; it never loads a policy or runs a step itself, so the agent's machine holds no
policy, SSH key or audit log. Add it to the client's MCP settings (see [examples/mcp.json](examples/mcp.json)):

```json
{
  "mcpServers": {
    "app-server-gate": {
      "command": "app-server-gate",
      "args": ["mcp", "--url", "http://10.0.0.5:8791"],
      "env": { "APP_SERVER_GATE_TOKEN": "the agent's token" }
    }
  }
}
```

A refused or failed action comes back as a tool error with the gate's result table as its text, so the agent
sees the reason (`denied: parameter 'commit' does not match ...`) and can correct itself.

More example policies: [examples/static-site.toml](examples/static-site.toml) (build a reviewed commit into its
own folder, switch a symlink, roll back by switching it back) and [examples/compose.toml](examples/compose.toml)
(Docker Compose services pinned to release tags, plus a look-only agent).

## The policy file

One TOML file. Unknown keys are an error, so a typo never silently widens anything.

| Table | Key | Meaning |
|---|---|---|
| `[gate]` | `audit_log` | Path of the JSON-lines audit log (default `audit.jsonl` beside the policy) |
| | `redact` | Regular expressions masked as `[redacted]` in all output and audit lines |
| | `output_limit` | Characters of step output returned to the agent (default 4000, the tail is kept) |
| `[hosts.NAME]` | `ssh` | Argument list that reaches the host, e.g. `["ssh", "deploy@web1.example.com"]`. `local` always exists |
| `[projects.NAME]` | `host`, `cwd` | Where the steps run. `cwd` is fixed, never a parameter |
| | `version` | Command that prints the deployed version; its output is `{previous}` in rollbacks |
| | `health` | `{ url = … }` (fetched by the gate) or `{ command = […] }` (run on the host); `expect`, `retries`, `wait_s`, `timeout_s` |
| `[projects.NAME.actions.NAME]` | `steps` | List of argument lists, run in order; the first non-zero exit stops the action |
| | `params` | `name = "pattern"`. The whole value must match. Values may not start with `-`, hold control characters or exceed 256 characters |
| | `rollback` | Steps run when a step or the health check fails |
| | `check_health` | Run the project's health check after the steps |
| | `changes` | `false` marks a read-only action: no lock, not counted against the daily limit |
| | `timeout_s` | Per step (default 300) |
| `[agents.NAME]` | `token_sha256` | SHA-256 of the agent's token. The gate never stores tokens |
| | `allow` | `{ project = ["action", …] }`. No wildcards: each action is named |
| | `daily_limit` | Changing actions per UTC day (0 = no limit). Survives restarts |
| | `admin` | `true`: may replace this policy (`PUT /v1/policy`) and read the audit (`GET /v1/audit`). Needs a token |

Rules the loader enforces: the program of a step (`argv[0]`) can never come from a parameter; every placeholder
must be a declared parameter; two agents cannot share a token; an action can only be granted if it exists.

## Changing the policy without a restart (admins)

Mark the agents (or people) who look after the gate with `admin = true`. With their token they can replace the
whole policy file over the API, and read the audit log, without a shell on the gate's machine:

```bash
curl -s -X PUT http://127.0.0.1:8791/v1/policy -H "Authorization: Bearer $ADMIN_TOKEN" --data-binary @policy.toml
curl -s "http://127.0.0.1:8791/v1/audit?since=2026-01-31&status=denied,failed&limit=200" -H "Authorization: Bearer $ADMIN_TOKEN"
```

- The new file goes through exactly the checks of `app-server-gate check`. A file that does not load is refused
  (`invalid`, HTTP 400) and nothing changes.
- It may not move `[gate].audit_log` (that stays the operator's choice on the machine), and it must keep the caller
  as an admin with the same token, so nobody locks themselves out by mistake.
- The old file is kept beside the new one as `<name>.<UTC time>.bak`, the new one is written in one atomic rename,
  and the running gate serves it at once. An action already running finishes under the policy it started with.
- Every push is an audit row (`project` `_gate`, `action` `policy_put`, status `policy_changed` or `unchanged`, the
  old and new sha256 and which agents, projects and hosts changed). Refused pushes and refused audit reads are audit
  rows too.
- `GET /v1/audit` returns `{"count": N, "rows": [...]}`, oldest first: `since` is a UTC date or time
  (`2026-01-31`, `2026-01-31T14:05:00Z`), `status` one status or several joined by commas, `limit` the newest N
  matching rows (default 500, at most 5000).
- The service user must be able to write the policy file and its folder. Non-admin tokens get 403 on both routes.

**An admin can write any step**, so an admin token is worth as much as a shell as the gate's service user. Give it
only to whoever you would give that shell, and keep the number of admins small.

## What a result looks like

| `status` | Meaning | HTTP |
|---|---|---|
| `done` | All steps ran, health check passed | 200 |
| `failed` | A step failed and the action has no rollback | 200 |
| `rolled_back` | A step or the health check failed; the rollback steps ran | 200 |
| `rollback_failed` | The rollback failed too, or the previous version was unknown: a person should look | 200 |
| `denied` | Not in the policy, or a parameter did not match. Nothing ran | 403 |
| `busy` | Another changing action is running on that project | 409 |
| `limit` | The agent used up its daily limit | 429 |
| `policy_changed` / `unchanged` | An admin's policy push went live / was the file already in use | 200 |
| `invalid` | An admin's policy push or audit query was refused for the reason given. Nothing changed | 400 |

## What it protects against, and what it does not

**It does:**
- stop an agent (or whoever stole its token, or whatever injected its prompt) from running anything but the named
  actions, on anything but the named projects;
- stop parameter tricks: shell metacharacters, option injection (`--upload-pack=…`), newlines, oversized values;
- keep two changes from running on one project at once, and cap how many changes an agent makes in a day;
- undo a bad deploy by itself and tell you when it could not;
- leave a record of every request.

**It does not:**
- make your steps safe. If an action runs `npm ci` on a commit the agent chose, the agent chooses the code that
  runs. Constrain *what* can be shipped in the steps themselves (the example only accepts commits already on
  `origin/main`, so a review on the way to `main` stays in force).
- protect the machine it runs on. Run the gate where agents cannot read its files, give its SSH key only the rights
  the actions need, and keep agents away from the audit log.
- speak TLS. Bind it to localhost or a private network, or put a TLS proxy in front.
- replace patterns you did not write tightly. `params = { path = ".*" }` is a hole you made yourself.

## Use it from Python

```python
from app_server_gate import Gate, load

gate = Gate(load("policy.toml"))
result = gate.run(token, "shop", "ship", {"commit": "0123abc"})
```

`Gate.run` never raises for a refused or failed request; it returns the result table above.

If your own service already signs agents in, skip the tokens: leave `token_sha256` out of an agent and call
`gate.run_as("builder", "shop", "ship", {...})` and `gate.allowed_as("builder")` with the name your service
established. Never pass a name the agent supplied.

To reach hosts your own way (your own ssh options, a jump host), pass a `Runner` subclass as `Gate(policy, runner)`.

## Develop

```bash
git clone https://github.com/icedsg/app-server-gate && cd app-server-gate
pip install -e ".[dev]" && pytest
```

The tests cover the deny-by-default rules, injection attempts, rollback paths, the lock, the limit, admin policy
pushes and audit reads, the HTTP API, the MCP server and every example policy.

## License

MIT

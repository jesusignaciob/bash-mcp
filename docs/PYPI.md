# bash-mcp

**A Model Context Protocol server that exposes WSL bash to an AI agent as a structured tool** — with a bearer-token protected transport, a server-side safety denylist, and stateful sessions that survive a restart.

```bash
pip install bash-mcp
```

## Why

Running shell commands from an agent through a terminal is awkward in ways that cost you every day:

- **Quoting hell** — the shell you type into reinterprets `$()`, backticks and escapes.
- **UTF-16 garbage** — output comes back mangled.
- **Stateless shells** — every command starts from scratch: no `cd`, no `export`, no history.
- **Unstructured output** — stdout and stderr arrive mixed, with no exit code and no duration.
- **No safety net** — one bad `rm -rf` and the damage is done.

`bash-mcp` replaces all of that with one tool call that returns a structured result:

```json
{ "stdout": "...", "stderr": "", "exit_code": 0, "duration_ms": 42, "timed_out": false, "audit_id": "..." }
```

## Quick start

Point your MCP client at the server and send the bearer token:

```json
{
  "mcpServers": {
    "bash-mcp": {
      "transport": "streamable-http",
      "url": "http://127.0.0.1:54321/mcp/",
      "headers": { "Authorization": "Bearer <token>" }
    }
  }
}
```

The token is generated the first time the server starts and stored with `0600`
permissions in `~/.local/share/bash-mcp/auth_token`. The server listens on
**loopback only** — nothing on your network can reach it.

## The tools

| Tool | What it does |
|---|---|
| `bash_run_command(command, cwd?, timeout_ms?, env?, dangerous?)` | Run a command; returns structured output. |
| `bash_check_env()` | OS, kernel, Python, uv and `PATH`. |
| `bash_list_binaries()` | Which of ~37 well-known tools are installed. |
| `bash_which(name)` | Resolve one binary. |
| `bash_mcp_status()` | Health, audit stats, concurrency, sessions, auth posture. |
| `bash_mcp_classify(command)` | Explain the denylist verdict **without** running the command. |
| `bash_mcp_audit_read(backup_index, max_entries?, tool_filter?)` | Read a rotated audit backup (plaintext or gzip). |
| `bash_mcp_session_create(name?, cwd?)` | Create a stateful session. |
| `bash_mcp_session_run(session_id, command, ...)` | Run inside a session; `cd` / `export` / `unset` persist. |
| `bash_mcp_session_destroy(session_id)` | Destroy a session and free its state. |
| `bash_mcp_session_list()` | List the live sessions. |
| `bash_mcp_session_fork(session_id, name?, cwd?)` | Branch a session into an independent copy. |
| `bash_mcp_env_share(name, vars, unset?)` | Create or update a shared environment. |
| `bash_mcp_env_list()` | The shared environments and who subscribes to them. |
| `bash_mcp_env_delete(name)` | Delete one and unsubscribe its sessions. |
| `bash_mcp_session_bind_env(session_id, env_name?)` | Subscribe a session (omit the name to unsubscribe). |

## Safety

The endpoint runs shell commands as your user, so it is treated as a
command-execution surface:

- **Bearer token, always on.** No unauthenticated mode. The token is
  compared in constant time.
- **Loopback only** by default.
- **A server-side denylist.** HARD patterns (`rm -rf /`, `dd of=/dev/sd*`,
  fork bombs) are always rejected, and `dangerous=true` cannot turn a
  rejection into an execution; SOFT ones need `dangerous=true`. The rules
  are matched at the argument level, so reordering the flags does not get
  around them. `bash_mcp_classify` tells you the verdict before you run
  anything.
- **An audit log** of every call, with rotation and gzip compression.
- **Secrets are not echoed.** Shared-environment values are applied to the
  commands but never returned, and the audit trail records environment
  *key names* only.

Read the full analysis, including the risks that are *not* mitigated, in
[`docs/THREAT-MODEL.md`](https://github.com/jesusignaciob/bash-mcp/blob/main/docs/THREAT-MODEL.md).

## Stateful sessions

A session keeps a `cwd` and an `env` across calls, and — since v0.9 — on
disk: a server restart no longer wipes your working state.

```text
bash_mcp_session_create(name="build")
bash_mcp_session_run(session_id, "cd ~/projects/app && export NODE_ENV=test")
bash_mcp_session_run(session_id, "pwd")            # still ~/projects/app
```

Several sessions can share one environment, and a change propagates to
every subscriber on its next command — the way to rotate a token for a
whole fleet of sessions at once.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `FASTMCP_SERVER_HOST` | `127.0.0.1` | Bind address. Keep it on loopback. |
| `FASTMCP_SERVER_PORT` | `54321` | Bind port. |
| `BASH_MCP_AUTH_TOKEN` | *(generated)* | Bearer token. Overrides the stored one. |
| `BASH_MCP_MAX_CONCURRENT` | `8` | Concurrent subprocesses. |
| `BASH_MCP_AUDIT_MAX_BYTES` | `26214400` | Audit rotation threshold (25 MB). |
| `BASH_MCP_AUDIT_BACKUP_COUNT` | `5` | Rotated audit backups kept. |
| `BASH_MCP_AUDIT_GZIP_THRESHOLD_BYTES` | `1048576` | Backups above 1 MiB are compressed. `0` disables. |
| `BASH_MCP_SESSION_PERSIST` | `1` | Persist sessions to disk. `0` keeps them in memory only. |
| `BASH_MCP_SESSION_DB_PATH` | `$XDG_DATA_HOME/bash-mcp/sessions.db` | Session store location. |
| `BASH_MCP_SESSION_IDLE_TIMEOUT_S` | `0` | Evict idle sessions. `0` disables. |
| `BASH_MCP_TOOL_OFFLOAD` | `1` | Run tool bodies in a worker thread so a long command does not freeze the server. |

Per-project allowlists: drop a `.bash-mcp.toml` in your repo root to extend
(or replace) the global `cwd` allowlist for that project.

## Requirements

- Linux (the server is meant to run inside WSL2 on Windows).
- Python 3.10 or newer.

## Links

- Repository: https://github.com/jesusignaciob/bash-mcp
- Changelog: https://github.com/jesusignaciob/bash-mcp/blob/main/CHANGELOG.md
- Threat model: https://github.com/jesusignaciob/bash-mcp/blob/main/docs/THREAT-MODEL.md

## License

MIT.

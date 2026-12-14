# bash-mcp — threat model (STRIDE)

**Scope.** The bash-mcp MCP server as deployed on a single Windows host with
WSL2: one user, one agent client (MiniMax Code / Cursor / OpenCode), a local
audit log, a local session store, and the Windows↔WSL loopback hop.

**Version.** 1.0.0 · **Owner:** the bash-mcp maintainer.

---

## 1. What the system does

bash-mcp exposes WSL bash to an AI agent as a set of MCP tools. The agent
asks for a command; bash-mcp runs it as the WSL user and records what
happened. That makes it, deliberately, a **remote-command-execution surface
with an AI in the loop** — the highest-value target on the machine.

## 2. Assets

| Asset | Why it matters | Where it lives |
|---|---|---|
| The WSL user's shell | Arbitrary code execution as that user | `bash -lc` subprocess |
| The bearer token | Grants access to the command surface | `~/.local/share/bash-mcp/auth_token` (0600) and the client config |
| Session state (`cwd`, `env`) | Can carry secrets (tokens, API keys) | `~/.local/share/bash-mcp/sessions.db` (SQLite, 0600) |
| Audit log | The only record of what was executed | `~/.local/share/bash-mcp/audit.jsonl` (0600) |
| The Windows host filesystem | Reachable through `/mnt/c` | The WSL mount |
| The denylist policy | The guard against destructive commands | `src/bash_mcp/safety.py` |

## 3. Actors

| Actor | Capability assumed |
|---|---|
| **The agent** (model + client) | Can call any exposed tool, with any argument, at any time. Its output may be steered by untrusted content it read. |
| **The user** | Owns the machine; installs the server, the token and the client config. |
| **Another local process** | Runs as the same WSL user (or as another Windows user). It can read anything the WSL user can read. |
| **Something on the network** | Can reach the WSL IP **only if** the server is re-exposed (`FASTMCP_SERVER_HOST` overridden). By default it cannot reach it at all. |
| **Untrusted content** | Web pages, files and command output the agent reads, which may contain prompt-injection payloads. |

## 4. Trust boundaries

```
  ┌─ Windows host ───────────────────────────────────────────┐
  │  agent client ──[B1: MCP over HTTP]──┐                  │
  │  other processes ────────────────────┐│                  │
  └─────────────────────────────────────┼┼──────────────────┘
                                        ││
  ┌─ WSL2 ───────────────────────────────┼┼──────────────────┐
  │  server ──[B2: tool surface]──┐      ││                  │
  │  denylist ──[B3: policy]──┐    │      ││                  │
  │  state (db, audit) ──[B4]─┘    │      ││                  │
  │  bash -lc ← the command runs as the WSL user              │
  └────────────────────────────────────────────────────────────┘
```

- **B1 — transport.** The MCP endpoint. Protected by the bearer token and,
  by default, by the loopback bind (127.0.0.1).
- **B2 — tool surface.** What a tool may do. `bash_run_command` is, by
  design, unrestricted; the guardrails live at B3.
- **B3 — policy.** The HARD/SOFT denylist in `safety.py`. This is the
  server-side floor: it is applied to every command, in the server, and
  the client cannot switch it off. It is analysed at the argument level,
  so the order or the spelling of a flag does not get around it.
- **B4 — persistent state.** Who can read or alter the session store and the
  audit log.

## 5. STRIDE analysis

### S — Spoofing

| Threat | Mitigation | Residual risk |
|---|---|---|
| Another process calls the MCP endpoint pretending to be the client | The endpoint requires `Authorization: Bearer <token>`; the token is compared in constant time (`hmac.compare_digest`) | Any process running as the same WSL user can read the token file (0600) and therefore impersonate the client. Accepted: such a process can already run `bash` directly. |
| A stale client (old session id) is mistaken for a valid one | The MCP session id is per-connection; the server rejects unknown sessions | — |
| A user on the LAN reaches the server | The server binds `127.0.0.1` by default, so the LAN path does not exist. `FASTMCP_SERVER_HOST` can override it — that is an explicit operator decision, documented in the README | Re-exposing the port without a token in the client config would be a misconfiguration |

### T — Tampering

| Threat | Mitigation | Residual risk |
|---|---|---|
| A caller changes the command that gets executed | The denylist is applied server-side to every command and is analysed at the argument level, so the order or the spelling of a flag does not matter | The agent can still run any command the denylist does not match. The denylist is a blacklist — it is a floor, not a sandbox. See §8 for what it does not stop. |
| A caller edits the session store | The store lives in the user's data directory | Any same-user process can edit the SQLite file. Accepted (same reasoning as above) |
| A caller edits the audit log to hide what happened | The log is append-only by convention; since v1.0.2 every entry carries a hash chain over the previous one, verified with `infra/scripts/verify_audit.py` | **Still a local record.** An attacker with write access can rewrite the whole file from scratch, and truncating the tail is not detected: the chain shows *interior* edits, not a rewritten file. Remote shipping (Loki/CloudWatch) remains the real repudiation defence. |
| A caller tampers with the bearer token file | 0600 permissions; the token is regenerated only when absent | A same-user process can replace the token and capture the next client connection that trusts it |

### R — Repudiation

| Threat | Mitigation | Residual risk |
|---|---|---|
| "I never ran that command" | Every tool call is logged with an `audit_id`, the tool name, the outcome and (for commands) the arguments | The log is local and writable by the user → it proves *something happened*, not *who* did it. There is no remote copy and no signed record |

### I — Information disclosure

| Threat | Mitigation | Residual risk |
|---|---|---|
| Secrets leaking into the audit log | The audit trail records **env key names only, never values** | Command *arguments* are still recorded in full, so a command that embeds a secret (`curl -H "Authorization: $TOKEN"` where the token is inlined) writes it to the log. This is a known gap; the operator must not inline secrets in commands |
| Secrets leaking back through the tool responses | Shared environments are write-only: `bash_mcp_env_share` and `bash_mcp_env_list` return key names and counts, never values | `bash_run_command` returns whatever the command printed — a command that echoes a secret returns it to the agent by design |
| The bearer token leaking into logs or the transcript | The token is never printed by the server (it logs the *path*); the installer writes it into the client config, where headers are write-only | A client that echoes its headers would leak it; the runtime does not |

### D — Denial of service

| Threat | Mitigation | Residual risk |
|---|---|---|
| One long command freezes the server | Since 1.0 the tool bodies run in a worker thread, so the event loop stays free (measured: three 2-second commands on three sessions finish in 2.02 s instead of 6.04 s) | The MCP streamable-http transport serializes messages **within one session**: concurrent tool calls on the *same* session can queue or stall. Use separate sessions, or serialize the calls |
| A runaway subprocess | Per-command timeout (30 s default, 10 min cap), output truncation (50 KB) | The timeout kills the command's whole process group with SIGKILL. A process that leaves the group on purpose (`setsid`) is not covered |
| Too many concurrent subprocesses | The executor's semaphore (8) | — |
| A caller floods the endpoint | The bearer token plus the loopback bind | A same-user process can still flood it |

### E — Elevation of privilege

| Threat | Mitigation | Residual risk |
|---|---|---|
| The agent runs something the user would not | HARD denylist (`rm -rf /`, `dd of=/dev/sd*`, fork bombs…) — always rejected, and `dangerous=true` cannot turn a rejection into an execution | The denylist is finite. It cannot enumerate every harmful command; a determined agent can find a gap. See §8 |
| The client-side hook is bypassed | The hook (deny PowerShell shapes that break against WSL) is **advisory**: it lives in the client, so a modified or malicious client ignores it | **The server-side denylist is the only floor the server enforces.** The hook is a usability guard, not a security control |
| The agent escalates from WSL to Windows | `/mnt/c` is mounted and writable by the WSL user | **Not mitigated.** bash-mcp runs as a user that can write the Windows filesystem. Treat any agent with bash-mcp access as having write access to `/mnt/c` |
| A shared environment leaks a secret into another session | The shared env is applied only to the sessions that subscribed to it | An agent can bind any session to any shared env it can name |

## 6. Trust assumptions that are not enforced by code

1. The client is honest about the token (the hook is advisory).
2. The WSL user's own processes are trusted.
3. The audit log is a record, not an attestation.
4. `/mnt/c` is inside the blast radius of "the agent can run bash".

## 7. Recommended next steps

1. **Ship the audit log off-host** (Loki / CloudWatch / syslog). That is the
   only way to get repudiation resistance and to survive a host compromise.
2. **Add an integrity chain to the audit log** (a rolling hash per entry) so
   edits are detectable.
3. **A "no /mnt/c" mode** for deployments that do not want the agent writing
   to the Windows filesystem.
4. **Per-tool scopes** in the token (e.g. read-only tokens that cannot call
   `bash_run_command` at all).

## 8. What the denylist does not stop

The denylist is a **guard against destructive commands**, not a sandbox. It
is applied in the server, it is analysed at the argument level (with
command wrappers peeled and command substitutions classified
recursively), and it refuses the operations it knows about however they
are spelled. It is not a containment boundary, and the following are
**not mitigated**:

| Route | Why it gets through |
|---|---|
| A script written to disk and then run (`printf '…' > /tmp/x.sh && bash /tmp/x.sh`) | The payload is in a file, not in the command line. Blocking every interpreter would break the tool's purpose, so script files stay allowed |
| An inline payload of an interpreter that is not a shell (`python3 -c '…'`, `perl -e '…'`, `node -e '…'`) | Only the shell family is refused an inline payload, because the shell is the language the tool already speaks. The others are arbitrary code either way |
| A compiled binary, or anything the agent builds | Not on the list, and no denylist can enumerate it |
| A device target behind a variable (`cp x "$DEV"`) | Literal device targets are refused; a variable cannot be resolved at classification time |
| Dangerous-looking text inside quotes (`echo 'rm -rf /'`) | The raw regex net has no quote model — it refuses text that would never execute. A false positive in the safe direction, kept deliberately |
| `PATH` and the environment the agent can change | The command inherits the server's environment; the agent can also set `env` per call. A `BASH_ENV` pointing at a written script is persistence the denylist cannot see |
| `/mnt/c` | Writable by the WSL user. This is the widest blast radius of the whole thing. (Direct `rm -rf` under `/mnt/c` IS refused; arbitrary writes are not) |
| The user's own privileges | The server runs as the WSL user. `sudo`/`doas`/`su` are refused, but the user can start a root shell outside bash-mcp |
| The audit log's integrity | Since v1.0.2 the log is **tamper-evident** (per-file hash chain, `infra/scripts/verify_audit.py`), but it is still a local record: anyone with write access can rewrite the whole file from scratch. Remote shipping (§7.1) remains the real repudiation defence |
| `/tmp/bash-mcp` dumps | They hold command output. They are `0600` in a `0700` directory, capped and purged, but they are still files on disk |

**What actually bounds the damage** is the bearer token and the loopback
bind: whoever reaches the endpoint can run commands as the WSL user, and
the denylist is the second line, not the first.

If you need a real containment boundary, the options are a container, a
separate unprivileged user, or a read-only token that cannot call
`bash_run_command` at all.

## 9. Change log

| Date | Change |
|---|---|
| 2026-12-13 | First version, written for the 1.0.0 release. |
| 2026-12-13 | Updated for 1.0.1: the hard floor is now analysed at the argument level, `sudo` moved to it, and §8 states what it does not stop. |
| 2026-12-13 | Updated for 1.0.2: command wrappers peeled, substitutions classified recursively, runtime `cd` modelled, every rm/chmod target checked, block-device writes via cp/mv/install/ln and quoted redirects refused, escalation family completed (`doas`/`pkexec`/`runuser`/`su`/`sg`), `ssh` payloads refused, Windows interop (`*.exe`, `wsl`) refused, power-state tools refused, `crontab -r` and user-admin tools added as SOFT, `||` no longer mistaken for a pipe. Audit log gains a tamper-evident per-file hash chain, full timestamps, a `STARTED` entry before execution, and an opt-in fail-closed mode (`BASH_MCP_AUDIT_FAIL_CLOSED=1`). §8 rewritten for the remaining residual risks. |

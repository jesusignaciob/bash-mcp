# AGENTS.md — bash-mcp project

This file applies to any agent opening **this project** (`/home/jbecerra/projects/bash-mcp/`) for maintenance, extension, or debugging.

## Project: bash-mcp

A small MCP server that exposes WSL bash as a structured tool to MiniMax Code. Stateless executor with denylist safety, JSONL audit, and systemd lifecycle.

## Stack

- Python 3.10 + FastMCP 2.7.0 (mirror `mcp-server-qdrant`).
- uv-managed (`uv sync` to install; `uv run python -m bash_mcp.server` to run).
- Streamable-http on port `54321` (IANA dynamic range — defensive port choice to avoid collision with common dev tools).
- systemd user service `bash-mcp.service` mirrors `semantic-mcp.service` (Type=forking, screen-based, Restart=on-failure, StartLimitBurst=10/300s).

## Architecture

```
src/bash_mcp/
├── server.py       # FastMCP server + 17 tools (@mcp.tool) — stateless + sessions (incl. fork) + shared envs + classify + audit-read
├── executor.py     # subprocess.run wrapper, timeout, truncation, cwd allowlist, concurrency slot
├── safety.py       # classify(command) -> Class.{SAFE,DANGEROUS,REJECT}
├── audit.py        # JSONL append-only logger + size-based rotation (v0.3) + opt-in gzip-on-rotation (v0.7) + read-back (v0.7.1)
├── discovery.py    # which / list_binaries (thread-pool based)
├── concurrency.py  # threading.BoundedSemaphore wrapper (v0.3)
├── sessions.py     # stateful session registry (cwd + env); process-lifetime (v0.6) + opt-in auto-TTL janitor (v0.7)
└── session_store.py # SQLite persistence for sessions (v0.9) - survives a server restart
tests/
├── test_safety.py            # 115 parametrized denylist cases
├── test_executor.py          # 27 cases: subprocess + cwd allowlist + Windows→WSL
├── test_errors.py            # 9 cases: error envelope shape + hint text
├── test_audit_rotation.py    # 6 cases: rotation + concurrency (v0.3)
├── test_concurrency.py       # 5 cases: semaphore behavior (v0.3)
├── test_classify_tool.py     # 15 cases: explainer tool (v0.7)
├── test_audit_read.py        # 12 cases: read-back (v0.7.1)
├── test_sessions_ttl.py      # 20 cases: auto-TTL / janitor (v0.7)
├── test_audit_gzip.py        # 14 cases: gzip-on-rotation (v0.7)
├── test_sessions.py          # 51 cases: registry + parsing + 4 tools (v0.6)
├── test_session_store.py     # 14 cases: SQLite store (v0.9)
├── test_sessions_persistence.py # 15 cases: registry <-> store wiring (v0.9)
├── test_server_persistence.py  # 4 cases: status + boot restore (v0.9)
├── test_live_server_probe.py   # 10 cases: probe decision matrix
├── test_session_fork.py        # session forking (v0.11)
├── test_shared_env.py          # shared environments (v0.11)
├── test_session_tools.py       # v0.11 tools + live layering
└── test_e2e.py               # 21 cases: live server round-trip (incl. 5 session e2e + 5 classify e2e)
infra/                                  # deployment artifacts (v0.2+)
├── install.sh                          # idempotent deploy to fresh WSL/Windows
├── launcher.sh                         # WSL bootstrap (parallel to semantic-memory-launcher.sh)
├── update-ip.sh                        # refresh WSL IP in mcp.json (parallel)
├── mcp.json.snippet                    # documentation reference
├── systemd/bash-mcp.service            # reference unit (screen ExecStart) — systemd is OFF on this WSL
├── hooks/
│   ├── bash-mcp-redirect.md            # PreToolUse hook (deployed to ~/.minimax/agents/mavis/hooks/)
│   └── bash-mcp-redirect.js            # Node script invoked by the hook
├── skills/bash-mcp/
│   ├── SKILL.md                        # deployed to ~/.minimax/skills/bash-mcp/
│   └── _meta.json
└── windows/                            # Windows-side deployment helpers
    ├── BashMcp-WSL-Bootstrap.xml       # Scheduled Task template (Logon trigger)
    └── install-task.ps1                # PowerShell installer for the Scheduled Task
├── system-prompt-addendum.md         # canonical rule text for agent system_prompt (manual apply via desktop mavis tool; see README "Agent integration")
```

## Running

```bash
source ~/.local/bin/env
export PATH="$HOME/.local/bin:$PATH"
cd /home/jbecerra/projects/bash-mcp
uv run python -m bash_mcp.server --transport streamable-http --host 0.0.0.0 --port 54321
```

Test:
```bash
uv run pytest tests/ -v
```

### The e2e tests must be run from OUTSIDE the server

`tests/test_e2e.py` (24 tests) hits the live server on `127.0.0.1:54321`. The
server serializes its work: while it executes a tool call it does not answer
any other MCP request, so **running the suite through bash-mcp makes the e2e
tests skip** (with a visible reason, but skip). Run them from an external
shell:

```bash
uv run pytest tests/ -m e2e -v -rs      # only the live tests
uv run pytest tests/ -m "not e2e" -v     # only the offline tests
```

The `live_server` fixture in `tests/conftest.py` decides between running and
skipping, and it never skips silently: a server that listens on the port but
does not answer the MCP handshake **fails** the suite instead of quietly
dropping the tests. The decision matrix lives in `tests/live_server.py`.

**Never** reintroduce a module-level `pytest.mark.skipif(not probe(), ...)`
in the e2e module: a skipif cannot tell "no server" from "server busy", and
that ambiguity is what used to hide 24 skipped tests behind a green run.

## Runtime reality: this WSL has `systemd=false`

`/etc/wsl.conf` on this machine sets `systemd=false`, so PID 1 is not systemd and
`systemctl --user` fails with `Failed to connect to bus`. Consequences:

- **`systemctl --user start bash-mcp.service` is a silent no-op.** The old
  `infra/launcher.sh` called it and reported success while nothing started —
  bash-mcp did not come back after a reboot.
- **The server runs in a `screen` session** named `bash-mcp`, started by
  `infra/launcher.sh` (waits for port 54321, retries up to 3 times).
  `infra/systemd/bash-mcp.service` is kept only as the reference for the
  `Environment=` lines and the `screen` `ExecStart`.
- **`screen` needs `SCREENDIR`** — `/run/screen` is not writable on this image,
  so use `SCREENDIR=/tmp/screen` (the launcher already exports it).
- **The Windows Scheduled Task is not registered.** `infra/windows/BashMcp-WSL-Bootstrap.xml`
  ships in the repo, but `BashMcp-WSL-Bootstrap` is absent from Task Scheduler
  on this machine. Until it is registered, start bash-mcp manually after a reboot.

Always verify with `bash_mcp_status()` (server-side truth), never with `systemctl`.

## Conventions for future edits

- **Adding a tool**: register via `@mcp.tool` in `server.py`. Read-only tools don't need audit. Mutating tools should write to `audit.log(...)` and respect `Class.REJECT` (hard floor).
- **Adding a denylist pattern** (incremental change, single pattern):
  1. Add to `REJECT_PATTERNS` (hard) or `DANGEROUS_PATTERNS` (soft) in `src/bash_mcp/safety.py`.
  2. Add a parametrized test case in `tests/test_safety.py` (≥3 cases: positive + negative to catch false positives).
  3. Update the safety table in `README.md` and the deployed `~/.minimax/skills/bash-mcp/SKILL.md` (Safety Model section).
  4. **Append a dated line** to the review-history block at the top of `safety.py` (see quarterly review below).
  5. Run tests, then restart the server so the new pattern is live: `screen -S bash-mcp -X quit && bash ~/projects/bash-mcp/infra/launcher.sh`.

- **Quarterly denylist review** (batch additions, ~every 90 days):
  - Open the review-history block at the top of `safety.py`. The previous review is the starting point.
  - Identify gaps: realistic dangerous commands an agent might emit but that aren't blocked. Categories to scan: block-device destruction, fork bombs + variants, recursive delete via find, package removal, destructive sync, supply-chain attacks.
  - Add the patterns + tests (same checklist as incremental above).
  - Append a single dated line to the review-history block summarizing what was added.
  - Update README + SKILL.md.
  - Commit as a single release (e.g. `v0.4: quarterly denylist review #1`).
- **Changing the port**: update BOTH `infra/systemd/bash-mcp.service` `Environment=FASTMCP_SERVER_PORT=` AND `infra/update-ip.sh` `sed` pattern AND `mcp.json` `url` field. Use the [IANA dynamic range](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xml) (49152-65535) to minimize collision risk.
- **Changing the WSL IP**: run `./infra/update-ip.sh`. It rewrites only the `bash-mcp` URL in `mcp.json` (and Cursor's, if present). Does not touch `semantic-memory` URLs.
- **Deploying to a fresh WSL/Windows setup**: run `./infra/install.sh`. It idempotently copies the systemd unit, hook, skill, and mcp.json entry, and prints the manual `mavis mcp create` command for Windows PowerShell.
- **Adding an enforcement layer**: update `C:\Users\jesus\.minimax\skills\bash-mcp\SKILL.md` (source: `infra/skills/bash-mcp/SKILL.md`) AND `C:\Users\jesus\.minimax\agents\mavis\hooks\bash-mcp-redirect.md` (source: `infra/hooks/bash-mcp-redirect.{md,js}`) AND the `description` field in `mcp.json` AND `infra/system-prompt-addendum.md` (deployed manually via the desktop mavis tool) — **four places** that share the same escape hatch name (`BASH_MCP_SKIP=1`) and cross-reference each other. Keep them in sync.

## Don't

- Do NOT modify `semantic-mcp.service`, `semantic-memory-launcher.sh`, or `semantic-memory/update-ip.sh`. Bash-mcp is a parallel infra with its own artifacts.
- Do NOT change the hook's `matcher` from `^bash$` without coordinating with the user — it could disable the entire enforcement layer.
- Do NOT add env-var values to the audit log (security: secrets in env could leak). Audit logs only env keys, never values.
- Do NOT lower the hard denylist. It is the safety floor; lowering it removes the only guarantee that `rm -rf /` cannot execute.
- Do NOT remove the `BASH_MCP_SKIP=1` escape hatch — it's how the hook is tested without self-interception.

## When the user asks about bash-mcp

1. If they're asking how to install / use it → point them to `README.md` (Phase 4 deliverable) and the skill at `C:\Users\jesus\.minimax\skills\bash-mcp\SKILL.md`.
2. If they're asking why a command was rejected → check the audit log: `tail ~/.local/share/bash-mcp/audit.jsonl`. The `matched_pattern` field tells which regex fired.
3. If they're debugging the hook → test it manually (inside WSL): `echo '<json>' | node /home/jbecerra/projects/bash-mcp/infra/hooks/bash-mcp-redirect.js`. Use `BASH_MCP_SKIP=1` prefix for pass-through tests.
4. If the WSL IP changed → run `./infra/update-ip.sh`.
5. If the server is down → `screen -ls` (expect a `bash-mcp` session), then `bash ~/projects/bash-mcp/infra/launcher.sh` (idempotent). Verify with `bash_mcp_status()`. Do NOT use `systemctl --user` — it is a no-op here (see below).


## v0.6 sessions (added 2026-09-12)

Four new tools exposed under `bash_mcp_session_*`:

- `bash_mcp_session_create(name?, cwd?) -> {session_id, ...}`
- `bash_mcp_session_run(session_id, command, timeout_ms?, dangerous?) -> result`
- `bash_mcp_session_destroy(session_id) -> {ok, ...}`
- `bash_mcp_session_list() -> [...]`

Key design points (see `plan.md` for the full discussion):

- **Process-lifetime only** — `dict[str, SessionState]` at module level, guarded by `threading.Lock`. A server restart wipes sessions. There is no auto-TTL.
- **Per-session env cap** — default 256 vars, configurable via `BASH_MCP_SESSION_MAX_ENV_VARS`. Silently drops new vars past the cap; overwriting existing keys is allowed.
- **Best-effort parsing** — top-level `cd PATH`, `export VAR=VALUE`, `unset VAR` (chained with `;` / `&&` / `&`) are extracted by regex. Anything more complex (heredocs, `$(...)`, function bodies, multi-line scripts) is intentionally out of scope.
- **Quoted export values are stored literally** — no shell expansion. `export X="$HOME"` records `$HOME`; the subprocess in the same call still sees the expanded value via `bash -lc`.
- **Reuses executor.run** — concurrency.slot() and the cwd allowlist apply unchanged. HARD denylist still rejects unconditionally; SOFT requires `dangerous=true`.
- **Audit integration** — `bash_mcp_session_run` writes the same audit entry shape as `bash_run_command` plus `args.session_id`. Create/destroy write small entries via `audit.log(...)`.

When extending sessions:
1. Add new logic to `src/bash_mcp/sessions.py`; do not mutate the registry outside this module.
2. New server tools must call `snapshot_for_run` to clone state under the lock, release the lock, then run `exec_run` (which itself wraps `concurrency.slot()`). Re-acquire the lock after to apply state updates.
3. Re-check session existence after `exec_run` — destroy-during-run races must no-op, not crash.
4. Update `bash_mcp_status.tools` list when adding a new tool.
5. Tests go in `tests/test_sessions.py` (unit, no live server) and `tests/test_e2e.py` (live server).


## v0.7 (added 2026-09-12)

Three **opt-in** additive features. All three default to off via env vars; existing callers see zero behavior change.

### bash_mcp_classify

Pure wrapper around `safety.classify()`. Read-only. Lets the agent self-check a command before sending it. Returns `{class, matched_pattern, pattern_index, hint_with_dangerous_false, hint_with_dangerous_true, would_execute, would_execute_with_dangerous_true, audit_id}`. Audited as `tool="bash_mcp_classify"` (no subprocess).

### Session auto-TTL

- New env var: `BASH_MCP_SESSION_IDLE_TIMEOUT_S` (default 0 = disabled).
- Singleton daemon thread started lazily on first `create()` or `apply_state_update()`.
- Sweep interval: `max(5, min(300, timeout // 4))` seconds.
- Each eviction: `tool="bash_mcp_session_destroy" reason="idle_ttl_expired" freed_env_vars=N`.
- Lock: `_JANITOR_LOCK` (separate from `_LOCK`) for thread startup; evictions go through the existing `_LOCK`.
- `bash_mcp_status.sessions` gains `{idle_timeout_s, janitor_enabled}`.

### Audit log gzip-on-rotation

- New env var: `BASH_MCP_AUDIT_GZIP_THRESHOLD_BYTES` (default 0 = disabled).
- After `_rotate_if_needed`, walks `.1..BACKUP_COUNT` and gzips any backup exceeding the threshold. Plaintext deleted on success; kept on failure (fail-soft with stderr warning).
- `import gzip` is lazy inside `_gzip_pass` so non-users don't pay the import cost.
- `backup_paths()` prefers `.gz` over plaintext when both exist (gz supersedes).
- Decompression is **not** implemented in v0.7 — one-way archival; use `zcat audit.jsonl.N.gz`.
- `bash_mcp_status.audit` gains `{gzip_threshold_bytes, gzip_enabled}`.

### v0.7 test layout

- `test_classify_tool.py` (15) — unit, no live server.
- `test_sessions_ttl.py` (20) — unit, calls `_evict_idle()` directly for determinism.
- `test_audit_gzip.py` (14) — unit, uses the `temp_audit_dir` fixture pattern.
- `test_e2e.py` (+5) — live-server round-trip for the new tool + status surface.

### When extending opt-in features

Pattern (all three follow it):
1. New module-level constant: `<NAME>: int = int(os.environ.get("<ENV_VAR>", str(DEFAULT)))`.
2. Default `DEFAULT = 0` = disabled (preserves prior contract).
3. Behavior guarded by `if <NAME> > 0:`.
4. `bash_mcp_status` surfaces the constant + a `_enabled` flag.
5. Document the env var + semantics in SKILL.md and CHANGELOG.


## v0.7.1 (added 2026-09-13)

Patch release. Adds `bash_mcp_audit_read` (12th tool) and cleans up a stray file.

### bash_mcp_audit_read

Read audit log entries from a backup. Closes the v0.7 gzip one-way archival caveat by transparently decompressing `.jsonl.N.gz`. Returns a stable `{backup_index, path, format ("plaintext"|"gzip"), entries, returned}` object so the contract holds whether there are 0, 1, or many entries (the FastMCP unwrap-single-element-list bug from v0.7.0 taught us to always wrap).

Audited as `tool="bash_mcp_audit_read" outcome="READ"`. Reads are themselves logged.

### Cleanup

Deleted `infra/install.sh.before-addendum` (untracked, never in git history). Safe to delete; not referenced anywhere.

### v0.7.1 test layout

- `test_audit_read.py` (12) — unit, no live server.
- `tests/test_e2e.py` (+3) — live-server round-trip for the new tool.
- `infra/scripts/smoke-v07.py` (+8) — hot-test additions.

## v0.8 (added 2026-09-13)

Per-project cwd allowlists via ``.bash-mcp.toml``. Each project can drop a
TOML file at the repo root (or any ancestor) and bash-mcp picks it up for
calls whose cwd lives under that directory. Zero behavior change when no
file is present.

### v0.8 design

- **New module: `src/bash_mcp/project_allowlist.py`.** Public surface:
  `load(start_dir) -> ProjectAllowlist | None`,
  `effective_allowed_roots(start_dir, global_roots) -> tuple[str, ...] | None`,
  `clear_cache()` (test helper), `ProjectAllowlist` dataclass.
- **Walk-up semantics.** Starting from the call's resolved cwd, walk up
  parent dirs until the first ``.bash-mcp.toml`` is found. Stop at
  ``$HOME`` or filesystem root. Capped at 32 hops as a safety belt.
- **Two modes.**

  - ``extend`` (default) — concatenate global + project, de-duplicated.
  - ``replace`` — return ONLY the project's roots. Empty list is a
    deliberate lockout (returns ``()``, not ``None``).

- **Fail-soft.** Malformed TOML, unknown mode, non-list
  ``allowed_roots`` → stderr warning + fall back to global. Never crashes.
- **TOML library.** ``tomli>=2.0`` on Python < 3.11; ``tomllib`` stdlib
  on 3.11+. Added as a direct dependency in ``pyproject.toml``.
- **Cache.** Module-level ``dict[(start_dir_str, mtime_ns), ProjectAllowlist | None]``
  for the lifetime of the bash-mcp process. Editing the TOML
  invalidates the cached entry automatically (mtime changes).
  Negative results (no file found) are cached too with ``mtime_ns == -1``.
- **executor + sessions integration.** `_is_under_allowed_root` gets an
  optional ``effective_roots`` parameter (defaults to ``ALLOWED_CWD_ROOTS``).
  Both `executor.run()` and `sessions._resolve_cwd()` compute
  ``effective_allowed_roots(cwd, ALLOWED_CWD_ROOTS)`` before the check.
  Zero behavior change when no ``.bash-mcp.toml`` is found (the helper
  returns ``None`` and the global roots are used unchanged).
- **Server hint.** `_hint_for_invalid_cwd` mentions the project allowlist
  source + roots when one is in effect (so the user understands why
  ``INVALID_CWD`` is reported even though the path is under a global
  root).
- **No new MCP tool.** v0.8 is config-only; the tool count stays at 12.

### v0.8 test layout

- `tests/test_project_allowlist.py` (+11) — walk-up, cache invalidation,
  extend/replace/empty-lockout, fail-soft on malformed TOML / unknown
  mode / non-list `allowed_roots`.
- `tests/test_executor.py` (+3) — extend allows, replace drops global,
  no-TOML falls back to global.
- `tests/test_sessions.py` (+2) — session_create accepts project root;
  session_create rejected by replace-mode lockout.
- `infra/scripts/smoke-v07.py` (+1 section, ~3 cases) — live-server
  per-project allowlist round-trip.

### v0.8 deployment notes

- No install.sh change. The feature is opt-in: projects add a
  ``.bash-mcp.toml`` themselves; nothing is auto-created.
- No schema-validation library. We use stdlib ``tomllib`` / ``tomli``
  directly.
- The cache is process-lifetime only. Restart the bash-mcp service
  (`systemctl --user restart bash-mcp.service`) to drop stale entries
  after adding/removing TOMLs in dirs that were never queried before.

## v0.9 (added 2026-11-10)

### What shipped

- **Disk persistence for sessions.** `bash_mcp_session_*` state is mirrored to a
  SQLite store and restored when the server boots. A WSL reboot no longer
  wipes the agent's cwd/env.
- **New module `src/bash_mcp/session_store.py`.** Stdlib `sqlite3` only - no
  new dependency. One row per session: `session_id`, `name`, `cwd`,
  `env_json`, `created_at`, `last_used_at`.
- **Opt out:** `BASH_MCP_SESSION_PERSIST=0` -> the pre-v0.9 process-lifetime
  behaviour (nothing written, nothing read).
- **Relocate:** `BASH_MCP_SESSION_DB_PATH` overrides the default
  `$XDG_DATA_HOME/bash-mcp/sessions.db`.

### Design rules

- **One connection per operation.** FastMCP runs tools in a thread pool; a
  shared connection would need locking. Opening per operation keeps the store
  thread-safe for free. The write volume is tiny.
- **Fail-soft, always.** A missing directory, an unwritable path or a corrupt
  database degrades to "no persistence" (stderr warning) - it never raises
  into a tool call. The session keeps working in memory.
- **Persist outside `_LOCK`.** `sessions._LOCK` guards the in-memory registry
  only; the SQLite write happens after the lock is released so a slow disk
  cannot block other sessions.
- **Restore drops what it cannot use.** A session whose `cwd` was deleted, or
  is no longer under an allowed root, or whose `session_id` is malformed, is
  deleted from the store instead of being restored. The env dict is truncated
  to `MAX_ENV_VARS`.
- **Idle eviction deletes the row too**, so an evicted session does not come
  back on the next boot.

### Wiring

- `sessions.create()` / `apply_state_update()` -> `session_store.save(...)`.
- `sessions.destroy()` / `_evict_idle()` -> `session_store.delete(...)`.
- `sessions.restore()` -> re-populates `_SESSIONS`; called by
  `server._bootstrap()`, which `main()` calls before serving.
- `bash_mcp_status()` -> `sessions.persistence.{enabled, path,
  persisted_sessions}`.

### Test layout

- `tests/conftest.py` - autouse fixture pointing `BASH_MCP_SESSION_DB_PATH` at
  a per-test temp file, so the suite never touches the real store.
- `tests/test_session_store.py` (+14) - round-trip, upsert, delete, disabled
  flag, corrupt DB, unwritable path, path resolution.
- `tests/test_sessions_persistence.py` (+15) - the registry <-> store wiring
  and the restore rules.
- `tests/test_server_persistence.py` (+4) - status payload + boot restore.

## v0.10 (added 2026-11-11)

### What shipped

- **The gzip-on-rotation pass no longer destroys backups.** The v0.7 shift
  renamed only plaintext backups, so gzipped backups kept their index and
  the next gzip pass overwrote them — every rotation discarded the oldest
  generation. The shift now moves both variants; the gzip pass never
  clobbers an existing `.gz`.
- **The gzip threshold defaults to 1 MiB** (`BASH_MCP_AUDIT_GZIP_THRESHOLD_BYTES`),
  so the pass actually runs. `0` restores the opt-out behavior.

### Design rules

- **Both variants shift together.** `audit.jsonl.N` and `audit.jsonl.N.gz`
  are renamed in the same loop, from the highest index down, so an archive
  never lands on an index that still holds a file.
- **Never overwrite an archive.** If the target `.gz` already exists, the
  pass warns and keeps both files. Destroying a generation silently is
  worse than leaving a backup uncompressed.
- **Opt out** with `BASH_MCP_AUDIT_GZIP_THRESHOLD_BYTES=0`.

### Test layout

- `tests/test_audit_gzip_rotation.py` (+9) — the rotation lifecycle: every
  generation survives at the right index, the oldest is still dropped, and
  the sweep never clobbers an existing archive.

## v0.11 (added 2026-11-16)

### What shipped

- **Session fork** — `bash_mcp_session_fork(session_id, name?, cwd?)` copies the
  parent's `cwd` and local `env` into a new, independent session. The parent
  is untouched. A shared-env binding is inherited by reference (the child
  keeps seeing that env live).
- **Shared environments** — a named dict several sessions can subscribe to,
  re-read on every run. Four tools: `bash_mcp_env_share`, `bash_mcp_env_list`,
  `bash_mcp_env_delete`, `bash_mcp_session_bind_env`.

### Design rules

- **The values of a shared env are write-only.** They are applied to the
  commands but never returned: `env_share`/`env_list` expose key names and
  counts only, and the audit log records keys, never values — the same rule
  the rest of the audit trail follows. A shared env usually holds secrets.
- **Layering is `os.environ` < shared env < the session's own env.** The
  session's own value wins on a key clash (it is more specific).
- **The shared env is re-read on every run.** That is what makes it live:
  rotating a token updates every subscribed session on its next command. The
  cost is one SQLite read per run.
- **One shared env per session.** `session_env_bindings.session_id` is the
  PRIMARY KEY, so the schema enforces it; binding again replaces it.
- **No `ALTER TABLE` on `sessions`.** The shared envs and the bindings live in
  their own tables (`shared_envs`, `session_env_bindings`), so an existing
  `sessions.db` needs no migration. `SCHEMA_VERSION` is now 2.
- **The tool list is derived, not maintained.** `bash_mcp_status` reads it
  from `mcp._tool_manager._tools` (with a static fallback), so a new
  `@mcp.tool` cannot drift out of the status payload.

### Test layout

- `tests/test_session_store.py` (+10) — the shared-env store API.
- `tests/test_session_fork.py` (13) — forking semantics.
- `tests/test_shared_env.py` (16) — binding, live layering, lifecycle.
- `tests/test_session_tools.py` (24) — the tools, the error envelopes, the
  audit entries and the live layering through the real tool.

## v1.0 (added 2026-12-13)

### What shipped

- **Bearer-token authentication.** `src/bash_mcp/auth.py` + an ASGI
  middleware. The token is generated on the first start, stored 0600 in
  `~/.local/share/bash-mcp/auth_token`; `BASH_MCP_AUTH_TOKEN` wins. The
  comparison is constant-time. The endpoint never runs unauthenticated.
- **Loopback by default.** The server binds `127.0.0.1`; the client URL is
  `http://127.0.0.1:54321/mcp/`. The WSL IP is out of the picture, so
  `update-ip.sh` became `update-client.sh`.
- **The tool bodies run in a worker thread** (`anyio.to_thread`), so a long
  command no longer freezes the event loop. `BASH_MCP_TOOL_OFFLOAD=0` is the
  escape hatch.
- **CI** (`.github/workflows/ci.yml`): unit + e2e against a live server, the
  smoke run and the diagram freshness check, on Python 3.10 and 3.12.
- **`docs/THREAT-MODEL.md`**: STRIDE, trust boundaries, residual risks.
- **The API is frozen for 1.x**: tool names, arguments, return shapes and
  error codes.

### Design rules

- **The token is never printed.** The server logs the *path* where it
  lives, not its value. `bash_mcp_status` reports `token_source`
  (`env` / `file`), never the token.
- **Shared-environment values are write-only.** They are applied to the
  commands; the responses and the audit log carry key names only.
- **The tool bodies are async.** `FunctionTool.fn` returns a coroutine;
  the synchronous unit tests go through `tests/tool_caller.py`.
- **The offload keeps the loop free, but the transport serialises per
  session.** Parallel tool calls on the *same* MCP session queue (and can
  stall the client); parallel calls across *different* sessions run
  concurrently (measured: 2.02 s for three 2-second commands). Document it;
  do not promise more.
- **The denylist is the server-side floor; the PreToolUse hook is
  advisory.** A modified client ignores the hook — never treat it as a
  security control.

### Test layout

- `tests/test_auth.py` (13) — token and middleware.
- `tests/tool_caller.py` — the sync bridge for the async tools.
- `tests/test_e2e.py` gained the concurrency case.


## v1.0.2 (added 2026-12-13)

Security release from a full audit: 27 live bypasses closed, audit
hardened. Everything below was verified executing BEFORE the fix.

### safety.py (the hard floor)

- **Wrapper peeling** — `env rm -fr /`, `timeout 60 rm -fr /`, `nice`,
  `nohup`, `stdbuf`, `setsid`, `command`, `exec`, `time`, `ionice`,
  `taskset`, `chrt`, `flock` are stripped (with their own args understood)
  before the argv rules run. Escalation (`sudo`, `doas`, `pkexec`,
  `runuser`, `su`, `sg`) is refused on the RAW leader before peeling.
- **Substitution recursion** — `$(...)` and backtick bodies (also inside
  double quotes) are classified recursively to depth 4; strictest wins.
- **Runtime cd modelling** — top-level `cd X` (after `;`/`&&`/newline)
  updates the cwd relative targets resolve against. Excluded after `|`,
  `||`, `&` (subshell or conditional semantics). Unverifiable cd +
  relative destructive target → REJECT.
- **Every rm/chmod target is checked** (`_all_targets`): `rm -fr 777 /`
  used to mask `/` behind a benign first positional.
- **Block devices**: cp/mv/install/ln with a literal device DESTINATION
  (last positional, plus `-t` values) → REJECT; `>`/`>>` redirect into a
  device (quoted variants included) → REJECT. Reading FROM a device stays
  allowed.
- **Windows interop** (`*.exe`, `wsl`) → REJECT (operator decision).
  `wslpath` stays allowed.
- **Power state** (`reboot`, `shutdown`, `poweroff`, `halt`, `telinit`,
  `init 0|6`, `systemctl poweroff|reboot|...`) → REJECT. A project script
  named `init` without a runlevel arg is safe.
- **`ssh` with a remote payload** (≥2 positionals after value-flags) →
  REJECT; plain `ssh host` and tunnels stay allowed.
- **SOFT argv rules exist now**: `_rule_crontab` (crontab -r/--remove) and
  `_rule_user_admin` return `(text, Class.DANGEROUS)`; the rule protocol
  accepts tuples. Indices ≥ 1000 = argv rules (unchanged convention).
- **Exemptions**: `/home` and `/Users` EXACT roots are destructive; their
  children exempt. `/var/tmp` fully exempt (aligned with the cwd
  allowlist). Raw-regex lookaheads updated to match.
- **`||` is not `|`**: the tokeniser emits `||`/`&&` as distinct
  separators, fixing a live false positive (`curl x || python3`).
- Known FP pinned deliberately: dangerous-looking text inside single
  quotes is rejected by the raw net (see test_v102_single_quoted_text...).

### audit.py

- **Hash chain per file** — each entry carries `chain` =
  sha256(prev_chain + canonical_entry_without_chain)[:16]. The prev chain
  is re-read from the file tail on EVERY append under an advisory flock
  (`fcntl`); a memoised in-memory chain forks when two processes append —
  that bug shipped for ~10 minutes today and left 6 mismatched entries in
  the production log (dev/e2e window only). Rotation restarts the chain.
  Verifier: `infra/scripts/verify_audit.py` (offline, handles .gz).
- **`audit.now_ts()`** — the inline entries used
  `audit_id.split("-")[0]` for `ts`, which is just the year. Fixed in all
  13 sites of server.py.
- **STARTED entries** — every execution writes a pre-exec audit entry, so
  a crash mid-command leaves a trace and fail-closed can block the spawn.
- **Fail-closed opt-in** — `BASH_MCP_AUDIT_FAIL_CLOSED=1`: a failed audit
  write raises `AuditWriteError`; the run tools answer
  `AUDIT_UNAVAILABLE` before spawning. Post-exec failures flag the
  response with `audit_write_failed: true` (cannot un-execute). Default
  fail-soft.

### Test layout

- `tests/test_safety.py` (+147) — v1.0.2 blocks: wrappers, substitution,
  multi-target, runtime cd, block devices, escalation, ssh, interop,
  poweroff, user-admin, exempt roots, `||` FP, pipe shims.
- `tests/test_audit_chain.py` (17) — chain write/verify/tamper, rotation
  restart, seed from unchained/chained files, the verifier script
  end-to-end, ts format, fail-closed (pre-exec refusal, post-exec flag),
  multi-process chaining regression.

### Operation

- Restart after editing safety.py/audit.py:
  `SCREENDIR=/tmp/screen screen -S bash-mcp -X quit && bash infra/launcher.sh`.
  Verify with `bash_mcp_status().version`.
- The 6 CHAIN MISMATCH lines `verify_audit.py` reports on the production
  log correspond to that dev window; archiving the file
  (`mv audit.jsonl audit.jsonl.pre-chain-fix`) starts a clean chain.

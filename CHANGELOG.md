# Changelog

All notable changes to **bash-mcp** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.2] — 2026-12-13

Another security release. A follow-up review verified — by executing the
classifier — that **27 destructive commands still ran**: command wrappers
hid them from the argv net, command substitutions hid them from
everything, a runtime `cd` moved where relative targets landed, and the
WSL→Windows interop put a whole second operating system outside the model.
The audit log also gains tamper evidence and a correct timestamp.

### Security

- **Command wrappers are peeled before the rules run.** `env rm -fr /`,
  `timeout 60 rm -fr /`, `nice rm -r -f /`, `nohup`, `stdbuf`, `setsid`,
  `command`, `exec`, `time`, `ionice`, `taskset`, `chrt` and `flock` all
  executed the destructive command behind a harmless-looking prefix.
  Wrappers are now stripped (with their own arguments understood) and the
  rules see the real command. `setsid` also used to escape the process
  group that the timeout kills.
- **Command substitutions are classified recursively.** `echo $(rm -fr /)`,
  backtick payloads, `$(...)` inside double quotes and nested substitutions
  executed unchecked whenever the raw regex did not match the exact
  spelling. The substitution bodies now go through the same two nets, to a
  depth of 4.
- **A top-level `cd` is modelled.** `cd /mnt/c && rm -rf Users` resolved
  the relative target against the spawn cwd (the home directory) and
  deleted the Windows user profile. Relative targets now resolve against
  the directory the command actually cd'd into; an unverifiable `cd`
  followed by a relative destructive target is refused.
- **Every target of `rm`/`chmod` is checked.** The rules only looked at the
  first positional, so `rm -fr 777 /` deleted `~/777` and `/` while the
  rule saw the benign first target, and `chmod --recursive 777 /` confused
  the mode with the target.
- **Block devices are protected from cp/mv/install/ln and quoted
  redirects.** `cp /etc/fstab /dev/sda`, `mv -f x /dev/sda` and
  `echo x > '/dev/sda'` (the quote defeated the raw regex) are refused.
  Reading FROM a device (`cp /dev/sda /tmp/disk.img`) stays allowed.
- **The escalation family is complete.** `doas`, `pkexec`, `runuser`, `su`
  and `sg` join `sudo` on the hard floor.
- **`ssh` with a remote payload is refused.** `ssh host 'rm -fr /'` ran on
  another host, where this denylist has no say — the same rationale as
  `bash -c`. `ssh host` (interactive login) and tunnels stay allowed.
- **Windows interop is refused outright.** WSL can execute `.exe` files as
  the Windows user: `powershell.exe -enc <b64>` and `cmd.exe /c …` were a
  second, uninspectable command surface. `*.exe` and `wsl` are now hard
  rejects (operator decision). `wslpath` stays allowed.
- **Power-state tools are refused.** `reboot`, `shutdown`, `poweroff`,
  `halt`, `telinit`, `init 0|6` and `systemctl poweroff|reboot|halt|
  suspend|hibernate|kexec` were classified SAFE. A project script called
  `init` without a runlevel argument is not affected.
- **`crontab -r` and the user-admin family are SOFT.** `crontab -r` wiped
  the user's whole crontab without root; `useradd`/`userdel`/`usermod`/
  `passwd`/`groupadd`/`groupdel` now require `dangerous=true`. They are
  argv-leader rules, not regexes, so `cat ~/crontab -r` is not caught.
- **`/home` and `/Users` exact roots are destructive.** `rm -rf /home`
  wiped every home directory while `rm -rf ~` was refused; both are now
  refused. Their children stay exempt. `/var/tmp` joins `/tmp` as fully
  exempt, aligned with the cwd allowlist (`rm -rf /var/tmp` used to be
  refused while `/var/tmp` was an allowed cwd).
- **`||` is no longer a pipe.** `curl x || python3` was rejected although
  an OR does not feed python3's stdin — a live false positive now fixed by
  distinguishing `||`/`&&` from `|`/`&` in the tokeniser.

### Audit

- **The audit log is tamper-evident.** Every entry carries a `chain` field:
  a hash over the previous entry's chain plus the entry's canonical form.
  Editing or removing a chained entry **in the middle of the log** breaks
  every chain after it. Truncating the *tail* cannot be detected: there is
  no anchor outside the log, so the chain proves the interior was not
  touched, not that nothing was removed from the end. The
  chain is per file — a rotation restarts it, so each backup verifies on
  its own — and the previous chain is re-read from the file's tail under
  an advisory `flock` on every append, so several processes writing the
  same log (the server, a test process) chain against each other instead
  of forking it. `infra/scripts/verify_audit.py` checks the whole log
  offline (including `.gz` backups). Entries written before 1.0.2 have no
  chain and are counted as historical.
- **Timestamps are real again.** Every inline audit entry carried
  `ts: "2026"` — the code derived it from `audit_id.split("-")[0]`, which
  is just the year. All entries now carry a full `%Y-%m-%dT%H:%M:%S`.
- **Executions are audited before they start.** A `STARTED` entry is
  written before the subprocess spawns, so a crash mid-execution leaves a
  trace instead of nothing.
- **Fail-closed mode (opt-in).** With `BASH_MCP_AUDIT_FAIL_CLOSED=1`, a
  failed audit write refuses to execute: the run tools answer
  `AUDIT_UNAVAILABLE` before spawning. A failure AFTER the command ran
  cannot be undone, so the response is flagged with
  `audit_write_failed: true`. Default remains fail-soft.

### Fixed

- `chmod --recursive` (the long flag) was not recognised by the chmod
  rule; only `-R` was.
- The README claimed `FASTMCP_SERVER_HOST` defaulted to `0.0.0.0`; the
  server has bound `127.0.0.1` since 1.0.0. Corrected.

## [1.0.1] — 2026-12-13

A security release. The 1.0.0 release shipped a **denylist that was not a
floor**: several destructive commands that the documentation promised to
reject could be executed by changing one character. Those claims were
wrong. This release fixes the code and corrects the documentation.

### Security

- **The hard denylist is now analysed at the argument level.** The rules
  matched the raw command string, so `rm -rf /` was refused while
  `rm -fr /`, `rm -Rf /`, `rm -r -f /` and `rm --recursive --force /`
  were not. The command line is now tokenised the way a shell would and
  the rules apply to the argument vectors, so the order and the spelling
  of a flag no longer matter.
- **A target that expands at run time is refused.** `rm -rf $ROOT` could
  not be checked, so it is rejected instead of allowed.
- **`sudo` moved from the soft denylist to the hard floor.** It was an
  opt-in (`dangerous=true`), so `sudo apt install` ran as root and its
  maintainer scripts executed entirely outside the denylist.
- **Shell payloads and pipes into an interpreter are refused.**
  `bash -c '…'`, `eval '…'`, `curl … | sh` and `curl … | /bin/bash`
  executed code the rules could not see.
- **The `mkfs` family is complete.** `mkfs -t ext4 /dev/sda`,
  `mke2fs /dev/sda` and `mkswap /dev/sdb` were not covered.
- **`find` and `xargs` are covered.** `find / -execdir rm {} ;` and
  `find / | xargs rm -rf` are now refused.
- **The cwd allowlist can no longer be escaped.** `/home/<user>/../..`
  and a symlink pointing outside the allowed roots passed the check; the
  cwd and the roots are now canonicalised before the comparison.
- **The timeout kills the whole process group.** A backgrounded
  grandchild used to keep running after the tool had already answered.
- **The output budget is real.** The output is read incrementally and only
  a bounded amount is kept in memory; before, the whole output was
  buffered before being truncated.
- **The truncation dumps are private.** They were `0644` in a `0755`
  directory under `/tmp` and were never cleaned up. They are now `0600`
  in a `0700` directory, capped per file and subject to a quota.
- **The data directory and its files are private.** The data directory
  is `0700`; `audit.jsonl`, `sessions.db` and the token file are `0600`.
  The token file is written atomically, so it is never briefly
  world-readable.
- **Failed calls are audited.** A rejected call (an invalid cwd, for
  example) returned an `audit_id` that did not exist in the log.

### Changed

- **`sudo` is now rejected outright**, and `dangerous=true` no longer
  allows it. Run the privileged command outside bash-mcp if you need it.
- **Deleting the user's own home directory is refused.** `rm -rf ~` and
  `rm -rf $HOME` are rejected; deleting something *inside* the home
  directory is still allowed.
- **A project `.bash-mcp.toml` with an invalid `mode` now locks the
  project out** instead of silently widening it to the global roots.
- `BASH_MCP_MAX_CONCURRENT=0` no longer deadlocks every tool.

### Documentation

- The threat model, the README and the PyPI description no longer claim
  that the denylist cannot be bypassed. They now say what it is — a
  guard against destructive commands — and add a section listing what it
  does **not** stop: a script written to disk and run later, an inline
  payload of a non-shell interpreter, a compiled binary, the user's own
  privileges, and `/mnt/c`.

### Known limits

The denylist is not a sandbox. See §8 of the threat model.


## [1.0.0] — 2026-12-13

The first stable release. The public API is frozen for the whole 1.x line
(see "API stability" in the README).

### Added

- **Published on PyPI.** `bash-mcp` 1.0.0 is available at
  <https://pypi.org/project/bash-mcp/> as `bash_mcp-1.0.0-py3-none-any.whl`
  and `bash_mcp-1.0.0.tar.gz`. Publishing uses **trusted publishing**
  (OIDC): no API token is stored in the repository or on any machine. Both
  distributions carry PEP 740 attestations, so PyPI displays the provenance
  of each file.
- **A publish workflow.** `.github/workflows/publish.yml` builds the sdist
  and the wheel, validates them with `twine check`, signs them and uploads
  them on every release. The build job refuses to publish when the tag and
  the version in `pyproject.toml` disagree, so a misaligned tag fails the
  job instead of uploading an artifact under the wrong name.
- **Publishing documentation.** `docs/PUBLISHING.md`: how to register the
  pending publisher on PyPI and TestPyPI, how the release triggers the
  upload, and how to read the usual failures.
- **Bearer-token authentication (always on).** A new module
  `src/bash_mcp/auth.py` owns the token and an ASGI middleware that rejects
  every request without `Authorization: Bearer <token>` (401 + a
  `WWW-Authenticate` header). The token is generated on the first start and
  stored 0600 in `~/.local/share/bash-mcp/auth_token`;
  `BASH_MCP_AUTH_TOKEN` overrides it (that is how CI runs). The comparison
  uses `hmac.compare_digest`. There is no unauthenticated mode: the endpoint
  executes shell commands.
- **Continuous integration.** `.github/workflows/ci.yml` runs the whole
  suite — unit **and** end-to-end against a live server — the live smoke run
  and the architecture-diagram freshness check, on Python 3.10 and 3.12.
- **A threat model.** `docs/THREAT-MODEL.md`: the trust boundaries, the
  STRIDE analysis and the residual risks that are *not* mitigated.
- **API stability contract** documented in the README: tool names,
  arguments, return shapes and error codes are stable for 1.x.

### Changed

- **The server listens on `127.0.0.1` by default** (was `0.0.0.0`). The
  WSL IP is no longer part of the client URL, so a WSL reboot no longer
  invalidates the configuration, and nothing on the network can reach the
  command surface. `FASTMCP_SERVER_HOST` can still override it.
- **The tool bodies run in a worker thread.** FastMCP 2.7 called a
  synchronous tool function directly on the event loop, so one long command
  froze every other request. Measured: three 2-second commands on three
  sessions now finish in 2.02 s instead of 6.04 s, and the status tool
  answers while a command runs. `BASH_MCP_TOOL_OFFLOAD=0` restores the old
  behaviour.
- **`bash_mcp_status` reports the auth posture** (`auth.required`,
  `auth.token_path`, `auth.token_source`, `auth.bind_host`) — never the
  token itself.
- **`infra/install.sh`** writes the loopback URL and the `Authorization`
  header into the client config; **`infra/update-client.sh`** (new) syncs
  only that entry.

### Removed

- **`infra/update-ip.sh`** — with the loopback URL the WSL IP is no longer
  part of the configuration. Use `infra/update-client.sh`.

### Breaking changes

- The endpoint requires a bearer token. Run `./infra/install.sh` (writes the
  header) or `./infra/update-client.sh` (syncs the client config only).
- The URL is `http://127.0.0.1:54321/mcp/`.
- Clients must send the `Authorization` header. The MiniMax Code runtime
  supports it through the `headers` field of the server entry.

### Tests

- **436 passing** (up from 338), 115 smoke cases, 26 end-to-end cases.
- New `tests/test_auth.py` (13 cases): token generation, persistence,
  permissions, precedence of the environment variable, and the middleware
  (no token → 401, wrong token → 401, right token → 200, non-HTTP scopes
  pass through).
- New `tests/tool_caller.py`: the tools are async since v1.0, so the
  synchronous unit tests call them through a helper that awaits the body.
- New end-to-end case: the server answers other requests while a long tool
  call is running.
- The smoke script and the end-to-end suite authenticate with the token
  (from the environment, or from the persisted file).

## [0.11.0] — 2026-11-16

### Added

- **Session fork** — `bash_mcp_session_fork(session_id, name?, cwd?)` branches a session: the copy starts with the parent's `cwd` and local `env` as they are at that instant, and the parent is left untouched. A shared-env binding is inherited by reference, so the copy keeps seeing that env live. The fork is an ordinary session and is persisted like any other.
- **Shared environments** — a named dict of variables that several sessions subscribe to, re-read on **every** run:
  - `bash_mcp_env_share(name, vars, unset?)` — create or update a shared env (`vars` merges, `unset` removes keys).
  - `bash_mcp_env_list()` — the shared envs and their subscribers.
  - `bash_mcp_env_delete(name)` — delete it and unsubscribe the sessions.
  - `bash_mcp_session_bind_env(session_id, env_name?)` — subscribe a session; omit `env_name` to unsubscribe.
  - **Layering:** `os.environ` < shared env < the session's own env; the session's own value wins on a clash.
  - **One shared env per session**; binding again replaces the previous one.
  - **The values are write-only:** applied to the commands, never echoed back. `env_share` and `env_list` return key names and counts only, and the audit log records keys, never values.

### Changed

- **17 tools** (up from 12).
- **`bash_mcp_status`** derives the tool list from the FastMCP tool manager instead of a hand-maintained list (with a static fallback), so a new tool can no longer drift out of the status payload. It also reports `shared_envs.{count, names}`.
- **`bash_mcp_session_run`** reports `shared_env` next to `env_keys`; `env_keys` keeps listing the session's *own* variables.
- **`bash_mcp_session_create`** accepts an optional `shared_env` to subscribe the new session in one call.

### Storage

- Two new SQLite tables in the same `sessions.db`: `shared_envs(name PK, env_json, created_at, updated_at)` and `session_env_bindings(session_id PK, env_name)`. **No `ALTER TABLE` on `sessions`** — an existing database needs no migration. `SCHEMA_VERSION` is now 2.
- Deleting a session drops its binding; deleting a shared env unsubscribes every session that used it.

### Tests

- **422 passing** (up from 347).
- New `tests/test_session_store.py` cases for the shared-env store API, `tests/test_session_fork.py` (13), `tests/test_shared_env.py` (16) and `tests/test_session_tools.py` (24 — tools, error envelopes, audit entries and the live layering through the real tool).
- `tests/test_e2e.py` gained two live cases (fork independence, shared env live) and the tool list assertion now covers the 17 tools.
- `infra/scripts/smoke-v07.py`: 115 cases (up from 101) with a live section for the fork and the shared env.

## [0.10.0] — 2026-11-11

### Fixed

- **The gzip-on-rotation pass destroyed the oldest backup.** The rotation
  shift renamed only the *plaintext* backups (`audit.jsonl.N`), so an
  already-gzipped backup (`audit.jsonl.N.gz`) kept its index — and the next
  gzip pass wrote a fresh `audit.jsonl.1.gz` straight over it. With gzip
  enabled, **every rotation silently discarded the oldest generation**. The
  shift now moves both variants (plaintext and gzip), and the gzip pass
  never overwrites an existing archive: it warns and keeps both files.
- **Env-var pollution in the test suite** — `test_gzip_threshold_configurable_via_env`
  reloaded the `audit` module "to restore the default", but `monkeypatch`
  teardown runs after the test body, so the reload re-read the env var
  (`500`) that was still set. Every later test saw the polluted value. The
  env var is now dropped before the restoring reload.

### Added

- **The gzip pass is on by default, above a 1 MiB threshold.**
  `BASH_MCP_AUDIT_GZIP_THRESHOLD_BYTES` defaults to `1048576` (was `0` =
  disabled), so a rotated backup larger than 1 MiB is compressed to
  `audit.jsonl.N.gz` and its plaintext removed. Set the env var to `0` to
  opt out and keep plaintext-only rotation. `bash_mcp_audit_read` (v0.7.1)
  already reads both variants transparently.
- **`bash_mcp_status` gained `audit.{gzip_backups, plaintext_backups}`** —
  how many rotated backups are compressed vs. plaintext.

### Tests

- **347 passing** (up from 338).
- New `tests/test_audit_gzip_rotation.py` — 9 tests: successive rotations
  preserve every generation at the right index (the data-loss regression),
  the oldest backup is still dropped in both variants, `read_backup` sees
  the archived generation, `backup_paths` lists the archives, and the gzip
  pass never clobbers an existing `.gz`.

## [0.9.0] — 2026-11-10

### Added

- **Disk persistence for stateful sessions** — `bash_mcp_session_*` state is now mirrored to a SQLite store and restored when the server starts. A WSL reboot no longer wipes the agent's cwd/env.
  - **New module `src/bash_mcp/session_store.py`** — stdlib `sqlite3` only, no new dependency. One row per session: `session_id`, `name`, `cwd`, `env_json`, `created_at`, `last_used_at`. One connection per operation, so the store is thread-safe under FastMCP's thread pool without extra locking.
  - **Store location** — `$XDG_DATA_HOME/bash-mcp/sessions.db` (default `~/.local/share/bash-mcp/sessions.db`); override with `BASH_MCP_SESSION_DB_PATH`.
  - **Opt out** — `BASH_MCP_SESSION_PERSIST=0` restores the pre-v0.9 process-lifetime behaviour (nothing written, nothing read).
  - **Fail-soft** — a missing directory, an unwritable path or a corrupt database degrades to "no persistence" with a stderr warning; it never raises into a tool call. Sessions keep working in memory.
  - **`sessions.restore()`** — called on boot through `server._bootstrap()`. Drops (and deletes) rows whose `cwd` no longer exists, whose `cwd` is no longer under an allowed root, or whose `session_id` is malformed; truncates the env dict to `MAX_ENV_VARS`.
  - **Idle eviction deletes the disk row too**, so an evicted session does not come back on the next boot.
  - **`bash_mcp_status`** gained `sessions.persistence.{enabled, path, persisted_sessions}`.

### Changed

- **`bash_mcp_session_create` / `_run` / `_destroy` / `_list`** — the "process-lifetime, a restart wipes them" caveat is gone: sessions are persisted and restored. `bash_mcp_session_destroy` also removes the disk row.
- **`server.main()`** now calls `_bootstrap()` (session restore) before serving.
- **`infra/scripts/smoke-v07.py`** — version assertion bumped to 0.9.0 + a new live section that exercises the persistence layer end to end.

### Tests

- **314 passing** (up from 281) + 24 e2e skipped when no live server.
- New `tests/test_session_store.py` — 14 unit tests: round-trip, upsert, delete, disabled flag, corrupt DB, unwritable path, path resolution.
- New `tests/test_sessions_persistence.py` — 15 integration tests: create / destroy / `apply_state_update` reach the store, restore semantics (empty store, missing cwd, cwd outside the allowlist, malformed id, env cap), idle eviction deletes the row, persistence status.
- New `tests/test_server_persistence.py` — 4 tests: the status payload carries the persistence layer, bootstrap restores, bootstrap reports zero.
- New `tests/conftest.py` — autouse fixture pointing `BASH_MCP_SESSION_DB_PATH` at a per-test temp file, so the suite never touches the real store.

### Backwards compatibility

- 12 MCP tools — no new tool added (v0.9 changes the session lifecycle).
- **Behaviour change:** sessions now survive a server restart. Set `BASH_MCP_SESSION_PERSIST=0` for the old behaviour.
- No new dependency — `sqlite3` is part of the standard library.

### Infrastructure

- **`infra/launcher.sh` — screen-based bootstrap (fixes a silent no-op).** This WSL instance runs with `systemd=false` in `/etc/wsl.conf`, so the previous `systemctl --user start bash-mcp.service` was a silent no-op (`Failed to connect to bus`) and bash-mcp did not come back after a reboot. The launcher now starts the server in a `screen` session (`SCREENDIR=/tmp/screen`), waits for port 54321 to open, and retries up to 3 times with a 15 s pause between attempts. It is idempotent: an already-listening port short-circuits the whole thing.
- **`infra/hooks/bash-mcp-redirect.js` — 6 WSL patterns instead of 1.** The PreToolUse hook previously denied only direct `wsl` invocations. It now also denies: `bash|sh|zsh|fish` invoked with `-c` / `-lc` / `-l`; `bash|sh` executed against a WSL path (`/home`, `/mnt`, `/var`, `/tmp`, `/opt`, `/root`); Python heredocs; WSL-only system binaries (`apt`, `apt-get`, `systemctl`, `journalctl`, `service`, `ufw`, `snap`, `pacman`, `brew`); and `curl|bash` / `wget|sh` pipelines. The abort reason now lists the real server tool names, explains *why* the call was blocked, and documents the `BASH_MCP_SKIP=1` / `# bash-mcp:skip` bypass.
- **`.gitignore`** — ignore `*.bak` and `*.bak.*` debris so manual backups never show up as untracked files.

### Documentation

- **README** — tool names corrected (`bash_run_command`, **not** `bash-mcp_run_command`: the hyphenated name does not exist on the server). Every `systemctl --user` instruction replaced with the screen/launcher flow, because this WSL runs `systemd=false` and `systemctl --user` is a silent no-op there. Project layout tree refreshed (12 tools, 281 tests, `sessions.py` + `project_allowlist.py`). Explicit note that `BashMcp-WSL-Bootstrap` ships in the repo but is **not registered** on this machine.
- **SKILL.md** — backported the tool-naming fix (underscore names + "Tool naming" note) that had only ever been applied to the deployed copy since 2026-10-30; the repo and the deployed skill are identical again. Doc paths now point at `~/.minimax/`.
- **AGENTS.md** — new **"Runtime reality: this WSL has `systemd=false`"** section: why `systemctl --user` silently fails, that the server runs in a `screen` session, that `screen` needs `SCREENDIR=/tmp/screen`, and that the Windows Scheduled Task is not registered.
- **install.sh** — detects whether systemd is actually usable and falls back to the screen launcher; installs the skill to `~/.minimax/skills/bash-mcp/` (and the legacy `~/.mavis/skills/bash-mcp/`); the `mcp.json` description and the printed `mavis mcp create` command now use the real tool names.
- **server.py + hook** — `_SKILL_DOC_PATH` and the hook's abort reason point at `~/.minimax/skills/bash-mcp/SKILL.md`.
- **Architecture diagram** — `architecture.mermaid` (source of truth) + `architecture.html` (standalone render) replace the repo-cartographer draft stubs. The diagram maps the Windows host (MCP clients, PreToolUse hook, Scheduled Task), the WSL server (tools, guardrails, executor, sessions), the on-disk state (`sessions.db`, `audit.jsonl`) and the `bash -lc` child process. `infra/scripts/build-architecture.py` renders the HTML from the mermaid source (with a `--check` mode for CI) so the two can never drift.
- **New `infra/scripts/proof-persistence.py`** — end-to-end proof that a session survives a server restart: `create` then (after a restart) `check <session_id>`.

## [0.8.0] — 2026-09-13

### Added

- **Per-project cwd allowlists via `.bash-mcp.toml`** — projects can drop a TOML file at the repo root (or any ancestor) to override the global `ALLOWED_CWD_ROOTS` for calls whose cwd lives under that directory. Two modes:
  - `extend` (default) — ADD the project's `allowed_roots` to the global list. Useful for projects exposing worktrees/build dirs outside the global allowlist.
  - `replace` — REPLACE the global list with the project's roots. Useful for sandboxed environments where the global list is too permissive (empty list = deliberate lockout).
- **New module `src/bash_mcp/project_allowlist.py`** — walk-up search for `.bash-mcp.toml` (stops at `$HOME` or filesystem root; 32-hop safety belt), TOML parse with `tomllib` (3.11+) / `tomli` (3.10), mode resolver, process-lifetime cache keyed on `(start_dir, mtime_ns)` so editing the TOML invalidates the entry automatically. Fail-soft on malformed TOML / unknown mode / non-list `allowed_roots` (stderr warning + fall back to global).
- **`executor._is_under_allowed_root(cwd, effective_roots=None)`** — now accepts an optional `effective_roots` tuple; defaults to `ALLOWED_CWD_ROOTS`. `executor.run()` and `sessions._resolve_cwd()` both call `project_allowlist.effective_allowed_roots(cwd, ALLOWED_CWD_ROOTS)` before the check. Zero behavior change when no `.bash-mcp.toml` is found.
- **`server._hint_for_invalid_cwd`** — mentions the project allowlist source + roots when one is in effect (so `INVALID_CWD` errors point the user at the project config, not just the global allowlist).
- **Version bump** — `__version__` in `src/bash_mcp/__init__.py` bumped from `0.7.1` to `0.8.0`.
- **`tomli>=2.0` direct dependency** — promoted from transitive to direct in `pyproject.toml` (still conditional on Python < 3.11; `tomllib` is stdlib on 3.11+).

### Tests

- **281 passing** (up from 265 before v0.8; 11 unit + 3 executor + 2 sessions added; e2e 24 skipped when no live server).
- New `tests/test_project_allowlist.py` — 11 unit tests covering walk-up, negative cache, mtime invalidation, extend/replace/empty-lockout, and fail-soft on malformed TOML / unknown mode / non-list `allowed_roots`.
- `tests/test_executor.py` — 3 new tests (extend allows, replace drops global, no-TOML falls back to global).
- `tests/test_sessions.py` — 2 new tests (session_create with project allowlist, session_create rejected by replace-mode lockout).
- `infra/scripts/smoke-v07.py` — 1 new section (~3 cases) for per-project allowlist live-server round-trip.

### Backwards compatibility

- Zero behavior change when no `.bash-mcp.toml` is present (the most common case).
- All v0.7.1 callers see zero behavior change.
- 12 MCP tools — no new tool added (v0.8 is config-only).
- `bash_mcp_status` output unchanged.
- No new environment variables; no install.sh change.

### Documentation

- README: new "What's new in v0.8.0" section, new "Configuration → `.bash-mcp.toml`" subsection, "Out of scope" item struck through.
- AGENTS.md: new "## v0.8 (added 2026-09-13)" section + project_allowlist.py added to `src/` tree; test_project_allowlist.py added to `tests/` tree; test_executor.py / test_sessions.py counts bumped.

## [0.7.1] — 2026-09-13

### Added

- **`bash_mcp_audit_read(backup_index, max_entries?, tool_filter?)`** (`server.py`) — closes the v0.7 gzip one-way archival caveat. Transparently decompresses `audit.jsonl.N.gz` in addition to plaintext `audit.jsonl.N`. Returns `{backup_index, path, format ("plaintext"|"gzip"), total_in_file, returned, entries: [...]}`. Audited as `tool="bash_mcp_audit_read" outcome="READ"`. Wraps result in an object so the contract holds for any number of entries (the FastMCP unwrap-single-element-list bug from v0.7.0 taught us to always wrap).
- **Version bump** — `__version__` in `src/bash_mcp/__init__.py` bumped from `0.7.0` to `0.7.1`.

### Removed

- **`infra/install.sh.before-addendum`** — stray backup file from before v0.7. Untracked, never in git history. Safe to delete; not referenced anywhere.

### Tests

- **289 passing** (up from 274).
- New `tests/test_audit_read.py` — 12 unit tests covering plaintext + gzipped read-back, malformed-line skipping, max_entries cap, tool_filter, and corrupted .gz fail-soft.
- `tests/test_e2e.py` — 3 new live-server tests (`test_audit_read_e2e_current`, `_tool_filter`, `_nonexistent_returns_error`); `test_session_list_e2e` and `test_session_list_tool_returns_summaries` updated for the v0.7.1 `{sessions, count}` object contract.
- `infra/scripts/smoke-v07.py` — 8 new hot-test sections (3 audit_read + 5 status/version checks bumped from v0.7.0 → v0.7.1).

### Backwards compatibility

- All v0.7.0 callers see zero behavior change.
- 12 tools total (up from 11). `bash_mcp_audit_read` is purely additive.
- Audit log format unchanged. New audit entries (`tool="bash_mcp_audit_read" outcome="READ"`) are added when the new tool is called.

## [Unreleased] — agent-side system_prompt addendum

### Added
- **`infra/system-prompt-addendum.md`**: standalone markdown file containing the `bash-mcp`-vs-PowerShell-`wsl-d` rule that the mavis agent should follow in every session. Shipped as a first-class deployable alongside the skill, hook, and mcp.json entry.
- **`install.sh [5/5]`**: new step that reports on the addendum file (existence + sha256) and prints the canonical 3-step manual apply command. Idempotent (substring check). The apply itself is **not auto-invoked** from `install.sh` because the `mavis` CLI on both WSL (IDE launcher) and Windows (`mavis.cmd` references an unbundled `daemon/cli.js`) does not expose an `agent` subcommand. Apply is performed by the desktop `mavis agent update mavis` MCP tool, which `install.sh [5/5]` documents on stdout.

### Changed
- **`AGENTS.md`**: project tree now includes `system-prompt-addendum.md`; "three places that must stay in sync" extended to **four** (now includes the system_prompt addendum).
- **`README.md`**: `## Deploying` section adds a 5th bullet for the addendum; new `### Agent integration` sub-section documents why auto-apply is not supported and how to perform the manual apply.

### Backwards compatibility
- `install.sh [5/5]` is **purely additive**: it only reads `system-prompt-addendum.md`, prints info, and exits. It does not touch any deployed artifact, so reruns are safe even before the user has run the manual apply.

## [0.7.0] — 2026-09-12

### Added

- **`bash_mcp_classify(command)` denylist explainer** (`server.py`) — read-only MCP tool exposing `safety.classify()`. Lets the agent self-check a command before sending it. Returns `{class, matched_pattern, pattern_index, hint_with_dangerous_false, hint_with_dangerous_true, would_execute, would_execute_with_dangerous_true, audit_id}`. Does NOT execute; audited as `tool="bash_mcp_classify"`.
- **Session auto-TTL / idle eviction** (`sessions.py`, opt-in) — new env var `BASH_MCP_SESSION_IDLE_TIMEOUT_S` (default `0` = disabled). A singleton daemon thread (`_ensure_janitor()` / `_janitor_loop()` / `_evict_idle()`) is started lazily on first `create()` or `apply_state_update()` and evicts sessions whose `last_used_at` is older than the timeout. Sweep interval clamped to `[5, 300]` seconds. Each eviction is audited as `tool="bash_mcp_session_destroy" reason="idle_ttl_expired" freed_env_vars=N`. `bash_mcp_status.sessions` gains `{idle_timeout_s, janitor_enabled}`.
- **Audit log gzip-on-rotation** (`audit.py`, opt-in) — new env var `BASH_MCP_AUDIT_GZIP_THRESHOLD_BYTES` (default `0` = disabled). After `_rotate_if_needed`, `_gzip_pass()` walks `.1..BACKUP_COUNT` and gzips any backup whose size exceeds the threshold to `.jsonl.N.gz` (chunked copy, lazy `import gzip`). Plaintext deleted on success; kept on failure (fail-soft with stderr warning). `backup_paths()` prefers `.gz` over plaintext when both exist. Decompression is **not** implemented in v0.7 (one-way archival; use `zcat audit.jsonl.N.gz`). `bash_mcp_status.audit` gains `{gzip_threshold_bytes, gzip_enabled}`.
- **Version bump** — `__version__` in `src/bash_mcp/__init__.py` bumped from `0.6.0` to `0.7.0`.

### Tests

- **274 passing** (up from 220).
- New `tests/test_classify_tool.py` — 15 unit tests covering class routing, matched_pattern / pattern_index shape, hints, `would_execute` flags, side-effect guarantee (no execution), audit_id presence, and empty-string handling.
- New `tests/test_sessions_ttl.py` — 20 unit tests covering TTL disabled-by-default, eviction cutoff (inclusive of old, exclusive of recent), audit shape (`reason="idle_ttl_expired"`, `freed_env_vars`, `session_id`), janitor thread lifecycle, sweep interval clamping (`[5, 300]`), sweep warning on failure, status surface, and concurrent `_evict_idle` idempotence.
- New `tests/test_audit_gzip.py` — 14 unit tests reusing the `temp_audit_dir` fixture from `test_audit_rotation.py`. Covers disabled-by-default, threshold-zero, threshold-above/skip, .gz suffix replacement, gzip magic bytes (`1f 8b`), roundtrip via `gzip.open`, env-configurable threshold, oldest-first compression, fail-soft behavior (plaintext survives + stderr warning), and status surface.
- `tests/test_e2e.py` — 5 new live-server tests (`test_classify_e2e_safe_command`, `_dangerous_command`, `_reject_command`, `_does_not_execute`, `test_session_ttl_status_reflects_default_e2e`). Existing `test_status` and `test_tools_list` updated for v0.7 fields and 11-tool toolset.

### Backwards compatibility

- **All three features default to off** (env vars set to `0`). Existing callers see zero behavior change.
- `bash_run_command`, `bash_check_env`, `bash_list_binaries`, `bash_which`, `bash_mcp_status`, `bash_mcp_session_create/run/destroy/list`, `echo` — unchanged. The 6 stateless + 4 session tools from v0.6 are byte-identical.
- Audit log format unchanged. `audit.jsonl` continues to be plaintext JSONL; only opt-in `.gz` files are added for backups.
- Session contract unchanged. v0.6's "process-lifetime, explicit destroy" promise is the default.

### Compatibility notes for ops

- **`audit.jsonl.{N}.gz`** — if you set `BASH_MCP_AUDIT_GZIP_THRESHOLD_BYTES > 0`, plaintext `.N` files become `.N.gz` after rotation. Any external log shipper that expects plaintext must use `zcat` or be updated to handle gzip. Decompression on read is **not** implemented in v0.7.
- **`BASH_MCP_SESSION_IDLE_TIMEOUT_S`** — once set, sessions will be silently evicted on the next janitor sweep past their idle window. Set this only if your callers can tolerate silent session destruction; otherwise keep at `0` (v0.6 default).
- **Janitor thread** — one daemon thread (`bash-mcp-session-janitor`) is started lazily. Memory cost is negligible (~8 MB stack). The thread dies with the process.

### Deployment

```bash
cd /home/jbecerra/projects/bash-mcp
git pull            # or this commit, once pushed
systemctl --user restart bash-mcp.service   # picks up the new bash_mcp_classify tool

# Opt-in to v0.7 features (defaults stay off):
export BASH_MCP_SESSION_IDLE_TIMEOUT_S=300        # evict idle sessions after 5 min
export BASH_MCP_AUDIT_GZIP_THRESHOLD_BYTES=5242880  # gzip backups > 5 MB
# Then restart the service.
```

Verify:
```bash
curl http://127.0.0.1:54321/mcp/ ...   -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bash_mcp_classify","arguments":{"command":"sudo apt update"}}}'
# -> { "class": "dangerous", "would_execute": false, "would_execute_with_dangerous_true": true, ... }
```

## [0.6.0] — 2026-09-12

### Added

- **Stateful sessions** (`src/bash_mcp/sessions.py`) — four new tools that keep a server-side `cwd` and accumulated `env` dict across calls:
  - `bash_mcp_session_create(name?, cwd?)` → `{session_id, name, cwd, created_at, last_used_at, env_count, audit_id}`
  - `bash_mcp_session_run(session_id, command, timeout_ms?, dangerous?)` → execution result + persisted `cwd` / `env_keys`
  - `bash_mcp_session_destroy(session_id)` → `{ok, session_id, freed_env_vars, audit_id}`
  - `bash_mcp_session_list()` → array of `{session_id, name, cwd, last_used_at, env_count, env_keys}` (most-recently-used first)
- **State parsing** — best-effort regex parser extracts top-level `cd PATH`, `export VAR=value`, `unset VAR` from command text after a successful run (`exit_code == 0`). Supports `;` / `&&` / `&` chains, single / double / bareword quoted values, and `~` expansion. Multi-segment chains: last `cd` wins.
- **Per-session env cap** — default 256 vars, configurable via `BASH_MCP_SESSION_MAX_ENV_VARS`. Silently drops new distinct vars past the cap; overwriting existing keys is allowed.
- **`bash_mcp_status` extended** with `sessions.{active, max_env_per_session}` and the 4 new tool names in the `tools` array.
- **Audit integration** — `bash_mcp_session_run` writes the same shape as `bash_run_command` plus `args.session_id`. Create / destroy write compact entries via `audit.log(...)`.
- **Version bump** — `__version__` in `src/bash_mcp/__init__.py` corrected from the stale `0.1.0` to `0.6.0` (it had been frozen at v0.1 across all prior releases).
- **`executor.__all__`** — explicit re-export list added; `_convert_windows_path` and `_is_under_allowed_root` are now deliberately shared with `sessions.py` (allowlist semantics are part of the documented safety contract).

### Tests

- **220 passing** (up from 164).
- New `tests/test_sessions.py` — 51 unit tests covering:
  - create / get / destroy / list (15 cases, including Windows path conversion and invalid-cwd rejection)
  - `apply_state_update` for `cd` / `export` / `unset` (16 cases, including chained commands, quoted values, failed-command rollback, env cap, overwrite-without-counting, no-op unset)
  - 4 server tools called directly via the FastMCP `FunctionTool.fn` accessor (16 cases, including denylist parity, audit_id presence, SESSION_NOT_FOUND envelopes)
  - isolation between concurrent sessions + concurrency limit interaction
  - process-lifetime verified by spawning a fresh subprocess
- `tests/test_e2e.py` — 5 new live-server tests + existing `test_status` extended with v0.6 assertions (`sessions` block + new tool names + version `0.6.0`).

### Backwards compatibility

- `bash_run_command`, `bash_check_env`, `bash_list_binaries`, `bash_which`, `bash_mcp_status`, `echo` — **unchanged**. Zero regressions in existing 164 tests.
- Sessions are strictly opt-in. No existing call path is affected.
- `executor.run` signature unchanged.

### Limitations (documented)

- **Process-lifetime** — sessions are lost on server restart. No auto-TTL. Caller must invoke `bash_mcp_session_destroy` to free memory.
- **Parser scope** — only top-level statements on simple command chains. Heredocs, `$(...)`, function bodies, multi-line `\` continuations are NOT tracked (the subprocess still runs correctly; only state persistence is skipped).
- **Quoted export values are stored literally** — no shell expansion. `export X="$HOME"` records the literal `$HOME`; the subprocess in the same call still sees the expanded value via `bash -lc`.
- **Session IDs are 34-character UUID4 hex** (`s_<32 hex>`). No auth in v0.6 (same trust model as the rest of the server).

### Deployment

```bash
cd /home/jbecerra/projects/bash-mcp
git pull            # or this commit, once pushed
systemctl --user restart bash-mcp.service   # picks up new session tools
# verify:
curl http://127.0.0.1:54321/mcp/ ...   # see bash_mcp_status output
```

No config changes required. New env var `BASH_MCP_SESSION_MAX_ENV_VARS` is optional.

## [0.5.0] — 2026-09-12

### Added

- **`infra/install.sh --dry-run` flag** — prints what would happen without making changes. Useful for preview before first deploy or after a repo update.
- **`infra/install.sh -h/--help`** — usage info.

### Fixed (found during end-to-end install.sh test)

- **Hook JS BOM-stripping** (`infra/hooks/bash-mcp-redirect.js`) — when invoked via `wsl -d ... -- node script.js`, the harness's pipe may prepend a UTF-8 BOM. The hook now strips leading BOM and whitespace before `JSON.parse`, so the abort path fires correctly.
- **Hook MD path** (`~/.minimax/agents/mavis/hooks/bash-mcp-redirect.md`) — was pointing to `/home/jbecerra/projects/bash-mcp/hooks/bash-mcp-redirect.js` (the v0.1 path) instead of `/home/jbecerra/projects/bash-mcp/infra/hooks/bash-mcp-redirect.js` (the v0.2 path). Latent bug from v0.2; never triggered because the hook had not been invoked in production. Fixed by re-running `infra/install.sh`.
- **`install.sh` mcp.json edit step** — `python3 - <<PYEOF` does not expand bash heredoc variables when piping to `python3 -`. Now passes `WSL_IP` and `MCP_JSON` via env vars (`BASH_MCP_MCP_JSON` / `BASH_MCP_WSL_IP`) instead.

### Tests

- 164 passing (unchanged from v0.4).
- All three hook scenarios verified end-to-end: `wsl ...` (abort), `git status` (pass-through), `BASH_MCP_SKIP=1 wsl` (escape hatch).

### Backwards compatibility

No breaking changes. `--dry-run` is opt-in; default behavior is unchanged.

### Deployment

```bash
./infra/install.sh --dry-run    # preview first
./infra/install.sh              # apply
systemctl --user restart bash-mcp.service
```

## [0.4.0] — 2026-09-12

### Added (quarterly denylist review #1)

- **Hard denylist** (6 new patterns, always rejected):
  - `find ... -delete` — recursive wipe
  - `find ... -exec rm` — recursive wipe via exec
  - Fork bomb variants: `:(){ :|& };` (broader body matching)
  - `tee /dev/{sd,hd,nvme,vd}*` — block device write via tee
  - `shred` in `/etc /var /usr /boot /bin /sbin` — unrecoverable system delete
  - `cat|cp|mv` to `/dev/sdX` — block device write via file ops

- **Soft denylist** (4 new patterns, requires `dangerous=true`):
  - `rsync --delete` — destructive sync
  - `apt remove|purge|autoremove` — package removal
  - `pip uninstall` — Python package removal
  - `npm uninstall|rm|remove -g|--global` — global npm uninstall (incl. `rm` alias and `--global` flag)

- **Denylist review history block** at the top of `safety.py` listing all reviews to date (v0.1, v0.2, v0.3, v0.4). Future quarterly reviews append a line.

### Tests

- 164 passing (was 95 in v0.3).
  - 115 safety (was 46) — added 69 parametrized cases across 10 new pattern groups + 1 review-history check
  - 27 executor (unchanged)
  - 9 errors (unchanged)
  - 6 audit_rotation (unchanged)
  - 5 concurrency (unchanged)
  - 11 e2e (unchanged)

### Backwards compatibility

No breaking changes. The 10 new patterns are additive — they catch additional dangerous commands but do not change behavior for any command that was previously SAFE or DANGEROUS.

### Deployment

```bash
systemctl --user restart bash-mcp.service
```

## [0.3.0] — 2026-09-12

### Added

- **Size-based audit log rotation**: `audit.jsonl` rotates automatically when it crosses `BASH_MCP_AUDIT_MAX_BYTES` (default 25 MB). Backups kept: `BASH_MCP_BACKUP_COUNT` (default 5). Rotation is lazy (on next write after threshold crossed), thread-safe (`_AUDIT_LOCK` covers rotation + append atomically), and fail-soft.
- **Concurrency limit**: max in-flight subprocesses capped at `BASH_MCP_MAX_CONCURRENT` (default 8) via `threading.BoundedSemaphore` at the executor boundary. Excess calls queue, never drop.
- **`bash_mcp_status` extended**:
  - `audit.max_bytes`, `audit.backup_count`, `audit.backups_present`
  - `concurrency.max_concurrent`, `concurrency.active`
- Public helpers: `audit.audit_path()`, `audit.backup_paths()`, `concurrency.active()`, `concurrency.slot()`.

### Tests

- 95 passing (was 84 in v0.2).
  - 46 safety (unchanged)
  - 27 executor (unchanged)
  - 9 errors (unchanged)
  - **6 audit_rotation (new)**: create, rotate, cap at N backups, content preservation across rotations, concurrent-write JSON safety, backup listing.
  - **5 concurrency (new)**: blocks when full, active count tracks, real subprocess bounded, `BoundedSemaphore` detects bug, default is 8.
  - 11 e2e (`test_status` expanded for new fields).

### Backwards compatibility

No breaking changes. Existing audit log entries continue to work; new writes respect the size cap. Existing tool calls continue to work; new writes are bounded by the semaphore. The `bash_mcp_status` response gains new fields (additive change — old clients ignore unknown fields).

### Deployment

```bash
./infra/install.sh
systemctl --user restart bash-mcp.service
```

## [0.2.0] — 2026-09-11

### Added

- **MIT LICENSE** file (pyproject.toml already declared MIT).
- **`bash_mcp_status` tool** — read-only health/stats. Reports uptime, audit log entry count + size, Python version, process RSS, tool list.
- **`make_error_response` helper** in server.py for testable error envelopes.
- **`hint` + `documentation` fields** in every error response (FORBIDDEN_COMMAND, DANGEROUS_COMMAND_REQUIRES_OVERRIDE, INVALID_CWD, etc.).
- **cwd allowlist validation** in executor.py with Windows-style path conversion (`C:\foo` → `/mnt/c/foo`).
- **Versioned infra/ tree**: `infra/{systemd,hooks,skills}/`, `infra/install.sh`, `infra/mcp.json.snippet`. Idempotent deploy to fresh WSL/Windows.

### Changed

- Project layout: deployment files moved from repo root to `infra/` (via `git mv`).
- README + AGENTS.md updated to reference `infra/` paths.

### Tests

- 84 passing (was 55 in v0.1).
- 27 executor (was 9) — added 18 for cwd allowlist + Windows path conversion.
- 9 errors (new file `tests/test_errors.py`).
- 11 e2e (was 9) — added status + invalid_cwd hint assertions.

## [0.1.0] — 2026-09-11

### Added

- Initial release: WSL bash executor MCP server.
- Streamable-http transport on port `54321` (IANA dynamic range, defensive against collision).
- Tools:
  - `bash_run_command` (with hard/soft denylist, timeouts, output truncation, audit logging)
  - `bash_check_env`
  - `bash_list_binaries`
  - `bash_which`
- Hard denylist: `rm -rf /`, `dd of=/dev/{sd,hd,nvme,vd}*`, fork bomb, `mkfs`, `curl|bash`, `wget|bash`, `sudo rm`.
- Soft denylist: `sudo`, `kill -9`, `systemctl stop/disable/mask`, `git push --force`, `pip install`, etc. (requires `dangerous=true` to bypass).
- JSONL audit log at `~/.local/share/bash-mcp/audit.jsonl`.
- systemd user service `bash-mcp.service` (Type=forking, screen-based, `Restart=on-failure`, `RestartSec=5`).
- PreToolUse hook in MiniMax Code denies `wsl -d ... -- bash -c "..."` shell calls.
- Skill at `~/.mavis/skills/bash-mcp/SKILL.md` with trigger keywords.
- `mcp.json` entry with prescriptive description.

### Tests

- 55 passing.
  - 46 safety (parametrized denylist cases)
  - 9 executor
  - 11 e2e (live server round-trip)

### Notes

- IANA dynamic port range (49152–65535) chosen for collision avoidance.
- Windows-side mcp.json + hook + skill deployment is one-time setup per machine.
- mavis runtime registry requires manual `mavis mcp create` from PowerShell (cannot be automated from WSL).

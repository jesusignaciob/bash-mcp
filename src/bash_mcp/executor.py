"""Bash subprocess executor.

Stateless. Each call spawns a fresh `bash -lc <command>` and waits up to
`timeout_ms` for completion. Stdout and stderr are captured and truncated.

Three things this module is careful about (v1.0.1):

* **The cwd is canonicalised.** The allowlist compares resolved paths, so
  neither `..` nor a symlink can be used to step out of an allowed root.
* **The output budget is real.** The output is read incrementally and only
  a bounded amount is kept in memory; the rest is drained so the child
  never blocks on a full pipe.
* **The timeout kills the process group.** `subprocess.run(timeout=...)`
  kills only the direct child, so a backgrounded grandchild used to keep
  running after the tool had already answered.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from bash_mcp.concurrency import slot as concurrency_slot
from bash_mcp import project_allowlist


DEFAULT_TIMEOUT_MS = 30_000
MAX_TIMEOUT_MS = 600_000            # 10 min hard cap
MAX_OUTPUT_BYTES = 50_000           # truncate stdout/stderr beyond this

# How much of the output is kept in memory. The dump on disk holds at most
# this much too, so a command that prints a gigabyte cannot exhaust the
# server's memory nor fill the disk.
MAX_DUMP_BYTES = 1_000_000

# Total size allowed in the dump directory. Older dumps are purged first.
MAX_DUMP_TOTAL_BYTES = 16 * 1024 * 1024

# Where the dumps go. Overridable so it can live on a private volume.
TRUNCATION_DIR_ENV = "BASH_MCP_TRUNCATION_DIR"
TRUNCATION_DIR = Path("/tmp/bash-mcp")


# cwd allowlist — every run_command call's cwd must resolve under one of these.
# Windows-style paths (C:\foo, D:/bar) are converted to /mnt/<drive>/... before this check.
ALLOWED_CWD_ROOTS: tuple[str, ...] = (
    os.path.expanduser("~"),
    "/tmp",
    "/home",
    "/mnt/c/Users/jesus",
    "/var/tmp",
)

# Windows drive-letter path: C:, D:, etc., with either \ or / separator.
_WIN_DRIVE_RE = re.compile(r"^([A-Za-z]):[\\/](.*)$")


@dataclass
class ExecutionResult:
    stdout: str
    stderr: str
    exit_code: int
    duration_ms: int
    timed_out: bool
    truncated: bool
    truncated_full_path: str | None = None

    def to_dict(self) -> dict:
        return {
            "stdout": self.stdout,
            "stderr": self.stderr,
            "exit_code": self.exit_code,
            "duration_ms": self.duration_ms,
            "timed_out": self.timed_out,
            "truncated": self.truncated,
            "truncated_full_path": self.truncated_full_path,
        }


class BashNotFoundError(RuntimeError):
    pass


class InvalidCwdError(RuntimeError):
    pass


def _resolve_bash() -> str:
    bash = shutil.which("bash")
    if not bash:
        raise BashNotFoundError("bash not found on PATH")
    return bash


def _convert_windows_path(cwd: str) -> str:
    """Best-effort Windows-style path → WSL path.

    `C:\\Users\\foo\\bar` → `/mnt/c/Users/foo/bar`
    `D:/projects`        → `/mnt/d/projects`

    UNC paths, drive-relative paths, and `\\\\wsl$` are returned unchanged
    so the allowlist check rejects them with a clear message.
    """
    m = _WIN_DRIVE_RE.match(cwd)
    if not m:
        return cwd
    drive, rest = m.group(1).lower(), m.group(2)
    # Normalize separators to forward slashes for the WSL side.
    rest = rest.replace("\\", "/")
    return f"/mnt/{drive}/{rest}"


def _canonical(path: str) -> str:
    """The fully resolved path: `..` collapsed and symlinks followed."""
    return os.path.realpath(os.path.expanduser(str(path)))


def _is_under_allowed_root(
    cwd: str,
    effective_roots: tuple[str, ...] | None = None,
) -> bool:
    """Check whether ``cwd`` is under one of the allowed roots.

    Both sides are canonicalised first. Without that, `/home/<user>/../..`
    compared as a plain string prefix looks like it is under the home
    directory while it actually is `/`, and a symlink under an allowed
    root can point anywhere.

    Args:
        cwd: The absolute cwd to check.
        effective_roots: When provided, check against this tuple
            instead of ``ALLOWED_CWD_ROOTS``. ``executor.run`` passes
            the per-project allowlist (via
            ``project_allowlist.effective_allowed_roots``) when a
            ``.bash-mcp.toml`` is in effect for the call's start dir;
            ``None`` means "fall back to the global allowlist" (the
            pre-v0.8 behavior).
    """
    roots = effective_roots if effective_roots is not None else ALLOWED_CWD_ROOTS
    target = _canonical(cwd)
    for root in roots:
        resolved = _canonical(root)
        if target == resolved or target.startswith(resolved + "/"):
            return True
    return False


# --- the output budget ------------------------------------------------

def _truncation_dir() -> Path:
    """Where the truncated-output dumps are written."""
    override = os.environ.get(TRUNCATION_DIR_ENV)
    return Path(override) if override else TRUNCATION_DIR


def _ensure_truncation_dir() -> Path:
    """The dump directory, created private (0700)."""
    directory = _truncation_dir()
    try:
        directory.mkdir(parents=True, exist_ok=True)
        # `mkdir(mode=...)` is masked by the umask and does nothing when the
        # directory already exists, so the mode is set explicitly.
        directory.chmod(0o700)
    except OSError:
        pass
    return directory


def _purge_dumps(directory: Path) -> None:
    """Keep the dump directory under its quota, oldest files first."""
    try:
        files = [p for p in directory.iterdir() if p.is_file()]
    except OSError:
        return
    total = 0
    for path in files:
        try:
            total += path.stat().st_size
        except OSError:
            pass
    if total <= MAX_DUMP_TOTAL_BYTES:
        return
    for path in sorted(files, key=lambda p: p.stat().st_mtime):
        if total <= MAX_DUMP_TOTAL_BYTES:
            break
        try:
            size = path.stat().st_size
            path.unlink()
            total -= size
        except OSError:
            continue


def _write_private(path: Path, data: bytes) -> None:
    """Write a file that only its owner can read, from the first byte."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
    except OSError:
        try:
            os.close(fd)
        except OSError:
            pass


def _read_capped(stream, limit: int) -> tuple[bytes, int]:
    """Read a pipe, keeping at most ``limit`` bytes.

    The rest is read and discarded, so the child never blocks on a full
    pipe: the command still runs to completion, but its output cannot
    exhaust the server's memory.

    Returns ``(kept_bytes, total_bytes_seen)``.
    """
    kept = bytearray()
    total = 0
    while True:
        chunk = stream.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if len(kept) < limit:
            kept.extend(chunk[: limit - len(kept)])
    return bytes(kept), total


def _truncate(data: bytes, label: str, audit_id: str) -> tuple[str, bool, str | None]:
    """Cut the output to MAX_OUTPUT_BYTES and dump the rest to a private file."""
    if len(data) <= MAX_OUTPUT_BYTES:
        return data.decode("utf-8", errors="replace"), False, None

    directory = _ensure_truncation_dir()
    _purge_dumps(directory)
    full_path = directory / f"{audit_id}-{label}.out"
    try:
        _write_private(full_path, data)
    except OSError:
        full_path = None  # type: ignore[assignment]

    head = data[:MAX_OUTPUT_BYTES].decode("utf-8", errors="replace")
    if full_path is not None:
        suffix = (
            f"\n[truncated at {MAX_OUTPUT_BYTES} bytes; "
            f"up to {MAX_DUMP_BYTES} bytes kept at {full_path}]"
        )
    else:
        suffix = f"\n[truncated at {MAX_OUTPUT_BYTES} bytes]"
    return head + suffix, True, (str(full_path) if full_path is not None else None)


def _kill_process_group(proc: subprocess.Popen) -> None:
    """Kill the whole process group of a timed-out command.

    The command runs in its own session (`start_new_session=True`), so the
    group is the command and everything it started. Killing only the
    direct child leaves the grandchildren running.
    """
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass


def _spawn(
    bash: str,
    command: str,
    cwd_path: Path,
    env: dict[str, str],
    timeout_ms: int,
) -> tuple[int, bytes, bytes, bool]:
    """Run the command and return (exit_code, stdout, stderr, timed_out)."""
    proc = subprocess.Popen(
        [bash, "-lc", command],
        cwd=str(cwd_path),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )

    captured: dict[str, tuple[bytes, int]] = {}

    def reader(stream, key: str) -> None:
        try:
            captured[key] = _read_capped(stream, MAX_DUMP_BYTES)
        except (OSError, ValueError):
            captured[key] = (b"", 0)

    threads = [
        threading.Thread(target=reader, args=(proc.stdout, "stdout"), daemon=True),
        threading.Thread(target=reader, args=(proc.stderr, "stderr"), daemon=True),
    ]
    for thread in threads:
        thread.start()

    timed_out = False
    try:
        proc.wait(timeout=timeout_ms / 1000)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_process_group(proc)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    for thread in threads:
        thread.join(timeout=5)

    stdout = captured.get("stdout", (b"", 0))[0]
    stderr = captured.get("stderr", (b"", 0))[0]
    return proc.returncode if proc.returncode is not None else -9, stdout, stderr, timed_out


def run(
    command: str,
    cwd: str | None = None,
    timeout_ms: int = DEFAULT_TIMEOUT_MS,
    env: dict[str, str] | None = None,
    audit_id: str | None = None,
) -> ExecutionResult:
    """Execute `command` via `bash -lc`, returning a structured result.

    Raises:
        BashNotFoundError: bash binary missing.
        InvalidCwdError: cwd does not exist, is not a directory, or is not under an
            allowed root (see ALLOWED_CWD_ROOTS). Windows-style paths like
            `C:\\Users\\foo` are transparently converted to `/mnt/c/Users/foo`
            before the allowlist check.
        ValueError: timeout_ms out of range or empty command.
    """
    if not isinstance(command, str) or not command.strip():
        raise ValueError("command must be a non-empty string")
    if not (0 < timeout_ms <= MAX_TIMEOUT_MS):
        raise ValueError(f"timeout_ms must be in (0, {MAX_TIMEOUT_MS}], got {timeout_ms}")

    bash = _resolve_bash()

    # Resolve and validate cwd
    if cwd is None:
        effective_cwd = os.path.expanduser("~")
    else:
        # Step 1: convert Windows-style paths (C:\foo) to WSL (/mnt/c/foo).
        effective_cwd = _convert_windows_path(cwd)
        # Step 2: expand ~ if present.
        effective_cwd = os.path.expanduser(effective_cwd)
        # Step 3: if still not absolute (e.g. relative), make it absolute relative to HOME.
        if not os.path.isabs(effective_cwd):
            effective_cwd = os.path.abspath(
                os.path.join(os.path.expanduser("~"), effective_cwd)
            )

    # Step 4: allowlist check — BEFORE the existence check so we fail fast
    # with a clear message instead of "No such file or directory".
    # v0.8: per-project allowlist via .bash-mcp.toml. Walks up from
    # effective_cwd looking for the config; merges (extend) or replaces
    # the global roots. None = no project TOML = fall back to global.
    effective_roots = project_allowlist.effective_allowed_roots(
        effective_cwd, ALLOWED_CWD_ROOTS
    )
    # Step 5: canonicalise. `..` is collapsed and symlinks are followed, so
    # the allowlist compares the path the command will really run in.
    resolved_cwd = _canonical(effective_cwd)
    if not _is_under_allowed_root(resolved_cwd, effective_roots):
        if effective_roots is None:
            allowed_msg = ", ".join(ALLOWED_CWD_ROOTS)
        else:
            allowed_msg = ", ".join(effective_roots)
        raise InvalidCwdError(
            f"cwd not under an allowed root: {resolved_cwd}; "
            f"allowed: {allowed_msg}"
        )

    # Step 6: existence + is_dir check.
    cwd_path = Path(resolved_cwd)
    if not cwd_path.exists():
        raise InvalidCwdError(f"cwd does not exist: {resolved_cwd}")
    if not cwd_path.is_dir():
        raise InvalidCwdError(f"cwd is not a directory: {resolved_cwd}")

    # Build env: inherit + caller additions (caller wins)
    full_env = os.environ.copy()
    if env:
        for k, v in env.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise ValueError(f"env keys/values must be strings, got {k!r}: {v!r}")
            full_env[k] = v

    audit_id = audit_id or uuid.uuid4().hex
    started = time.monotonic()
    try:
        with concurrency_slot():
            exit_code, raw_stdout, raw_stderr, timed_out = _spawn(
                bash, command, cwd_path, full_env, timeout_ms
            )
        duration_ms = int((time.monotonic() - started) * 1000)
        stdout, stdout_truncated, stdout_full = _truncate(
            raw_stdout, "stdout", audit_id
        )
        stderr, stderr_truncated, stderr_full = _truncate(
            raw_stderr, "stderr", audit_id
        )
        truncated = stdout_truncated or stderr_truncated
        full_path = stdout_full or stderr_full
        return ExecutionResult(
            stdout=stdout,
            stderr=stderr,
            exit_code=exit_code,
            duration_ms=duration_ms,
            timed_out=timed_out,
            truncated=truncated,
            truncated_full_path=full_path,
        )
    except subprocess.TimeoutExpired:
        # Defensive: _spawn handles the timeout itself, but keep the branch so
        # a timeout never escapes as an exception.
        duration_ms = int((time.monotonic() - started) * 1000)
        return ExecutionResult(
            stdout="",
            stderr="",
            exit_code=-9,
            duration_ms=duration_ms,
            timed_out=True,
            truncated=False,
            truncated_full_path=None,
        )


# Explicit re-export list. v0.6 added the two underscore-prefixed helpers
# so that `bash_mcp.sessions` can reuse the allowlist + path conversion
# semantics without copying the logic.
__all__ = [
    "ALLOWED_CWD_ROOTS",
    "DEFAULT_TIMEOUT_MS",
    "MAX_TIMEOUT_MS",
    "MAX_OUTPUT_BYTES",
    "MAX_DUMP_BYTES",
    "BashNotFoundError",
    "InvalidCwdError",
    "ExecutionResult",
    "run",
    # v0.6 — re-exported for sessions.py to reuse allowlist semantics:
    "_convert_windows_path",
    "_is_under_allowed_root",
]

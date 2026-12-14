"""Append-only JSONL audit log with size-based rotation.

Each entry is a single JSON object written in one write() call. On Linux,
writes smaller than PIPE_BUF (4KB) are atomic, so concurrent appenders
won't corrupt the file.

When the file exceeds MAX_AUDIT_BYTES, it is rotated to audit.jsonl.1,
the previous .1 becomes .2, etc., and the oldest (.BACKUP_COUNT) is deleted.
Rotation is lazy (happens on the next write after the size threshold is
crossed) and guarded by a single lock so rotation + append are atomic.

Location: $XDG_DATA_HOME/bash-mcp/audit.jsonl  (default ~/.local/share/bash-mcp/audit.jsonl)
"""

from __future__ import annotations

import errno
import hashlib
import json
import gzip
import os
import sys
import threading
import time
import uuid
from pathlib import Path

try:
    import fcntl
except ImportError:  # non-POSIX: single-writer assumption, no cross-process lock
    fcntl = None


# Defaults overridable via env. Module-level so tests can monkeypatch.
MAX_AUDIT_BYTES: int = int(os.environ.get("BASH_MCP_AUDIT_MAX_BYTES", str(25 * 1024 * 1024)))
BACKUP_COUNT: int = int(os.environ.get("BASH_MCP_AUDIT_BACKUP_COUNT", "5"))

# v1.0.2: fail-closed audit. When enabled, a failed audit write RAISES
# AuditWriteError instead of warn-and-continue, and the executor tools
# refuse to run the command (an unaudited execution is exactly what an
# attacker wants). Default off: the historical fail-soft behaviour.
#
# The EMPTY value is falsy too: `export BASH_MCP_AUDIT_FAIL_CLOSED=` is
# the usual way to "unset" a variable, and enabling fail-closed on it
# would be the opposite of what the operator expects.
_FALSY = {"", "0", "false", "no", "off"}


def _fail_closed_enabled(value: str | None) -> bool:
    """Resolve a BASH_MCP_AUDIT_FAIL_CLOSED value into a boolean.

    Exposed as a helper because FAIL_CLOSED is read once at import time:
    the resolution rule has to be testable on its own.
    """
    if value is None:
        return False
    return value.strip().lower() not in _FALSY


FAIL_CLOSED: bool = _fail_closed_enabled(os.environ.get("BASH_MCP_AUDIT_FAIL_CLOSED"))


class AuditWriteError(RuntimeError):
    """The audit log could not be written (fail-closed mode only)."""

# v0.7: gzip-on-rotation. When a rotated backup exceeds this size, it
# is gzipped to .jsonl.N.gz and the plaintext is deleted.
#
# v0.10: the default is 1 MiB (was 0 = disabled), so the gzip pass
# actually runs out of the box instead of silently doing nothing. Set
# `BASH_MCP_AUDIT_GZIP_THRESHOLD_BYTES=0` to opt out and keep the
# plaintext-only rotation behavior.
# `bash_mcp_audit_read` (v0.7.1) reads both variants transparently.
DEFAULT_GZIP_THRESHOLD_BYTES: int = 1024 * 1024
GZIP_THRESHOLD_BYTES: int = int(
    os.environ.get("BASH_MCP_AUDIT_GZIP_THRESHOLD_BYTES", str(DEFAULT_GZIP_THRESHOLD_BYTES))
)

# Hard limits on a single read-back. The log can reach MAX_AUDIT_BYTES
# (25 MB by default): a caller asking for max_entries=10**9 would
# otherwise pull the whole file into memory and return it in one response.
MAX_READ_ENTRIES: int = int(os.environ.get("BASH_MCP_AUDIT_MAX_READ_ENTRIES", "5000"))
MIN_READ_ENTRIES: int = 1

# File permissions (hardening): the audit log records command arguments
# and environment data, so neither the log, nor its archives, nor the
# directory holding them may be readable by other local users.
_DIR_MODE = 0o700
_FILE_MODE = 0o600

# Thread-safety: FastMCP runs tools in a thread pool; multiple threads may
# call log() concurrently. One lock guards both rotation and append.
_AUDIT_LOCK = threading.Lock()


def _audit_path() -> Path:
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else Path.home() / ".local" / "share"
    return base / "bash-mcp" / "audit.jsonl"


_AUDIT_FILE: Path | None = None


def _chmod(path: Path, mode: int) -> None:
    """Best-effort chmod. Never raises: hardening must not break the log."""
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _harden_backups(path: Path) -> None:
    """Tighten every existing backup to 0600.

    Rotation only renames files (which preserves their mode), but the
    archives written by an older version - and the gzip pass - may still
    be world-readable.
    """
    for n in range(1, BACKUP_COUNT + 1):
        for suffix in ("", ".gz"):
            candidate = path.with_suffix(path.suffix + f".{n}{suffix}")
            if candidate.exists():
                _chmod(candidate, _FILE_MODE)


def _ensure_path() -> Path:
    """Resolve the audit log path, creating the parent dir on first call."""
    global _AUDIT_FILE
    if _AUDIT_FILE is None:
        p = _audit_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        # mkdir() applies the umask (0755 by default); the data dir holds
        # the audit log and the session store, so keep it owner-only.
        _chmod(p.parent, _DIR_MODE)
        _AUDIT_FILE = p
    return _AUDIT_FILE


def audit_path() -> Path:
    """Public accessor for the canonical audit log path."""
    return _ensure_path()


def backup_paths() -> list[Path]:
    """Return paths of existing backups (.jsonl.N or .jsonl.N.gz).

    v0.7: prefers .gz over plaintext when both exist (gzip supersedes).
    """
    p = _ensure_path()
    _harden_backups(p)
    out: list[Path] = []
    for n in range(1, BACKUP_COUNT + 1):
        gz = p.with_suffix(p.suffix + f".{n}.gz")
        pt = p.with_suffix(p.suffix + f".{n}")
        if gz.exists():
            out.append(gz)
        elif pt.exists():
            out.append(pt)
    return out


def _rotate_if_needed(path: Path) -> bool:
    """Rotate the audit log if it exceeds MAX_AUDIT_BYTES.

    Naming: audit.jsonl -> audit.jsonl.1, .1 -> .2, ..., .N -> deleted.
    Must be called with _AUDIT_LOCK held. Returns True when the current
    file was rotated away (the caller then restarts the hash chain).

    If the rename fails (e.g., another writer has the file open on Windows),
    the OSError propagates to log() which catches it and prints to stderr.
    The next log() call will retry rotation.
    """
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return False
    if size < MAX_AUDIT_BYTES:
        return False

    # Drop the oldest backup, in BOTH variants (plaintext + gzip).
    for suffix in ("", ".gz"):
        oldest = path.with_suffix(path.suffix + f".{BACKUP_COUNT}{suffix}")
        if oldest.exists():
            oldest.unlink()
    # Shift backups: .N-1 -> .N, ..., .1 -> .2 — in BOTH variants.
    #
    # v0.10 fix: the shift used to rename only the PLAINTEXT backups, so
    # an already-gzipped backup (`audit.jsonl.N.gz`) kept its index — and
    # the next gzip pass wrote a fresh `audit.jsonl.1.gz` over it. Net
    # effect: with gzip enabled, every rotation destroyed the oldest
    # backup. Both variants must shift, or the archives pile up on one
    # index and overwrite each other.
    for n in range(BACKUP_COUNT - 1, 0, -1):
        for suffix in ("", ".gz"):
            src = path.with_suffix(path.suffix + f".{n}{suffix}")
            if src.exists():
                dst = path.with_suffix(path.suffix + f".{n + 1}{suffix}")
                src.rename(dst)
    # Current -> .1
    backup1 = path.with_suffix(path.suffix + ".1")
    path.rename(backup1)

    # v0.7 gzip pass — opt-in (only runs when GZIP_THRESHOLD_BYTES > 0).
    # Walks .1..BACKUP_COUNT and gzips any backup whose size exceeds the
    # threshold. Plaintext is deleted after a successful gzip; on failure
    # the plaintext is kept (fail-soft).
    if GZIP_THRESHOLD_BYTES > 0:
        _gzip_pass(path)

    # The shift preserved the mode of the renamed files, but archives
    # written by an older version (or by the gzip pass) may be loose.
    _harden_backups(path)
    return True


def _truncate_back(fd: int, size: int | None) -> None:
    """Undo a partial write: truncate the file back to its previous size.

    Best-effort on purpose - a rollback that fails must not hide the
    original write error, and the write error is the one the caller has
    to act on.
    """
    if size is None:
        return
    try:
        os.ftruncate(fd, size)
    except OSError:
        pass


def _write_all(fd: int, data: bytes) -> None:
    """Write EVERY byte of `data` to `fd`, or fail.

    os.write() may write fewer bytes than requested (ENOSPC, EINTR)
    WITHOUT raising. Its return value used to be discarded, so a partial
    write looked exactly like a successful audit: the command ran
    unaudited, and the TRUNCATED line stayed in the log with the next
    entry appended to it - one corrupt line swallowing the record that
    followed.

    So a short write is a WRITE ERROR (fail-closed turns it into
    AuditWriteError and the command is refused), and the bytes already
    written are rolled back, leaving the log with complete lines only.

    A write that makes NO progress (0 bytes) is an error too: looping on
    it would hang the server forever.
    """
    view = memoryview(data)
    written_total = 0
    try:
        size_before = os.fstat(fd).st_size
    except OSError:
        size_before = None
    try:
        while written_total < len(view):
            written = os.write(fd, view[written_total:])
            if written <= 0:
                raise OSError(errno.ENOSPC, "audit write made no progress")
            written_total += written
    except OSError:
        _truncate_back(fd, size_before)
        raise


def _append_locked(path: Path, entry: dict) -> None:
    """Serialize + chain + append. Called with _AUDIT_LOCK held.

    An advisory flock covers the tail-read and the append, so several
    processes writing the same log chain correctly against each other (a
    memoised in-memory hash would silently fork the chain the moment
    another process appended).

    The tail is read from the SAME descriptor the write goes to. Reading
    it BY NAME opened a second descriptor: a rotation happening in
    between (audit.jsonl -> audit.jsonl.1) made the tail come from the
    NEW file while the write landed in the renamed inode, so the chain
    of the rotated backup was wrong and the verifier reported a tampering
    that never happened.
    """
    # O_RDWR (not O_WRONLY): the tail is read back from THIS descriptor
    # with pread(), so it has to be readable.
    fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT, _FILE_MODE)
    try:
        os.fchmod(fd, _FILE_MODE)
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            prev = _tail_chain_fd(fd)
            try:
                chained = dict(entry)
                chained["chain"] = chain_of(prev, entry)
                line = json.dumps(chained, ensure_ascii=False, separators=(",", ":"))
            except (TypeError, ValueError):
                # An unserialisable entry must still land in the log
                # (fail-soft): write a minimal fallback WITHOUT a chain.
                fallback = {
                    "audit_fallback": True,
                    "ts": now_ts(),
                    "error": f"entry not serialisable: {entry!r}",
                }
                line = json.dumps(fallback, separators=(",", ":"))
            # O_APPEND plus a single write keeps the line atomic (PIPE_BUF).
            # _write_all loops over short writes and rolls a partial one
            # back, so a truncated line can never swallow the next entry.
            _write_all(fd, (line + "\n").encode("utf-8"))
        finally:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _gzip_pass(path: Path) -> None:
    """Gzip any plaintext backup whose size exceeds GZIP_THRESHOLD_BYTES.

    Called from _rotate_if_needed with _AUDIT_LOCK held. Uses chunked
    copy so backups up to tens of MB don't load fully into memory.
    Failures are isolated per backup: a failed gzip keeps the plaintext
    and prints a warning to stderr; the rest of the sweep continues.
    """
    if GZIP_THRESHOLD_BYTES <= 0:
        return
    # gzip already imported at module top

    for n in range(1, BACKUP_COUNT + 1):
        backup = path.with_suffix(path.suffix + f".{n}")
        if not backup.exists():
            continue
        try:
            backup_size = backup.stat().st_size
        except FileNotFoundError:
            continue
        if backup_size < GZIP_THRESHOLD_BYTES:
            continue

        gz_path = backup.with_suffix(backup.suffix + ".gz")
        if gz_path.exists():
            # Never destroy an existing archive. Both files stay on disk
            # (the plaintext is left uncompressed and the warning says
            # so) — overwriting would silently destroy a generation.
            print(
                f"[bash-mcp audit] WARN: {gz_path.name} already exists - "
                f"keeping it and the plaintext backup {backup.name}",
                file=sys.stderr,
            )
            continue
        try:
            with backup.open("rb") as f_in, \
                 gzip.open(gz_path, "wb", compresslevel=6) as f_out:
                while True:
                    chunk = f_in.read(64 * 1024)
                    if not chunk:
                        break
                    f_out.write(chunk)
            # gzip.open() creates the archive with the default umask
            # (0644): it holds the same content as the plaintext log.
            _chmod(gz_path, _FILE_MODE)
            backup.unlink()
        except OSError as e:
            print(
                f"[bash-mcp audit] WARN: gzip failed for {backup}: {e}",
                file=sys.stderr,
            )
            if gz_path.exists():
                try:
                    gz_path.unlink()
                except OSError:
                    pass


def read_backup_path(n: int) -> Path | None:
    """Resolve backup N: prefer .jsonl.N.gz, fall back to .jsonl.N.

    Args:
        n: 0 = current `audit.jsonl`; 1..N = rotated backups.

    Returns:
        Path to the existing file, or None if no such backup.
    """
    p = _ensure_path()
    _harden_backups(p)
    if n == 0:
        return p if p.exists() else None
    for suffix in (f".{n}.gz", f".{n}"):
        candidate = p.with_suffix(p.suffix + suffix)
        if candidate.exists():
            return candidate
    return None


def clamp_max_entries(max_entries: int) -> int:
    """Clamp a caller-supplied entry limit into [1, MAX_READ_ENTRIES].

    Exposed so a caller (e.g. the `bash_mcp_audit_read` tool) can report
    the effective limit without re-implementing the rule.
    """
    try:
        requested = int(max_entries)
    except (TypeError, ValueError):
        return MAX_READ_ENTRIES
    return max(MIN_READ_ENTRIES, min(requested, MAX_READ_ENTRIES))


def read_backup(
    n: int,
    max_entries: int = 1000,
    tool_filter: str | None = None,
) -> list[dict]:
    """Read audit entries from backup N.

    Args:
        n: 0 = current; 1..BACKUP_COUNT = rotated. Returns [] if no
            such backup exists.
        max_entries: hard cap (default 1000). Stops reading after this
            many lines even if more are available. The effective limit is
            clamped to [1, MAX_READ_ENTRIES] (see `clamp_max_entries`).
        tool_filter: optional; only include entries whose "tool" matches.

    Returns:
        List of decoded JSON dicts, in file order (oldest first).

    Decompresses .gz transparently. Fail-soft: malformed lines are
    skipped (with a stderr warning) rather than raising — an audit log
    reader must never block other operations.
    """
    path = read_backup_path(n)
    if path is None:
        return []
    is_gz = path.suffix == ".gz"
    if is_gz:
        opener = gzip.open
    else:
        opener = lambda p, mode: open(p, mode, encoding="utf-8")
    limit = clamp_max_entries(max_entries)
    entries: list[dict] = []
    try:
        with opener(path, "rt") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError as e:
                    print(
                        f"[bash-mcp audit] WARN: malformed line in {path.name}: {e}",
                        file=sys.stderr,
                    )
                    continue
                if tool_filter is not None and entry.get("tool") != tool_filter:
                    continue
                entries.append(entry)
                if len(entries) >= limit:
                    break
    except OSError as e:
        print(f"[bash-mcp audit] WARN: could not read {path}: {e}", file=sys.stderr)
    return entries


def new_audit_id() -> str:
    return f"{time.strftime('%Y-%m-%dT%H:%M:%S')}-{uuid.uuid4().hex[:8]}"


def now_ts() -> str:
    """The timestamp an audit entry is written with.

    v1.0.2: several tools used to derive `ts` from `audit_id.split('-')[0]`,
    which yields just the YEAR ("2026") because the id starts with a date.
    Entries written through this helper carry a full parseable timestamp.
    """
    return time.strftime("%Y-%m-%dT%H:%M:%S")


# --- the tamper-evidence chain (v1.0.2) ---
#
# Every entry carries `chain`: a short hash over the PREVIOUS entry's chain
# plus this entry's canonical form (every field except `chain` itself,
# sorted keys). Editing or removing an entry breaks every chain after it.
# The chain is PER FILE: rotation starts a fresh genesis, so each backup is
# independently verifiable (see infra/scripts/verify_audit.py).
#
# The previous chain is ALWAYS read from the file's tail, never kept in
# memory: several processes can append to the same log (the server and a
# test process, two server instances), and a memoised hash would silently
# fork the chain the moment another process appended. The tail read and
# the append happen under an advisory flock, so concurrent writers chain
# against each other instead of racing.

_CHAIN_LENGTH = 16
_CHAIN_GENESIS = "0" * _CHAIN_LENGTH

# How much of the file is read at a time while looking for the last
# entry. The window GROWS: one entry can be much bigger than one chunk
# (it embeds the command line), and a fixed window that was too small
# silently reseeded the chain.
_TAIL_CHUNK_BYTES = 65536


def chain_of(prev: str, entry: dict) -> str:
    """The chain value for ``entry`` given the previous chain.

    Canonical form: every key except `chain`, sorted, compact separators —
    the exact same serialisation the offline verifier computes.
    """
    core = {k: v for k, v in entry.items() if k != "chain"}
    canonical = json.dumps(core, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((prev + canonical).encode("utf-8")).hexdigest()[:_CHAIN_LENGTH]


def _tail_chain_fd(fd: int) -> str:
    """The chain value of the last CHAINED entry in the file behind `fd`.

    Reads BACKWARDS, in growing chunks, until it finds a COMPLETE line.
    The log can be tens of MB and this runs once per append, so a fixed
    window would be cheap - but a single entry embeds the command line
    and can be much bigger than any fixed window. A window that was too
    small made the chain silently reseed at genesis, and the verifier
    then reported a tampering that never happened.

    The tail comes from the DESCRIPTOR, not from the path: a rotation
    that renames the file between the open and the read must not move
    the chain of the entry that is about to be written.

    An entry WITHOUT a chain does NOT move the chain: it is skipped and
    the search continues backwards for the last CHAINED entry. The
    offline verifier treats such an entry as "historical, does not move
    the chain" too, and the writer must agree with it - otherwise a
    single unchained entry (the `audit_fallback` line written for a
    non-serialisable entry) resets the chain to genesis and the verifier
    reports a FALSE tampering. Only a file with no chained entry at all
    seeds the chain at genesis.
    """
    try:
        size = os.fstat(fd).st_size
    except OSError:
        return _CHAIN_GENESIS
    if size == 0:
        return _CHAIN_GENESIS
    position = size
    buffer = b""
    while position > 0:
        read_size = min(_TAIL_CHUNK_BYTES, position)
        position -= read_size
        chunk = os.pread(fd, read_size, position)
        if not chunk:
            break
        buffer = chunk + buffer
        # Two newlines mean there is at least one complete line before
        # the final one. At the start of the file there is nothing more
        # to read.
        if buffer.count(b"\n") >= 2 or position == 0:
            break
    parts = buffer.split(b"\n")

    # parts[-1] is the empty string after the final newline, or a PARTIAL
    # line from a write that did not finish: either way it is not a
    # complete entry, so it is dropped.
    for raw in reversed(parts[:-1]):
        raw = raw.strip()
        if not raw:
            continue
        try:
            entry = json.loads(raw.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            continue
        if not isinstance(entry, dict):
            continue
        chain = entry.get("chain")
        if isinstance(chain, str) and len(chain) == _CHAIN_LENGTH:
            return chain
        # No chain: this entry does NOT move the chain. Keep looking
        # backwards for the last CHAINED entry - only a file with no
        # chained entry at all seeds the chain at genesis.
    return _CHAIN_GENESIS


def _tail_chain(path: Path) -> str:
    """The chain value of the file's last CHAINED entry, or genesis.

    Reads the file BY NAME, so it follows the PATH, not an inode: use
    `_tail_chain_fd` when the caller already holds the descriptor (the
    append path does, so the tail and the write always refer to the
    same file even if the log is rotated in between).
    """
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return _CHAIN_GENESIS
    try:
        return _tail_chain_fd(fd)
    finally:
        os.close(fd)


def log(entry: dict) -> None:
    """Append a single audit entry, rotating first if needed.

    Fail-soft: any I/O error goes to stderr (never blocks the tool call).
    With `BASH_MCP_AUDIT_FAIL_CLOSED=1` the error instead raises
    `AuditWriteError`, so a caller that is about to EXECUTE something can
    refuse to do it unaudited.

    Thread-safe: one in-process lock guards rotation + append, and the
    append itself takes an advisory flock so several PROCESSES writing the
    same log chain correctly against each other. Each entry carries
    `chain` (see `chain_of`); a rotation restarts the chain so every file
    verifies on its own.
    """
    try:
        with _AUDIT_LOCK:
            path = _ensure_path()
            _rotate_if_needed(path)
            _append_locked(path, entry)
    except OSError as e:
        if FAIL_CLOSED:
            raise AuditWriteError(f"audit log not writable: {e}") from e
        print(f"[bash-mcp audit] WARN: failed to write audit log: {e}", file=sys.stderr)


def log_command(
    *,
    tool: str,
    args: dict,
    classification: dict,
    exit_code: int,
    duration_ms: int,
    stdout_bytes: int,
    stderr_bytes: int,
    timed_out: bool,
    truncated: bool,
    audit_id: str | None = None,
) -> str:
    """Convenience wrapper for command-execution audit entries."""
    aid = audit_id or new_audit_id()
    log({
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "audit_id": aid,
        "tool": tool,
        "args": args,
        "classification": classification,
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "stdout_bytes": stdout_bytes,
        "stderr_bytes": stderr_bytes,
        "timed_out": timed_out,
        "truncated": truncated,
    })
    return aid

"""Concurrency limiter for subprocess execution.

FastMCP 2.7.0 runs sync tools in a thread pool (anyio.to_thread), so we use
a threading.BoundedSemaphore to bound the number of concurrent subprocess
spawns. The semaphore is process-global (module-level).

Configured via BASH_MCP_MAX_CONCURRENT env var (default 8). The value
is sanitised at import time: it is always >= 1 (0 would deadlock every
tool call, a negative value would raise at import) and a non-integer
value falls back to the default with a warning instead of crashing the
server.

Usage:
    from bash_mcp.concurrency import slot

    with slot():
        subprocess.run([...])
"""

from __future__ import annotations

import os
import sys
import threading

DEFAULT_MAX_CONCURRENT = 8
MIN_MAX_CONCURRENT = 1


def _resolve_max_concurrent() -> int:
    """Resolve ``MAX_CONCURRENT`` from the environment, fail-safe.

    * unset → the default (``8``).
    * a non-integer (e.g. ``"abc"``) → the default (``8``) plus a
      stderr warning. Raising ``ValueError`` at import time would make
      the server unstartable over a typo in a config value.
    * a value below ``1`` → clamped to ``1``. A semaphore with ``0``
      permits blocks forever in ``acquire()`` (every tool call would
      hang with no timeout and no error) and a negative value raises
      ``ValueError`` at import time.
    """
    raw = os.environ.get("BASH_MCP_MAX_CONCURRENT")
    if raw is None:
        return DEFAULT_MAX_CONCURRENT
    try:
        value = int(raw.strip())
    except ValueError:
        print(
            f"[bash-mcp concurrency] WARN: BASH_MCP_MAX_CONCURRENT={raw!r} is "
            f"not an integer. Using the default ({DEFAULT_MAX_CONCURRENT}).",
            file=sys.stderr,
        )
        return DEFAULT_MAX_CONCURRENT
    if value < MIN_MAX_CONCURRENT:
        print(
            f"[bash-mcp concurrency] WARN: BASH_MCP_MAX_CONCURRENT={value} is "
            f"below the minimum of {MIN_MAX_CONCURRENT}. Clamping to "
            f"{MIN_MAX_CONCURRENT}.",
            file=sys.stderr,
        )
        return MIN_MAX_CONCURRENT
    return value


MAX_CONCURRENT: int = _resolve_max_concurrent()

# BoundedSemaphore detects bugs: releases > acquires raise ValueError.
_LIMIT = threading.BoundedSemaphore(MAX_CONCURRENT)

# Best-effort counter for status reporting. Guarded by _ACTIVE_LOCK.
_ACTIVE = 0
_ACTIVE_LOCK = threading.Lock()


class slot:
    """Context manager: `with concurrency.slot(): ...` blocks if at capacity."""

    def __enter__(self) -> "slot":
        global _ACTIVE
        _LIMIT.acquire()
        with _ACTIVE_LOCK:
            _ACTIVE += 1
        return self

    def __exit__(self, *exc) -> bool:
        global _ACTIVE
        with _ACTIVE_LOCK:
            _ACTIVE -= 1
        _LIMIT.release()
        return False


def active() -> int:
    """Approximate number of currently-held slots. Read-only."""
    with _ACTIVE_LOCK:
        return _ACTIVE

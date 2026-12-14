"""Unit tests for the concurrency limiter."""

from __future__ import annotations

import contextlib
import importlib
import os
import threading
import time

import pytest

from bash_mcp import concurrency
from bash_mcp.executor import run as exec_run


def _reset_limit(n: int) -> None:
    """Reset the module-level semaphore + counter to a known size.

    Tests mutate global state; this helper keeps each test isolated.
    """
    concurrency._LIMIT = threading.BoundedSemaphore(n)
    concurrency._ACTIVE = 0
    concurrency._ACTIVE_LOCK = threading.Lock()


def test_slot_blocks_when_full():
    """With limit=2, only 2 workers should be in-flight simultaneously."""
    _reset_limit(2)
    entered: list[int] = []
    lock = threading.Lock()

    barrier = threading.Event()

    def worker(i: int) -> None:
        with concurrency.slot():
            with lock:
                entered.append(i)
            # Sleep briefly so we can observe concurrency
            barrier.wait(timeout=0.5)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(5)]
    for t in threads:
        t.start()
    # Give the first 2 a moment to enter
    time.sleep(0.05)
    assert len(entered) <= 2, f"expected ≤ 2 in-flight, got {len(entered)}"
    barrier.set()
    for t in threads:
        t.join(timeout=2.0)
    assert len(entered) == 5


def test_active_count_tracks():
    _reset_limit(4)
    assert concurrency.active() == 0
    with concurrency.slot():
        assert concurrency.active() == 1
        with concurrency.slot():
            assert concurrency.active() == 2
        assert concurrency.active() == 1
    assert concurrency.active() == 0


def test_executor_respects_limit():
    """Real subprocess calls should be bounded by the semaphore.

    Measured by the PEAK number of workers running at the same time,
    not by wall-clock time: a timing bound depends on the machine (a
    loaded CI runner took 1.4s where the workstation took 0.2s) and it
    says nothing about what the semaphore guarantees.
    """
    _reset_limit(3)

    # Sample the module's own counter (`concurrency.active()` counts the
    # slots HELD), which is exactly what the semaphore promises. Counting
    # the threads around exec_run() would also count the ones waiting
    # for a slot.
    peak = {"value": 0}
    stop = threading.Event()

    def monitor() -> None:
        while not stop.is_set():
            peak["value"] = max(peak["value"], concurrency.active())
            time.sleep(0.01)

    watcher = threading.Thread(target=monitor, daemon=True)
    watcher.start()
    try:
        threads = [
            threading.Thread(target=lambda: exec_run("sleep 0.2")) for _ in range(6)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30.0)
    finally:
        stop.set()
        watcher.join(timeout=2.0)

    assert peak["value"] <= 3, (
        f"the semaphore let {peak['value']} calls hold a slot at once (limit is 3)"
    )
    assert peak["value"] >= 2, (
        f"the semaphore serialised everything (peak={peak['value']}); "
        f"it should let a few run in parallel"
    )


def test_bounded_semaphore_detects_bug():
    """Releasing without acquire raises ValueError (catches bugs)."""
    _reset_limit(1)
    with pytest.raises(ValueError):
        concurrency._LIMIT.release()


def test_max_concurrent_default_is_eight():
    """Default MAX_CONCURRENT is 8 (per design decision)."""
    assert concurrency.MAX_CONCURRENT == 8


# --- BASH_MCP_MAX_CONCURRENT hardening (v0.8.1) ---
#
# MAX_CONCURRENT is read at import time, so these tests reload the
# module with a patched environment variable and restore the original
# state afterwards.


@contextlib.contextmanager
def _reloaded_concurrency(value: str | None):
    """Reload `bash_mcp.concurrency` with BASH_MCP_MAX_CONCURRENT patched.

    `value=None` means "unset the variable". The original env value and
    the module state are restored on the way out, even if the reload
    raises (which is exactly what a non-integer value used to do).
    """
    old = os.environ.get("BASH_MCP_MAX_CONCURRENT")
    try:
        if value is None:
            os.environ.pop("BASH_MCP_MAX_CONCURRENT", None)
        else:
            os.environ["BASH_MCP_MAX_CONCURRENT"] = value
        yield importlib.reload(concurrency)
    finally:
        if old is None:
            os.environ.pop("BASH_MCP_MAX_CONCURRENT", None)
        else:
            os.environ["BASH_MCP_MAX_CONCURRENT"] = old
        importlib.reload(concurrency)


def _slot_is_acquirable(mod, timeout: float = 2.0) -> bool:
    """True if a slot can be acquired within `timeout` (False == deadlock)."""
    acquired = threading.Event()

    def worker() -> None:
        with mod.slot():
            acquired.set()

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    return acquired.wait(timeout)


def test_zero_max_concurrent_is_clamped_to_one() -> None:
    """BASH_MCP_MAX_CONCURRENT=0 must not deadlock every tool call.

    A semaphore with zero permits blocks in acquire() forever, so every
    tool call would hang with no timeout and no error.
    """
    with _reloaded_concurrency("0") as mod:
        assert mod.MAX_CONCURRENT == 1
        assert _slot_is_acquirable(mod)


def test_negative_max_concurrent_is_clamped_to_one() -> None:
    """A negative value must be clamped, not raise ValueError at import."""
    with _reloaded_concurrency("-4") as mod:
        assert mod.MAX_CONCURRENT == 1
        assert _slot_is_acquirable(mod)


def test_non_integer_max_concurrent_falls_back_to_default(capsys) -> None:
    """A non-integer value must not break the import: default 8 + warning."""
    with _reloaded_concurrency("not-a-number") as mod:
        assert mod.MAX_CONCURRENT == 8
        err = capsys.readouterr().err
        assert "WARN" in err
        assert "BASH_MCP_MAX_CONCURRENT" in err

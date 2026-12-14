"""Unit tests for the v1.0.2 audit hardening: hash chain, ts fix, fail-closed.

The hash chain makes the audit log tamper-evident: every entry carries a
short hash over the previous entry's chain plus its own canonical form.
The chain is PER FILE — a rotation restarts at genesis, so every backup
verifies on its own. The ts fix gives inline entries a full timestamp
(the old code derived `ts` from `audit_id.split("-")[0]`, which is just
the year). Fail-closed mode turns a failed audit write into a refusal to
execute instead of a stderr warning.
"""

from __future__ import annotations

import errno
import importlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from bash_mcp import audit


@pytest.fixture
def temp_audit_dir(monkeypatch, tmp_path):
    """A clean audit directory with the chain state reset."""
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.setattr(audit, "_AUDIT_FILE", None)
    monkeypatch.setattr(audit, "MAX_AUDIT_BYTES", 25 * 1024 * 1024)
    monkeypatch.setattr(audit, "GZIP_THRESHOLD_BYTES", 0)
    monkeypatch.setattr(audit, "FAIL_CLOSED", False)
    return tmp_path / "bash-mcp" / "audit.jsonl"


def _entries(path: Path) -> list[dict]:
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]


# --- 1. the chain is written and verifies ---

def test_chain_is_written(temp_audit_dir):
    audit.log({"tool": "t", "n": 1})
    entry = _entries(temp_audit_dir)[0]
    assert isinstance(entry.get("chain"), str)
    assert len(entry["chain"]) == 16


def test_chain_verifies_end_to_end(temp_audit_dir):
    for i in range(5):
        audit.log({"tool": "t", "i": i, "nested": {"k": [i, "x"]}})
    prev = "0" * 16
    for entry in _entries(temp_audit_dir):
        assert audit.chain_of(prev, entry) == entry["chain"]
        prev = entry["chain"]


def test_tampering_breaks_the_chain(temp_audit_dir):
    audit.log({"tool": "t", "value": "original"})
    audit.log({"tool": "t", "value": "second"})
    lines = temp_audit_dir.read_text().splitlines()
    tampered = lines[0].replace("original", "EDITED")
    temp_audit_dir.write_text("\n".join([tampered, lines[1]]) + "\n")

    prev = "0" * 16
    broken = False
    for entry in _entries(temp_audit_dir):
        if audit.chain_of(prev, entry) != entry["chain"]:
            broken = True
        prev = entry.get("chain", prev)
    assert broken, "an edited entry must break verification"


def test_deleting_an_entry_breaks_the_chain(temp_audit_dir):
    for i in range(3):
        audit.log({"i": i})
    lines = temp_audit_dir.read_text().splitlines()
    # Remove the middle entry: entry 3 was chained onto entry 2's chain.
    temp_audit_dir.write_text("\n".join([lines[0], lines[2]]) + "\n")
    entries = _entries(temp_audit_dir)
    prev = entries[0]["chain"]
    assert audit.chain_of(prev, entries[1]) != entries[1]["chain"]


# --- 2. rotation restarts the chain (per-file verification) ---

def test_rotation_restarts_the_chain(temp_audit_dir, monkeypatch):
    monkeypatch.setattr(audit, "MAX_AUDIT_BYTES", 512)
    for i in range(30):
        audit.log({"i": i, "padding": "x" * 40})
    backup = temp_audit_dir.with_suffix(temp_audit_dir.suffix + ".1")
    assert backup.exists(), "rotation must have happened"

    # The backup verifies standalone, from genesis.
    prev = "0" * 16
    for entry in _entries(backup):
        if "chain" not in entry:
            continue
        assert audit.chain_of(prev, entry) == entry["chain"]
        prev = entry["chain"]

    # So does the fresh current file.
    prev = "0" * 16
    for entry in _entries(temp_audit_dir):
        assert audit.chain_of(prev, entry) == entry["chain"]
        prev = entry["chain"]


def test_chain_seeds_from_an_unchained_file(temp_audit_dir):
    """A pre-v1.0.2 log has no chains; new entries chain from genesis."""
    temp_audit_dir.parent.mkdir(parents=True, exist_ok=True)
    temp_audit_dir.write_text(
        json.dumps({"ts": "2026-12-13T10:00:00", "tool": "old"}) + "\n"
    )
    audit.log({"tool": "new"})
    entries = _entries(temp_audit_dir)
    assert "chain" not in entries[0], "the historical entry stays unchained"
    assert audit.chain_of("0" * 16, entries[1]) == entries[1]["chain"]


def test_chain_continues_from_a_chained_file(temp_audit_dir):
    audit.log({"i": 1})
    audit.log({"i": 2})
    entries = _entries(temp_audit_dir)
    assert audit.chain_of(entries[0]["chain"], entries[1]) == entries[1]["chain"]


# --- 3. the verify script agrees ---

def _run_verifier(data_dir: Path) -> subprocess.CompletedProcess:
    script = Path(__file__).parent.parent / "infra" / "scripts" / "verify_audit.py"
    return subprocess.run(
        [sys.executable, str(script), str(data_dir)],
        capture_output=True, text=True, timeout=30,
    )


def test_verify_script_accepts_a_chained_log(temp_audit_dir):
    for i in range(3):
        audit.log({"i": i})
    result = _run_verifier(temp_audit_dir.parent)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "OK" in result.stdout


def test_verify_script_rejects_a_tampered_log(temp_audit_dir):
    audit.log({"value": "original"})
    audit.log({"value": "second"})
    lines = temp_audit_dir.read_text().splitlines()
    tampered = lines[0].replace("original", "EDITED")
    temp_audit_dir.write_text("\n".join([tampered, lines[1]]) + "\n")
    result = _run_verifier(temp_audit_dir.parent)
    assert result.returncode == 1
    assert "CHAIN MISMATCH" in result.stdout


def test_verify_script_counts_historical_entries(temp_audit_dir):
    temp_audit_dir.parent.mkdir(parents=True, exist_ok=True)
    temp_audit_dir.write_text(
        json.dumps({"ts": "2026-12-13T10:00:00", "tool": "old"}) + "\n"
    )
    audit.log({"tool": "new"})
    result = _run_verifier(temp_audit_dir.parent)
    assert result.returncode == 0
    assert "unchained" in result.stdout


def test_verify_script_no_files(tmp_path):
    result = _run_verifier(tmp_path)
    assert result.returncode == 2


# --- 4. the ts fix ---

def test_now_ts_is_a_full_timestamp():
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", audit.now_ts())


def test_rejected_command_entry_carries_a_full_ts(temp_audit_dir):
    """The REJECTED entry used to carry ts='2026' (just the year)."""
    from tests.tool_caller import tool_fn

    result = tool_fn("bash_run_command")(command="rm -rf /")
    assert result["error"]["code"] == "FORBIDDEN_COMMAND"
    entries = [e for e in _entries(temp_audit_dir) if e.get("outcome") == "REJECTED"]
    assert entries, "the rejection must be audited"
    ts = entries[-1]["ts"]
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", ts), (
        f"ts must be a full timestamp, got {ts!r}"
    )


# --- 5. fail-closed mode ---

@pytest.fixture
def locked_audit_dir(temp_audit_dir, monkeypatch):
    """An audit directory whose parent is read-only: writes must fail."""
    temp_audit_dir.parent.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(audit, "_AUDIT_FILE", temp_audit_dir)
    # The audit dir itself must be UNWRITABLE even though we own it.
    temp_audit_dir.parent.chmod(0o500)
    yield temp_audit_dir
    temp_audit_dir.parent.chmod(0o700)


def test_fail_closed_refuses_to_execute(locked_audit_dir, monkeypatch, tmp_path):
    """With fail-closed on, a broken audit log must stop the command."""
    monkeypatch.setattr(audit, "FAIL_CLOSED", True)
    sentinel = tmp_path / "sentinel"

    from tests.tool_caller import tool_fn

    result = tool_fn("bash_run_command")(
        command=f"touch {sentinel}", cwd=str(tmp_path)
    )
    assert result["error"]["code"] == "AUDIT_UNAVAILABLE"
    assert not sentinel.exists(), "an unaudited command must not execute"


def test_fail_soft_default_still_executes(locked_audit_dir, tmp_path):
    """Without the env var, a failed audit write only warns (v<=1.0.1)."""
    sentinel = tmp_path / "sentinel"

    from tests.tool_caller import tool_fn

    result = tool_fn("bash_run_command")(
        command=f"touch {sentinel}", cwd=str(tmp_path)
    )
    assert "error" not in result, f"the command must run: {result}"
    assert sentinel.exists()


def test_fail_closed_post_exec_failure_is_flagged(monkeypatch, tmp_path, temp_audit_dir):
    """A post-execution audit failure cannot be undone — it is flagged.

    Simulated by breaking the write AFTER the STARTED entry succeeded
    (e.g. the disk filled up while the command ran).
    """
    monkeypatch.setattr(audit, "FAIL_CLOSED", True)

    def broken_log_command(*args, **kwargs):
        raise audit.AuditWriteError("disk went away mid-command")

    monkeypatch.setattr(audit, "log_command", broken_log_command)

    from tests.tool_caller import tool_fn

    result = tool_fn("bash_run_command")(command="echo hello", cwd=str(tmp_path))
    assert "error" not in result, f"unexpected error: {result}"
    assert result.get("audit_write_failed") is True


# --- 6. several processes must chain against each other ---

_MULTI_WRITER = """
import json, os, sys, threading
os.environ["XDG_DATA_HOME"] = sys.argv[1]
from bash_mcp import audit
def writer(start):
    for i in range(25):
        audit.log({"writer": start, "i": i})
threads = [threading.Thread(target=writer, args=(s,)) for s in range(int(sys.argv[2]))]
for t in threads: t.start()
for t in threads: t.join()
"""


def test_separate_processes_chain_against_each_other(tmp_path):
    """Two PROCESSES appending to one log must not fork the chain.

    Regression: a memoised in-memory chain made the second writer chain
    from a stale previous value the moment the first one appended.
    """
    import subprocess

    data_dir = tmp_path / "data"
    data_dir.mkdir()
    script = tmp_path / "multi_writer.py"
    script.write_text(_MULTI_WRITER)
    env = dict(os.environ)
    # Two processes appending CONCURRENTLY — the stale-memo case.
    procs = [
        subprocess.Popen(
            [sys.executable, str(script), str(data_dir), "1"],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env,
        )
        for _ in range(2)
    ]
    for proc in procs:
        _, err = proc.communicate(timeout=60)
        assert proc.returncode == 0, err.decode()

    log = data_dir / "bash-mcp" / "audit.jsonl"
    prev = "0" * 16
    entries = [json.loads(l) for l in log.read_text().splitlines() if l.strip()]
    assert len(entries) == 50
    for entry in entries:
        if "chain" not in entry:
            continue
        assert audit.chain_of(prev, entry) == entry["chain"], (
            f"chain forked at {entry}"
        )
        prev = entry["chain"]


# --- v1.0.2 fix: a long entry must not break the chain ---


def test_chain_survives_an_entry_larger_than_the_old_tail_window(temp_audit_dir):
    """An entry embeds the command line, so it can be much bigger than 8 KB.

    The previous implementation read only the last 8192 bytes to find the
    previous chain. An entry bigger than that window was invisible, the
    chain silently reseeded at genesis, and the verifier then reported a
    tampering that never happened.
    """
    audit.log({"tool": "t", "n": 1})
    audit.log({"tool": "bash_run_command", "args": {"command": "x" * 20000}})
    audit.log({"tool": "t", "n": 3})

    prev = "0" * 16
    for entry in _entries(temp_audit_dir):
        assert audit.chain_of(prev, entry) == entry["chain"]
        prev = entry["chain"]


def test_verifier_accepts_a_log_with_a_long_entry(temp_audit_dir):
    """The official verifier must not report a false tampering either."""
    audit.log({"tool": "t", "n": 1})
    audit.log({"tool": "bash_run_command", "args": {"command": "x" * 20000}})
    audit.log({"tool": "t", "n": 3})

    result = _run_verifier(temp_audit_dir.parent)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "OK" in result.stdout


# --- 7. M1: a short write is a write error, not a successful audit ---


def _short_write_state(monkeypatch, partial: int = 8) -> dict:
    """Make the first os.write() PARTIAL and the next one fail with ENOSPC.

    os.write() may write fewer bytes than requested (ENOSPC, EINTR)
    WITHOUT raising. Its return value used to be discarded, so a partial
    write looked exactly like a successful audit.
    """
    real_write = os.write
    state = {"broken": True, "calls": 0}

    def fake_write(fd, data):
        if not state["broken"]:
            return real_write(fd, data)
        state["calls"] += 1
        if state["calls"] == 1:
            # A partial write: no exception, just fewer bytes than asked.
            return real_write(fd, bytes(data)[:partial])
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(audit.os, "write", fake_write)
    return state


def test_short_write_is_refused_in_fail_closed_mode(temp_audit_dir, monkeypatch):
    """A partial write must not look like a successful audit.

    The truncated line stayed in the log and the NEXT entry was appended
    to it: one corrupt line swallowed the following record, and the
    command ran unaudited while the audit looked fine.
    """
    monkeypatch.setattr(audit, "FAIL_CLOSED", True)
    audit.log({"tool": "t", "n": 1})
    state = _short_write_state(monkeypatch)

    with pytest.raises(audit.AuditWriteError):
        audit.log({"tool": "t", "n": 2})

    # The bytes already written were rolled back, so the next entry
    # cannot be swallowed by a truncated line.
    state["broken"] = False
    audit.log({"tool": "t", "n": 3})

    entries = _entries(temp_audit_dir)
    assert [e.get("n") for e in entries] == [1, 3], (
        f"a truncated line swallowed an entry: {temp_audit_dir.read_text()!r}"
    )
    assert audit.chain_of(entries[0]["chain"], entries[1]) == entries[1]["chain"]


def test_short_write_only_warns_in_fail_soft_mode(temp_audit_dir, monkeypatch, capsys):
    """Fail-soft keeps the historical behaviour: warn, do not raise."""
    monkeypatch.setattr(audit, "FAIL_CLOSED", False)
    audit.log({"tool": "t", "n": 1})
    state = _short_write_state(monkeypatch)

    audit.log({"tool": "t", "n": 2})   # no exception in fail-soft mode

    err = capsys.readouterr().err
    assert "WARN" in err, f"the operator must be warned about the failed write: {err!r}"

    state["broken"] = False
    audit.log({"tool": "t", "n": 3})
    assert [e.get("n") for e in _entries(temp_audit_dir)] == [1, 3]


def test_zero_byte_write_does_not_loop_forever(temp_audit_dir, monkeypatch):
    """A write that makes NO progress is an error, not an infinite loop."""
    monkeypatch.setattr(audit, "FAIL_CLOSED", True)
    audit.log({"tool": "t", "n": 1})

    monkeypatch.setattr(audit.os, "write", lambda fd, data: 0)

    with pytest.raises(audit.AuditWriteError):
        audit.log({"tool": "t", "n": 2})


# --- 8. M2: the tail is read from the SAME inode the write goes to ---


def test_tail_read_follows_the_open_descriptor_not_the_path(temp_audit_dir):
    """The tail must follow the INODE, not the name.

    A rotation renames audit.jsonl -> audit.jsonl.1. A tail read BY NAME
    then comes from the NEW file (genesis) while the write lands in the
    renamed inode.
    """
    audit.log({"tool": "t", "n": 1})
    entry = _entries(temp_audit_dir)[0]
    renamed = temp_audit_dir.with_suffix(temp_audit_dir.suffix + ".renamed")

    fd = os.open(temp_audit_dir, os.O_RDWR)
    try:
        os.rename(temp_audit_dir, renamed)
        assert audit._tail_chain_fd(fd) == entry["chain"]
        assert audit._tail_chain_fd(fd) != "0" * 16, (
            "the tail was read from the wrong inode"
        )
    finally:
        os.close(fd)


def test_append_keeps_the_chain_when_a_rotation_races_it(temp_audit_dir, monkeypatch):
    """A rotation between the open and the tail read must not fork the chain.

    Deterministic: the rotation is injected inside os.open(), so no
    threads and no sleeps are involved.
    """
    audit.log({"tool": "t", "n": 1})
    backup = temp_audit_dir.with_suffix(temp_audit_dir.suffix + ".1")
    real_open = os.open
    state = {"enabled": True, "raced": False}

    def racing_open(path, flags, *args, **kwargs):
        fd = real_open(path, flags, *args, **kwargs)
        if (
            state["enabled"]
            and not state["raced"]
            and os.fspath(path) == os.fspath(temp_audit_dir)
        ):
            # Another process rotates the log RIGHT NOW.
            os.rename(temp_audit_dir, backup)
            state["raced"] = True
        return fd

    monkeypatch.setattr(audit.os, "open", racing_open)
    audit.log({"tool": "t", "n": 2})
    state["enabled"] = False

    assert backup.exists(), "the racing rotation did not happen"
    entries = _entries(backup)
    assert len(entries) == 2
    assert audit.chain_of(entries[0]["chain"], entries[1]) == entries[1]["chain"], (
        "the chain was computed against a different inode"
    )
    result = _run_verifier(temp_audit_dir.parent)
    assert result.returncode == 0, result.stdout + result.stderr


# --- 9. M3: an unchained entry does not reset the chain ---


def test_unchained_fallback_entry_does_not_reset_the_chain(temp_audit_dir):
    """The writer must agree with the verifier about unchained entries.

    The verifier treats an entry without `chain` as "historical, does not
    move the chain". The writer used to reseed at genesis, so the
    fallback entry written for a non-serialisable entry made the verifier
    report a tampering that never happened.
    """
    audit.log({"tool": "t", "n": 1})
    audit.log({"tool": "t", "bad": {1, 2, 3}})   # a set is not JSON-serialisable
    audit.log({"tool": "t", "n": 3})

    entries = _entries(temp_audit_dir)
    assert len(entries) == 3
    assert "chain" not in entries[1], "the fallback entry stays unchained"
    assert entries[2]["chain"] == audit.chain_of(entries[0]["chain"], entries[2]), (
        "the unchained entry reseeded the chain at genesis"
    )
    result = _run_verifier(temp_audit_dir.parent)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "OK" in result.stdout


# --- 10. L4: an EMPTY fail-closed env var means fail-soft ---


@pytest.mark.parametrize("value", ["", "   ", "0", "false", "no", "off", "FALSE", "Off"])
def test_falsy_fail_closed_values_resolve_to_fail_soft(value):
    assert audit._fail_closed_enabled(value) is False


@pytest.mark.parametrize("value", ["1", "true", "yes", "on", "TRUE", "On"])
def test_truthy_fail_closed_values_resolve_to_fail_closed(value):
    assert audit._fail_closed_enabled(value) is True


def test_empty_fail_closed_env_var_does_not_enable_fail_closed(monkeypatch):
    """`export BASH_MCP_AUDIT_FAIL_CLOSED=` is how an operator "unsets" it.

    The empty value used to ENABLE fail-closed, the opposite of what the
    operator expects.
    """
    original = os.environ.get("BASH_MCP_AUDIT_FAIL_CLOSED")
    try:
        monkeypatch.setenv("BASH_MCP_AUDIT_FAIL_CLOSED", "")
        assert importlib.reload(audit).FAIL_CLOSED is False
    finally:
        if original is None:
            monkeypatch.delenv("BASH_MCP_AUDIT_FAIL_CLOSED", raising=False)
        else:
            monkeypatch.setenv("BASH_MCP_AUDIT_FAIL_CLOSED", original)
        importlib.reload(audit)

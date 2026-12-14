"""Unit tests for the error envelope shape (server.make_error_response + safety errors).

Also covers the audit trail of a failed call: a caller that is handed an
`audit_id` must be able to resolve it in the audit log.
"""

from __future__ import annotations

import json

import pytest

from bash_mcp import audit
from bash_mcp.safety import Class, classify
from bash_mcp.server import make_error_response


# --- make_error_response shape ---

def test_error_envelope_has_required_fields() -> None:
    err = make_error_response(
        code="FORBIDDEN_COMMAND",
        message="msg",
        hint="hint",
    )
    assert "error" in err
    e = err["error"]
    assert e["code"] == "FORBIDDEN_COMMAND"
    assert e["message"] == "msg"
    assert e["hint"] == "hint"
    assert "documentation" in e


def test_error_envelope_with_matched_pattern() -> None:
    err = make_error_response(
        code="FORBIDDEN_COMMAND",
        message="m",
        hint="h",
        matched_pattern=r"\brm\s+-rf?",
    )
    assert err["error"]["matched_pattern"] == r"\brm\s+-rf?"


def test_error_envelope_with_audit_id_and_classification() -> None:
    err = make_error_response(
        code="X", message="m", hint="h",
        audit_id="abc123",
        classification={"class": "reject", "matched_pattern": None, "pattern_index": None},
    )
    assert err["audit_id"] == "abc123"
    assert err["classification"]["class"] == "reject"


# --- Safety error wiring ---

def test_forbidden_command_classification() -> None:
    cls = classify("rm -rf /etc")
    assert cls.cls == Class.REJECT
    assert cls.matched_pattern is not None


def test_dangerous_command_classification() -> None:
    # `kill -9` is still an opt-in rule (dangerous=true overrides it).
    cls = classify("kill -9 1234")
    assert cls.cls == Class.DANGEROUS
    assert cls.matched_pattern is not None


def test_sudo_command_is_rejected() -> None:
    """`sudo` is the way out of every other rule: it is a hard-floor reject."""
    cls = classify("sudo apt install vim")
    assert cls.cls == Class.REJECT
    assert cls.matched_pattern is not None


def test_safe_command_classification() -> None:
    cls = classify("echo hello")
    assert cls.cls == Class.SAFE
    assert cls.matched_pattern is None


def test_forbidden_command_hint_mentions_no_bypass() -> None:
    """The FORBIDDEN_COMMAND hint must mention dangerous=true is no bypass."""
    cls = classify("rm -rf /etc")
    err = make_error_response(
        code="FORBIDDEN_COMMAND",
        message="Command matches the hard denylist and cannot be executed.",
        hint="This pattern cannot be bypassed even with dangerous=true. Modify the command.",
        matched_pattern=cls.matched_pattern,
        audit_id="test",
        classification=cls.to_dict(),
    )
    assert "dangerous=true" in err["error"]["hint"]
    assert "bypass" in err["error"]["hint"]


def test_dangerous_command_hint_suggests_override() -> None:
    """The DANGEROUS_COMMAND_REQUIRES_OVERRIDE hint must suggest the override."""
    cls = classify("kill -9 1234")
    err = make_error_response(
        code="DANGEROUS_COMMAND_REQUIRES_OVERRIDE",
        message="Command matches the soft denylist and was not authorized.",
        hint="Retry with dangerous=true if intentional, OR remove the dangerous fragment.",
        matched_pattern=cls.matched_pattern,
        audit_id="test",
        classification=cls.to_dict(),
    )
    assert "dangerous=true" in err["error"]["hint"]
    assert "remove" in err["error"]["hint"].lower()


def test_invalid_cwd_hint_mentions_allowlist() -> None:
    """The INVALID_CWD hint must mention the allowlist roots."""
    err = make_error_response(
        code="INVALID_CWD",
        message="cwd not under an allowed root: /etc",
        hint="cwd '/etc' is not under an allowed root. Allowed roots: /home/jbecerra, /tmp, /home, /mnt/c/Users/jesus, /var/tmp.",
        audit_id="test",
    )
    hint_lower = err["error"]["hint"].lower()
    assert "allowed roots" in hint_lower
    assert "/tmp" in err["error"]["hint"]
    assert "/mnt/c/Users/jesus" in err["error"]["hint"]


# --- audit trail: a failed call must leave a trace ---

@pytest.fixture
def temp_audit_log(monkeypatch, tmp_path):
    """Point the audit log at a throwaway file (same trick as test_audit_rotation.py)."""
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.setattr(audit, "_AUDIT_FILE", None)
    target = tmp_path / "bash-mcp" / "audit.jsonl"
    target.parent.mkdir(parents=True, exist_ok=True)
    return target


def _audit_entries(path) -> list[dict]:
    """The decoded JSONL audit log at `path`."""
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _entry_for(path, audit_id: str) -> dict:
    """The audit entry the caller was handed the id of."""
    matches = [e for e in _audit_entries(path) if e.get("audit_id") == audit_id]
    assert matches, f"no audit entry for {audit_id} in {path}"
    return matches[-1]


def test_failed_run_command_audit_id_resolves_in_the_log(temp_audit_log):
    """A cwd outside the allowlist must still leave an audit trail."""
    from tests.tool_caller import tool_fn

    result = tool_fn("bash_run_command")(command="echo hello", cwd="/etc")

    assert result["error"]["code"] == "INVALID_CWD"
    assert _entry_for(temp_audit_log, result["audit_id"])["audit_id"] == result["audit_id"]


def test_failed_run_command_entry_records_tool_outcome_and_args(temp_audit_log):
    """The failure entry names the tool, the outcome and the arguments."""
    from tests.tool_caller import tool_fn

    result = tool_fn("bash_run_command")(command="echo hello", cwd="/etc")

    entry = _entry_for(temp_audit_log, result["audit_id"])
    assert entry["tool"] == "bash_run_command"
    assert entry["outcome"] == "FAILED"
    assert entry["error_code"] == "INVALID_CWD"
    assert entry["args"]["command"] == "echo hello"
    assert entry["args"]["cwd"] == "/etc"
    assert entry["classification"]["class"] == "safe"
    assert entry["exit_code"] != 0


def test_audit_read_clamps_max_entries_to_the_cap(temp_audit_log):
    """max_entries=10**9 must not return the whole log: the cap is 5000."""
    from tests.tool_caller import tool_fn

    for i in range(5001):
        audit.log({"i": i, "tool": "filler"})

    result = tool_fn("bash_mcp_audit_read")(backup_index=0, max_entries=10**9)

    assert len(result["entries"]) <= 5000
    # the tool reports the value it actually used
    assert _entry_for(temp_audit_log, result["audit_id"])["args"]["max_entries"] == 5000


def test_audit_read_zero_max_entries_is_bounded(temp_audit_log):
    """max_entries=0 must not blow up and must stay bounded."""
    from tests.tool_caller import tool_fn

    for i in range(5):
        audit.log({"i": i, "tool": "filler"})

    result = tool_fn("bash_mcp_audit_read")(backup_index=0, max_entries=0)

    assert len(result["entries"]) <= 1
    assert _entry_for(temp_audit_log, result["audit_id"])["args"]["max_entries"] == 1


# --- v1.0.2: every tool answers with the documented error envelope ---


@pytest.fixture
def audit_log_ready(monkeypatch, tmp_path):
    """An isolated, writable audit log with fail-closed mode ON.

    The file is created but NOT locked: a test that needs a session
    creates it first and locks the log afterwards.
    """
    from bash_mcp import audit

    data_dir = tmp_path / "data" / "bash-mcp"
    data_dir.mkdir(parents=True)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setattr(audit, "_AUDIT_FILE", None)
    monkeypatch.setattr(audit, "FAIL_CLOSED", True)
    audit.log({"tool": "setup", "n": 0})
    log_file = data_dir / "audit.jsonl"
    yield log_file
    log_file.chmod(0o600)


def _lock(log_file):
    """Make the audit log impossible to append to."""
    log_file.chmod(0o400)


@pytest.mark.parametrize("tool_name,args", [
    ("bash_mcp_classify", {"command": "echo hi"}),
    ("bash_mcp_session_create", {"name": "probe-envelope"}),
    ("bash_mcp_env_share", {"name": "probe-env", "vars": {"A": "1"}}),
    ("bash_mcp_audit_read", {"backup_index": 0}),
])
def test_tools_answer_with_the_error_envelope_when_the_audit_fails(
    audit_log_ready, tool_name, args
):
    """A failed audit write must not leak an exception to the client.

    The documented contract is the `{error: {code, message, hint,
    documentation, ...}}` envelope; a raw AuditWriteError broke it.
    """
    from tests.tool_caller import tool_fn

    from bash_mcp import sessions

    before = {entry["session_id"] for entry in sessions.list_active()}

    _lock(audit_log_ready)
    result = tool_fn(tool_name)(**args)

    assert "error" in result, f"{tool_name} should answer with an error: {result}"
    assert result["error"]["code"] == "AUDIT_UNAVAILABLE", result
    assert result["error"]["message"]
    assert result["error"]["hint"]
    # The audit_id sits at the TOP level of the envelope, like every other
    # error response in this API.
    assert result["audit_id"]

    # Do not leak a session into the shared registry: a later test asserts
    # that the registry is empty. `session_create` creates the session
    # BEFORE the audit entry, so the id is not in the error envelope —
    # compare the registry instead.
    for entry in sessions.list_active():
        if entry["session_id"] not in before:
            sessions.destroy(entry["session_id"])


def test_session_tools_answer_with_the_error_envelope(audit_log_ready):
    """The session tools need a live session, so create one before locking."""
    from tests.tool_caller import tool_fn

    created = tool_fn("bash_mcp_session_create")(name="probe-session")
    session_id = created["session_id"]

    _lock(audit_log_ready)
    result = tool_fn("bash_mcp_session_destroy")(session_id=session_id)
    assert "error" in result, f"session_destroy should answer with an error: {result}"
    assert result["error"]["code"] == "AUDIT_UNAVAILABLE", result
    # The tool already destroyed it before the audit failed; nothing leaks.


def test_env_delete_answers_with_the_error_envelope(audit_log_ready):
    """`env_delete` needs the shared env to exist before it reaches the audit."""
    from tests.tool_caller import tool_fn

    tool_fn("bash_mcp_env_share")(name="probe-env-del", vars={"A": "1"})

    _lock(audit_log_ready)
    result = tool_fn("bash_mcp_env_delete")(name="probe-env-del")
    assert "error" in result, f"env_delete should answer with an error: {result}"
    assert result["error"]["code"] == "AUDIT_UNAVAILABLE", result


def test_session_bind_env_answers_with_the_error_envelope(audit_log_ready):
    """`session_bind_env` needs a live session, created before locking."""
    from tests.tool_caller import tool_fn

    created = tool_fn("bash_mcp_session_create")(name="probe-bind")
    session_id = created["session_id"]
    # The shared env must exist too: the tool fails earlier with
    # SHARED_ENV_NOT_FOUND if it does not.
    tool_fn("bash_mcp_env_share")(name="probe-bind-env", vars={"A": "1"})

    _lock(audit_log_ready)
    result = tool_fn("bash_mcp_session_bind_env")(
        session_id=session_id, env_name="probe-bind-env"
    )
    assert "error" in result, f"session_bind_env should answer with an error: {result}"
    assert result["error"]["code"] == "AUDIT_UNAVAILABLE", result

    # Do not leak the session into the shared registry.
    from bash_mcp import sessions

    sessions.destroy(session_id)

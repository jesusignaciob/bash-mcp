"""End-to-end test against a running bash-mcp server.

Hits the live streamable-http endpoint at http://127.0.0.1:54321/mcp/.
The server must be running: start it with `bash infra/launcher.sh` (this
instance runs `systemd=false`, so the launcher is the supported path).

Run them from a shell OUTSIDE the server:

    uv run pytest tests/test_e2e.py -v -rs

Why outside? The server serializes its work: while it executes a tool
call it does not answer any other MCP request. When the suite runs
*through* bash-mcp, the pytest process asks the very server that is
serving it, the probe cannot be answered, and the end-to-end tests are
skipped - explicitly, with a reason, but skipped. The `live_server`
fixture in `tests/conftest.py` decides between running and skipping;
a server that listens but does not answer fails the suite instead of
quietly dropping these tests.
"""

from __future__ import annotations

import json
import os
import re
import uuid

import httpx
import pytest

from bash_mcp import __version__
from tests.live_server import ENDPOINT, auth_headers

# Marks the whole module as requiring a live server. The decision to run
# or skip is taken by the `live_server` fixture (tests/conftest.py), not
# by a module-level skipif - a skipif cannot tell "no server" from
# "server busy" and used to hide 24 skipped tests behind a green run.
pytestmark = pytest.mark.e2e


def _mcp_session() -> tuple[str, str]:
    """Initialize a session, return (session_id, message_endpoint)."""
    with httpx.Client(timeout=5.0) as c:
        r = c.post(
            ENDPOINT,
            headers={"Content-Type": "application/json",
                     "Accept": "application/json, text/event-stream",
                     **auth_headers()},
            json={
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2024-11-05",
                            "capabilities": {},
                            "clientInfo": {"name": "test-e2e", "version": "0.1"}},
            },
        )
        assert r.status_code == 200
        sid = r.headers.get("mcp-session-id")
        assert sid, f"no session id in headers: {dict(r.headers)}"

        c.post(
            ENDPOINT,
            headers={"Content-Type": "application/json",
                     "Accept": "application/json, text/event-stream",
                     "Mcp-Session-Id": sid,
                     **auth_headers()},
            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        )
        return sid, ENDPOINT


def _call_tool(sid: str, name: str, arguments: dict | None = None) -> dict:
    """Call a tool and return the parsed result content (first text block)."""
    with httpx.Client(timeout=10.0) as c:
        r = c.post(
            ENDPOINT,
            headers={"Content-Type": "application/json",
                     "Accept": "application/json, text/event-stream",
                     "Mcp-Session-Id": sid,
                     **auth_headers()},
            json={
                "jsonrpc": "2.0", "id": 99,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments or {}},
            },
        )
        assert r.status_code == 200, f"{r.status_code}: {r.text}"

    m = re.search(r"^data: (.+)$", r.text, re.MULTILINE)
    assert m, f"no data line in response: {r.text!r}"
    payload = json.loads(m.group(1))
    content = payload.get("result", {}).get("content", [])
    assert content, f"no content in payload: {payload}"
    text = content[0]["text"]
    return json.loads(text)


def test_tools_list(sid: str) -> None:
    """Every registered tool must be listed (17 as of v0.11)."""
    with httpx.Client(timeout=5.0) as c:
        r = c.post(
            ENDPOINT,
            headers={"Content-Type": "application/json",
                     "Accept": "application/json, text/event-stream",
                     "Mcp-Session-Id": sid,
                     **auth_headers()},
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        )
        assert r.status_code == 200
        m = re.search(r"^data: (.+)$", r.text, re.MULTILINE)
        assert m
        payload = json.loads(m.group(1))
    names = sorted(t["name"] for t in payload["result"]["tools"])
    assert len(names) == 17, names  # 16 bash-mcp tools + echo
    assert names == [
        "bash_check_env",
        "bash_list_binaries",
        "bash_mcp_audit_read",
        "bash_mcp_classify",
        "bash_mcp_env_delete",
        "bash_mcp_env_list",
        "bash_mcp_env_share",
        "bash_mcp_session_bind_env",
        "bash_mcp_session_create",
        "bash_mcp_session_destroy",
        "bash_mcp_session_fork",
        "bash_mcp_session_list",
        "bash_mcp_session_run",
        "bash_mcp_status",
        "bash_run_command",
        "bash_which",
        "echo",
    ]


def test_run_command_echo(sid: str) -> None:
    """echo hello returns exit_code 0 and stdout."""
    out = _call_tool(sid, "bash_run_command", {"command": "echo hello"})
    assert out["exit_code"] == 0
    assert "hello" in out["stdout"]
    assert out["timed_out"] is False
    assert "audit_id" in out
    assert out["classification"]["class"] == "safe"


def test_run_command_ls_nonexistent(sid: str) -> None:
    """ls /nonexistent returns exit_code 2."""
    out = _call_tool(sid, "bash_run_command", {"command": "ls /nonexistent/path/zzz"})
    assert out["exit_code"] == 2
    assert "No such file" in out["stderr"]


def test_run_command_rejects_hard(sid: str) -> None:
    """rm -rf /etc must be REJECTED with hint."""
    out = _call_tool(sid, "bash_run_command", {"command": "rm -rf /etc"})
    assert "error" in out
    err = out["error"]
    assert err["code"] == "FORBIDDEN_COMMAND"
    assert "hint" in err
    assert "documentation" in err
    assert "dangerous=true" in err["hint"]  # mentions no-bypass
    assert out["classification"]["class"] == "reject"


def test_run_command_dangerous_requires_override(sid: str) -> None:
    """A soft-denylist command without dangerous=true must be DENIED."""
    out = _call_tool(sid, "bash_run_command", {"command": "kill -9 1234"})
    assert "error" in out
    err = out["error"]
    assert err["code"] == "DANGEROUS_COMMAND_REQUIRES_OVERRIDE"
    assert "dangerous=true" in err["hint"]


def test_run_command_sudo_is_rejected(sid: str) -> None:
    """`sudo` is on the hard floor: it is refused, override or not."""
    out = _call_tool(sid, "bash_run_command", {"command": "sudo whoami"})
    assert "error" in out
    err = out["error"]
    assert err["code"] == "FORBIDDEN_COMMAND"
    # The hard floor cannot be lifted with dangerous=true either.
    out2 = _call_tool(sid, "bash_run_command",
                      {"command": "sudo whoami", "dangerous": True})
    assert "error" in out2
    assert out2["error"]["code"] == "FORBIDDEN_COMMAND"


def test_run_command_timeout(sid: str) -> None:
    """sleep 10 with timeout 800ms must report timed_out=true."""
    out = _call_tool(sid, "bash_run_command",
                     {"command": "sleep 10", "timeout_ms": 800})
    assert out["timed_out"] is True
    assert out["exit_code"] == -9
    assert out["duration_ms"] >= 700  # some slack


def test_check_env(sid: str) -> None:
    """check_env returns OS info."""
    out = _call_tool(sid, "bash_check_env")
    assert "Linux" in out["system"]
    assert "python_version" in out
    assert "path_entries" in out
    assert isinstance(out["path_entries"], list)


def test_list_binaries(sid: str) -> None:
    """list_binaries returns >=10 entries, sorted by exists."""
    out = _call_tool(sid, "bash_list_binaries")
    assert isinstance(out, list)
    assert len(out) >= 10
    # python3 is guaranteed (the CI matrix installs it); ripgrep is not.
    py = next((b for b in out if b["name"] == "python3"), None)
    assert py is not None
    assert py["exists"] is True


def test_which(sid: str) -> None:
    """which resolves rg, reports missing for nonsense."""
    py = _call_tool(sid, "bash_which", {"name": "python3"})
    assert py["exists"] is True
    assert py["path"]

    missing = _call_tool(sid, "bash_which", {"name": f"definitely-not-real-{uuid.uuid4().hex[:6]}"})
    assert missing["exists"] is False
    assert missing["path"] is None


def test_status(sid: str) -> None:
    """bash_mcp_status returns service health + audit stats."""
    out = _call_tool(sid, "bash_mcp_status")
    assert out["service"] == "active"
    assert isinstance(out["version"], str)
    assert out["uptime_seconds"] >= 0
    assert isinstance(out["start_time"], str)
    # Audit stats (v0.2 fields)
    assert "audit" in out
    assert isinstance(out["audit"]["entries"], int)
    assert out["audit"]["entries"] >= 0
    assert isinstance(out["audit"]["size_bytes"], int)
    assert out["audit"]["size_bytes"] >= 0
    # Audit stats (v0.3 fields — rotation)
    assert "max_bytes" in out["audit"]
    assert isinstance(out["audit"]["max_bytes"], int)
    assert out["audit"]["max_bytes"] > 0
    assert "backup_count" in out["audit"]
    assert isinstance(out["audit"]["backup_count"], int)
    assert out["audit"]["backup_count"] >= 1
    assert "backups_present" in out["audit"]
    assert isinstance(out["audit"]["backups_present"], list)
    # Concurrency (v0.3 fields)
    assert "concurrency" in out
    assert out["concurrency"]["max_concurrent"] >= 1
    assert isinstance(out["concurrency"]["active"], int)
    assert out["concurrency"]["active"] >= 0
    # Process info
    assert isinstance(out["process"]["pid"], int)
    # Tools list (self-reference included)
    assert "bash_run_command" in out["tools"]
    assert "bash_check_env" in out["tools"]
    assert "bash_list_binaries" in out["tools"]
    assert "bash_which" in out["tools"]
    assert "bash_mcp_status" in out["tools"]
    assert "echo" in out["tools"]
    # v0.6 — session tools + sessions block
    assert "bash_mcp_session_create" in out["tools"]
    assert "bash_mcp_session_run" in out["tools"]
    assert "bash_mcp_session_destroy" in out["tools"]
    assert "bash_mcp_session_list" in out["tools"]
    assert "sessions" in out
    assert isinstance(out["sessions"]["active"], int)
    assert out["sessions"]["active"] >= 0
    assert out["sessions"]["max_env_per_session"] >= 1
    assert out["version"] == __version__


def test_invalid_cwd_returns_hint(sid: str) -> None:
    """INVALID_CWD error must include hint + documentation fields."""
    out = _call_tool(sid, "bash_run_command", {"command": "echo x", "cwd": "/etc"})
    assert "error" in out
    err = out["error"]
    assert err["code"] == "INVALID_CWD"
    assert "hint" in err
    assert "documentation" in err
    assert "allowed roots" in err["hint"].lower()





# --- v0.6 session e2e tests ---


def test_session_create_run_destroy_e2e(sid: str) -> None:
    """Full lifecycle: create → run echo → destroy → run returns 404."""
    created = _call_tool(sid, "bash_mcp_session_create", {"name": "e2e-lifecycle"})
    session_id = created["session_id"]
    assert session_id.startswith("s_")
    assert created["env_count"] == 0

    r = _call_tool(sid, "bash_mcp_session_run", {
        "session_id": session_id, "command": "echo hello"
    })
    assert r["exit_code"] == 0
    assert r["stdout"].strip() == "hello"
    assert r["session_id"] == session_id
    assert "audit_id" in r

    destroyed = _call_tool(sid, "bash_mcp_session_destroy", {"session_id": session_id})
    assert destroyed.get("ok") is True
    assert destroyed["session_id"] == session_id

    # Next run must be SESSION_NOT_FOUND.
    gone = _call_tool(sid, "bash_mcp_session_run", {
        "session_id": session_id, "command": "echo x"
    })
    assert "error" in gone
    assert gone["error"]["code"] == "SESSION_NOT_FOUND"


def test_session_run_persists_cwd_e2e(sid: str) -> None:
    """`cd /tmp` then `pwd` returns /tmp in two consecutive calls."""
    created = _call_tool(sid, "bash_mcp_session_create", {
        "name": "e2e-cwd", "cwd": os.path.expanduser("~"),
    })
    session_id = created["session_id"]

    r1 = _call_tool(sid, "bash_mcp_session_run", {
        "session_id": session_id, "command": "cd /tmp && pwd"
    })
    assert r1["exit_code"] == 0
    assert "/tmp" in r1["stdout"]
    assert r1["cwd"] == "/tmp"

    r2 = _call_tool(sid, "bash_mcp_session_run", {
        "session_id": session_id, "command": "pwd"
    })
    assert r2["exit_code"] == 0
    assert r2["stdout"].strip() == "/tmp"
    assert r2["cwd"] == "/tmp"

    _call_tool(sid, "bash_mcp_session_destroy", {"session_id": session_id})


def test_session_run_persists_env_e2e(sid: str) -> None:
    """`export X=y` then `echo $X` returns 'y' across calls."""
    created = _call_tool(sid, "bash_mcp_session_create", {"name": "e2e-env"})
    session_id = created["session_id"]

    r1 = _call_tool(sid, "bash_mcp_session_run", {
        "session_id": session_id, "command": "export X=helloworld"
    })
    assert r1["exit_code"] == 0
    assert "X" in r1["env_keys"]

    r2 = _call_tool(sid, "bash_mcp_session_run", {
        "session_id": session_id, "command": "echo $X"
    })
    assert r2["exit_code"] == 0
    assert r2["stdout"].strip() == "helloworld"

    _call_tool(sid, "bash_mcp_session_destroy", {"session_id": session_id})


def test_session_list_e2e(sid: str) -> None:
    """Create 2 sessions, list, expect 2 entries (or at least our 2)."""
    a = _call_tool(sid, "bash_mcp_session_create", {"name": "e2e-list-a"})
    b = _call_tool(sid, "bash_mcp_session_create", {"name": "e2e-list-b"})
    result = _call_tool(sid, "bash_mcp_session_list")
    # v0.7.1 contract: {sessions: [...], count: N}
    if isinstance(result, dict) and "sessions" in result:
        items = result["sessions"]
    else:
        items = result
    assert isinstance(items, list)
    ids = {i["session_id"] for i in items}
    assert a["session_id"] in ids
    assert b["session_id"] in ids
    # Cleanup
    _call_tool(sid, "bash_mcp_session_destroy", {"session_id": a["session_id"]})
    _call_tool(sid, "bash_mcp_session_destroy", {"session_id": b["session_id"]})


def test_session_status_reflects_active_e2e(sid: str) -> None:
    """bash_mcp_status.sessions.active reports the live count."""
    before = _call_tool(sid, "bash_mcp_status")
    assert "sessions" in before
    assert "active" in before["sessions"]
    assert "max_env_per_session" in before["sessions"]

    created = _call_tool(sid, "bash_mcp_session_create", {"name": "e2e-status"})
    try:
        after = _call_tool(sid, "bash_mcp_status")
        assert after["sessions"]["active"] >= before["sessions"]["active"] + 1
    finally:
        _call_tool(sid, "bash_mcp_session_destroy", {"session_id": created["session_id"]})


# Extend test_status to assert the new v0.6 fields.
# We patch the original test_status rather than add a new one to keep
# the test surface minimal.
# (Done below by replacing the existing test_status function.)


def _v06_status_old(sid: str) -> None:
    """bash_mcp_status returns service health + audit stats."""
    out = _call_tool(sid, "bash_mcp_status")
    assert out["service"] == "active"
    assert isinstance(out["version"], str)
    assert out["uptime_seconds"] >= 0
    assert isinstance(out["start_time"], str)
    # Audit stats (v0.2 fields)
    assert "audit" in out
    assert isinstance(out["audit"]["entries"], int)
    assert out["audit"]["entries"] >= 0
    assert isinstance(out["audit"]["size_bytes"], int)
    assert out["audit"]["size_bytes"] >= 0
    # Audit stats (v0.3 fields — rotation)
    assert "max_bytes" in out["audit"]
    assert isinstance(out["audit"]["max_bytes"], int)
    assert out["audit"]["max_bytes"] > 0
    assert "backup_count" in out["audit"]
    assert isinstance(out["audit"]["backup_count"], int)
    assert out["audit"]["backup_count"] >= 1
    assert "backups_present" in out["audit"]
    assert isinstance(out["audit"]["backups_present"], list)
    # Concurrency (v0.3 fields)
    assert "concurrency" in out
    assert out["concurrency"]["max_concurrent"] >= 1
    assert isinstance(out["concurrency"]["active"], int)
    assert out["concurrency"]["active"] >= 0
    # Process info
    assert isinstance(out["process"]["pid"], int)
    # Tools list (self-reference included)
    assert "bash_run_command" in out["tools"]
    assert "bash_check_env" in out["tools"]
    assert "bash_list_binaries" in out["tools"]
    assert "bash_which" in out["tools"]
    assert "bash_mcp_status" in out["tools"]
    assert "echo" in out["tools"]
    # v0.6 — session tools + sessions block
    assert "bash_mcp_session_create" in out["tools"]
    assert "bash_mcp_session_run" in out["tools"]
    assert "bash_mcp_session_destroy" in out["tools"]
    assert "bash_mcp_session_list" in out["tools"]
    assert "sessions" in out
    assert isinstance(out["sessions"]["active"], int)
    assert out["sessions"]["active"] >= 0
    assert out["sessions"]["max_env_per_session"] >= 1
    assert out["version"] == __version__




# --- v0.7 e2e tests ---


def test_classify_e2e_safe_command(sid: str) -> None:
    """bash_mcp_classify on a benign command returns class='safe'."""
    out = _call_tool(sid, "bash_mcp_classify", {"command": "echo hi"})
    assert out["class"] == "safe"
    assert out["would_execute"] is True
    assert out["matched_pattern"] is None


def test_classify_e2e_dangerous_command(sid: str) -> None:
    """bash_mcp_classify on a dangerous command returns class='dangerous'
    with would_execute_with_dangerous_true=True."""
    out = _call_tool(sid, "bash_mcp_classify", {"command": "kill -9 1234"})
    assert out["class"] == "dangerous"
    assert out["would_execute"] is False
    assert out["would_execute_with_dangerous_true"] is True
    assert "dangerous=true" in out["hint_with_dangerous_false"]


def test_classify_e2e_reject_command(sid: str) -> None:
    """bash_mcp_classify on rm -rf / returns class='reject' even with override."""
    out = _call_tool(sid, "bash_mcp_classify", {"command": "rm -rf /"})
    assert out["class"] == "reject"
    assert out["would_execute"] is False
    assert out["would_execute_with_dangerous_true"] is False  # HARD cannot be bypassed
    assert "rm" in (out["matched_pattern"] or "")


def test_classify_e2e_does_not_execute(sid: str) -> None:
    """After classify('touch /tmp/pwned-by-classify'), the marker must NOT exist."""
    marker = "/tmp/pwned-by-classify-e2e-marker"
    # Clean any prior state.
    try:
        os.unlink(marker)
    except FileNotFoundError:
        pass
    out = _call_tool(sid, "bash_mcp_classify", {"command": f"touch {marker}"})
    assert "class" in out
    # Verify marker was not created.
    assert not os.path.exists(marker), (
        f"bash_mcp_classify must not execute, but {marker} was created"
    )


def test_session_ttl_status_reflects_default_e2e(sid: str) -> None:
    """The default live server has IDLE_TIMEOUT_S=0 (janitor disabled).

    Tests don't actually exercise eviction live (would require restarting
    the server with BASH_MCP_SESSION_IDLE_TIMEOUT_S=1 set — out of scope
    for a single-process test). We just verify the status surface.
    """
    import time
    time.sleep(0.5)  # let any startup writes settle
    status = _call_tool(sid, "bash_mcp_status")
    assert "sessions" in status
    assert "idle_timeout_s" in status["sessions"]
    assert status["sessions"]["janitor_enabled"] is False


import os  # for test_classify_e2e_does_not_execute



# --- v0.7.1 audit-read e2e tests ---


def test_audit_read_e2e_current(sid: str) -> None:
    """bash_mcp_audit_read(backup_index=0) returns a non-empty entries list."""
    out = _call_tool(sid, "bash_mcp_audit_read", {"backup_index": 0})
    assert "error" not in out
    assert out["backup_index"] == 0
    assert out["format"] in {"plaintext", "gzip"}
    assert isinstance(out["entries"], list)
    assert len(out["entries"]) > 0
    assert "audit_id" in out
    assert isinstance(out["returned"], int)


def test_audit_read_e2e_tool_filter(sid: str) -> None:
    """bash_mcp_audit_read with tool_filter returns only matching entries."""
    out = _call_tool(sid, "bash_mcp_audit_read", {
        "backup_index": 0, "tool_filter": "bash_run_command",
    })
    assert "error" not in out
    assert isinstance(out["entries"], list)
    for e in out["entries"]:
        assert e.get("tool") == "bash_run_command", (
            f"unexpected tool: {e.get('tool')!r}"
        )


def test_audit_read_e2e_nonexistent_returns_error(sid: str) -> None:
    """bash_mcp_audit_read(backup_index=999) returns BACKUP_NOT_FOUND."""
    out = _call_tool(sid, "bash_mcp_audit_read", {"backup_index": 999})
    assert "error" in out
    assert out["error"]["code"] == "BACKUP_NOT_FOUND"
    assert "hint" in out["error"]


@pytest.fixture
def sid(live_server: str) -> str:
    """Open an MCP session on the live server.

    Depends on `live_server`, so the probe decision (run / skip / fail)
    is taken before any end-to-end test touches the network.
    """
    s, _ = _mcp_session()
    return s


def test_session_fork_e2e(sid: str) -> None:
    """A fork copies the parent's cwd + env and leaves the parent alone."""
    parent = _call_tool(
        sid, "bash_mcp_session_create", {"name": "fork-parent", "cwd": "/tmp"}
    )["session_id"]
    _call_tool(
        sid,
        "bash_mcp_session_run",
        {"session_id": parent, "command": "export FORKED=yes"},
    )

    forked = _call_tool(sid, "bash_mcp_session_fork", {"session_id": parent})
    assert forked["forked_from"] == parent
    child = forked["session_id"]

    listed = _call_tool(sid, "bash_mcp_session_list")
    sessions = listed["sessions"] if isinstance(listed, dict) else listed
    child_entry = next(s for s in sessions if s["session_id"] == child)
    assert "FORKED" in child_entry["env_keys"], child_entry

    # The child is independent: exporting in it does not touch the parent.
    _call_tool(
        sid,
        "bash_mcp_session_run",
        {"session_id": child, "command": "export CHILDONLY=1"},
    )
    listed = _call_tool(sid, "bash_mcp_session_list")
    sessions = listed["sessions"] if isinstance(listed, dict) else listed
    parent_entry = next(s for s in sessions if s["session_id"] == parent)
    assert "CHILDONLY" not in parent_entry["env_keys"], parent_entry

    _call_tool(sid, "bash_mcp_session_destroy", {"session_id": child})
    _call_tool(sid, "bash_mcp_session_destroy", {"session_id": parent})


def test_shared_env_is_live_e2e(sid: str) -> None:
    """A shared env reaches the subscribed session and updates live."""
    shared = _call_tool(
        sid,
        "bash_mcp_env_share",
        {"name": "e2e-api", "vars": {"E2E_TOKEN": "one"}},
    )
    assert shared["env_keys"] == ["E2E_TOKEN"], shared
    assert "one" not in json.dumps(shared), shared

    session = _call_tool(
        sid, "bash_mcp_session_create", {"name": "e2e-shared"}
    )["session_id"]
    _call_tool(
        sid,
        "bash_mcp_session_bind_env",
        {"session_id": session, "env_name": "e2e-api"},
    )

    out = _call_tool(
        sid,
        "bash_mcp_session_run",
        {"session_id": session, "command": "echo $E2E_TOKEN"},
    )
    assert out["stdout"].strip() == "one", out

    # Live: the next run sees the new value.
    _call_tool(
        sid,
        "bash_mcp_env_share",
        {"name": "e2e-api", "vars": {"E2E_TOKEN": "two"}},
    )
    out = _call_tool(
        sid,
        "bash_mcp_session_run",
        {"session_id": session, "command": "echo $E2E_TOKEN"},
    )
    assert out["stdout"].strip() == "two", out

    # A session that is not subscribed does not see it.
    plain = _call_tool(
        sid, "bash_mcp_session_create", {"name": "e2e-plain"}
    )["session_id"]
    out = _call_tool(
        sid,
        "bash_mcp_session_run",
        {"session_id": plain, "command": "echo $E2E_TOKEN"},
    )
    assert out["stdout"].strip() == "", out

    listed = _call_tool(sid, "bash_mcp_env_list")
    entry = next(e for e in listed["envs"] if e["name"] == "e2e-api")
    assert entry["sessions"] == [session], entry
    assert "two" not in json.dumps(listed), listed

    _call_tool(sid, "bash_mcp_env_delete", {"name": "e2e-api"})
    _call_tool(sid, "bash_mcp_session_destroy", {"session_id": session})
    _call_tool(sid, "bash_mcp_session_destroy", {"session_id": plain})


def test_server_answers_during_a_long_tool_call(sid: str) -> None:
    """A slow command must not block the rest of the server (v1.0).

    FastMCP 2.7 called synchronous tool bodies on the event loop, so one
    long command froze every other request — including the status tool
    and the calls of other sessions. The tools are now offloaded to a
    worker thread, so the server keeps answering while a command runs.
    """
    import threading
    import time

    def slow_call() -> None:
        try:
            _call_tool(
                sid, "bash_run_command", {"command": "sleep 3", "timeout_ms": 20000}
            )
        except Exception:
            pass  # the assertion below is about the latency, not the result

    worker = threading.Thread(target=slow_call, daemon=True)
    worker.start()
    time.sleep(0.6)

    started = time.time()
    out = _call_tool(sid, "bash_mcp_status")
    elapsed = time.time() - started

    worker.join(timeout=30)

    assert out.get("service") == "active", out
    assert elapsed < 1.5, (
        f"the status tool took {elapsed:.2f}s while another tool call was "
        f"running — the server is still blocking on the event loop"
    )

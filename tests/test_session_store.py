"""Unit tests for the SQLite-backed session store (v0.9).

The store is the persistence layer behind `bash_mcp_session_*`: it keeps one
row per session so a server restart can restore the sessions that were alive
before. It must be fail-soft — a broken database degrades to "no
persistence", never to a crash.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from bash_mcp import session_store


SID = "s_" + "A" * 32
SID2 = "s_" + "B" * 32


# --- empty database ---


def test_load_all_on_empty_db_returns_empty_list():
    assert session_store.load_all() == []


def test_count_on_empty_db_is_zero():
    assert session_store.count() == 0


# --- save / load round trip ---


def test_save_then_load_all_returns_the_row():
    session_store.save(SID, "demo", "/tmp", {"FOO": "bar"}, 100.0, 200.0)
    rows = session_store.load_all()
    assert len(rows) == 1
    row = rows[0]
    assert row["session_id"] == SID
    assert row["name"] == "demo"
    assert row["cwd"] == "/tmp"
    assert row["env"] == {"FOO": "bar"}
    assert row["created_at"] == 100.0
    assert row["last_used_at"] == 200.0


def test_save_twice_same_id_updates_in_place():
    session_store.save(SID, "demo", "/tmp", {"A": "1"}, 100.0, 200.0)
    session_store.save(SID, "demo", "/var", {"A": "2"}, 100.0, 300.0)
    rows = session_store.load_all()
    assert len(rows) == 1
    assert rows[0]["cwd"] == "/var"
    assert rows[0]["env"] == {"A": "2"}
    assert rows[0]["last_used_at"] == 300.0


def test_save_keeps_multiple_sessions_apart():
    session_store.save(SID, "one", "/tmp", {}, 100.0, 200.0)
    session_store.save(SID2, "two", "/var", {}, 100.0, 200.0)
    assert session_store.count() == 2


def test_delete_removes_the_row():
    session_store.save(SID, "demo", "/tmp", {}, 100.0, 200.0)
    session_store.delete(SID)
    assert session_store.load_all() == []
    assert session_store.count() == 0


def test_delete_unknown_id_is_a_no_op():
    session_store.save(SID, "demo", "/tmp", {}, 100.0, 200.0)
    session_store.delete(SID2)
    assert session_store.count() == 1


# --- disabled persistence ---


def test_disabled_store_creates_no_file(monkeypatch, tmp_path):
    db = tmp_path / "sessions.db"
    monkeypatch.setenv("BASH_MCP_SESSION_DB_PATH", str(db))
    monkeypatch.setenv("BASH_MCP_SESSION_PERSIST", "0")
    session_store.save(SID, "demo", "/tmp", {}, 1.0, 2.0)
    assert not db.exists()
    assert session_store.load_all() == []
    assert session_store.count() == 0


def test_enabled_reports_the_env_flag(monkeypatch):
    monkeypatch.setenv("BASH_MCP_SESSION_PERSIST", "1")
    assert session_store.enabled() is True
    monkeypatch.setenv("BASH_MCP_SESSION_PERSIST", "0")
    assert session_store.enabled() is False
    monkeypatch.setenv("BASH_MCP_SESSION_PERSIST", "off")
    assert session_store.enabled() is False


# --- fail-soft on a broken database ---


def test_corrupt_db_load_returns_empty_without_raising(monkeypatch, tmp_path):
    db = tmp_path / "sessions.db"
    db.write_text("this is definitely not a sqlite database", encoding="utf-8")
    monkeypatch.setenv("BASH_MCP_SESSION_DB_PATH", str(db))
    assert session_store.load_all() == []


def test_corrupt_db_save_does_not_raise(monkeypatch, tmp_path):
    db = tmp_path / "sessions.db"
    db.write_text("this is definitely not a sqlite database", encoding="utf-8")
    monkeypatch.setenv("BASH_MCP_SESSION_DB_PATH", str(db))
    session_store.save(SID, "demo", "/tmp", {}, 1.0, 2.0)  # must not raise


def test_unwritable_db_path_does_not_raise(monkeypatch, tmp_path):
    # A path whose parent is a file, not a directory.
    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory", encoding="utf-8")
    monkeypatch.setenv("BASH_MCP_SESSION_DB_PATH", str(blocker / "sessions.db"))
    session_store.save(SID, "demo", "/tmp", {}, 1.0, 2.0)
    assert session_store.load_all() == []


# --- db path resolution ---


def test_db_path_honours_the_env_override(monkeypatch, tmp_path):
    target = tmp_path / "custom.db"
    monkeypatch.setenv("BASH_MCP_SESSION_DB_PATH", str(target))
    assert session_store.db_path() == target


def test_db_path_defaults_under_xdg_data_home(monkeypatch, tmp_path):
    monkeypatch.delenv("BASH_MCP_SESSION_DB_PATH", raising=False)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    assert session_store.db_path() == tmp_path / "bash-mcp" / "sessions.db"

# --- shared envs (v0.11) ---


def test_save_shared_env_then_load_returns_the_env():
    """A shared env round-trips through the store."""
    session_store.save_shared_env("api", {"TOKEN": "t1", "REGION": "eu"})
    env = session_store.load_shared_env("api")
    assert env == {"TOKEN": "t1", "REGION": "eu"}


def test_save_shared_env_twice_replaces_the_content():
    """The store replaces the whole dict; merging happens a layer above."""
    session_store.save_shared_env("api", {"A": "1", "B": "2"})
    session_store.save_shared_env("api", {"A": "9"})
    assert session_store.load_shared_env("api") == {"A": "9"}


def test_load_shared_env_missing_returns_none():
    assert session_store.load_shared_env("nope") is None


def test_list_shared_envs_returns_keys_and_counts_but_never_values():
    """The listing is safe to hand back to a caller: no values, only keys."""
    session_store.save_shared_env("api", {"TOKEN": "secret-value"})
    listed = session_store.list_shared_envs()
    assert len(listed) == 1
    entry = listed[0]
    assert entry["name"] == "api"
    assert entry["env_count"] == 1
    assert entry["env_keys"] == ["TOKEN"]
    assert "secret-value" not in repr(listed)


def test_delete_shared_env_removes_it_and_its_bindings():
    session_store.save_shared_env("api", {"TOKEN": "t1"})
    session_store.bind_session_env(SID, "api")
    session_store.bind_session_env(SID2, "api")

    unbound = session_store.delete_shared_env("api")

    assert unbound == 2
    assert session_store.load_shared_env("api") is None
    assert session_store.load_bindings() == {}


def test_delete_shared_env_missing_returns_zero_unbound():
    assert session_store.delete_shared_env("nope") == 0


def test_bind_session_env_then_load_bindings():
    session_store.bind_session_env(SID, "api")
    assert session_store.load_bindings() == {SID: "api"}


def test_bind_session_env_twice_replaces_the_binding():
    """One shared env per session: rebinding replaces it."""
    session_store.bind_session_env(SID, "api")
    session_store.bind_session_env(SID, "other")
    assert session_store.load_bindings() == {SID: "other"}


def test_unbind_session_env_removes_the_binding():
    session_store.bind_session_env(SID, "api")
    session_store.unbind_session_env(SID)
    assert session_store.load_bindings() == {}


def test_delete_session_also_removes_its_binding():
    """The store owns both tables: deleting a session clears its binding."""
    session_store.save(SID, "demo", "/tmp", {}, 100.0, 200.0)
    session_store.bind_session_env(SID, "api")

    session_store.delete(SID)

    assert session_store.load_bindings() == {}


# --- file permissions (hardening) ---


def _mode(path: Path) -> int:
    """Permission bits of `path` (e.g. 0o600), without the file-type bits."""
    return path.stat().st_mode & 0o777


@pytest.fixture
def xdg_data_home(monkeypatch, tmp_path):
    """Point the store at a throwaway XDG data home (no DB path override)."""
    monkeypatch.delenv("BASH_MCP_SESSION_DB_PATH", raising=False)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    return tmp_path


def test_session_db_is_created_with_owner_only_permissions(xdg_data_home):
    """sessions.db stores env values in plaintext: it must be 0600."""
    session_store.save(SID, "demo", "/tmp", {"FOO": "bar"}, 100.0, 200.0)

    db = xdg_data_home / "bash-mcp" / "sessions.db"
    assert db.exists()
    assert _mode(db) == 0o600


def test_session_data_dir_is_owner_only(xdg_data_home):
    """The data dir is created 0700 from the start."""
    session_store.save(SID, "demo", "/tmp", {}, 100.0, 200.0)

    assert _mode(xdg_data_home / "bash-mcp") == 0o700


def test_existing_loose_session_db_is_tightened(xdg_data_home):
    """A sessions.db left at 0644 by an older version gets fixed on touch."""
    data_dir = xdg_data_home / "bash-mcp"
    data_dir.mkdir(parents=True, exist_ok=True)
    db = data_dir / "sessions.db"
    db.write_bytes(b"")
    db.chmod(0o644)

    session_store.save(SID, "demo", "/tmp", {}, 100.0, 200.0)

    assert _mode(db) == 0o600


def test_session_db_sidecars_are_owner_only(xdg_data_home):
    """SQLite's -wal/-shm sidecars must not be world-readable either."""
    data_dir = xdg_data_home / "bash-mcp"
    data_dir.mkdir(parents=True, exist_ok=True)
    db = data_dir / "sessions.db"
    # Put the database in WAL mode so SQLite creates the sidecar files.
    conn = sqlite3.connect(str(db))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.close()

    with session_store._db() as c:
        c.execute(
            "INSERT INTO sessions "
            "(session_id, name, cwd, env_json, created_at, last_used_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (SID, "demo", "/tmp", "{}", 1.0, 2.0),
        )
        wal = db.with_name(db.name + "-wal")
        shm = db.with_name(db.name + "-shm")
        assert wal.exists() and shm.exists()
        assert _mode(wal) == 0o600
        assert _mode(shm) == 0o600

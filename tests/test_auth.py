"""Unit tests for the bearer-token layer (v1.0).

The MCP endpoint executes shell commands, so it must not be reachable by
anything that does not know the token. The token is generated once, stored
in the data directory with 0600 permissions, and compared in constant time.

The middleware is exercised as a plain ASGI callable — no server needed.
"""

from __future__ import annotations

import asyncio
import os
import stat
from pathlib import Path

import pytest

from bash_mcp import auth


@pytest.fixture(autouse=True)
def _isolated_data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.delenv(auth.TOKEN_ENV, raising=False)
    yield


# --- token resolution ---


def test_no_token_anywhere_returns_none():
    assert auth.load_token() is None


def test_env_var_wins_over_the_persisted_file(tmp_path, monkeypatch):
    auth.ensure_token()
    monkeypatch.setenv(auth.TOKEN_ENV, "from-env")
    assert auth.load_token() == "from-env"


def test_ensure_token_generates_and_persists():
    token = auth.ensure_token()

    assert token
    assert len(token) >= 32
    assert auth.token_path().exists()
    assert auth.token_path().read_text(encoding="utf-8").strip() == token


def test_ensure_token_is_stable_across_calls():
    first = auth.ensure_token()
    second = auth.ensure_token()
    assert first == second


def test_persisted_token_is_read_back():
    token = auth.ensure_token()
    assert auth.load_token() == token


def test_persisted_token_file_is_not_world_readable():
    auth.ensure_token()
    mode = stat.S_IMODE(os.stat(auth.token_path()).st_mode)
    assert mode == 0o600, oct(mode)


def test_empty_env_var_is_ignored(tmp_path, monkeypatch):
    monkeypatch.setenv(auth.TOKEN_ENV, "   ")
    assert auth.load_token() is None


def test_authorization_header_shape():
    assert auth.authorization_header("abc") == {"Authorization": "Bearer abc"}


# --- private permissions on disk ---


def _mode_of(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


@pytest.fixture
def _creation_syscalls(monkeypatch):
    """Record every `os.open(..., O_CREAT)` call, with the mode it asked for.

    This is how the "0600 from the very first moment" property is observed:
    a file created through the plain `Path.write_text` route never shows up
    here, because that call takes the mode from the umask and only gets
    tightened afterwards.
    """
    real_open = os.open
    recorded = []

    def spy_open(path, flags, mode=0o777, *args, **kwargs):
        if flags & os.O_CREAT:
            try:
                recorded.append((os.fspath(path), mode))
            except TypeError:  # an int fd, not a path
                recorded.append((None, mode))
        return real_open(path, flags, mode, *args, **kwargs)

    monkeypatch.setattr(os, "open", spy_open)
    return recorded


def test_data_directory_is_not_world_readable():
    auth.ensure_token()
    mode = _mode_of(auth.token_path().parent)
    assert mode == 0o700, oct(mode)


def test_existing_data_directory_is_tightened_to_0700():
    data_dir = auth.token_path().parent
    data_dir.mkdir(parents=True, exist_ok=True)
    data_dir.chmod(0o755)
    assert _mode_of(data_dir) == 0o755

    auth.ensure_token()

    assert _mode_of(data_dir) == 0o700


def test_token_file_is_created_with_0600_from_the_start(_creation_syscalls):
    data_dir = auth.token_path().parent

    auth.ensure_token()

    creations = [
        (target, mode)
        for target, mode in _creation_syscalls
        if target is not None and Path(target).parent == data_dir
    ]
    assert creations, (
        "the token file must be created with its mode, not chmod'ed afterwards"
    )
    for target, mode in creations:
        assert mode & 0o077 == 0, f"{target} was created with mode {oct(mode)}"
    assert any(mode == 0o600 for _, mode in creations)


def test_existing_world_readable_token_file_is_tightened_to_0600():
    path = auth.token_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("stale-token\n", encoding="utf-8")
    path.chmod(0o644)
    assert _mode_of(path) == 0o644

    token = auth.ensure_token()

    assert token == "stale-token"
    assert _mode_of(path) == 0o600


def test_no_temporary_file_is_left_behind():
    auth.ensure_token()
    leftovers = sorted(entry.name for entry in auth.token_path().parent.iterdir())
    assert leftovers == [auth.TOKEN_FILENAME]


def test_second_call_keeps_the_persisted_token():
    first = auth.ensure_token()
    persisted = auth.token_path().read_text(encoding="utf-8")

    second = auth.ensure_token()

    assert second == first
    assert auth.token_path().read_text(encoding="utf-8") == persisted


def test_ensure_token_prefers_the_env_var(monkeypatch):
    monkeypatch.setenv(auth.TOKEN_ENV, "from-env")
    assert auth.ensure_token() == "from-env"


def test_env_var_does_not_create_a_token_file(monkeypatch):
    monkeypatch.setenv(auth.TOKEN_ENV, "from-env")
    auth.ensure_token()
    assert not auth.token_path().exists()


def test_token_shape_is_a_43_char_urlsafe_secret():
    token = auth.ensure_token()
    assert len(token) == 43
    assert all(char.isalnum() or char in "-_" for char in token)


def test_persistence_failure_is_fail_soft(tmp_path, monkeypatch, capsys):
    # a regular file where the data directory should be: it cannot be created
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("", encoding="utf-8")
    monkeypatch.setenv("XDG_DATA_HOME", str(blocker))

    token = auth.ensure_token()

    assert token
    captured = capsys.readouterr()
    assert "[bash-mcp auth] WARN" in captured.err
    assert "could not persist" in captured.err


# --- the middleware ---


class _Recorder:
    def __init__(self):
        self.status = None
        self.headers = []
        self.body = b""

    async def send(self, message):
        if message["type"] == "http.response.start":
            self.status = message["status"]
            self.headers = dict(message.get("headers") or [])
        elif message["type"] == "http.response.body":
            self.body += message.get("body", b"")


async def _call(app, headers=None):
    recorder = _Recorder()
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/mcp/",
        "headers": headers or [],
    }

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    await app(scope, receive, recorder.send)
    return recorder


def _build(token="secret-token", reached=None):
    async def app(scope, receive, send):
        if reached is not None:
            reached.append(True)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    return auth.BearerTokenMiddleware(app, token=token)


def test_request_without_a_token_is_rejected():
    reached = []
    middleware = _build(reached=reached)

    recorder = asyncio.run(_call(middleware))

    assert recorder.status == 401
    assert not reached, "the app must not be reached without a token"


def test_request_with_a_wrong_token_is_rejected():
    reached = []
    middleware = _build(reached=reached)

    recorder = asyncio.run(
        _call(middleware, headers=[(b"authorization", b"Bearer wrong")])
    )

    assert recorder.status == 401
    assert not reached


def test_request_with_the_right_token_passes():
    reached = []
    middleware = _build(token="secret-token", reached=reached)

    recorder = asyncio.run(
        _call(middleware, headers=[(b"authorization", b"Bearer secret-token")])
    )

    assert recorder.status == 200
    assert reached


def test_rejection_carries_a_www_authenticate_header():
    middleware = _build()

    recorder = asyncio.run(_call(middleware))

    challenge = recorder.headers.get(b"www-authenticate", b"").decode()
    assert challenge.lower().startswith("bearer")
    assert b"unauthorized" in recorder.body.lower()


def test_websocket_scopes_are_not_filtered():
    reached = []
    middleware = _build(reached=reached)
    recorder = _Recorder()

    async def receive():
        return {"type": "websocket.connect"}

    asyncio.run(middleware({"type": "websocket", "headers": []}, receive, recorder.send))
    assert reached, "non-http scopes must pass through untouched"

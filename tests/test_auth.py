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

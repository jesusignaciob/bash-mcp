"""Bearer-token authentication for the bash-mcp HTTP transport (v1.0).

The MCP endpoint executes shell commands as the WSL user, so it must not be
reachable by anything that does not know the token. This module owns that
token and the ASGI middleware that enforces it.

Design notes:
  * **Generated once, persisted.** The token is created on the first start
    and stored in the data directory with 0600 permissions. The operator
    never has to invent or handle a secret: the installer reads it from
    here and writes the `Authorization` header into the client configs.
  * **`BASH_MCP_AUTH_TOKEN` wins.** An explicit environment variable
    overrides the persisted file (that is how CI runs, and how a caller
    pins a token of its own).
  * **Constant-time comparison.** The token is compared with
    `hmac.compare_digest`, so a caller cannot learn it by timing the
    401s.
  * **Fail closed.** There is no "no auth" mode: the server always has a
    token and always requires it.

Token resolution order:
    1. `BASH_MCP_AUTH_TOKEN` (environment)
    2. `<data dir>/auth_token` (persisted, 0600)
    3. generated on demand and persisted to (2)

Location: $XDG_DATA_HOME/bash-mcp/auth_token (default ~/.local/share/bash-mcp/auth_token)
"""

from __future__ import annotations

import hmac
import json
import os
import secrets
import sys
from pathlib import Path


TOKEN_ENV = "BASH_MCP_AUTH_TOKEN"
TOKEN_FILENAME = "auth_token"

# 32 bytes of entropy, URL-safe -> ~43 characters.
TOKEN_BYTES = 32

_UNAUTHORIZED_BODY = {
    "error": "unauthorized",
    "message": (
        "bash-mcp requires a bearer token. Send "
        "'Authorization: Bearer <token>' — the token is stored at "
        f"{TOKEN_FILENAME} in the bash-mcp data directory, or set "
        f"{TOKEN_ENV}."
    ),
}


def token_path() -> Path:
    """Where the persisted token lives."""
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else Path.home() / ".local" / "share"
    return base / "bash-mcp" / TOKEN_FILENAME


def load_token() -> str | None:
    """The active token, or None when there is none yet.

    The environment wins over the persisted file.
    """
    from_env = os.environ.get(TOKEN_ENV, "").strip()
    if from_env:
        return from_env
    try:
        stored = token_path().read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return stored or None


def ensure_token() -> str:
    """Return the active token, generating and persisting one if needed."""
    existing = load_token()
    if existing:
        return existing

    token = secrets.token_urlsafe(TOKEN_BYTES)
    path = token_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(token + "\n", encoding="utf-8")
        path.chmod(0o600)
    except OSError as exc:
        print(
            f"[bash-mcp auth] WARN: could not persist the token at {path}: {exc}",
            file=sys.stderr,
        )
    return token


def authorization_header(token: str) -> dict[str, str]:
    """The header a client must send."""
    return {"Authorization": f"Bearer {token}"}


class BearerTokenMiddleware:
    """ASGI middleware that requires `Authorization: Bearer <token>`.

    Requests without the right token get a 401 with a `WWW-Authenticate`
    header. Non-HTTP scopes (websockets) pass through untouched.
    """

    def __init__(self, app, token: str):
        self.app = app
        self.token = token
        self._expected = f"Bearer {token}".encode()

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        provided = b""
        for key, value in scope.get("headers") or []:
            if key.lower() == b"authorization":
                provided = value
                break

        if not hmac.compare_digest(provided.strip(), self._expected):
            await self._unauthorized(send)
            return

        await self.app(scope, receive, send)

    async def _unauthorized(self, send) -> None:
        body = json.dumps(_UNAUTHORIZED_BODY).encode()
        await send(
            {
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"www-authenticate", b'Bearer realm="bash-mcp"'),
                    (b"content-length", str(len(body)).encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

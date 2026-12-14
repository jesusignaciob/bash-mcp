"""Bearer-token authentication for the bash-mcp HTTP transport (v1.0).

The MCP endpoint executes shell commands as the WSL user, so it must not be
reachable by anything that does not know the token. This module owns that
token and the ASGI middleware that enforces it.

Design notes:
  * **Generated once, persisted.** The token is created on the first start
    and stored in the data directory with 0600 permissions; the directory
    itself is 0700. The token file is created with 0600 from the very
    first moment (it is written to a temporary file and renamed into
    place), so it is never observable by other local users. The operator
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
    2. `<data dir>/auth_token` (persisted, 0600, inside a 0700 directory)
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

# The data directory is private to its owner...
DATA_DIR_MODE = 0o700
# ...and so is the token file inside it.
TOKEN_FILE_MODE = 0o600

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


def _warn(message: str) -> None:
    """Report a fail-soft problem on stderr without breaking the server."""
    print(f"[bash-mcp auth] WARN: {message}", file=sys.stderr)


def _secure_data_dir(directory: Path, *, create: bool) -> None:
    """Make the data directory private (0700).

    `mkdir(mode=...)` is masked by the umask and does nothing when the
    directory already exists, so the mode is set explicitly afterwards.
    """
    if create:
        directory.mkdir(parents=True, exist_ok=True, mode=DATA_DIR_MODE)
    elif not directory.is_dir():
        return
    directory.chmod(DATA_DIR_MODE)


def _tighten_token_file(path: Path) -> None:
    """Tighten a token file left behind by an older version to 0600."""
    if path.exists():
        path.chmod(TOKEN_FILE_MODE)


def _unlink_quietly(path: Path) -> None:
    """Remove a file, ignoring the failure to do so."""
    try:
        os.unlink(path)
    except OSError:
        pass


def _write_token_atomically(path: Path, token: str) -> None:
    """Persist the token so it is never observable with loose permissions.

    The content goes to a temporary file created with 0600 and is then
    renamed into place: the destination only ever exists with 0600 (it is
    never 0644 for a moment), and a crash mid-write cannot leave a
    truncated token behind.
    """
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, TOKEN_FILE_MODE)
    try:
        handle = os.fdopen(fd, "w", encoding="utf-8")
    except BaseException:
        os.close(fd)
        _unlink_quietly(tmp)
        raise
    with handle:
        try:
            # O_CREAT does not touch the mode of a leftover file.
            os.fchmod(handle.fileno(), TOKEN_FILE_MODE)
            handle.write(token + "\n")
            handle.flush()
        except BaseException:
            _unlink_quietly(tmp)
            raise
    os.replace(tmp, path)


def ensure_token() -> str:
    """Return the active token, generating and persisting one if needed."""
    path = token_path()
    existing = load_token()
    if existing:
        try:
            _secure_data_dir(path.parent, create=False)
            _tighten_token_file(path)
        except OSError as exc:
            _warn(f"could not tighten the permissions of {path}: {exc}")
        return existing

    token = secrets.token_urlsafe(TOKEN_BYTES)
    try:
        _secure_data_dir(path.parent, create=True)
        _write_token_atomically(path, token)
    except OSError as exc:
        _warn(f"could not persist the token at {path}: {exc}")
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

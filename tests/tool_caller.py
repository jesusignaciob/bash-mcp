"""Call an MCP tool the way the server does.

Since v1.0 the tool bodies are asynchronous. FastMCP 2.7 called a
synchronous tool function directly on the event loop, which froze every
other request while a long command ran; the bodies are now offloaded to a
worker thread, so `FunctionTool.fn` returns a coroutine.

This helper runs that coroutine for the (synchronous) unit tests, reusing
one event loop so the worker-thread pool is not rebuilt on every call.
"""

from __future__ import annotations

import asyncio
import inspect

from bash_mcp import server


_LOOP: asyncio.AbstractEventLoop | None = None


def _loop() -> asyncio.AbstractEventLoop:
    """The event loop the test tools run on (created on first use)."""
    global _LOOP
    if _LOOP is None or _LOOP.is_closed():
        _LOOP = asyncio.new_event_loop()
    return _LOOP


def tool_fn(name: str):
    """Return a synchronous callable for the named MCP tool."""
    fn = server.mcp._tool_manager._tools[name].fn

    def call(*args, **kwargs):
        result = fn(*args, **kwargs)
        if inspect.isawaitable(result):
            result = _loop().run_until_complete(result)
        return result

    call.__name__ = name
    call.__doc__ = f"Call the '{name}' MCP tool synchronously."
    return call


def shutdown() -> None:
    """Close the test event loop (called at the end of the session)."""
    global _LOOP
    if _LOOP is not None and not _LOOP.is_closed():
        _LOOP.close()
    _LOOP = None

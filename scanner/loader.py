"""Load tool definitions from a live MCP server or a static JSON file."""
from __future__ import annotations

import asyncio
import json
import shlex
from pathlib import Path

import mcp.types as types
from mcp.client.session import ClientSession
from mcp.client.sse import sse_client
from mcp.client.stdio import StdioServerParameters, stdio_client


# ---------------------------------------------------------------------------
# Static JSON loader
# ---------------------------------------------------------------------------

def load_from_file(path: str | Path) -> list[dict]:
    """Read a JSON file and return a normalized list of tool dicts.

    Accepts three shapes:
      - A JSON array:            [{name, inputSchema, ...}, ...]
      - A wrapped object:        {"tools": [{...}, ...]}
      - A single tool object:    {name, inputSchema, ...}
    """
    path = Path(path)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise FileNotFoundError(f"Tool definition file not found: {path}")
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {path}: {exc}") from exc
    return _normalize_raw(raw, source=str(path))


def _normalize_raw(raw: object, source: str = "<input>") -> list[dict]:
    if isinstance(raw, list):
        return raw
    if isinstance(raw, dict):
        if "tools" in raw:
            tools = raw["tools"]
            if not isinstance(tools, list):
                raise ValueError(f"'tools' key in {source} must be a list, got {type(tools).__name__}")
            return tools
        return [raw]
    raise ValueError(
        f"Expected a JSON array or object in {source}, got {type(raw).__name__}"
    )


# ---------------------------------------------------------------------------
# Live MCP server loader
# ---------------------------------------------------------------------------

async def load_from_server(server_spec: str) -> list[dict]:
    """Connect to a live MCP server and return its full tool list as plain dicts.

    server_spec may be:
      - An HTTP/HTTPS URL  → SSE transport
      - A shell command    → stdio transport   e.g. "uvx mcp-server-git"
      - A JSON object str → stdio transport   e.g. '{"command":"uvx","args":["..."]}'
    """
    if server_spec.startswith(("http://", "https://")):
        return await _load_via_sse(server_spec)
    return await _load_via_stdio(server_spec)


async def _load_via_stdio(server_spec: str) -> list[dict]:
    if server_spec.startswith("{"):
        spec = json.loads(server_spec)
        params = StdioServerParameters(**spec)
    else:
        parts = shlex.split(server_spec)
        if not parts:
            raise ValueError("server_spec must be a non-empty command string")
        params = StdioServerParameters(command=parts[0], args=parts[1:])

    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            return await _fetch_all_tools(session)


async def _load_via_sse(url: str) -> list[dict]:
    async with sse_client(url) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            return await _fetch_all_tools(session)


async def _fetch_all_tools(session: ClientSession) -> list[dict]:
    result = await session.list_tools()
    tools = [_tool_to_dict(t) for t in result.tools]

    while result.nextCursor:
        result = await session.list_tools(
            params=types.PaginatedRequestParams(cursor=result.nextCursor)
        )
        tools.extend(_tool_to_dict(t) for t in result.tools)

    return tools


def _tool_to_dict(tool: types.Tool) -> dict:
    return tool.model_dump(exclude_none=True)


# ---------------------------------------------------------------------------
# Unified entry point
# ---------------------------------------------------------------------------

def load(source: str) -> list[dict]:
    """Load tools from source, dispatching to file or live-server loader."""
    path = Path(source)
    if path.exists():
        return load_from_file(path)
    return asyncio.run(load_from_server(source))

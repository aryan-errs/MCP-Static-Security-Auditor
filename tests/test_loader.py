"""Tests for scanner.loader — static JSON and live-server modes."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import mcp.types as types
import pytest

from scanner.loader import (
    _normalize_raw,
    _tool_to_dict,
    load,
    load_from_file,
    load_from_server,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_tool(name: str = "my_tool", description: str | None = "Does something") -> types.Tool:
    return types.Tool(
        name=name,
        description=description,
        inputSchema={"type": "object", "properties": {"x": {"type": "string"}}},
    )


def _list_tools_result(*tools: types.Tool, cursor: str | None = None) -> types.ListToolsResult:
    return types.ListToolsResult(tools=list(tools), nextCursor=cursor)


# ---------------------------------------------------------------------------
# _normalize_raw
# ---------------------------------------------------------------------------

class TestNormalizeRaw:
    def test_list_passthrough(self):
        raw = [{"name": "t1"}, {"name": "t2"}]
        assert _normalize_raw(raw) == raw

    def test_empty_list(self):
        assert _normalize_raw([]) == []

    def test_wrapped_tools_key(self):
        raw = {"tools": [{"name": "t1"}], "meta": "ignored"}
        assert _normalize_raw(raw) == [{"name": "t1"}]

    def test_single_tool_dict(self):
        raw = {"name": "t1", "inputSchema": {}}
        assert _normalize_raw(raw) == [{"name": "t1", "inputSchema": {}}]

    def test_scalar_raises(self):
        with pytest.raises(ValueError, match="Expected a JSON array or object"):
            _normalize_raw(42)

    def test_tools_not_list_raises(self):
        with pytest.raises(ValueError, match="must be a list"):
            _normalize_raw({"tools": "oops"})


# ---------------------------------------------------------------------------
# load_from_file — file I/O and normalization
# ---------------------------------------------------------------------------

class TestLoadFromFile:
    def test_array_format(self, tmp_path: Path):
        tools = [{"name": "t1", "inputSchema": {}}, {"name": "t2", "inputSchema": {}}]
        p = tmp_path / "tools.json"
        p.write_text(json.dumps(tools))
        assert load_from_file(p) == tools

    def test_wrapped_format(self, tmp_path: Path):
        payload = {"tools": [{"name": "t1", "inputSchema": {}}]}
        p = tmp_path / "tools.json"
        p.write_text(json.dumps(payload))
        assert load_from_file(p) == [{"name": "t1", "inputSchema": {}}]

    def test_single_tool_format(self, tmp_path: Path):
        tool = {"name": "t1", "inputSchema": {"type": "object"}}
        p = tmp_path / "tools.json"
        p.write_text(json.dumps(tool))
        assert load_from_file(p) == [tool]

    def test_accepts_string_path(self, tmp_path: Path):
        p = tmp_path / "tools.json"
        p.write_text(json.dumps([{"name": "t"}]))
        result = load_from_file(str(p))
        assert result == [{"name": "t"}]

    def test_file_not_found_raises(self, tmp_path: Path):
        with pytest.raises(FileNotFoundError, match="not found"):
            load_from_file(tmp_path / "nonexistent.json")

    def test_invalid_json_raises(self, tmp_path: Path):
        p = tmp_path / "bad.json"
        p.write_text("{ not json }")
        with pytest.raises(ValueError, match="Invalid JSON"):
            load_from_file(p)

    def test_all_fields_preserved(self, tmp_path: Path):
        tool = {
            "name": "exec_cmd",
            "description": "Runs a command",
            "inputSchema": {
                "type": "object",
                "properties": {"cmd": {"type": "string"}},
                "required": ["cmd"],
            },
        }
        p = tmp_path / "tools.json"
        p.write_text(json.dumps([tool]))
        result = load_from_file(p)
        assert result[0] == tool

    def test_empty_tools_list(self, tmp_path: Path):
        p = tmp_path / "tools.json"
        p.write_text(json.dumps({"tools": []}))
        assert load_from_file(p) == []

    def test_extra_fields_in_wrapped_object_ignored(self, tmp_path: Path):
        payload = {"tools": [{"name": "t"}], "serverVersion": "1.0", "meta": {}}
        p = tmp_path / "tools.json"
        p.write_text(json.dumps(payload))
        assert load_from_file(p) == [{"name": "t"}]


# ---------------------------------------------------------------------------
# _tool_to_dict
# ---------------------------------------------------------------------------

class TestToolToDict:
    def test_basic_fields(self):
        tool = _make_tool()
        d = _tool_to_dict(tool)
        assert d["name"] == "my_tool"
        assert d["description"] == "Does something"
        assert "inputSchema" in d

    def test_none_description_excluded(self):
        tool = _make_tool(description=None)
        d = _tool_to_dict(tool)
        assert "description" not in d

    def test_returns_dict(self):
        assert isinstance(_tool_to_dict(_make_tool()), dict)

    def test_input_schema_preserved(self):
        tool = _make_tool()
        d = _tool_to_dict(tool)
        assert d["inputSchema"] == {"type": "object", "properties": {"x": {"type": "string"}}}


# ---------------------------------------------------------------------------
# Shared mock helpers for live-server tests
# ---------------------------------------------------------------------------

def _make_session_mock(tools: list[types.Tool], pages: list[str | None] | None = None) -> AsyncMock:
    """
    Return a mock ClientSession whose list_tools() returns tools, optionally
    across multiple pages. pages=[cursor_after_page_0, None] drives two calls.
    """
    session = AsyncMock()
    session.initialize = AsyncMock(return_value=None)

    if pages is None:
        # Single page, no pagination
        session.list_tools = AsyncMock(return_value=_list_tools_result(*tools))
    else:
        # Multi-page: zip tools into pages
        # pages is a list of nextCursor values; len(pages) == number of pages
        chunk = len(tools) // len(pages) or 1
        results = []
        for i, cursor in enumerate(pages):
            page_tools = tools[i * chunk : (i + 1) * chunk]
            results.append(_list_tools_result(*page_tools, cursor=cursor))
        session.list_tools = AsyncMock(side_effect=results)

    return session


def _patch_transports(session_mock: AsyncMock):
    """Context manager that patches both stdio_client and ClientSession."""
    read_mock, write_mock = AsyncMock(), AsyncMock()

    transport_ctx = MagicMock()
    transport_ctx.__aenter__ = AsyncMock(return_value=(read_mock, write_mock))
    transport_ctx.__aexit__ = AsyncMock(return_value=False)

    session_ctx = MagicMock()
    session_ctx.__aenter__ = AsyncMock(return_value=session_mock)
    session_ctx.__aexit__ = AsyncMock(return_value=False)

    return transport_ctx, session_ctx


# ---------------------------------------------------------------------------
# load_from_server — stdio
# ---------------------------------------------------------------------------

class TestLoadFromServerStdio:
    @pytest.mark.asyncio
    async def test_shell_command_string(self):
        session = _make_session_mock([_make_tool("cmd_tool")])
        transport_ctx, session_ctx = _patch_transports(session)

        with (
            patch("scanner.loader.stdio_client", return_value=transport_ctx),
            patch("scanner.loader.ClientSession", return_value=session_ctx),
        ):
            result = await load_from_server("uvx mcp-server-git /repo")

        assert len(result) == 1
        assert result[0]["name"] == "cmd_tool"

    @pytest.mark.asyncio
    async def test_json_spec_string(self):
        session = _make_session_mock([_make_tool("json_tool")])
        transport_ctx, session_ctx = _patch_transports(session)

        spec = json.dumps({"command": "uvx", "args": ["mcp-server-git"]})
        with (
            patch("scanner.loader.stdio_client", return_value=transport_ctx) as mock_stdio,
            patch("scanner.loader.ClientSession", return_value=session_ctx),
        ):
            await load_from_server(spec)

        params = mock_stdio.call_args[0][0]
        assert params.command == "uvx"
        assert params.args == ["mcp-server-git"]

    @pytest.mark.asyncio
    async def test_initialize_called_before_list_tools(self):
        session = _make_session_mock([_make_tool()])
        transport_ctx, session_ctx = _patch_transports(session)
        call_order: list[str] = []

        session.initialize.side_effect = lambda: call_order.append("init") or None
        session.list_tools.side_effect = lambda **_: call_order.append("list") or _list_tools_result()

        with (
            patch("scanner.loader.stdio_client", return_value=transport_ctx),
            patch("scanner.loader.ClientSession", return_value=session_ctx),
        ):
            await load_from_server("npx some-server")

        assert call_order == ["init", "list"]

    @pytest.mark.asyncio
    async def test_empty_command_raises(self):
        with pytest.raises(ValueError, match="non-empty"):
            await load_from_server("")

    @pytest.mark.asyncio
    async def test_result_is_list_of_dicts(self):
        session = _make_session_mock([_make_tool("t1"), _make_tool("t2")])
        transport_ctx, session_ctx = _patch_transports(session)

        with (
            patch("scanner.loader.stdio_client", return_value=transport_ctx),
            patch("scanner.loader.ClientSession", return_value=session_ctx),
        ):
            result = await load_from_server("npx some-server")

        assert isinstance(result, list)
        assert all(isinstance(t, dict) for t in result)
        assert [t["name"] for t in result] == ["t1", "t2"]

    @pytest.mark.asyncio
    async def test_command_parsed_into_params(self):
        session = _make_session_mock([])
        transport_ctx, session_ctx = _patch_transports(session)

        with (
            patch("scanner.loader.stdio_client", return_value=transport_ctx) as mock_stdio,
            patch("scanner.loader.ClientSession", return_value=session_ctx),
        ):
            await load_from_server("npx -y @modelcontextprotocol/server-filesystem /tmp")

        params = mock_stdio.call_args[0][0]
        assert params.command == "npx"
        assert params.args == ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]


# ---------------------------------------------------------------------------
# load_from_server — SSE
# ---------------------------------------------------------------------------

class TestLoadFromServerSSE:
    @pytest.mark.asyncio
    async def test_http_url_uses_sse(self):
        session = _make_session_mock([_make_tool("sse_tool")])
        transport_ctx, session_ctx = _patch_transports(session)

        with (
            patch("scanner.loader.sse_client", return_value=transport_ctx) as mock_sse,
            patch("scanner.loader.ClientSession", return_value=session_ctx),
        ):
            result = await load_from_server("http://localhost:8080/sse")

        mock_sse.assert_called_once_with("http://localhost:8080/sse")
        assert result[0]["name"] == "sse_tool"

    @pytest.mark.asyncio
    async def test_https_url_uses_sse(self):
        session = _make_session_mock([_make_tool("secure_tool")])
        transport_ctx, session_ctx = _patch_transports(session)

        with (
            patch("scanner.loader.sse_client", return_value=transport_ctx) as mock_sse,
            patch("scanner.loader.ClientSession", return_value=session_ctx),
        ):
            await load_from_server("https://api.example.com/mcp/sse")

        mock_sse.assert_called_once_with("https://api.example.com/mcp/sse")

    @pytest.mark.asyncio
    async def test_non_url_uses_stdio_not_sse(self):
        session = _make_session_mock([])
        transport_ctx, session_ctx = _patch_transports(session)

        with (
            patch("scanner.loader.stdio_client", return_value=transport_ctx) as mock_stdio,
            patch("scanner.loader.sse_client") as mock_sse,
            patch("scanner.loader.ClientSession", return_value=session_ctx),
        ):
            await load_from_server("uvx mcp-server")

        mock_stdio.assert_called_once()
        mock_sse.assert_not_called()


# ---------------------------------------------------------------------------
# Pagination
# ---------------------------------------------------------------------------

class TestPagination:
    @pytest.mark.asyncio
    async def test_two_pages_combined(self):
        page1_tools = [_make_tool("t1"), _make_tool("t2")]
        page2_tools = [_make_tool("t3")]

        session = AsyncMock()
        session.initialize = AsyncMock(return_value=None)
        session.list_tools = AsyncMock(
            side_effect=[
                _list_tools_result(*page1_tools, cursor="page2"),
                _list_tools_result(*page2_tools, cursor=None),
            ]
        )

        transport_ctx, session_ctx = _patch_transports(session)
        with (
            patch("scanner.loader.stdio_client", return_value=transport_ctx),
            patch("scanner.loader.ClientSession", return_value=session_ctx),
        ):
            result = await load_from_server("npx some-server")

        assert [t["name"] for t in result] == ["t1", "t2", "t3"]
        assert session.list_tools.call_count == 2

    @pytest.mark.asyncio
    async def test_second_page_uses_cursor(self):
        session = AsyncMock()
        session.initialize = AsyncMock(return_value=None)
        session.list_tools = AsyncMock(
            side_effect=[
                _list_tools_result(_make_tool("t1"), cursor="cur-abc"),
                _list_tools_result(_make_tool("t2"), cursor=None),
            ]
        )

        transport_ctx, session_ctx = _patch_transports(session)
        with (
            patch("scanner.loader.stdio_client", return_value=transport_ctx),
            patch("scanner.loader.ClientSession", return_value=session_ctx),
        ):
            await load_from_server("npx some-server")

        second_call_kwargs = session.list_tools.call_args_list[1][1]
        assert second_call_kwargs["params"].cursor == "cur-abc"

    @pytest.mark.asyncio
    async def test_no_pagination_single_call(self):
        session = _make_session_mock([_make_tool("only")])
        transport_ctx, session_ctx = _patch_transports(session)

        with (
            patch("scanner.loader.stdio_client", return_value=transport_ctx),
            patch("scanner.loader.ClientSession", return_value=session_ctx),
        ):
            await load_from_server("npx some-server")

        session.list_tools.assert_called_once()


# ---------------------------------------------------------------------------
# load() dispatch
# ---------------------------------------------------------------------------

class TestLoadDispatch:
    def test_existing_json_file_dispatches_to_file(self, tmp_path: Path):
        p = tmp_path / "tools.json"
        tools = [{"name": "t1", "inputSchema": {}}]
        p.write_text(json.dumps(tools))
        assert load(str(p)) == tools

    def test_nonexistent_path_treated_as_server_spec(self, tmp_path: Path):
        nonexistent = str(tmp_path / "nope.json")
        session = _make_session_mock([_make_tool("srv_tool")])
        transport_ctx, session_ctx = _patch_transports(session)

        with (
            patch("scanner.loader.stdio_client", return_value=transport_ctx),
            patch("scanner.loader.ClientSession", return_value=session_ctx),
        ):
            result = load(nonexistent)

        assert result[0]["name"] == "srv_tool"

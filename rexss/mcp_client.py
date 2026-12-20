"""MCP tool client adapter wrapping the Go rexss-mcp server over stdio."""

from __future__ import annotations

import json
import os
from typing import Any, Protocol

from globals.consts import (
    ALLOW_ACTIVE_PROBE,
    ALLOW_PRIVATE_IPS,
    ALLOWED_HOSTS,
    resolve_mcp_binary,
)


class ReconToolClient(Protocol):
    async def inspect_headers(self, url: str) -> dict[str, Any]: ...
    async def extract_surfaces(self, url: str) -> dict[str, Any]: ...
    async def probe_reflection(self, url: str, param: str) -> dict[str, Any]: ...


def _parse_tool_output(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, list):
        chunks = []
        for item in raw:
            if isinstance(item, dict) and "text" in item:
                chunks.append(str(item["text"]))
            else:
                chunks.append(str(item))
        raw = "\n".join(chunks)
    if isinstance(raw, str):
        try:
            data = json.loads(raw)
            return data if isinstance(data, dict) else {"result": data}
        except json.JSONDecodeError:
            return {"raw": raw}
    return {"raw": str(raw)}


class GoMCPToolClient:
    """Invokes the hardened Go MCP server tools over stdio via langchain-mcp-adapters."""

    def __init__(
        self,
        *,
        binary_path: str | None = None,
        allow_private_ips: bool | None = None,
        allow_active_probe: bool | None = None,
        allowed_hosts: list[str] | None = None,
    ) -> None:
        self.binary_path = binary_path or resolve_mcp_binary()
        self.allow_private_ips = ALLOW_PRIVATE_IPS if allow_private_ips is None else allow_private_ips
        self.allow_active_probe = ALLOW_ACTIVE_PROBE if allow_active_probe is None else allow_active_probe
        self.allowed_hosts = ALLOWED_HOSTS if allowed_hosts is None else allowed_hosts
        self._tools: dict[str, Any] = {}
        self._client: Any = None

    def _build_env(self) -> dict[str, str]:
        env = dict(os.environ)
        env["REXSS_ALLOW_PRIVATE_IPS"] = "true" if self.allow_private_ips else "false"
        env["REXSS_ALLOW_ACTIVE_PROBE"] = "true" if self.allow_active_probe else "false"
        if self.allowed_hosts:
            env["REXSS_ALLOWED_HOSTS"] = ",".join(self.allowed_hosts)
        return env

    async def _ensure_tools(self) -> dict[str, Any]:
        if self._tools:
            return self._tools
        from langchain_mcp_adapters.client import MultiServerMCPClient

        self._client = MultiServerMCPClient(
            {
                "rexss": {
                    "transport": "stdio",
                    "command": self.binary_path,
                    "args": [],
                    "env": self._build_env(),
                }
            }
        )
        tools = await self._client.get_tools()
        self._tools = {t.name: t for t in tools}
        return self._tools

    async def _call(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        tools = await self._ensure_tools()
        tool = tools.get(name)
        if tool is None:
            return {"error": f"MCP tool '{name}' not available from {self.binary_path}"}
        res = await tool.ainvoke(args)
        return _parse_tool_output(res)

    async def inspect_headers(self, url: str) -> dict[str, Any]:
        return await self._call("inspect_headers", {"url": url})

    async def extract_surfaces(self, url: str) -> dict[str, Any]:
        return await self._call("extract_surfaces", {"url": url})

    async def probe_reflection(self, url: str, param: str) -> dict[str, Any]:
        return await self._call("probe_reflection", {"url": url, "param": param})

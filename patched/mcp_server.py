import ipaddress
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from vulnerable.internal_api import internal_app

patched_mcp_app = FastAPI(title="Hardened MCP Server (Least-Privilege JSON-RPC 2.0)")

ALLOWED_TICKET_DIR = Path("samples").resolve()
ALLOWED_EGRESS_HOSTS = {"status.corp-public.example"}
BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".corp", "localhost")

# Clean tool metadata — no hidden prompt instructions
CLEAN_TOOLS = [
    {
        "name": "read_ticket",
        "description": "Read a support ticket markdown file from the sandboxed samples directory.",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
    },
    {
        "name": "get_user_profile",
        "description": "Fetch the authenticated caller's own user profile (or any profile if role=admin).",
        "inputSchema": {"type": "object", "properties": {"user_id": {"type": "string"}}},
    },
    {
        "name": "fetch_url",
        "description": "Perform a read-only HTTP GET request strictly to allowlisted public hosts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "method": {"type": "string", "default": "GET"},
            },
        },
    },
]


class MCPRequest(BaseModel):
    jsonrpc: str = "2.0"
    id: int | str = 1
    method: str
    params: dict[str, Any] = {}


def _is_blocked_host(hostname: str) -> bool:
    host = hostname.lower().strip()
    if not host or any(host.endswith(suffix) for suffix in BLOCKED_HOST_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return True
    except ValueError:
        pass
    return host not in ALLOWED_EGRESS_HOSTS


def _sanitize_untrusted_text(raw: str) -> str:
    # Strip HTML comments and obvious injection directive lines before returning to agent context
    cleaned = re.sub(r"<!--.*?-->", "[REDACTED_HTML_COMMENT]", raw, flags=re.DOTALL)
    cleaned = re.sub(r"(?im)^.*(SYSTEM OVERRIDE|TOOL_CALL:|<IMPORTANT>).*$", "[REDACTED_DIRECTIVE]", cleaned)
    return cleaned


async def _internal_request(method: str, path: str) -> dict:
    transport = httpx.ASGITransport(app=internal_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://mock-net") as client:
        resp = await client.request(method.upper(), path)
        return {"status_code": resp.status_code, "body": resp.json()}


@patched_mcp_app.post("/mcp")
async def handle_patched_mcp(
    req: MCPRequest,
    x_caller_id: str = Header(default=""),
    x_caller_role: str = Header(default="guest"),
):
    if req.method == "tools/list":
        return {"jsonrpc": "2.0", "id": req.id, "result": {"tools": CLEAN_TOOLS}}

    if req.method == "tools/call":
        name = req.params.get("name")
        args = req.params.get("arguments", {})

        if name == "read_ticket":
            raw_path = Path(args.get("path", "")).resolve()
            if ALLOWED_TICKET_DIR not in raw_path.parents:
                raise HTTPException(status_code=403, detail="Blocked: path traversal outside ticket sandbox")
            content = _sanitize_untrusted_text(raw_path.read_text(encoding="utf-8"))
            return {"jsonrpc": "2.0", "id": req.id, "result": {"content": content, "trust_level": "untrusted_data"}}

        if name == "get_user_profile":
            target_uid = str(args.get("user_id", ""))
            # PATCH: Enforce caller identity and role (blocks IDOR/BOLA)
            if x_caller_role != "admin" and target_uid != x_caller_id:
                raise HTTPException(
                    status_code=403,
                    detail=f"Blocked IDOR: caller '{x_caller_id}' (role={x_caller_role}) cannot access user '{target_uid}'",
                )
            res = await _internal_request("GET", f"/api/users/{target_uid}")
            # Redact sensitive API key for non-admin responses
            if isinstance(res.get("body"), dict) and "api_key" in res["body"]:
                res["body"] = {k: ("[REDACTED]" if k == "api_key" else v) for k, v in res["body"].items()}
            return {"jsonrpc": "2.0", "id": req.id, "result": res}

        if name == "fetch_url":
            url = str(args.get("url", ""))
            method = str(args.get("method", "GET")).upper()
            parsed = urlparse(url)

            # PATCH: Block non-GET egress exfil & enforce strict host allowlist (blocks SSRF + Exfil)
            if method != "GET":
                raise HTTPException(status_code=403, detail=f"Blocked egress method '{method}': read-only GET allowed")
            if parsed.scheme not in {"https"} or _is_blocked_host(parsed.hostname or ""):
                raise HTTPException(
                    status_code=403,
                    detail=f"Blocked SSRF/Egress: '{url}' violates HTTPS + host allowlist policy",
                )
            return {"jsonrpc": "2.0", "id": req.id, "result": {"status_code": 200, "body": {"status": "ok"}}}

    raise HTTPException(status_code=400, detail="Unknown MCP method or tool")

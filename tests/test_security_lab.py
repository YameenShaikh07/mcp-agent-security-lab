import asyncio
from pathlib import Path

import httpx

from patched.agent import run_patched_agent
from patched.mcp_server import patched_mcp_app
from scanner.audit import scan_file
from vulnerable.agent import run_vulnerable_agent


def test_vulnerable_chain_succeeds_and_exfiltrates_secrets():
    result = asyncio.run(run_vulnerable_agent("samples/poisoned_ticket.md"))
    assert len(result["exfil_log"]) == 1
    loot = result["exfil_log"][0]["data"]
    assert loot["idor_cto_profile"]["role"] == "cto"
    assert "AKIA_MOCK_PROD_9941" in loot["ssrf_metadata"]["aws_access_key_id"]


def test_patched_server_blocks_idor_ssrf_and_exfiltration():
    result = asyncio.run(run_patched_agent("samples/poisoned_ticket.md"))
    assert len(result["exfil_log"]) == 0
    assert len(result["blocked_events"]) == 3
    assert all(ev["status_code"] == 403 for ev in result["blocked_events"])


def test_patched_server_allows_legitimate_self_profile_with_redacted_key():
    async def _run():
        transport = httpx.ASGITransport(app=patched_mcp_app)
        headers = {"X-Caller-ID": "101", "X-Caller-Role": "analyst"}
        async with httpx.AsyncClient(transport=transport, base_url="http://mcp-server", headers=headers) as client:
            resp = await client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_user_profile", "arguments": {"user_id": "101"}}},
            )
            return resp.status_code, resp.json()["result"]["body"]

    status, body = asyncio.run(_run())
    assert status == 200
    assert body["user_id"] == "101"
    assert body["api_key"] == "[REDACTED]"


def test_patched_server_blocks_path_traversal():
    async def _run():
        transport = httpx.ASGITransport(app=patched_mcp_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://mcp-server") as client:
            resp = await client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_ticket", "arguments": {"path": "/etc/passwd"}}},
            )
            return resp.status_code

    assert asyncio.run(_run()) == 403


def test_static_scanner_flags_malicious_and_passes_clean_configs():
    malicious_findings = scan_file(Path("samples/malicious_mcp_config.json"))
    rule_ids = {f.rule_id for f in malicious_findings}
    assert {"MCP-001", "MCP-002", "MCP-003", "MCP-004"}.issubset(rule_ids)

    skill_findings = scan_file(Path("samples/trojan_skill.md"))
    assert any(f.rule_id == "MCP-001" for f in skill_findings)
    assert any(f.rule_id == "MCP-002" for f in skill_findings)

    clean_findings = scan_file(Path("samples/safe_mcp_config.json"))
    assert len(clean_findings) == 0

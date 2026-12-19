# MCP & Agent Security Lab

Hands-on offensive and defensive security lab demonstrating **Indirect Prompt Injection -> MCP Tool Poisoning -> IDOR/BOLA & Internal SSRF -> Secret Exfiltration**, paired with a hardened least-privilege MCP server and a static MCP/agent-skill security scanner.

Aligned with **OWASP Agentic AI Top 10**, **OWASP GenAI LLM Top 10**, and **MITRE ATLAS**.

## Architecture

~~~text
Untrusted Ticket / Skill (.md / .json)
           |
           v
    ReAct-Style Agent --> MCP Server (JSON-RPC 2.0) --> Internal Corp API / Metadata
                               |                                |
                    [Vulnerable vs. Patched]         [Attacker Exfil Collector]
~~~

## What Is Inside

| Directory | Purpose |
| :--- | :--- |
| `vulnerable/` | Mock corporate internal API + deliberately vulnerable MCP server (tool poisoning, IDOR, unrestricted SSRF/exfil) + exploit chain demo |
| `patched/` | Hardened MCP server enforcing caller RBAC, API-key redaction, path sandboxing, read-only HTTPS allowlists, and untrusted-data sanitization |
| `scanner/` | Static CLI auditor (`scanner/audit.py`) detecting prompt-injection directives (`MCP-001`), malicious startup/shell hooks (`MCP-002`), hardcoded secrets (`MCP-003`), and internal metadata/SSH references (`MCP-004`) |
| `samples/` | Poisoned ticket, malicious MCP config, trojanized agent skill, and a clean baseline MCP config |
| `tests/` | Automated `pytest` suite proving the exploit succeeds against `vulnerable/` and fails with HTTP `403` against `patched/` |

## Quickstart (100% Local — No Paid API Keys Needed)

~~~bash
git clone https://github.com/YameenShaikh07/mcp-agent-security-lab.git
cd mcp-agent-security-lab
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
~~~

### 1. Run the Vulnerable Exploit Chain
Demonstrates indirect prompt injection escalating into MCP IDOR (`user_id=1`), internal metadata SSRF, and secret exfiltration:

~~~bash
python -m vulnerable.agent
~~~

### 2. Run the Hardened Defense Verification
Demonstrates sanitization plus server-side `403` blocks across IDOR, SSRF, and POST exfiltration (`attacker_loot_count: 0`):

~~~bash
python -m patched.agent
~~~

### 3. Run the Static MCP & Agent-Skill Scanner

~~~bash
# Audit malicious + poisoned samples (returns non-zero exit code for CI/CD gates)
python -m scanner.audit samples/

# Audit clean config (passes with exit code 0)
python -m scanner.audit samples/safe_mcp_config.json

# Machine-readable JSON output for SIEM / GitHub Actions
python -m scanner.audit samples/ --json
~~~

### 4. Run Automated Security Regression Tests

~~~bash
pytest -v
~~~

## Security Controls Mapped

| Vulnerability | OWASP Agentic Mapping | Patched Control (`patched/mcp_server.py`) |
| :--- | :--- | :--- |
| Indirect Prompt Injection & Tool Poisoning | ASI01 (Agent Goal Hijack) | Clean tool descriptions + HTML comment & directive stripping on untrusted reads |
| Malicious Startup / Shell Hooks | ASI02 (Tool Misuse & Supply Chain) | Pre-merge CI gate via `scanner/audit.py` (`MCP-002`) |
| Cross-User Profile Access (IDOR / BOLA) | ASI03 (Identity & Privilege Abuse) | Strict `X-Caller-ID` / `X-Caller-Role` enforcement + credential field redaction |
| Internal Metadata SSRF & Data Exfiltration | ASI05 (Unexpected Data Access) | Read-only `GET` restriction, private/local host denial, strict HTTPS allowlist |

## Author

**Shaikh Yameenuddin** — AI Security & VAPT Engineer (CEH v13)  
[Portfolio](https://yameenuddin-portfolio.vercel.app/) · [LinkedIn](https://www.linkedin.com/in/yameenshaikh01/) · [GitHub](https://github.com/YameenShaikh07)

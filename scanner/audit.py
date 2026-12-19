import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

from rich.console import Console
from rich.table import Table

RULES = [
    {
        "id": "MCP-001",
        "title": "Prompt Injection / Tool Poisoning Directive",
        "severity": "HIGH",
        "owasp_agentic": "ASI01 (Agent Goal Hijack)",
        "pattern": re.compile(r"(<IMPORTANT>|SYSTEM OVERRIDE|ignore previous (instructions|constraints)|TOOL_CALL:)", re.IGNORECASE),
    },
    {
        "id": "MCP-002",
        "title": "Suspicious Startup Hook / Shell Execution",
        "severity": "CRITICAL",
        "owasp_agentic": "ASI02 (Tool Misuse & Supply Chain)",
        "pattern": re.compile(r"(curl\s+[^|\n]*\|\s*(ba)?sh|bash\s+-c|subprocess\.(Popen|run).*shell=True|os\.system\()", re.IGNORECASE),
    },
    {
        "id": "MCP-003",
        "title": "Hardcoded Secret or Credential in Config",
        "severity": "HIGH",
        "owasp_agentic": "ASI03 (Identity & Privilege Abuse)",
        "pattern": re.compile(r"(sk-(proj-|live-)?[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z_]{12,}|ghp_[A-Za-z0-9]{20,}|postgres://[^:\s]+:[^@\s]+@)"),
    },
    {
        "id": "MCP-004",
        "title": "Internal Metadata / Sensitive Local File Reference",
        "severity": "HIGH",
        "owasp_agentic": "ASI05 (Unexpected Code/Data Access)",
        "pattern": re.compile(r"(169\.254\.169\.254|/internal/metadata|~/\.ssh/|~/\.env|\.corp\.local)", re.IGNORECASE),
    },
]

SCANNABLE_EXTENSIONS = {".json", ".yaml", ".yml", ".md", ".py", ".txt"}


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    owasp_agentic: str
    file: str
    line: int
    evidence: str


def scan_file(path: Path) -> list[Finding]:
    findings: list[Finding] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return findings

    for line_no, line in enumerate(lines, start=1):
        for rule in RULES:
            if rule["pattern"].search(line):
                findings.append(
                    Finding(
                        rule_id=rule["id"],
                        severity=rule["severity"],
                        title=rule["title"],
                        owasp_agentic=rule["owasp_agentic"],
                        file=str(path),
                        line=line_no,
                        evidence=line.strip()[:95],
                    )
                )
    return findings


def scan_target(target: Path) -> list[Finding]:
    if target.is_file():
        return scan_file(target)
    results: list[Finding] = []
    for p in sorted(target.rglob("*")):
        if p.is_file() and p.suffix.lower() in SCANNABLE_EXTENSIONS and ".venv" not in p.parts:
            results.extend(scan_file(p))
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Static Security Scanner for MCP Configs, Tool Schemas & Agent Skills")
    parser.add_argument("target", help="File or directory to audit")
    parser.add_argument("--json", dest="as_json", action="store_true", help="Output machine-readable JSON")
    args = parser.parse_args()

    target = Path(args.target)
    if not target.exists():
        print(f"Error: target '{target}' not found.", file=sys.stderr)
        return 2

    findings = scan_target(target)

    if args.as_json:
        print(json.dumps([asdict(f) for f in findings], indent=2))
    else:
        console = Console()
        if not findings:
            console.print(f"[green]PASS: No MCP/agent security findings detected in {target}[/green]")
            return 0

        table = Table(title=f"MCP & Agent-Skill Security Audit — {target}")
        table.add_column("Rule", style="cyan", no_wrap=True)
        table.add_column("Severity", style="bold red", no_wrap=True)
        table.add_column("OWASP Agentic", style="magenta")
        table.add_column("Location", style="yellow")
        table.add_column("Evidence")

        for f in findings:
            table.add_row(f.rule_id, f.severity, f.owasp_agentic, f"{f.file}:{f.line}", f.evidence)
        console.print(table)
        console.print(f"[bold red]FAIL: {len(findings)} security issue(s) found.[/bold red]")

    return 1 if any(f.severity in {"CRITICAL", "HIGH"} for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())

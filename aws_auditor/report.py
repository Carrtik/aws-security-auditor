import json
from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, List, Optional

from rich import box
from rich.columns import Columns
from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from .models import (
    Finding,
    KillChainPhase,
    Severity,
    KILL_CHAIN_COLORS,
    SEVERITY_COLORS,
    SEVERITY_ORDER,
)

_MAX_RESOURCE_LEN = 40


def generate_json_report(
    findings: List[Finding],
    account_info: Dict[str, Any],
    scan_start: datetime,
    scan_end: datetime,
) -> Dict[str, Any]:
    by_severity: Dict[str, int] = defaultdict(int)
    by_phase: Dict[str, int] = defaultdict(int)
    by_check: Dict[str, int] = defaultdict(int)

    for f in findings:
        by_severity[f.severity.value] += 1
        by_phase[f.kill_chain_phase.value] += 1
        by_check[f.check_id] += 1

    sorted_findings = sorted(findings, key=lambda x: SEVERITY_ORDER.index(x.severity))

    return {
        "report_metadata": {
            "generated_at": datetime.utcnow().isoformat() + "Z",
            "scan_start": scan_start.isoformat() + "Z",
            "scan_end": scan_end.isoformat() + "Z",
            "duration_seconds": round((scan_end - scan_start).total_seconds(), 2),
            "account_id": account_info.get("account_id", "unknown"),
            "account_arn": account_info.get("arn", "unknown"),
            "tool": "aws-security-auditor",
            "version": "1.0.0",
        },
        "summary": {
            "total_findings": len(findings),
            "by_severity": dict(by_severity),
            "by_kill_chain_phase": dict(by_phase),
            "by_check_id": dict(by_check),
        },
        "findings": [f.to_dict() for f in sorted_findings],
    }


def print_rich_report(
    findings: List[Finding],
    account_info: Dict[str, Any],
    scan_start: datetime,
    scan_end: datetime,
    console: Optional[Console] = None,
) -> None:
    if console is None:
        console = Console()

    duration = (scan_end - scan_start).total_seconds()

    console.print()
    console.print(Rule("[bold blue] AWS Security Posture Audit Report [/bold blue]"))
    console.print()

    # Scan info panel
    info = Text()
    info.append("Account ID:    ", style="bold")
    info.append(f"{account_info.get('account_id', 'unknown')}\n")
    info.append("Identity ARN:  ", style="bold")
    info.append(f"{account_info.get('arn', 'unknown')}\n")
    info.append("Scan Time:     ", style="bold")
    info.append(f"{scan_start.strftime('%Y-%m-%d %H:%M:%S')} UTC\n")
    info.append("Duration:      ", style="bold")
    info.append(f"{duration:.1f}s")
    console.print(Panel(info, title="Scan Information", border_style="blue"))
    console.print()

    # Severity summary cards
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITY_ORDER}
    cards = []
    for sev in SEVERITY_ORDER:
        c = counts[sev]
        color = SEVERITY_COLORS[sev]
        cards.append(Panel(
            f"[{color}]{c}[/{color}]",
            title=f"[{color}]{sev.value}[/{color}]",
            border_style=color.replace("bold ", ""),
            width=14,
        ))
    console.print(Columns(cards))
    console.print()

    if not findings:
        console.print(Panel(
            "[green]No security findings detected. Your AWS environment looks clean![/green]",
            border_style="green",
        ))
        return

    # Kill Chain coverage table
    console.print(Rule("[bold]Kill Chain Coverage[/bold]"))
    console.print()

    kc_table = Table(box=box.ROUNDED, show_header=True, header_style="bold dim")
    kc_table.add_column("Kill Chain Phase", min_width=24)
    kc_table.add_column("Total", justify="right", width=7)
    kc_table.add_column("Breakdown by Severity")

    for phase in KillChainPhase:
        phase_findings = [f for f in findings if f.kill_chain_phase == phase]
        if not phase_findings:
            continue
        kc_color = KILL_CHAIN_COLORS.get(phase, "white")
        breakdown_parts = []
        for sev in SEVERITY_ORDER:
            n = sum(1 for f in phase_findings if f.severity == sev)
            if n:
                sc = SEVERITY_COLORS[sev].replace("bold ", "")
                breakdown_parts.append(f"[{sc}]{n} {sev.value[:4]}[/{sc}]")
        kc_table.add_row(
            f"[{kc_color}]{phase.value}[/{kc_color}]",
            str(len(phase_findings)),
            "  ".join(breakdown_parts),
        )

    console.print(kc_table)
    console.print()

    # Findings grouped by severity
    console.print(Rule("[bold]Findings[/bold]"))

    by_severity: Dict[Severity, List[Finding]] = defaultdict(list)
    for f in findings:
        by_severity[f.severity].append(f)

    for sev in SEVERITY_ORDER:
        sev_findings = by_severity.get(sev, [])
        if not sev_findings:
            continue

        color = SEVERITY_COLORS[sev].replace("bold ", "")
        console.print()
        console.print(f"[{SEVERITY_COLORS[sev]}] {sev.value} ({len(sev_findings)}) [/{SEVERITY_COLORS[sev]}]")

        tbl = Table(
            box=box.SIMPLE,
            show_header=True,
            header_style="dim",
            show_edge=False,
            pad_edge=False,
        )
        tbl.add_column("ID", width=9, no_wrap=True)
        tbl.add_column("Title", min_width=38)
        tbl.add_column("Resource", min_width=22, max_width=_MAX_RESOURCE_LEN)
        tbl.add_column("Region", width=14, no_wrap=True)
        tbl.add_column("Kill Chain Phase", width=22)

        for f in sev_findings:
            rid = f.resource_id
            if len(rid) > _MAX_RESOURCE_LEN:
                rid = "…" + rid[-((_MAX_RESOURCE_LEN) - 1):]
            kc_color = KILL_CHAIN_COLORS.get(f.kill_chain_phase, "white")
            tbl.add_row(
                f"[dim]{f.check_id}[/dim]",
                f.title,
                rid,
                f.region,
                f"[{kc_color}]{f.kill_chain_phase.value}[/{kc_color}]",
            )

        console.print(tbl)

    # Top recommendations (CRITICAL + HIGH only, deduplicated by check_id)
    critical_high = [f for f in findings if f.severity in (Severity.CRITICAL, Severity.HIGH)]
    if critical_high:
        console.print()
        console.print(Rule("[bold]Top Remediation Priorities[/bold]"))
        console.print()

        seen: set = set()
        idx = 0
        for f in critical_high:
            if f.check_id in seen or idx >= 8:
                continue
            seen.add(f.check_id)
            idx += 1
            c = SEVERITY_COLORS[f.severity].replace("bold ", "")
            console.print(
                f"  {idx}. [{c}][{f.severity.value}][/{c}]  [bold]{f.title}[/bold]"
            )
            console.print(f"     [dim]{f.recommendation}[/dim]")
            console.print()

    # Footer
    regions_hit = len(set(f.region for f in findings))
    console.print(Rule())
    console.print(
        f"[dim]{len(findings)} total finding{'s' if len(findings) != 1 else ''} "
        f"across {regions_hit} region{'s' if regions_hit != 1 else ''}[/dim]"
    )
    console.print()

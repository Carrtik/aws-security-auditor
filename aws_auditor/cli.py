import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Tuple

import click
from rich.console import Console

from .auditor import AWSSecurityAuditor, CHECK_REGISTRY
from .report import generate_json_report, print_rich_report


_ALL_CHECKS = list(CHECK_REGISTRY.keys())


@click.command(context_settings={"help_option_names": ["-h", "--help"]})
@click.option(
    "--profile", "-p",
    default=None,
    metavar="NAME",
    help="AWS named profile from ~/.aws/credentials or ~/.aws/config.",
)
@click.option(
    "--region", "-r",
    default=None,
    metavar="REGION",
    help="AWS region (overrides profile / AWS_DEFAULT_REGION).",
)
@click.option(
    "--checks", "-c",
    multiple=True,
    type=click.Choice(_ALL_CHECKS, case_sensitive=False),
    metavar="CHECK",
    help=(
        f"Run only specific checks. Choices: {', '.join(_ALL_CHECKS)}. "
        "Pass multiple times to select several (default: all)."
    ),
)
@click.option(
    "--output", "-o",
    default=None,
    metavar="FILE",
    type=click.Path(dir_okay=False, writable=True),
    help="Write JSON report to FILE (in addition to terminal output).",
)
@click.option(
    "--json", "json_only",
    is_flag=True,
    default=False,
    help="Output raw JSON to stdout instead of the rich terminal report.",
)
@click.option(
    "--no-color",
    is_flag=True,
    default=False,
    help="Disable ANSI color output.",
)
@click.option(
    "--fail-on",
    type=click.Choice(["critical", "high", "medium", "low", "none"], case_sensitive=False),
    default="high",
    show_default=True,
    help="Exit with code 1 if any findings at or above this severity are found.",
)
def main(
    profile: Optional[str],
    region: Optional[str],
    checks: Tuple[str, ...],
    output: Optional[str],
    json_only: bool,
    no_color: bool,
    fail_on: str,
) -> None:
    """AWS Security Posture Auditor

    Scans your AWS account for common security misconfigurations and maps
    each finding to the Cyber Kill Chain framework.

    \b
    Credentials are resolved in order:
      1. AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY environment variables
      2. ~/.aws/credentials (--profile selects a named profile)
      3. IAM instance/task role (when running on EC2 / ECS)

    \b
    Examples:
      aws-auditor
      aws-auditor --profile prod --checks s3 --checks iam --output report.json
      aws-auditor --json | jq '.summary'
      aws-auditor --region eu-west-1 --fail-on critical
    """
    # stderr for status messages / progress (never pollutes stdout JSON)
    status = Console(stderr=True, no_color=no_color)

    if not json_only:
        status.print("[bold blue]AWS Security Posture Auditor[/bold blue]  v1.0.0")
        status.print("[dim]Resolving credentials and preparing checks...[/dim]\n")

    auditor = AWSSecurityAuditor(
        profile=profile,
        region=region,
        console=status,
    )

    # Validate credentials
    try:
        account_info = auditor.validate_credentials()
    except RuntimeError as exc:
        status.print(f"[bold red]Error:[/bold red] {exc}")
        sys.exit(2)

    if not json_only:
        status.print(f"[green]✓[/green] Authenticated as: [bold]{account_info['arn']}[/bold]")
        status.print(f"[green]✓[/green] Account ID:       [bold]{account_info['account_id']}[/bold]\n")

    # Run checks
    scan_start = datetime.now(timezone.utc)
    findings = auditor.run(checks=list(checks) if checks else None)
    scan_end = datetime.now(timezone.utc)

    # Build JSON report (always, so --output works regardless of --json flag)
    report = generate_json_report(findings, account_info, scan_start, scan_end)

    if json_only:
        # Write clean JSON to stdout
        click.echo(json.dumps(report, indent=2))
    else:
        # Rich terminal report to stdout
        report_console = Console(no_color=no_color)
        print_rich_report(findings, account_info, scan_start, scan_end, console=report_console)

    if output:
        path = Path(output)
        path.write_text(json.dumps(report, indent=2))
        status.print(f"[green]JSON report saved to:[/green] {path.resolve()}")

    # Exit code logic
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 99}
    threshold = severity_rank.get(fail_on.lower(), 1)

    from .models import Severity
    sev_to_rank = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
    }
    breach = any(sev_to_rank.get(f.severity, 99) <= threshold for f in findings)
    if breach:
        sys.exit(1)

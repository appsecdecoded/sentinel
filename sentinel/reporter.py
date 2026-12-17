import html
import json
import re
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from sentinel.engine.pipeline import ScanResult
from sentinel.models import Severity, VerifiedFinding

SEVERITY_ORDER: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

SEVERITY_STYLE: dict[Severity, str] = {
    Severity.LOW: "cyan",
    Severity.MEDIUM: "yellow",
    Severity.HIGH: "red",
    Severity.CRITICAL: "bold red",
}


def has_failing_findings(
    result: ScanResult,
    fail_on: Severity | None,
) -> bool:
    """Return True if any CONFIRMED finding meets or exceeds fail_on severity."""
    if fail_on is None:
        return False
    threshold = SEVERITY_ORDER[fail_on]
    return any(
        SEVERITY_ORDER[finding.candidate.severity] >= threshold
        for finding in result.confirmed
    )


def format_terminal(
    result: ScanResult,
    console: Console | None = None,
    show_dismissed: bool = True,
) -> None:
    """Render a Rich terminal summary of a Sentinel scan."""
    out = console or Console()
    summary = (
        f"[bold]Files scanned:[/bold] {result.files_scanned}  |  "
        f"[bold]Candidates:[/bold] {len(result.candidates)}  |  "
        f"[red][bold]Confirmed:[/bold] {len(result.confirmed)}[/red]  |  "
        f"[yellow][bold]Needs review:[/bold] {len(result.needs_review)}[/yellow]  |  "
        f"[green][bold]Dismissed (FP):[/bold] {len(result.false_positives)}[/green]"
    )
    out.print(Panel(summary, title="Sentinel Security Review", expand=False))

    actionable = result.confirmed + result.needs_review
    if actionable:
        for item in actionable:
            sev = item.candidate.severity
            style = SEVERITY_STYLE[sev]
            status_color = "red" if item.status.value == "CONFIRMED" else "yellow"
            loc = escape(f"{item.candidate.file_path}:{item.candidate.line_number}")
            cat = escape(item.candidate.category)
            title = (
                f"[{status_color}]{item.status.value}[/{status_color}] | "
                f"[{style}]{sev.value}[/{style}] | {loc} | {cat} ({item.confidence:.0%})"
            )
            body = (
                f"[bold]Reasoning:[/bold] {escape(item.reasoning)}\n"
                f"[bold]Remediation:[/bold] {escape(item.remediation)}"
            )
            out.print(Panel(body, title=title, title_align="left", border_style=status_color))
    else:
        out.print("[green]No confirmed or reviewable security findings.[/green]")

    if show_dismissed and result.false_positives:
        for item in result.false_positives:
            loc = escape(f"{item.candidate.file_path}:{item.candidate.line_number}")
            cat = escape(item.candidate.category)
            title = (
                f"[green]DISMISSED (FALSE_POSITIVE)[/green] | {loc} | "
                f"{cat} ({item.confidence:.0%})"
            )
            body = f"[bold]Why dismissed:[/bold] {escape(item.reasoning)}"
            out.print(Panel(body, title=title, title_align="left", border_style="green"))


def _render_md_finding(finding: VerifiedFinding) -> str:
    c = finding.candidate
    safe_category = html.escape(c.category.replace("\n", " "), quote=True)
    safe_path = html.escape(f"{c.file_path}:{c.line_number}".replace("\n", " "), quote=True)
    safe_hypothesis = html.escape(c.hypothesis, quote=True)
    safe_reasoning = html.escape(finding.reasoning, quote=True)
    safe_remediation = html.escape(finding.remediation, quote=True)

    backtick_runs = re.findall(r"`+", c.code_snippet)
    fence_len = max([3, *(len(run) + 1 for run in backtick_runs)])
    fence = "`" * fence_len

    return "\n".join(
        [
            "<details>",
            f"<summary><strong>[{c.severity.value}]</strong> {safe_category} — <code>{safe_path}</code> ({finding.confidence:.0%} confidence)</summary>",
            "",
            f"**Hypothesis (Pass 1):** {safe_hypothesis}",
            "",
            f"**Investigator Reasoning (Pass 2):** {safe_reasoning}",
            "",
            f"**Remediation:** {safe_remediation}",
            "",
            fence,
            c.code_snippet,
            fence,
            "</details>",
        ]
    )


def format_markdown(
    result: ScanResult,
    show_dismissed: bool = True,
) -> str:
    """Render a Markdown report suitable for GitHub PR comments."""
    lines = [
        "## Sentinel Security Review",
        "",
        "| Files Scanned | Hunter Candidates | Confirmed | Needs Review | Dismissed (FP) |",
        "| :---: | :---: | :---: | :---: | :---: |",
        (
            f"| {result.files_scanned} | {len(result.candidates)} | "
            f"{len(result.confirmed)} | {len(result.needs_review)} | "
            f"{len(result.false_positives)} |"
        ),
        "",
    ]

    if result.confirmed:
        lines.append("### Confirmed Findings")
        lines.append("")
        for item in result.confirmed:
            lines.append(_render_md_finding(item))
            lines.append("")

    if result.needs_review:
        lines.append("### Needs Manual Review")
        lines.append("")
        for item in result.needs_review:
            lines.append(_render_md_finding(item))
            lines.append("")

    if not result.confirmed and not result.needs_review:
        lines.append("No confirmed or reviewable security findings detected in this diff.")
        lines.append("")

    if show_dismissed and result.false_positives:
        lines.append("### Dismissed False Positives (Filtered by Investigator)")
        lines.append("")
        for item in result.false_positives:
            lines.append(_render_md_finding(item))
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def format_json(result: ScanResult) -> str:
    """Render a machine-readable JSON report for CI pipelines."""
    payload = {
        "files_scanned": result.files_scanned,
        "summary": {
            "candidates": len(result.candidates),
            "confirmed": len(result.confirmed),
            "needs_review": len(result.needs_review),
            "false_positives": len(result.false_positives),
        },
        "confirmed": [item.model_dump(mode="json") for item in result.confirmed],
        "needs_review": [item.model_dump(mode="json") for item in result.needs_review],
        "false_positives": [
            item.model_dump(mode="json") for item in result.false_positives
        ],
    }
    return json.dumps(payload, indent=2)
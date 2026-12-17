from importlib.metadata import PackageNotFoundError, version as pkg_version
from io import StringIO
from pathlib import Path
import sys
from typing import Optional
from rich.console import Console
import typer
from sentinel.config import load_security_context
from sentinel.engine.pipeline import ScanResult, run_scan
from sentinel.git_diff import get_git_diff, parse_unified_diff
from sentinel.models import Severity
from sentinel.providers.base import ProviderConfigError
from sentinel.providers.factory import create_provider
from sentinel.reporter import (
    format_json,
    format_markdown,
    format_terminal,
    has_failing_findings,
)

app = typer.Typer(
    name="sentinel",
    help="Context-aware AI security PR reviewer with two-pass Hunter/Investigator verification.",
    no_args_is_help=True,
)

VALID_FORMATS = {"terminal", "markdown", "json"}


def _parse_fail_on(value: str) -> Severity | None:
    normalized = value.strip().lower()
    if normalized == "none":
        return None
    try:
        return Severity(normalized.upper())
    except ValueError as exc:
        raise typer.BadParameter(
            "Invalid --fail-on value. Use: low, medium, high, critical, or none."
        ) from exc


def _load_raw_diff(
    staged: bool,
    base: str | None,
    diff_file: Path | None,
    repo_path: str,
) -> str:
    sources_selected = sum([bool(staged), bool(base), diff_file is not None])
    if sources_selected > 1:
        raise ValueError("Specify only one of --staged, --base, or --diff-file.")

    if diff_file is not None:
        if str(diff_file) == "-":
            return sys.stdin.read()
        if not diff_file.is_file():
            raise FileNotFoundError(f"Diff file not found: {diff_file}")
        return diff_file.read_text(encoding="utf-8")

    return get_git_diff(staged=staged, base=base, repo_path=repo_path)


@app.command("scan")
def scan(
    staged: bool = typer.Option(False, "--staged", help="Scan staged git changes."),
    base: Optional[str] = typer.Option(
        None, "--base", help="Compare against a base git ref (e.g. origin/main)."
    ),
    diff_file: Optional[Path] = typer.Option(
        None,
        "--diff-file",
        help="Read unified diff from a file path (or '-' for stdin).",
    ),
    provider: str = typer.Option(
        "ollama",
        "--provider",
        "-p",
        help="LLM provider: ollama, openai, anthropic, or gemini.",
    ),
    model: Optional[str] = typer.Option(
        None, "--model", "-m", help="Override the default model for the provider."
    ),
    base_url: Optional[str] = typer.Option(
        None, "--base-url", help="Custom API base URL (for Ollama/OpenAI-compatible)."
    ),
    api_key: Optional[str] = typer.Option(
        None, "--api-key", help="API key override (otherwise read from env vars)."
    ),
    config: Optional[Path] = typer.Option(
        None, "--config", "-c", help="Path to security-context.yaml."
    ),
    repo_path: Path = typer.Option(
        Path("."),
        "--repo-path",
        help="Repository root used for git diff and full-file context lookup.",
    ),
    output_format: str = typer.Option(
        "terminal",
        "--format",
        "-f",
        help="Output format: terminal, markdown, or json.",
    ),
    output: Optional[Path] = typer.Option(
        None, "--output", "-o", help="Write report output to a file path."
    ),
    fail_on: str = typer.Option(
        "high",
        "--fail-on",
        help="Exit 1 if CONFIRMED findings meet/exceed severity (low, medium, high, critical, none).",
    ),
    window: int = typer.Option(
        40,
        "--window",
        min=5,
        max=200,
        help="Line window around findings for Pass 2 context on files > 300 lines.",
    ),
    show_dismissed: bool = typer.Option(
        True,
        "--show-dismissed/--hide-dismissed",
        help="Include Investigator-dismissed false positives in the report.",
    ),
) -> None:
    """Run a two-pass Hunter/Investigator security review on a diff."""
    fmt = output_format.strip().lower()
    if fmt not in VALID_FORMATS:
        typer.echo(
            f"Error: Unsupported --format '{output_format}'. Use terminal, markdown, or json.",
            err=True,
        )
        raise typer.Exit(code=2)

    try:
        fail_threshold = _parse_fail_on(fail_on)
    except typer.BadParameter as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    try:
        security_context = load_security_context(config)
        raw_diff = _load_raw_diff(
            staged=staged,
            base=base,
            diff_file=diff_file,
            repo_path=str(repo_path),
        )
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    file_diffs = parse_unified_diff(raw_diff, ignore_paths=security_context.ignore_paths)
    if not file_diffs:
        result = ScanResult(files_scanned=0)
    else:
        try:
            llm_provider = create_provider(
                provider=provider,
                model=model,
                base_url=base_url,
                api_key=api_key,
            )
            result = run_scan(
                provider=llm_provider,
                raw_diff=raw_diff,
                security_context=security_context,
                repo_path=str(repo_path),
                context_window=window,
                file_diffs=file_diffs,
            )
        except (ProviderConfigError, ValueError, RuntimeError) as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=2) from exc

    if fmt == "json":
        rendered = format_json(result)
        if output:
            output.write_text(rendered + "\n", encoding="utf-8")
        else:
            typer.echo(rendered)
    elif fmt == "markdown":
        rendered = format_markdown(result, show_dismissed=show_dismissed)
        if output:
            output.write_text(rendered, encoding="utf-8")
        else:
            typer.echo(rendered, nl=False)
    else:
        if output:
            buffer = StringIO()
            file_console = Console(file=buffer, no_color=True, width=120)
            format_terminal(result, console=file_console, show_dismissed=show_dismissed)
            output.write_text(buffer.getvalue(), encoding="utf-8")
        else:
            format_terminal(result, show_dismissed=show_dismissed)

    if has_failing_findings(result, fail_threshold):
        raise typer.Exit(code=1)


@app.command("version")
def version() -> None:
    """Print the installed Sentinel version."""
    try:
        ver = pkg_version("sentinel-sec")
    except PackageNotFoundError:
        ver = "0.1.0"
    typer.echo(f"sentinel-sec {ver}")
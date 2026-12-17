import json
from pathlib import Path
from typer.testing import CliRunner
from sentinel.cli import app
from sentinel.engine.pipeline import ScanResult
from sentinel.models import CandidateFinding, Severity, VerdictStatus, VerifiedFinding
from sentinel.providers.base import BaseLLMProvider
from sentinel.reporter import format_json, format_markdown, has_failing_findings

runner = CliRunner()

SAMPLE_DIFF = """diff --git a/app/views.py b/app/views.py
index 1111111..2222222 100644
--- a/app/views.py
+++ b/app/views.py
@@ -1,3 +1,4 @@
 def get_user(cursor, user_id):
+    query = f"SELECT * FROM users WHERE id = {user_id}"
     cursor.execute(query)
     return cursor.fetchone()
"""


class ScriptedProvider(BaseLLMProvider):
    def __init__(self, responses: list[str]) -> None:
        self.responses = list(responses)

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        return self.responses.pop(0)


def _sample_result() -> ScanResult:
    c_high = CandidateFinding(
        file_path="app/views.py",
        line_number=2,
        category="SQLi",
        severity=Severity.HIGH,
        hypothesis="F-string SQL interpolation",
        code_snippet='query = f"SELECT * FROM users WHERE id = {user_id}"',
    )
    c_fp = CandidateFinding(
        file_path="app/views.py",
        line_number=8,
        category="XSS",
        severity=Severity.CRITICAL,
        hypothesis="Unescaped HTML",
        code_snippet="return sanitize_html_input(note)",
    )
    return ScanResult(
        files_scanned=1,
        candidates=[c_high, c_fp],
        verified=[
            VerifiedFinding(
                candidate=c_high,
                status=VerdictStatus.CONFIRMED,
                confidence=0.95,
                reasoning="Direct f-string passed to execute().",
                remediation="Use parameterized query.",
            ),
            VerifiedFinding(
                candidate=c_fp,
                status=VerdictStatus.FALSE_POSITIVE,
                confidence=0.9,
                reasoning="Escaped by sanitize_html_input.",
                remediation="No action required.",
            ),
        ],
    )


def test_has_failing_findings_thresholds():
    result = _sample_result()
    assert has_failing_findings(result, Severity.LOW) is True
    assert has_failing_findings(result, Severity.HIGH) is True
    assert has_failing_findings(result, Severity.CRITICAL) is False
    assert has_failing_findings(result, None) is False


def test_reporters_json_and_markdown():
    result = _sample_result()
    parsed = json.loads(format_json(result))
    assert parsed["files_scanned"] == 1
    assert parsed["summary"] == {
        "candidates": 2,
        "confirmed": 1,
        "needs_review": 0,
        "false_positives": 1,
    }

    md = format_markdown(result, show_dismissed=True)
    assert "## Sentinel Security Review" in md
    assert "### Confirmed Findings" in md
    assert "### Dismissed False Positives" in md
    assert "<details>" in md


def test_cli_help_lists_commands():
    res = runner.invoke(app, ["--help"])
    assert res.exit_code == 0
    assert "scan" in res.output
    assert "version" in res.output


def test_cli_scan_json_and_exit_codes(tmp_path: Path, monkeypatch):
    diff_path = tmp_path / "change.diff"
    diff_path.write_text(SAMPLE_DIFF, encoding="utf-8")

    hunter_json = json.dumps(
        {
            "findings": [
                {
                    "file_path": "app/views.py",
                    "line_number": 2,
                    "category": "SQLi",
                    "severity": "HIGH",
                    "hypothesis": "Raw SQL string interpolation",
                    "code_snippet": 'query = f"SELECT * FROM users WHERE id = {user_id}"',
                }
            ]
        }
    )
    verdict_json = json.dumps(
        {
            "status": "CONFIRMED",
            "confidence": 0.92,
            "reasoning": "Matches NO-RAW-SQL rule.",
            "remediation": "Parameterize query.",
        }
    )

    monkeypatch.setattr(
        "sentinel.cli.create_provider",
        lambda **kwargs: ScriptedProvider([hunter_json, verdict_json]),
    )

    res_fail = runner.invoke(
        app,
        [
            "scan",
            "--diff-file",
            str(diff_path),
            "--repo-path",
            str(tmp_path),
            "--format",
            "json",
            "--fail-on",
            "high",
        ],
    )
    assert res_fail.exit_code == 1
    payload = json.loads(res_fail.stdout)
    assert payload["summary"]["confirmed"] == 1

    monkeypatch.setattr(
        "sentinel.cli.create_provider",
        lambda **kwargs: ScriptedProvider([hunter_json, verdict_json]),
    )
    res_pass = runner.invoke(
        app,
        [
            "scan",
            "--diff-file",
            str(diff_path),
            "--repo-path",
            str(tmp_path),
            "--format",
            "markdown",
            "--fail-on",
            "critical",
        ],
    )
    assert res_pass.exit_code == 0
    assert "### Confirmed Findings" in res_pass.stdout


def test_cli_validation_and_empty_diff(tmp_path: Path, monkeypatch):
    def fail_if_called(**kwargs):
        raise AssertionError("Provider should not be called for empty/ignored diff")

    monkeypatch.setattr("sentinel.cli.create_provider", fail_if_called)

    empty_diff = tmp_path / "empty.diff"
    empty_diff.write_text("", encoding="utf-8")
    res_empty = runner.invoke(
        app, ["scan", "--diff-file", str(empty_diff), "--format", "json"]
    )
    assert res_empty.exit_code == 0
    assert json.loads(res_empty.stdout)["files_scanned"] == 0

    res_bad_fmt = runner.invoke(app, ["scan", "--format", "xml"])
    assert res_bad_fmt.exit_code == 2

    res_bad_sev = runner.invoke(app, ["scan", "--fail-on", "extreme"])
    assert res_bad_sev.exit_code == 2

    res_conflict = runner.invoke(app, ["scan", "--staged", "--base", "main"])
    assert res_conflict.exit_code == 2
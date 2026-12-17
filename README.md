# Sentinel

Context-aware AI security PR reviewer CLI with a **two-pass Hunter/Investigator verification flow**, multi-model LLM support (**Ollama**, **OpenAI**, **Anthropic**, **Google Gemini**), and custom **`security-context.yaml`** rules.

## Architecture

```mermaid
flowchart LR
    A[Git Diff / PR / File] --> B[Diff Parser & Path Filters]
    B --> C[Pass 1: Hunter<br/>High Recall on Diff + Custom Rules]
    C -->|0 candidates| E[Exit 0 - Clean]
    C -->|Candidates| D[File Context Loader<br/>+ Trust Boundaries & Sanitizers]
    D --> F[Pass 2: Investigator<br/>High Precision Verification]
    F --> G[Terminal / Markdown / JSON<br/>+ Severity Exit Gate]
```

## Key Features

* **Two-pass verification:** Pass 1 (*Hunter*) scans only added/modified diff lines for high recall; Pass 2 (*Investigator*) loads surrounding file context (full file when `<= 300` lines, or a configurable `±window` around the finding) plus app-specific mitigations to confirm true positives or dismiss false positives.
* **Multi-provider adapter layer:** One `BaseLLMProvider` interface with JSON extraction, `<think>` tag stripping, Pydantic v2 validation, and retry on malformed responses across Ollama (OpenAI-compatible endpoint), OpenAI, Anthropic, and Google Gemini.
* **Custom security policy (`security-context.yaml`):** Define trust boundaries, custom sanitizers, repo-specific rules with severities, and `ignore_paths` globs (plus built-in skipping for deleted files, binary diffs, and common lockfiles).
* **Prompt-injection hardening (defense-in-depth):** Untrusted diffs and file contexts are wrapped in explicit XML data delimiters (`<untrusted_diff>`, `<added_lines>`, `<untrusted_file_context>`) with strict data-only instructions and delimiter-tag neutralization. The CLI is read-only and does not execute LLM-generated commands.
* **CI-ready output & exit codes:** Supports `terminal` (Rich panels), `markdown` (collapsible PR comment details), and `json`. Exits `0` when clean or below threshold, `1` when confirmed findings meet `--fail-on`, and `2` on invalid args or config/provider errors.

## Quickstart

Requires Python `>=3.11`.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### Run locally with Ollama (`nemotron-3.5-bolt:e4b`)

```bash
sentinel scan \
  --diff-file tests/fixtures/demo.diff \
  --repo-path tests/fixtures/demo_repo \
  --config examples/security-context.yaml \
  --provider ollama \
  --model nemotron-3.5-bolt:e4b \
  --fail-on high
```

### Scan local git changes or a PR diff

```bash
# Staged changes with Anthropic
export ANTHROPIC_API_KEY="sk-ant-..."
sentinel scan --staged --provider anthropic --config examples/security-context.yaml

# Branch diff with OpenAI -> Markdown report for PR comments
export OPENAI_API_KEY="sk-..."
sentinel scan --base origin/main --provider openai --format markdown --output sentinel-report.md

# Diff from stdin with Gemini -> JSON output
git diff origin/main...HEAD | sentinel scan --diff-file - --provider gemini --format json
```

## Example Output (Local `nemotron-3.5-bolt:e4b`)

Running Sentinel on `tests/fixtures/demo.diff` demonstrates Pass 2 filtering out a sanitized XSS candidate using context outside the diff hunk while confirming the SQL injection rule violation:

```text
╭────────────────────────────────── Sentinel Security Review ───────────────────────────────────╮
│ Files scanned: 1  |  Candidates: 2  |  Confirmed: 1  |  Needs review: 0  |  Dismissed (FP): 1 │
╰───────────────────────────────────────────────────────────────────────────────────────────────╯
╭─ CONFIRMED | HIGH | app/views.py:11 | SQL Injection (100%) ───────────────────────────────────╮
│ Reasoning: Line 11 uses f-string interpolation (`query = f"SELECT * FROM users WHERE id =     │
│ {user_id}"`) to construct a SQL query, directly violating the [NO-RAW-SQL] custom security    │
│ rule. This is confirmed exploitable if `user_id` is untrusted input, unlike the safe          │
│ parameterization used in `get_invoice` (Line 26).                                             │
│ Remediation: Refactor `get_user` to use parameterized queries:                                │
│ `cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))`                             │
╰───────────────────────────────────────────────────────────────────────────────────────────────╯
╭─ DISMISSED (FALSE_POSITIVE) | app/views.py:22 | XSS (100%) ───────────────────────────────────╮
│ Why dismissed: The input 'bio' is processed by 'sanitize_html_input' (Lines 5-7) on Line 17.  │
│ This function uses `html.escape(value, quote=True)`, which performs output encoding (e.g.,    │
│ converting '<' to '&lt;'), effectively mitigating XSS before the string is used in the        │
│ f-string on Line 22.                                                                          │
╰───────────────────────────────────────────────────────────────────────────────────────────────╯
```

## Configuration (`security-context.yaml`)

See [`examples/security-context.yaml`](examples/security-context.yaml) for a working template defining `app_name`, `trust_boundaries`, `custom_sanitizers`, `custom_rules`, and `ignore_paths`.

## GitHub Actions CI Integration

[`.github/workflows/sentinel-pr.yml`](.github/workflows/sentinel-pr.yml) runs on pull requests, loads the configured policy file from the base branch (`origin/<base_ref>`) to prevent PR-based policy bypass, generates a Markdown report, upserts it as a PR comment even when high-severity findings are detected, and fails the check with Sentinel's exit code.

Configure:
* **Secret:** `ANTHROPIC_API_KEY` (or `OPENAI_API_KEY` / `GEMINI_API_KEY` matching your provider).
* **Optional variables:** `SENTINEL_PROVIDER` (default `anthropic`) and `SENTINEL_CONFIG` (default `examples/security-context.yaml`).

## Testing & Verification Status

```bash
pytest -v
```

* **Unit tests (23 tests):** Cover YAML loading/validation, unified diff line-number tracking and quoted/escaped paths, `get_file_context()` traversal/symlink containment, `get_git_diff()` ref validation, JSON extraction/retries (including unclosed `<think>` and invalid fenced blocks), provider routing/env checks, mocked OpenAI/Anthropic/Gemini SDK adapters, early exit on zero candidates, two-pass deduplication and false-positive dismissal, prompt-injection delimiter neutralization, Markdown HTML/fence escaping, and CLI exit codes.
* **Live end-to-end test:** Verified against local Ollama (`nemotron-3.5-bolt:e4b`). Cloud provider SDK adapters (OpenAI, Anthropic, Gemini) are verified via unit tests with mocked clients rather than live API calls in CI.

## Design Trade-offs

* **Latency vs. precision:** Two passes make extra LLM calls only when Pass 1 flags candidates; PRs with zero candidates stop after Pass 1.
* **Local 4B vs. frontier models:** Smaller local models keep development cost low and data local, though recall and precision on subtle multi-line sanitization typically lag larger frontier models.

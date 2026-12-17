import fnmatch
from pathlib import Path
import re
import subprocess
from sentinel.models import FileDiff

DEFAULT_IGNORE_FILENAMES = {
    "package-lock.json",
    "poetry.lock",
    "uv.lock",
    "yarn.lock",
}

HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def _validate_git_ref(ref: str) -> None:
    """Reject git refs that could be interpreted as flags or contain control chars."""
    if not ref or ref.startswith("-") or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in ref):
        raise ValueError(
            "Invalid git base ref: must be non-empty, not start with '-', and contain no whitespace or control characters."
        )


def _unescape_git_path(raw_path: str) -> str:
    """Strip surrounding quotes and decode C-style/octal escapes from git diff paths."""
    cleaned = raw_path.rstrip("\t")
    if len(cleaned) >= 2 and cleaned.startswith('"') and cleaned.endswith('"'):
        inner = cleaned[1:-1]
        out_bytes = bytearray()
        i = 0
        escapes = {
            "a": b"\a",
            "b": b"\b",
            "f": b"\f",
            "n": b"\n",
            "r": b"\r",
            "t": b"\t",
            "v": b"\v",
            "\\": b"\\",
            '"': b'"',
        }
        while i < len(inner):
            ch = inner[i]
            if ch == "\\" and i + 1 < len(inner):
                nxt = inner[i + 1]
                if nxt in escapes:
                    out_bytes.extend(escapes[nxt])
                    i += 2
                    continue
                if "0" <= nxt <= "7":
                    octal_digits = inner[i + 1 : i + 4]
                    if len(octal_digits) == 3 and all("0" <= d <= "7" for d in octal_digits):
                        out_bytes.append(int(octal_digits, 8))
                        i += 4
                        continue
            out_bytes.extend(ch.encode("utf-8"))
            i += 1
        cleaned = out_bytes.decode("utf-8", errors="replace")

    if cleaned.startswith("b/"):
        return cleaned[2:]
    return cleaned


def get_git_diff(
    staged: bool = False,
    base: str | None = None,
    repo_path: str = ".",
) -> str:
    """Run git diff and return the raw unified diff output."""
    cmd = ["git", "-c", "core.quotePath=false", "diff", "--unified=3"]
    if staged:
        cmd.append("--cached")
    elif base is not None:
        _validate_git_ref(base)
        cmd.append(f"{base}...HEAD")
    cmd.append("--")

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=repo_path,
            check=False,
        )
    except FileNotFoundError as e:
        raise RuntimeError(
            "Git executable not found. Ensure git is installed and in PATH."
        ) from e

    if result.returncode != 0:
        raise RuntimeError(
            f"Git diff failed (exit {result.returncode}): {result.stderr.strip()}"
        )

    return result.stdout


def parse_unified_diff(
    raw_diff: str,
    ignore_paths: list[str] | None = None,
) -> list[FileDiff]:
    """Parse standard unified diff output into FileDiff objects."""
    if not raw_diff.strip():
        return []

    file_diffs: list[FileDiff] = []
    blocks = re.split(r"(?m)^diff --git ", raw_diff)

    for block in blocks[1:]:
        lines = block.splitlines()
        new_file_path: str | None = None
        is_deleted = False
        is_binary = False
        in_hunk = False
        current_new_line = 0
        added_lines: list[tuple[int, str]] = []
        hunk_lines: list[str] = []

        for line in lines:
            if not in_hunk:
                if line.startswith("Binary files ") or line.startswith("GIT binary patch"):
                    is_binary = True
                    break
                if line.startswith("+++ "):
                    if line == "+++ /dev/null":
                        is_deleted = True
                        break
                    new_file_path = _unescape_git_path(line[4:])
                    continue

            hunk_match = HUNK_HEADER_RE.match(line)
            if hunk_match:
                in_hunk = True
                current_new_line = int(hunk_match.group(1))
                hunk_lines.append(line)
                continue

            if not in_hunk:
                continue

            if line.startswith(" "):
                hunk_lines.append(line)
                current_new_line += 1
            elif line.startswith("-"):
                hunk_lines.append(line)
            elif line.startswith("+"):
                hunk_lines.append(line)
                added_lines.append((current_new_line, line[1:]))
                current_new_line += 1
            elif line.startswith("\\ No newline"):
                hunk_lines.append(line)

        if is_binary or is_deleted or not new_file_path or not added_lines:
            continue

        if Path(new_file_path).name in DEFAULT_IGNORE_FILENAMES:
            continue

        if ignore_paths and any(
            fnmatch.fnmatch(new_file_path, pattern) for pattern in ignore_paths
        ):
            continue

        file_diffs.append(
            FileDiff(
                file_path=new_file_path,
                diff_hunk="\n".join(hunk_lines),
                added_lines=added_lines,
            )
        )

    return file_diffs


def get_file_context(
    file_path: str | Path,
    line_number: int,
    window: int = 40,
    repo_path: str = ".",
) -> str:
    """Return numbered full file (<= 300 lines) or +/- window around line_number."""
    repo_root = Path(repo_path).resolve()
    path = Path(file_path)
    if path.is_absolute():
        return ""

    abs_path = (repo_root / path).resolve()
    if not abs_path.is_relative_to(repo_root):
        return ""

    if not abs_path.is_file():
        return ""

    try:
        lines = abs_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return ""

    total_lines = len(lines)
    if total_lines == 0:
        return ""

    if total_lines <= 300:
        start_line, end_line = 1, total_lines
    else:
        target = max(1, min(total_lines, line_number))
        start_line = max(1, target - window)
        end_line = min(total_lines, target + window)

    return "\n".join(
        f"{idx}: {lines[idx - 1]}" for idx in range(start_line, end_line + 1)
    )
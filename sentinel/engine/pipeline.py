from pydantic import BaseModel, Field
from sentinel.engine.hunter import run_hunter
from sentinel.engine.investigator import run_investigator
from sentinel.git_diff import parse_unified_diff
from sentinel.models import (
    CandidateFinding,
    FileDiff,
    SecurityContext,
    VerdictStatus,
    VerifiedFinding,
)
from sentinel.providers.base import BaseLLMProvider


class ScanResult(BaseModel):
    """Aggregate output of a complete two-pass Sentinel scan."""

    files_scanned: int
    candidates: list[CandidateFinding] = Field(default_factory=list)
    verified: list[VerifiedFinding] = Field(default_factory=list)

    @property
    def confirmed(self) -> list[VerifiedFinding]:
        return [f for f in self.verified if f.status == VerdictStatus.CONFIRMED]

    @property
    def false_positives(self) -> list[VerifiedFinding]:
        return [f for f in self.verified if f.status == VerdictStatus.FALSE_POSITIVE]

    @property
    def needs_review(self) -> list[VerifiedFinding]:
        return [f for f in self.verified if f.status == VerdictStatus.NEEDS_REVIEW]


def run_scan(
    provider: BaseLLMProvider,
    raw_diff: str,
    security_context: SecurityContext,
    repo_path: str = ".",
    context_window: int = 40,
    *,
    file_diffs: list[FileDiff] | None = None,
) -> ScanResult:
    """Parse diff, run Pass 1 Hunter, and verify candidates with Pass 2 Investigator."""
    if file_diffs is None:
        file_diffs = parse_unified_diff(
            raw_diff=raw_diff,
            ignore_paths=security_context.ignore_paths,
        )
    if not file_diffs:
        return ScanResult(files_scanned=0)

    candidates = run_hunter(
        provider=provider,
        file_diffs=file_diffs,
        security_context=security_context,
    )
    if not candidates:
        return ScanResult(files_scanned=len(file_diffs))

    verified = run_investigator(
        provider=provider,
        candidates=candidates,
        security_context=security_context,
        repo_path=repo_path,
        window=context_window,
    )
    return ScanResult(
        files_scanned=len(file_diffs),
        candidates=candidates,
        verified=verified,
    )
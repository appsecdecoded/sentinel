from pydantic import BaseModel, Field
from sentinel.engine.prompts import HUNTER_SYSTEM_PROMPT, build_hunter_user_prompt
from sentinel.models import CandidateFinding, FileDiff, SecurityContext
from sentinel.providers.base import BaseLLMProvider


class HunterResponse(BaseModel):
    """Structured Pass 1 output wrapper."""

    findings: list[CandidateFinding] = Field(default_factory=list)


def run_hunter(
    provider: BaseLLMProvider,
    file_diffs: list[FileDiff],
    security_context: SecurityContext,
) -> list[CandidateFinding]:
    """Run Pass 1 (Hunter) across parsed file diffs to collect candidate findings."""
    candidates: list[CandidateFinding] = []
    seen: set[tuple[str, int, str]] = set()

    for file_diff in file_diffs:
        user_prompt = build_hunter_user_prompt(
            file_diff=file_diff,
            security_context=security_context,
        )
        response = provider.generate_json(
            system_prompt=HUNTER_SYSTEM_PROMPT,
            user_prompt=user_prompt,
            schema=HunterResponse,
        )
        for finding in response.findings:
            normalized = finding.model_copy(
                update={
                    "file_path": file_diff.file_path,
                    "line_number": max(1, finding.line_number),
                }
            )
            dedup_key = (
                normalized.file_path,
                normalized.line_number,
                normalized.category.strip().lower(),
            )
            if dedup_key not in seen:
                seen.add(dedup_key)
                candidates.append(normalized)

    return candidates
from pydantic import BaseModel, Field
from sentinel.engine.prompts import (
    INVESTIGATOR_SYSTEM_PROMPT,
    build_investigator_user_prompt,
)
from sentinel.git_diff import get_file_context
from sentinel.models import (
    CandidateFinding,
    SecurityContext,
    VerdictStatus,
    VerifiedFinding,
)
from sentinel.providers.base import BaseLLMProvider


class InvestigatorVerdict(BaseModel):
    """Structured Pass 2 verdict returned for a single candidate."""

    status: VerdictStatus
    confidence: float = Field(ge=0.0, le=1.0)
    reasoning: str
    remediation: str


def run_investigator(
    provider: BaseLLMProvider,
    candidates: list[CandidateFinding],
    security_context: SecurityContext,
    repo_path: str = ".",
    window: int = 40,
) -> list[VerifiedFinding]:
    """Run Pass 2 (Investigator) on each candidate using full file and YAML context."""
    if not candidates:
        return []

    context_cache: dict[tuple[str, int], str] = {}
    verified: list[VerifiedFinding] = []

    for candidate in candidates:
        cache_key = (candidate.file_path, candidate.line_number)
        if cache_key not in context_cache:
            context_cache[cache_key] = get_file_context(
                file_path=candidate.file_path,
                line_number=candidate.line_number,
                window=window,
                repo_path=repo_path,
            )

        user_prompt = build_investigator_user_prompt(
            candidate=candidate,
            file_context=context_cache[cache_key],
            security_context=security_context,
        )
        verdict = provider.generate_json(
            system_prompt=INVESTIGATOR_SYSTEM_PROMPT,
            user_prompt=user_prompt,
            schema=InvestigatorVerdict,
        )
        verified.append(
            VerifiedFinding(
                candidate=candidate,
                status=verdict.status,
                confidence=verdict.confidence,
                reasoning=verdict.reasoning,
                remediation=verdict.remediation,
            )
        )

    return verified
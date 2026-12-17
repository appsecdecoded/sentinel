from enum import Enum
from typing import List, Tuple
from pydantic import BaseModel, Field

class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

class VerdictStatus(str, Enum):
    CONFIRMED = "CONFIRMED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    NEEDS_REVIEW = "NEEDS_REVIEW"

class CustomSanitizer(BaseModel):
    name: str
    mitigates: List[str]
    description: str = ""

class CustomRule(BaseModel):
    id: str
    description: str
    severity: Severity

class SecurityContext(BaseModel):
    app_name: str = "Unknown Application"
    trust_boundaries: List[str] = Field(default_factory=list)
    custom_sanitizers: List[CustomSanitizer] = Field(default_factory=list)
    custom_rules: List[CustomRule] = Field(default_factory=list)
    ignore_paths: List[str] = Field(default_factory=list)

class FileDiff(BaseModel):
    file_path: str
    diff_hunk: str
    # (line_number, line_content)
    added_lines: List[Tuple[int, str]]

class CandidateFinding(BaseModel):
    file_path: str
    line_number: int
    category: str
    severity: Severity
    hypothesis: str
    code_snippet: str

class VerifiedFinding(BaseModel):
    candidate: CandidateFinding
    status: VerdictStatus
    confidence: float = Field(ge=0.0, le=1.0)
    reasoning: str
    remediation: str

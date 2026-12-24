"""Pydantic v2 domain, request, and response models with secret redaction."""

import re
from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

_SECRET_PATTERNS = [
    (
        re.compile(
            r"(?i)\b(aws_secret_access_key|aws_access_key_id|secret_key|api_key|token|password|passwd)\s*([=:])\s*(?!\[REDACTED)([^\s,;\"']+)"
        ),
        r"\1\2[REDACTED]",
    ),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
]


def redact_secrets(text: str) -> str:
    """Redact potential secret values from evidence strings."""
    redacted = text
    for pattern, replacement in _SECRET_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


class SeverityLevel(str, Enum):
    """Normalized severity levels for findings, attack chains, and scans."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Finding(BaseModel):
    """Individual security finding from cloud or web scanning."""

    id: str
    source: Literal["cloud", "web"]
    category: str
    title: str
    description: str
    severity: SeverityLevel
    resource: str
    evidence: str
    remediation: str
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("evidence", mode="before")
    @classmethod
    def _sanitize_evidence(cls, value: Any) -> str:
        if value is None:
            return ""
        return redact_secrets(str(value))


class AttackChain(BaseModel):
    """Correlated multi-step attack path linking web and cloud findings."""

    id: str
    title: str
    description: str
    severity: SeverityLevel
    confidence: float = Field(ge=0.0, le=1.0)
    base_score_boost: float = Field(ge=0.0)
    steps: list[str] = Field(default_factory=list)
    related_finding_ids: list[str] = Field(default_factory=list)


class ScanRequest(BaseModel):
    """Request payload to trigger a correlated cloud and web scan."""

    webapp_url: str = Field(default="http://localhost:8001")
    bucket_name: str = Field(default="company-backups-dev")
    role_name: str = Field(default="dev-backup-role")
    demo_mode: bool = False


class RemediateRequest(BaseModel):
    """Request payload to remediate lab cloud misconfigurations."""

    bucket_name: str = Field(default="company-backups-dev")
    role_name: str = Field(default="dev-backup-role")
    dry_run: bool = False
    demo_mode: bool = False


class ScanResponse(BaseModel):
    """Complete scan result including findings, attack chains, and report."""

    scan_id: str
    created_at: datetime
    webapp_url: str
    bucket_name: str
    risk_score: float = Field(ge=0.0, le=100.0)
    severity: SeverityLevel
    findings: list[Finding] = Field(default_factory=list)
    attack_chains: list[AttackChain] = Field(default_factory=list)
    report_markdown: str = ""


class ScanDeltaResponse(BaseModel):
    """Comparison between a baseline scan and a target scan."""

    baseline_scan_id: str
    target_scan_id: str
    baseline_risk_score: float
    target_risk_score: float
    risk_score_delta: float
    resolved_findings: list[Finding] = Field(default_factory=list)
    new_findings: list[Finding] = Field(default_factory=list)
    persisting_findings: list[Finding] = Field(default_factory=list)
    resolved_attack_chains: list[AttackChain] = Field(default_factory=list)
    new_attack_chains: list[AttackChain] = Field(default_factory=list)
    summary: str = ""

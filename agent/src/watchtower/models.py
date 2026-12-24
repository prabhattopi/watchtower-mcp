"""Typed domain schemas for drift detection, impact tracing, patches, and approvals."""

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

Ecosystem = Literal["pypi", "npm"]
Severity = Literal["info", "warning", "critical"]
DriftKind = Literal[
    "major_bump",
    "minor_bump",
    "patch_bump",
    "deprecated_package",
    "invalid_version",
]
MatchKind = Literal["manifest", "import"]
PatchRiskLevel = Literal["low", "medium", "high"]
GeneratorSource = Literal["gemini", "deterministic"]


class DependencySpec(BaseModel):
    """A single dependency pinned or declared in a repository manifest."""

    name: str = Field(min_length=1, max_length=214)
    ecosystem: Ecosystem
    current_version: str = Field(min_length=1, max_length=64)


class DeprecationRule(BaseModel):
    """Curated rule flagging deprecated SDKs, models, or packages."""

    ecosystem: Ecosystem
    package: str = Field(min_length=1)
    reason: str
    replacement: str | None = None
    severity: Severity = "critical"
    reference_url: str | None = None


class DriftFinding(BaseModel):
    """Actionable finding emitted when a dependency drifts or is deprecated."""

    package: str
    ecosystem: Ecosystem
    current_version: str
    latest_version: str | None = None
    drift_kind: DriftKind
    severity: Severity
    summary: str
    release_url: str | None = None
    replacement: str | None = None
    detected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class DriftReport(BaseModel):
    """Aggregated summary returned by a single drift scan run."""

    total_checked: int
    drifts_found: int
    critical_count: int
    warning_count: int
    findings: list[DriftFinding]
    errors: list[str] = Field(default_factory=list)
    scanned_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class CodeLocation(BaseModel):
    """Exact file path, line number, and snippet where a package is referenced."""

    path: str
    line_number: int = Field(ge=1)
    line_content: str
    match_kind: MatchKind
    context: str


class TracedImpact(BaseModel):
    """A drift finding enriched with manifest declarations and code import hits."""

    finding: DriftFinding
    manifest_locations: list[CodeLocation] = Field(default_factory=list)
    import_locations: list[CodeLocation] = Field(default_factory=list)
    total_hits: int = 0


class RepoAuditReport(BaseModel):
    """End-to-end repository audit combining drift detection and impact tracing."""

    repo: str
    branch: str
    files_scanned: int
    dependencies_extracted: int
    drift_report: DriftReport
    impacts: list[TracedImpact]
    errors: list[str] = Field(default_factory=list)
    audited_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class FileEdit(BaseModel):
    """Proposed replacement for a single scanned repository file."""

    path: str
    original_content: str
    updated_content: str
    unified_diff: str
    rationale: str


class PatchProposal(BaseModel):
    """Minimal, diffed fix awaiting cryptographic human approval."""

    proposal_id: str
    repo: str
    branch: str
    package: str
    ecosystem: Ecosystem
    drift_kind: DriftKind
    target_version: str | None = None
    replacement: str | None = None
    title: str
    summary: str
    risk_level: PatchRiskLevel
    generator_source: GeneratorSource
    model_used: str | None = None
    edits: list[FileEdit] = Field(default_factory=list)
    combined_diff: str
    patch_sha256: str
    prompt_injection_flags: list[str] = Field(default_factory=list)
    verification_steps: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ApprovalToken(BaseModel):
    """Signed HMAC-SHA256 token authorizing PR creation for one exact patch digest."""

    token: str
    proposal_id: str
    patch_sha256: str
    repo: str
    issued_at: int
    expires_at: int


class ApprovalVerification(BaseModel):
    """Outcome of verifying a human approval token against a patch proposal."""

    valid: bool
    reason: str
    proposal_id: str | None = None
    patch_sha256: str | None = None
    repo: str | None = None
    expires_at: int | None = None


AuditAction = Literal[
    "scan",
    "audit",
    "propose",
    "approve",
    "pr_created",
    "pr_dry_run",
    "pr_blocked",
    "mcp_tool",
]
AuditStatus = Literal["ok", "warning", "blocked", "error"]


class AuditEvent(BaseModel):
    """Immutable audit record capturing drift scans, patches, approvals, and PR gates."""

    event_id: str
    action: AuditAction
    repo: str
    package: str | None = None
    status: AuditStatus
    summary: str
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class PullRequestResult(BaseModel):
    """Outcome of an HMAC-verified Pull Request creation or dry-run preview."""

    status: Literal["created", "dry_run"]
    repo: str
    base_branch: str
    head_branch: str
    title: str
    body: str
    files_changed: list[str]
    patch_sha256: str
    commit_sha: str | None = None
    pr_number: int | None = None
    pr_url: str | None = None

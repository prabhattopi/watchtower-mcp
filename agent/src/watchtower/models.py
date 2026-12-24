"""Typed domain schemas for dependency drift detection and repo impact tracing."""

from datetime import UTC, datetime
from typing import Literal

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
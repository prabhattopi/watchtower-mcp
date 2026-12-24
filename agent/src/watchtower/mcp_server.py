"""Watchtower MCP server exposing drift, patch, audit, and HMAC-gated PR tools."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from watchtower.detector import scan_dependencies
from watchtower.github_pr import PullRequestGateError, open_pull_request
from watchtower.healer import GeminiPatchClient, generate_patch_proposal
from watchtower.models import DependencySpec
from watchtower.store import WatchtowerStore
from watchtower.tracer import audit_files, fetch_github_repo


@dataclass(slots=True)
class WatchtowerRuntime:
    """Shared runtime dependencies injected into both FastAPI routes and MCP tools."""

    store: WatchtowerStore
    gemini_api_key: str
    gemini_primary_model: str
    gemini_triage_model: str
    github_token: str
    approval_secret: str

    def model_client(self) -> GeminiPatchClient | None:
        key = self.gemini_api_key.strip()
        return GeminiPatchClient(key) if key else None


MCP_TOOL_CATALOG: list[dict[str, Any]] = [
    {
        "name": "scan_dependencies_tool",
        "description": "Scan a JSON list of PyPI/npm packages for version drift and deprecations.",
        "args": ["packages_json"],
        "requires_hmac": False,
    },
    {
        "name": "audit_github_repo",
        "description": "Fetch a GitHub repo, parse manifests, and trace exact import lines.",
        "args": ["repo", "ref?"],
        "requires_hmac": False,
    },
    {
        "name": "propose_dependency_patch",
        "description": "Generate a guarded minimal diff with prompt-injection flags and SHA-256.",
        "args": ["repo", "package", "ref?"],
        "requires_hmac": False,
    },
    {
        "name": "open_approved_pr",
        "description": "Open a GitHub PR only after verifying an HMAC-SHA256 human approval token.",
        "args": ["proposal_id", "approval_token", "dry_run?"],
        "requires_hmac": True,
    },
    {
        "name": "list_audit_events",
        "description": "Return recent Watchtower drift, patch, and security-gate audit events.",
        "args": ["limit?"],
        "requires_hmac": False,
    },
]


async def tool_scan_dependencies(
    runtime: WatchtowerRuntime,
    packages_json: str,
) -> dict[str, Any]:
    raw = json.loads(packages_json)
    if not isinstance(raw, list) or len(raw) > 50:
        raise ValueError("packages_json must be a JSON array with at most 50 entries.")
    specs = [DependencySpec.model_validate(item) for item in raw]
    report = await scan_dependencies(specs)
    await runtime.store.record_event(
        action="mcp_tool",
        repo="inline-scan",
        status="ok",
        summary=f"MCP scan checked {report.total_checked} packages ({report.drifts_found} drifts).",
    )
    return report.model_dump(mode="json")


async def tool_audit_github_repo(
    runtime: WatchtowerRuntime,
    repo: str,
    ref: str | None = None,
) -> dict[str, Any]:
    branch, files, fetch_errors = await fetch_github_repo(
        repo, ref=ref, token=runtime.github_token
    )
    report = await audit_files(repo, branch, files)
    if fetch_errors:
        report.errors = [*fetch_errors, *report.errors]
    runtime.store.cache_audit(report, files)
    await runtime.store.record_event(
        action="mcp_tool",
        repo=repo,
        status="warning" if report.drift_report.critical_count else "ok",
        summary=(
            f"MCP audited {repo}@{branch}: {report.dependencies_extracted} deps, "
            f"{report.drift_report.drifts_found} drifts."
        ),
    )
    return report.model_dump(mode="json")


async def tool_propose_dependency_patch(
    runtime: WatchtowerRuntime,
    repo: str,
    package: str,
    ref: str | None = None,
) -> dict[str, Any]:
    cached = runtime.store.get_cached_audit(repo, ref)
    if cached is None:
        branch, files, _ = await fetch_github_repo(repo, ref=ref, token=runtime.github_token)
        report = await audit_files(repo, branch, files)
        runtime.store.cache_audit(report, files)
    else:
        report, files = cached

    target_impact = next(
        (imp for imp in report.impacts if imp.finding.package.lower() == package.lower()),
        None,
    )
    if target_impact is None:
        raise ValueError(f"No drift finding for '{package}' in {repo}@{report.branch}.")

    proposal = await generate_patch_proposal(
        repo=report.repo,
        branch=report.branch,
        impact=target_impact,
        files=files,
        model_client=runtime.model_client(),
        primary_model=runtime.gemini_primary_model,
        triage_model=runtime.gemini_triage_model,
    )
    await runtime.store.save_proposal(proposal)
    await runtime.store.record_event(
        action="propose",
        repo=proposal.repo,
        package=proposal.package,
        status="warning" if proposal.prompt_injection_flags else "ok",
        summary=(
            f"Proposed {proposal.proposal_id} ({proposal.generator_source}, "
            f"{len(proposal.edits)} file(s))."
        ),
        metadata={"sha256": proposal.patch_sha256, "flags": proposal.prompt_injection_flags},
    )
    return proposal.model_dump(mode="json")


async def tool_open_approved_pr(
    runtime: WatchtowerRuntime,
    proposal_id: str,
    approval_token: str,
    dry_run: bool = True,
) -> dict[str, Any]:
    proposal = await runtime.store.get_proposal(proposal_id)
    if proposal is None:
        raise ValueError(f"Unknown proposal_id: {proposal_id}")
    try:
        result = await open_pull_request(
            proposal=proposal,
            approval_token=approval_token,
            approval_secret=runtime.approval_secret,
            github_token=runtime.github_token,
            dry_run=dry_run,
        )
    except PullRequestGateError as exc:
        await runtime.store.record_event(
            action="pr_blocked",
            repo=proposal.repo,
            package=proposal.package,
            status="blocked",
            summary=f"MCP PR gate blocked {proposal_id}: {exc}",
        )
        raise

    await runtime.store.record_event(
        action="pr_dry_run" if dry_run else "pr_created",
        repo=proposal.repo,
        package=proposal.package,
        status="ok",
        summary=f"MCP PR {result.status}: {result.head_branch}",
        metadata={"pr_url": result.pr_url, "sha256": result.patch_sha256},
    )
    return result.model_dump(mode="json")


async def tool_list_audit_events(
    runtime: WatchtowerRuntime,
    limit: int = 20,
) -> list[dict[str, Any]]:
    events = await runtime.store.list_events(limit=limit)
    return [ev.model_dump(mode="json") for ev in events]


def build_mcp_server(runtime: WatchtowerRuntime) -> Any:
    """Create and configure the MCP v2 MCPServer instance with Watchtower tools."""
    from mcp.server.mcpserver import MCPServer

    server = MCPServer("watchtower-mcp")

    @server.tool()
    async def scan_dependencies_tool(packages_json: str) -> str:
        """Scan a JSON list of PyPI/npm packages for drift and deprecations."""
        result = await tool_scan_dependencies(runtime, packages_json)
        return json.dumps(result)

    @server.tool()
    async def audit_github_repo(repo: str, ref: str = "") -> str:
        """Audit a GitHub repository (owner/repo) for dependency drift and exact line hits."""
        result = await tool_audit_github_repo(runtime, repo, ref or None)
        return json.dumps(result)

    @server.tool()
    async def propose_dependency_patch(repo: str, package: str, ref: str = "") -> str:
        """Generate a guarded minimal patch diff awaiting HMAC human approval."""
        result = await tool_propose_dependency_patch(runtime, repo, package, ref or None)
        return json.dumps(result)

    @server.tool()
    async def open_approved_pr(
        proposal_id: str,
        approval_token: str,
        dry_run: bool = True,
    ) -> str:
        """Open a GitHub PR only after verifying the HMAC-SHA256 human approval token."""
        result = await tool_open_approved_pr(
            runtime, proposal_id, approval_token, dry_run=dry_run
        )
        return json.dumps(result)

    @server.tool()
    async def list_audit_events(limit: int = 20) -> str:
        """Return recent Watchtower audit and security-gate events."""
        result = await tool_list_audit_events(runtime, limit=limit)
        return json.dumps(result)

    return server
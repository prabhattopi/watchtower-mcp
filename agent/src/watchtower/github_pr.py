"""HMAC-gated atomic Pull Request creator backed by the GitHub Git Data API."""

from __future__ import annotations

import re
from urllib.parse import quote

import httpx

from watchtower.healer import validate_safe_edit_path
from watchtower.models import PatchProposal, PullRequestResult
from watchtower.security import (
    compute_patch_sha256,
    normalize_newlines,
    verify_approval_token,
)
from watchtower.tracer import GITHUB_API_BASE, validate_github_repo

_SLUG_RE = re.compile(r"[^a-z0-9-]+")


class PullRequestGateError(PermissionError):
    """Raised when cryptographic approval or path validation rejects PR creation."""


def _branch_slug(package: str) -> str:
    cleaned = _SLUG_RE.sub("-", package.strip().lower()).strip("-")
    return (cleaned or "dep")[:32]


def build_pr_body(proposal: PatchProposal) -> str:
    """Render a clear, auditable Markdown Pull Request description."""
    lines = [
        "## Watchtower MCP — Self-Healing Dependency Patch",
        "",
        f"- **Package:** `{proposal.package}` ({proposal.ecosystem})",
        f"- **Drift Kind:** `{proposal.drift_kind}`",
        f"- **Target / Replacement:** `{proposal.replacement or proposal.target_version or 'n/a'}`",
        f"- **Risk Level:** `{proposal.risk_level}`",
        f"- **Generator:** `{proposal.generator_source}`"
        + (f" (`{proposal.model_used}`)" if proposal.model_used else ""),
        f"- **Patch SHA-256:** `{proposal.patch_sha256}`",
        "",
        "### Summary",
        proposal.summary,
    ]
    if proposal.prompt_injection_flags:
        lines.extend(["", "### Security Alerts"])
        for flag in proposal.prompt_injection_flags:
            lines.append(f"- ⚠️ {flag}")

    if proposal.verification_steps:
        lines.extend(["", "### Verification Checklist"])
        for step in proposal.verification_steps:
            lines.append(f"- [ ] {step}")

    lines.extend(
        [
            "",
            "---",
            "_Authorized via HMAC-SHA256 human approval token in Watchtower MCP._",
        ]
    )
    return "\n".join(lines)


async def open_pull_request(
    *,
    proposal: PatchProposal,
    approval_token: str,
    approval_secret: str,
    github_token: str = "",
    dry_run: bool = False,
    client: httpx.AsyncClient | None = None,
    timeout_seconds: float = 15.0,
    now: int | None = None,
) -> PullRequestResult:
    """Verify HMAC token + patch digest, then create an atomic PR or dry-run preview."""
    safe_repo = validate_github_repo(proposal.repo)
    if not proposal.edits:
        raise PullRequestGateError("Patch proposal contains no file edits.")

    for edit in proposal.edits:
        if not validate_safe_edit_path(edit.path):
            raise PullRequestGateError(f"Blocked unsafe edit path: {edit.path}")

    recomputed_sha = compute_patch_sha256(
        proposal.repo, proposal.branch, proposal.package, proposal.edits
    )
    if recomputed_sha != proposal.patch_sha256:
        raise PullRequestGateError("Proposal digest mismatch: edits mutated in memory.")

    verification = verify_approval_token(
        approval_token,
        expected_proposal_id=proposal.proposal_id,
        expected_patch_sha256=recomputed_sha,
        expected_repo=proposal.repo,
        secret=approval_secret,
        now=now,
    )
    if not verification.valid:
        raise PullRequestGateError(verification.reason)

    head_branch = f"watchtower/{proposal.proposal_id}-{_branch_slug(proposal.package)}"
    body = build_pr_body(proposal)
    files_changed = [edit.path for edit in proposal.edits]

    if dry_run:
        return PullRequestResult(
            status="dry_run",
            repo=safe_repo,
            base_branch=proposal.branch,
            head_branch=head_branch,
            title=proposal.title,
            body=body,
            files_changed=files_changed,
            patch_sha256=recomputed_sha,
        )

    token = github_token.strip()
    if not token:
        raise ValueError("GITHUB_TOKEN is required to open a live Pull Request.")

    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "User-Agent": "Watchtower-MCP/0.1.0",
    }

    async def _run(active_client: httpx.AsyncClient) -> PullRequestResult:
        base_ref = quote(proposal.branch, safe="")
        # 1. Resolve base branch commit SHA
        ref_resp = await active_client.get(
            f"{GITHUB_API_BASE}/repos/{safe_repo}/git/ref/heads/{base_ref}",
            headers=headers,
        )
        ref_resp.raise_for_status()
        base_sha = ref_resp.json()["object"]["sha"]

        # 2. Fetch base commit tree SHA
        commit_resp = await active_client.get(
            f"{GITHUB_API_BASE}/repos/{safe_repo}/git/commits/{base_sha}",
            headers=headers,
        )
        commit_resp.raise_for_status()
        base_tree_sha = commit_resp.json()["tree"]["sha"]

        # 3. Create one atomic Git tree with all updated files
        tree_entries = [
            {
                "path": edit.path,
                "mode": "100644",
                "type": "blob",
                "content": normalize_newlines(edit.updated_content),
            }
            for edit in proposal.edits
        ]
        tree_resp = await active_client.post(
            f"{GITHUB_API_BASE}/repos/{safe_repo}/git/trees",
            headers=headers,
            json={"base_tree": base_tree_sha, "tree": tree_entries},
        )
        tree_resp.raise_for_status()
        new_tree_sha = tree_resp.json()["sha"]

        # 4. Create one atomic commit referencing the new tree
        new_commit_resp = await active_client.post(
            f"{GITHUB_API_BASE}/repos/{safe_repo}/git/commits",
            headers=headers,
            json={
                "message": proposal.title,
                "tree": new_tree_sha,
                "parents": [base_sha],
            },
        )
        new_commit_resp.raise_for_status()
        new_commit_sha = new_commit_resp.json()["sha"]

        # 5. Create feature branch ref
        create_ref_resp = await active_client.post(
            f"{GITHUB_API_BASE}/repos/{safe_repo}/git/refs",
            headers=headers,
            json={"ref": f"refs/heads/{head_branch}", "sha": new_commit_sha},
        )
        create_ref_resp.raise_for_status()

        # 6. Open Pull Request
        pr_resp = await active_client.post(
            f"{GITHUB_API_BASE}/repos/{safe_repo}/pulls",
            headers=headers,
            json={
                "title": proposal.title,
                "head": head_branch,
                "base": proposal.branch,
                "body": body,
            },
        )
        pr_resp.raise_for_status()
        pr_json = pr_resp.json()

        return PullRequestResult(
            status="created",
            repo=safe_repo,
            base_branch=proposal.branch,
            head_branch=head_branch,
            title=proposal.title,
            body=body,
            files_changed=files_changed,
            patch_sha256=recomputed_sha,
            commit_sha=new_commit_sha,
            pr_number=pr_json.get("number"),
            pr_url=pr_json.get("html_url"),
        )

    if client is not None:
        return await _run(client)

    async with httpx.AsyncClient(timeout=timeout_seconds, follow_redirects=True) as managed:
        return await _run(managed)
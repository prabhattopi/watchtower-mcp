"""Offline deterministic tests for atomic GitHub PR gate, store, FastAPI API, and MCP tools."""

from pathlib import Path

import httpx
import pytest

from watchtower.api import SANDBOX_REPO_NAME, create_app
from watchtower.config import Settings
from watchtower.github_pr import PullRequestGateError, open_pull_request
from watchtower.healer import generate_patch_proposal
from watchtower.mcp_server import WatchtowerRuntime, tool_list_audit_events, tool_open_approved_pr
from watchtower.models import CodeLocation, DriftFinding, TracedImpact
from watchtower.security import issue_approval_token
from watchtower.store import WatchtowerStore

TEST_SECRET = "test-hmac-secret-at-least-16-bytes"


async def _make_sample_proposal():
    files = {"requirements.txt": "google-generativeai==0.8.3\n"}
    impact = TracedImpact(
        finding=DriftFinding(
            package="google-generativeai",
            ecosystem="pypi",
            current_version="0.8.3",
            drift_kind="deprecated_package",
            severity="critical",
            summary="Use google-genai.",
            replacement="google-genai",
        ),
        manifest_locations=[
            CodeLocation(
                path="requirements.txt",
                line_number=1,
                line_content="google-generativeai==0.8.3",
                match_kind="manifest",
                context="1: google-generativeai==0.8.3",
            )
        ],
        total_hits=1,
    )
    return await generate_patch_proposal(
        repo="acme/demo", branch="main", impact=impact, files=files
    )


async def test_open_pull_request_creates_atomic_commit_and_pr() -> None:
    proposal = await _make_sample_proposal()
    tok = issue_approval_token(
        proposal_id=proposal.proposal_id,
        patch_sha256=proposal.patch_sha256,
        repo=proposal.repo,
        secret=TEST_SECRET,
        now=1_000,
    )
    calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        path = request.url.path
        if path.endswith("/git/ref/heads/main"):
            return httpx.Response(200, json={"object": {"sha": "base-sha-1"}})
        if path.endswith("/git/commits/base-sha-1"):
            return httpx.Response(200, json={"tree": {"sha": "tree-sha-1"}})
        if path.endswith("/git/trees"):
            return httpx.Response(201, json={"sha": "new-tree-2"})
        if path.endswith("/git/commits"):
            return httpx.Response(201, json={"sha": "new-commit-2"})
        if path.endswith("/git/refs"):
            return httpx.Response(201, json={"ref": "refs/heads/watchtower/test"})
        if path.endswith("/pulls"):
            return httpx.Response(
                201,
                json={"number": 42, "html_url": "https://github.com/acme/demo/pull/42"},
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await open_pull_request(
            proposal=proposal,
            approval_token=tok.token,
            approval_secret=TEST_SECRET,
            github_token="ghp_fake",
            dry_run=False,
            client=client,
            now=1_050,
        )

    assert result.status == "created"
    assert result.pr_number == 42
    assert result.commit_sha == "new-commit-2"
    assert [m for m, _ in calls] == ["GET", "GET", "POST", "POST", "POST", "POST"]


async def test_open_pull_request_rejects_bad_token_before_network() -> None:
    proposal = await _make_sample_proposal()
    called = False

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(500)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(PullRequestGateError):
            await open_pull_request(
                proposal=proposal,
                approval_token="bad.token",
                approval_secret=TEST_SECRET,
                github_token="ghp_fake",
                dry_run=False,
                client=client,
            )
    assert called is False


async def test_store_atomic_json_roundtrip(tmp_path: Path) -> None:
    state_file = tmp_path / "state.json"
    proposal = await _make_sample_proposal()

    store1 = WatchtowerStore(state_path=state_file)
    await store1.save_proposal(proposal)
    await store1.record_event(
        action="propose",
        repo=proposal.repo,
        package=proposal.package,
        status="ok",
        summary="Created proposal",
    )

    store2 = WatchtowerStore(state_path=state_file)
    loaded = await store2.get_proposal(proposal.proposal_id)
    events = await store2.list_events()
    assert loaded is not None
    assert loaded.patch_sha256 == proposal.patch_sha256
    assert len(events) == 1
    assert events[0].action == "propose"


async def test_fastapi_flow_audit_propose_approve_block_and_dry_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from watchtower import api as api_mod

    async def fake_audit_files(repo: str, branch: str, files: dict[str, str]):
        from watchtower.models import DriftReport, RepoAuditReport

        finding = DriftFinding(
            package="google-generativeai",
            ecosystem="pypi",
            current_version="0.8.3",
            drift_kind="deprecated_package",
            severity="critical",
            summary="Use google-genai.",
            replacement="google-genai",
        )
        impact = TracedImpact(
            finding=finding,
            manifest_locations=[
                CodeLocation(
                    path="requirements.txt",
                    line_number=1,
                    line_content="google-generativeai==0.8.3",
                    match_kind="manifest",
                    context="1: google-generativeai==0.8.3",
                )
            ],
            import_locations=[
                CodeLocation(
                    path="app.py",
                    line_number=2,
                    line_content="import google.generativeai as genai",
                    match_kind="import",
                    context="2: import google.generativeai as genai",
                )
            ],
            total_hits=2,
        )
        return RepoAuditReport(
            repo=repo,
            branch=branch,
            files_scanned=len(files),
            dependencies_extracted=2,
            drift_report=DriftReport(
                total_checked=2,
                drifts_found=1,
                critical_count=1,
                warning_count=0,
                findings=[finding],
            ),
            impacts=[impact],
        )

    monkeypatch.setattr(api_mod, "audit_files", fake_audit_files)

    settings = Settings(
        watchtower_env="test",
        approval_secret=TEST_SECRET,
        frontend_origin="http://localhost:3000",
    )
    store = WatchtowerStore(state_path=tmp_path / "api_state.json")
    app = create_app(settings=settings, store=store, mount_mcp=False)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        health_resp = await client.get("/health")
        assert health_resp.status_code == 200
        assert health_resp.json()["approval_configured"] is True

        audit_resp = await client.post("/api/audit", json={"mode": "sandbox"})
        assert audit_resp.status_code == 200
        assert audit_resp.json()["repo"] == SANDBOX_REPO_NAME

        prop_resp = await client.post(
            "/api/proposals",
            json={"repo": SANDBOX_REPO_NAME, "package": "google-generativeai"},
        )
        assert prop_resp.status_code == 200
        prop = prop_resp.json()
        assert prop["prompt_injection_flags"]  # Sandbox comment flagged!
        assert "from google import genai\n" in prop["edits"][1]["updated_content"]

        pid = prop["proposal_id"]
        blocked_resp = await client.post(
            f"/api/proposals/{pid}/pr",
            json={"approval_token": "invalid.token.here", "dry_run": True},
        )
        assert blocked_resp.status_code == 403

        tok_resp = await client.post(f"/api/proposals/{pid}/approve")
        assert tok_resp.status_code == 200
        token = tok_resp.json()["token"]

        pr_resp = await client.post(
            f"/api/proposals/{pid}/pr",
            json={"approval_token": token, "dry_run": True},
        )
        assert pr_resp.status_code == 200
        assert pr_resp.json()["status"] == "dry_run"

        ov_resp = await client.get("/api/overview")
        assert ov_resp.status_code == 200
        assert ov_resp.json()["blocked_attempts"] == 1
        assert ov_resp.json()["total_dry_runs"] == 1


async def test_mcp_tool_helpers_enforce_hmac_and_log(tmp_path: Path) -> None:
    store = WatchtowerStore(state_path=tmp_path / "mcp_state.json")
    proposal = await _make_sample_proposal()
    await store.save_proposal(proposal)

    runtime = WatchtowerRuntime(
        store=store,
        gemini_api_key="",
        gemini_primary_model="gemini-4-hydrogen",
        gemini_triage_model="gemini-3.5-flash-lite",
        github_token="",
        approval_secret=TEST_SECRET,
    )

    with pytest.raises(PullRequestGateError):
        await tool_open_approved_pr(runtime, proposal.proposal_id, "bad.sig", dry_run=True)

    tok = issue_approval_token(
        proposal_id=proposal.proposal_id,
        patch_sha256=proposal.patch_sha256,
        repo=proposal.repo,
        secret=TEST_SECRET,
    )
    res = await tool_open_approved_pr(runtime, proposal.proposal_id, tok.token, dry_run=True)
    assert res["status"] == "dry_run"

    events = await tool_list_audit_events(runtime, limit=10)
    assert [ev["action"] for ev in events] == ["pr_dry_run", "pr_blocked"]
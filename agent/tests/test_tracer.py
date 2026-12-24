"""Deterministic offline unit tests for manifest parsing, GitHub fetch, and impact tracing."""

from pathlib import Path

import httpx
import pytest

from watchtower.models import DriftFinding
from watchtower.tracer import (
    audit_files,
    extract_manifest_dependencies,
    fetch_github_repo,
    load_local_repo,
    parse_package_json,
    parse_pyproject_toml,
    parse_requirements_txt,
    trace_drift_impacts,
    validate_github_repo,
)


def test_parse_requirements_txt_handles_comments_extras_and_vcs() -> None:
    content = """
    # Comment line
    -r base.txt
    google-generativeai==0.8.3 # legacy SDK
    fastapi[standard]>=0.115.0,<1.0; python_version >= "3.11"
    custom-pkg @ https://example.com/pkg.whl
    unpinned-pkg
    """
    specs = parse_requirements_txt(content)
    assert [(s.name, s.current_version) for s in specs] == [
        ("google-generativeai", "==0.8.3"),
        ("fastapi", ">=0.115.0"),
    ]


def test_parse_pyproject_toml_handles_pep621_and_pep735_groups() -> None:
    content = """
    [project]
    name = "sample"
    dependencies = ["httpx>=0.28", "pydantic>=2.10"]

    [project.optional-dependencies]
    ai = ["google-generativeai==0.8.3"]

    [dependency-groups]
    dev = [
        { include-group = "lint" },
        "pytest>=8.3",
    ]
    """
    specs = parse_pyproject_toml(content)
    assert [(s.name, s.current_version) for s in specs] == [
        ("httpx", ">=0.28"),
        ("pydantic", ">=2.10"),
        ("google-generativeai", "==0.8.3"),
        ("pytest", ">=8.3"),
    ]


def test_parse_package_json_skips_local_and_wildcard_refs() -> None:
    content = """
    {
      "dependencies": {
        "next": "^15.1.0",
        "@google/generative-ai": "0.21.0",
        "local-lib": "workspace:*",
        "any-pkg": "*"
      },
      "devDependencies": {
        "request": "2.88.2",
        "vendored": "file:../vendor"
      }
    }
    """
    specs = parse_package_json(content)
    assert [(s.name, s.current_version) for s in specs] == [
        ("next", "^15.1.0"),
        ("@google/generative-ai", "0.21.0"),
        ("request", "2.88.2"),
    ]


def test_trace_drift_impacts_finds_exact_lines_without_false_positives() -> None:
    files = {
        "requirements.txt": "google-generativeai==0.8.3\nfastapi==0.115.0\n",
        "app.py": (
            "import os\n"
            "import google.generativeai as genai\n"
            "from google import generativeai\n"
            "from fastapi_users import FastAPIUsers\n"
            "from fastapi import FastAPI\n"
        ),
        "web/package.json": (
            '{\n  "dependencies": {\n    "@google/generative-ai": "0.21.0"\n  }\n}\n'
        ),
        "web/client.ts": (
            'import { GoogleGenerativeAI } from "@google/generative-ai";\n'
            'const req = require("request-promise");\n'
        ),
    }
    findings = [
        DriftFinding(
            package="google-generativeai",
            ecosystem="pypi",
            current_version="0.8.3",
            drift_kind="deprecated_package",
            severity="critical",
            summary="Use google-genai.",
        ),
        DriftFinding(
            package="fastapi",
            ecosystem="pypi",
            current_version="0.115.0",
            latest_version="0.168.4",
            drift_kind="minor_bump",
            severity="warning",
            summary="Minor drift.",
        ),
        DriftFinding(
            package="@google/generative-ai",
            ecosystem="npm",
            current_version="0.21.0",
            drift_kind="deprecated_package",
            severity="critical",
            summary="Use @google/genai.",
        ),
        DriftFinding(
            package="request",
            ecosystem="npm",
            current_version="2.88.2",
            drift_kind="deprecated_package",
            severity="warning",
            summary="Deprecated.",
        ),
    ]

    impacts = {imp.finding.package: imp for imp in trace_drift_impacts(files, findings)}

    py_gem = impacts["google-generativeai"]
    assert [loc.line_number for loc in py_gem.manifest_locations] == [1]
    assert [loc.line_number for loc in py_gem.import_locations] == [2, 3]
    assert py_gem.total_hits == 3

    fastapi_imp = impacts["fastapi"]
    assert [loc.line_number for loc in fastapi_imp.import_locations] == [5]  # Not line 4!

    npm_gem = impacts["@google/generative-ai"]
    assert [loc.line_number for loc in npm_gem.manifest_locations] == [3]
    assert [loc.line_number for loc in npm_gem.import_locations] == [1]

    assert impacts["request"].import_locations == []  # Did not match request-promise


async def test_audit_files_end_to_end_and_bad_manifest_handling() -> None:
    files = {
        "requirements.txt": "Google_GenerativeAI==0.8.3\n",
        "broken/package.json": "{not valid json",
        "main.py": "import google.generativeai as genai\n",
    }

    def registry_handler(request: httpx.Request) -> httpx.Response:
        if "Google_GenerativeAI" in str(request.url):
            return httpx.Response(200, json={"info": {"version": "0.8.3", "classifiers": []}})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(registry_handler)) as reg_client:
        report = await audit_files("demo/repo", "main", files, registry_client=reg_client)

    assert report.dependencies_extracted == 1
    assert any("broken/package.json" in err for err in report.errors)
    assert report.impacts[0].import_locations[0].line_number == 1


async def test_fetch_github_repo_uses_raw_without_token_and_api_with_token() -> None:
    seen_urls: list[str] = []

    def gh_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        seen_urls.append(url)
        if url.endswith("/repos/acme/demo"):
            return httpx.Response(200, json={"default_branch": "main"})
        if "/git/trees/main" in url:
            return httpx.Response(
                200,
                json={
                    "tree": [
                        {"type": "blob", "path": "requirements.txt", "size": 50},
                        {"type": "blob", "path": "node_modules/bad.js", "size": 50},
                        {"type": "blob", "path": "app.py", "size": 80},
                    ]
                },
            )
        if "raw.githubusercontent.com" in url:
            return httpx.Response(200, text="fastapi==0.115.0\n")
        if "/contents/" in url:
            assert request.headers.get("Authorization") == "Bearer test-tok"
            assert request.headers.get("Accept") == "application/vnd.github.raw+json"
            return httpx.Response(200, text="import fastapi\n")
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(gh_handler)) as client:
        branch, files, errors = await fetch_github_repo("acme/demo", client=client)
        assert branch == "main"
        assert errors == []
        assert set(files.keys()) == {"requirements.txt", "app.py"}
        assert any("raw.githubusercontent.com" in u for u in seen_urls)

        seen_urls.clear()
        _, files_auth, errors_auth = await fetch_github_repo(
            "acme/demo", token="test-tok", client=client
        )
        assert errors_auth == []
        assert "app.py" in files_auth
        assert any("/contents/" in u for u in seen_urls)


def test_validate_github_repo_rejects_traversal() -> None:
    assert validate_github_repo("prabhattopi/watchtower-mcp") == "prabhattopi/watchtower-mcp"
    with pytest.raises(ValueError):
        validate_github_repo("../../etc/passwd")
    with pytest.raises(ValueError):
        validate_github_repo("only-one-part")


def test_load_local_repo_skips_ignored_dirs(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("import httpx\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("httpx==0.28.0\n", encoding="utf-8")
    (tmp_path / ".venv" / "lib").mkdir(parents=True)
    (tmp_path / ".venv" / "lib" / "ignored.py").write_text("x = 1\n", encoding="utf-8")

    files = load_local_repo(tmp_path)
    assert set(files.keys()) == {"requirements.txt", "src/app.py"}
    deps, errors = extract_manifest_dependencies(files)
    assert errors == []
    assert len(deps) == 1

def test_load_local_repo_skips_disguised_binary(tmp_path: Path) -> None:
    (tmp_path / "evil.py").write_bytes(b"MZ\x90\x00\x03\x00fake-binary")
    (tmp_path / "clean.py").write_text("import httpx\n", encoding="utf-8")

    files = load_local_repo(tmp_path)
    assert set(files.keys()) == {"clean.py"}    
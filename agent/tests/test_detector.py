"""Deterministic unit tests for config and drift detection (offline)."""

import httpx

from watchtower.config import Settings
from watchtower.detector import (
    normalize_package_name,
    normalize_version,
    scan_dependencies,
)
from watchtower.models import DependencySpec


def test_normalize_package_name_pep503() -> None:
    assert normalize_package_name("Google_GenerativeAI", "pypi") == "google-generativeai"
    assert normalize_package_name("google.generativeai", "pypi") == "google-generativeai"
    assert normalize_package_name("  @Google/GenAI ", "npm") == "@google/genai"


def test_normalize_version_strips_operators() -> None:
    assert normalize_version("^15.1.0") == "15.1.0"
    assert normalize_version("~=2.3.1") == "2.3.1"
    assert normalize_version(">=1.0.0,<2.0.0") == "1.0.0"
    assert normalize_version("== v3.4.5") == "3.4.5"


def test_settings_masks_secrets() -> None:
    sentinel = "fake-secret-key-do-not-leak"
    settings = Settings(gemini_api_key=sentinel, approval_secret=sentinel)
    assert sentinel not in repr(settings)
    assert sentinel not in str(settings)
    assert settings.gemini_api_key.get_secret_value() == sentinel


async def test_scan_detects_major_minor_patch_and_up_to_date() -> None:
    responses: dict[str, httpx.Response] = {
        "https://pypi.org/pypi/fastapi/json": httpx.Response(
            200,
            json={
                "info": {
                    "version": "0.168.3",
                    "project_url": "https://pypi.org/project/fastapi/",
                    "classifiers": [],
                }
            },
        ),
        "https://pypi.org/pypi/httpx/json": httpx.Response(
            200,
            json={"info": {"version": "0.28.1", "classifiers": []}},
        ),
        "https://registry.npmjs.org/next": httpx.Response(
            200,
            json={"dist-tags": {"latest": "16.5.3"}, "versions": {"16.5.3": {}}},
        ),
        "https://registry.npmjs.org/zod": httpx.Response(
            200,
            json={"dist-tags": {"latest": "4.6.7"}, "versions": {"4.6.7": {}}},
        ),
    }

    def handler(request: httpx.Request) -> httpx.Response:
        return responses[str(request.url)]

    specs = [
        DependencySpec(name="next", ecosystem="npm", current_version="^15.1.0"),
        DependencySpec(name="fastapi", ecosystem="pypi", current_version="0.115.0"),
        DependencySpec(name="zod", ecosystem="npm", current_version="4.6.2"),
        DependencySpec(name="httpx", ecosystem="pypi", current_version="0.28.1"),
    ]

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        report = await scan_dependencies(specs, client=client)

    assert report.total_checked == 4
    assert report.errors == []
    assert report.drifts_found == 3
    assert report.critical_count == 1
    assert report.warning_count == 1

    # Findings are sorted critical -> warning -> info
    assert [(f.package, f.drift_kind, f.severity) for f in report.findings] == [
        ("next", "major_bump", "critical"),
        ("fastapi", "minor_bump", "warning"),
        ("zod", "patch_bump", "info"),
    ]


async def test_scan_detects_curated_and_registry_deprecations() -> None:
    responses: dict[str, httpx.Response] = {
        "https://pypi.org/pypi/Google_GenerativeAI/json": httpx.Response(
            200,
            json={"info": {"version": "0.8.3", "classifiers": []}},
        ),
        "https://registry.npmjs.org/@scope%2Fold-pkg": httpx.Response(
            200,
            json={
                "dist-tags": {"latest": "1.0.0"},
                "versions": {"1.0.0": {"deprecated": "Use @scope/new-pkg instead."}},
            },
        ),
    }

    def handler(request: httpx.Request) -> httpx.Response:
        return responses[str(request.url)]

    specs = [
        DependencySpec(
            name="Google_GenerativeAI", ecosystem="pypi", current_version="0.8.3"
        ),
        DependencySpec(
            name="@scope/old-pkg", ecosystem="npm", current_version="1.0.0"
        ),
    ]

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        report = await scan_dependencies(specs, client=client)

    by_pkg = {f.package: f for f in report.findings}
    assert by_pkg["Google_GenerativeAI"].drift_kind == "deprecated_package"
    assert by_pkg["Google_GenerativeAI"].replacement == "google-genai"
    assert by_pkg["Google_GenerativeAI"].severity == "critical"

    assert by_pkg["@scope/old-pkg"].drift_kind == "deprecated_package"
    assert by_pkg["@scope/old-pkg"].severity == "warning"
    assert "Use @scope/new-pkg" in by_pkg["@scope/old-pkg"].summary


async def test_scan_handles_errors_and_invalid_versions_gracefully() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if "missing-pkg" in str(request.url):
            return httpx.Response(404, json={"detail": "Not found"})
        return httpx.Response(
            200,
            json={"dist-tags": {"latest": "2.0.0"}, "versions": {"2.0.0": {}}},
        )

    specs = [
        DependencySpec(name="missing-pkg", ecosystem="pypi", current_version="1.0.0"),
        DependencySpec(name="weird-pkg", ecosystem="npm", current_version="*"),
    ]

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        report = await scan_dependencies(specs, client=client)

    assert report.total_checked == 2
    assert len(report.errors) == 1
    assert "missing-pkg" in report.errors[0]
    assert len(report.findings) == 1
    assert report.findings[0].drift_kind == "invalid_version"
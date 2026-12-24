"""Real async dependency drift detector for PyPI and npm ecosystems."""

from __future__ import annotations

import asyncio
import json
import re
from urllib.parse import quote

import httpx
from packaging.version import InvalidVersion, Version

from watchtower.models import (
    DependencySpec,
    DeprecationRule,
    DriftFinding,
    DriftReport,
    Ecosystem,
)

PYPI_JSON_URL = "https://pypi.org/pypi/{name}/json"
NPM_REGISTRY_URL = "https://registry.npmjs.org/{name}"

_SPEC_PREFIX_RE = re.compile(r"^\s*(?:(?:===|==|!=|>=|<=|~=|[\^~><]|v(?=\d))\s*)+")
_PEP503_RE = re.compile(r"[-_.]+")
_INACTIVE_CLASSIFIER = "Development Status :: 7 - Inactive"

DEFAULT_DEPRECATION_RULES: tuple[DeprecationRule, ...] = (
    DeprecationRule(
        ecosystem="pypi",
        package="google-generativeai",
        reason="Legacy Gemini Python SDK superseded by the unified google-genai SDK.",
        replacement="google-genai",
        severity="critical",
        reference_url="https://pypi.org/project/google-genai/",
    ),
    DeprecationRule(
        ecosystem="npm",
        package="@google/generative-ai",
        reason="Legacy Gemini JS/TS SDK superseded by the unified @google/genai SDK.",
        replacement="@google/genai",
        severity="critical",
        reference_url="https://www.npmjs.com/package/@google/genai",
    ),
    DeprecationRule(
        ecosystem="pypi",
        package="oauth2client",
        reason="Deprecated Google OAuth library; migrate to google-auth.",
        replacement="google-auth",
        severity="warning",
        reference_url="https://pypi.org/project/google-auth/",
    ),
    DeprecationRule(
        ecosystem="npm",
        package="request",
        reason="Fully deprecated HTTP client package with no active maintenance.",
        replacement="undici or native fetch",
        severity="warning",
        reference_url="https://www.npmjs.com/package/request",
    ),
)


def normalize_package_name(name: str, ecosystem: Ecosystem) -> str:
    """Normalize package identifiers for consistent rule matching."""
    cleaned = name.strip().lower()
    if ecosystem == "pypi":
        return _PEP503_RE.sub("-", cleaned)
    return cleaned


def normalize_version(raw: str) -> str:
    """Strip common manifest range operators to extract a base version string."""
    first_clause = raw.split(",", maxsplit=1)[0].strip()
    return _SPEC_PREFIX_RE.sub("", first_clause).strip()


def _build_version_finding(
    spec: DependencySpec,
    latest_str: str,
    release_url: str | None,
) -> DriftFinding | None:
    """Compare current vs latest SemVer/PEP440 versions and return a finding."""
    norm_current = normalize_version(spec.current_version)
    try:
        current = Version(norm_current)
        latest = Version(latest_str)
    except InvalidVersion:
        return DriftFinding(
            package=spec.name,
            ecosystem=spec.ecosystem,
            current_version=spec.current_version,
            latest_version=latest_str,
            drift_kind="invalid_version",
            severity="warning",
            summary=(
                f"Could not compare version '{spec.current_version}' "
                f"against latest '{latest_str}'."
            ),
            release_url=release_url,
        )

    if latest <= current:
        return None

    if latest.major > current.major:
        return DriftFinding(
            package=spec.name,
            ecosystem=spec.ecosystem,
            current_version=spec.current_version,
            latest_version=latest_str,
            drift_kind="major_bump",
            severity="critical",
            summary=(
                f"Major version drift: {current} -> {latest}. "
                "Likely contains breaking API changes."
            ),
            release_url=release_url,
        )

    if latest.minor > current.minor:
        note = (
            "Pre-1.0 minor bumps may contain breaking changes."
            if current.major == 0
            else "Review new features and deprecation notices."
        )
        return DriftFinding(
            package=spec.name,
            ecosystem=spec.ecosystem,
            current_version=spec.current_version,
            latest_version=latest_str,
            drift_kind="minor_bump",
            severity="warning",
            summary=f"Minor version drift: {current} -> {latest}. {note}",
            release_url=release_url,
        )

    return DriftFinding(
        package=spec.name,
        ecosystem=spec.ecosystem,
        current_version=spec.current_version,
        latest_version=latest_str,
        drift_kind="patch_bump",
        severity="info",
        summary=f"Patch update available: {current} -> {latest}.",
        release_url=release_url,
    )


async def _fetch_registry_metadata(
    client: httpx.AsyncClient,
    spec: DependencySpec,
) -> tuple[str | None, str | None, str | None]:
    """Fetch (latest_version, release_url, registry_deprecation_msg)."""
    if spec.ecosystem == "pypi":
        url = PYPI_JSON_URL.format(name=quote(spec.name, safe=""))
        resp = await client.get(url)
        resp.raise_for_status()
        info = resp.json().get("info", {})
        latest = info.get("version")
        release_url = info.get("project_url") or info.get("package_url")
        classifiers = info.get("classifiers") or []
        dep_msg = (
            "Package marked Inactive on PyPI."
            if _INACTIVE_CLASSIFIER in classifiers
            else None
        )
        return latest, release_url, dep_msg

    # npm registry (encodes '/' as '%2F' for scoped packages like @google/genai)
    encoded_name = quote(spec.name, safe="@")
    url = NPM_REGISTRY_URL.format(name=encoded_name)
    resp = await client.get(url)
    resp.raise_for_status()
    payload = resp.json()
    latest = (payload.get("dist-tags") or {}).get("latest")
    release_url = f"https://www.npmjs.com/package/{spec.name}"
    dep_msg = None
    if latest:
        version_meta = (payload.get("versions") or {}).get(latest) or {}
        raw_dep = version_meta.get("deprecated")
        if isinstance(raw_dep, str) and raw_dep.strip():
            dep_msg = raw_dep.strip()
    return latest, release_url, dep_msg


async def _check_single_dependency(
    spec: DependencySpec,
    client: httpx.AsyncClient,
    rule_map: dict[tuple[Ecosystem, str], DeprecationRule],
    semaphore: asyncio.Semaphore,
) -> tuple[list[DriftFinding], str | None]:
    """Check one dependency against deprecation rules and its live registry."""
    findings: list[DriftFinding] = []
    norm_name = normalize_package_name(spec.name, spec.ecosystem)
    rule = rule_map.get((spec.ecosystem, norm_name))

    if rule is not None:
        findings.append(
            DriftFinding(
                package=spec.name,
                ecosystem=spec.ecosystem,
                current_version=spec.current_version,
                drift_kind="deprecated_package",
                severity=rule.severity,
                summary=rule.reason,
                release_url=rule.reference_url,
                replacement=rule.replacement,
            )
        )

    async with semaphore:
        try:
            latest, release_url, registry_dep = await _fetch_registry_metadata(
                client, spec
            )
        except (httpx.HTTPError, ValueError) as exc:
            return findings, f"{spec.ecosystem}:{spec.name} lookup failed: {exc}"

    if registry_dep and rule is None:
        findings.append(
            DriftFinding(
                package=spec.name,
                ecosystem=spec.ecosystem,
                current_version=spec.current_version,
                latest_version=latest,
                drift_kind="deprecated_package",
                severity="warning",
                summary=f"Registry deprecation notice: {registry_dep}",
                release_url=release_url,
            )
        )

    if latest:
        version_finding = _build_version_finding(spec, latest, release_url)
        if version_finding is not None:
            findings.append(version_finding)

    return findings, None


async def scan_dependencies(
    specs: list[DependencySpec],
    *,
    client: httpx.AsyncClient | None = None,
    rules: tuple[DeprecationRule, ...] = DEFAULT_DEPRECATION_RULES,
    timeout_seconds: float = 10.0,
    max_concurrency: int = 8,
) -> DriftReport:
    """Scan dependencies concurrently and return a severity-sorted DriftReport."""
    rule_map = {
        (rule.ecosystem, normalize_package_name(rule.package, rule.ecosystem)): rule
        for rule in rules
    }
    semaphore = asyncio.Semaphore(max_concurrency)

    async def _run_all(active_client: httpx.AsyncClient) -> DriftReport:
        tasks = [
            _check_single_dependency(spec, active_client, rule_map, semaphore)
            for spec in specs
        ]
        results = await asyncio.gather(*tasks)

        all_findings: list[DriftFinding] = []
        errors: list[str] = []
        for dep_findings, err in results:
            all_findings.extend(dep_findings)
            if err:
                errors.append(err)

        severity_rank = {"critical": 0, "warning": 1, "info": 2}
        all_findings.sort(
            key=lambda item: (severity_rank[item.severity], item.ecosystem, item.package)
        )

        return DriftReport(
            total_checked=len(specs),
            drifts_found=len(all_findings),
            critical_count=sum(1 for f in all_findings if f.severity == "critical"),
            warning_count=sum(1 for f in all_findings if f.severity == "warning"),
            findings=all_findings,
            errors=errors,
        )

    if client is not None:
        return await _run_all(client)

    async with httpx.AsyncClient(
        timeout=timeout_seconds,
        headers={"User-Agent": "Watchtower-MCP/0.1.0"},
        follow_redirects=True,
    ) as managed_client:
        return await _run_all(managed_client)


def _demo_cli() -> None:
    """Run a quick live scan against sample PyPI & npm dependencies."""
    sample = [
        DependencySpec(
            name="google-generativeai", ecosystem="pypi", current_version="0.8.3"
        ),
        DependencySpec(name="fastapi", ecosystem="pypi", current_version="0.115.0"),
        DependencySpec(name="next", ecosystem="npm", current_version="^15.1.0"),
        DependencySpec(
            name="@google/generative-ai", ecosystem="npm", current_version="0.21.0"
        ),
    ]
    report = asyncio.run(scan_dependencies(sample))
    print(json.dumps(report.model_dump(mode="json"), indent=2))


if __name__ == "__main__":
    _demo_cli()
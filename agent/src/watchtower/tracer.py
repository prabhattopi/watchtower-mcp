"""Manifest parser, GitHub repo fetcher, and exact import-line impact tracer."""

from __future__ import annotations

import asyncio
import json
import os
import re
import tomllib
from pathlib import Path, PurePosixPath
from urllib.parse import quote

import httpx

from watchtower.detector import normalize_package_name, scan_dependencies
from watchtower.models import (
    CodeLocation,
    DependencySpec,
    DriftFinding,
    Ecosystem,
    MatchKind,
    RepoAuditReport,
    TracedImpact,
)

GITHUB_API_BASE = "https://api.github.com"
GITHUB_RAW_BASE = "https://raw.githubusercontent.com"

_GITHUB_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_PEP508_SPEC_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?:\[[^\]]*\])?\s*"
    r"(===|==|~=|>|<|>=|<=|!=)\s*"
    r"([^,\s;]+)"
)
_MANIFEST_PY_TOKEN_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_TOML_STR_PKG_RE = re.compile(r'["\']([A-Za-z0-9][A-Za-z0-9._-]*)')

_IGNORED_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "env",
        "node_modules",
        ".next",
        "out",
        "dist",
        "build",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        "coverage",
    }
)
_SOURCE_EXTENSIONS = frozenset({".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"})
_SKIPPED_NPM_PREFIXES = (
    "workspace:",
    "file:",
    "link:",
    "git+",
    "http://",
    "https://",
    "npm:",
    "github:",
    "catalog:",
)
_SKIPPED_NPM_EXACT = frozenset({"*", "latest", ""})

# Known PyPI distribution -> import module mismatches
PYPI_IMPORT_ALIASES: dict[str, tuple[str, ...]] = {
    "google-generativeai": ("google.generativeai",),
    "google-genai": ("google.genai",),
    "beautifulsoup4": ("bs4",),
    "pillow": ("PIL",),
    "pyyaml": ("yaml",),
    "scikit-learn": ("sklearn",),
    "opencv-python": ("cv2",),
    "python-dotenv": ("dotenv",),
    "python-dateutil": ("dateutil",),
}


def is_ignored_path(path: str) -> bool:
    """Return True if any path segment belongs to generated/vendor directories."""
    return any(part in _IGNORED_DIRS for part in PurePosixPath(path).parts)


def is_manifest_file(path: str) -> bool:
    """Return True for supported Python and Node dependency manifests."""
    name = PurePosixPath(path).name.lower()
    if name in {"requirements.txt", "pyproject.toml", "package.json"}:
        return True
    return name.startswith("requirements-") and name.endswith(".txt")


def is_source_file(path: str) -> bool:
    """Return True for supported Python and JS/TS source files."""
    return PurePosixPath(path).suffix.lower() in _SOURCE_EXTENSIONS


def _parse_pep508_requirement(raw_line: str) -> DependencySpec | None:
    """Parse a single PEP 508 / requirements.txt entry with a version specifier."""
    cleaned = raw_line.strip()
    if not cleaned or cleaned.startswith(("#", "-")):
        return None
    if " @ " in cleaned or "://" in cleaned or cleaned.startswith("git+"):
        return None
    # Remove inline comment and environment marker
    cleaned = cleaned.split("#", maxsplit=1)[0].split(";", maxsplit=1)[0].strip()
    match = _PEP508_SPEC_RE.match(cleaned)
    if match is None:
        return None
    pkg_name, operator, version = match.groups()
    return DependencySpec(
        name=pkg_name,
        ecosystem="pypi",
        current_version=f"{operator}{version}",
    )


def parse_requirements_txt(content: str) -> list[DependencySpec]:
    """Extract pinned or constrained PyPI dependencies from requirements.txt."""
    specs: list[DependencySpec] = []
    for line in content.splitlines():
        spec = _parse_pep508_requirement(line)
        if spec is not None:
            specs.append(spec)
    return specs


def parse_pyproject_toml(content: str) -> list[DependencySpec]:
    """Extract dependencies from PEP 621 project fields and PEP 735 groups."""
    data = tomllib.loads(content)
    raw_items: list[str] = []

    project = data.get("project")
    if isinstance(project, dict):
        deps = project.get("dependencies")
        if isinstance(deps, list):
            raw_items.extend(item for item in deps if isinstance(item, str))
        opt_deps = project.get("optional-dependencies")
        if isinstance(opt_deps, dict):
            for group in opt_deps.values():
                if isinstance(group, list):
                    raw_items.extend(item for item in group if isinstance(item, str))

    dep_groups = data.get("dependency-groups")
    if isinstance(dep_groups, dict):
        for group in dep_groups.values():
            if isinstance(group, list):
                # Skip {include-group = "..."} dicts cleanly
                raw_items.extend(item for item in group if isinstance(item, str))

    specs: list[DependencySpec] = []
    for item in raw_items:
        spec = _parse_pep508_requirement(item)
        if spec is not None:
            specs.append(spec)
    return specs


def parse_package_json(content: str) -> list[DependencySpec]:
    """Extract npm dependencies and devDependencies from package.json."""
    data = json.loads(content)
    if not isinstance(data, dict):
        return []
    specs: list[DependencySpec] = []
    for section in ("dependencies", "devDependencies"):
        entries = data.get(section)
        if not isinstance(entries, dict):
            continue
        for pkg_name, raw_ver in entries.items():
            if not isinstance(raw_ver, str):
                continue
            ver = raw_ver.strip()
            if ver in _SKIPPED_NPM_EXACT or ver.startswith(_SKIPPED_NPM_PREFIXES):
                continue
            specs.append(DependencySpec(name=pkg_name, ecosystem="npm", current_version=ver))
    return specs


def parse_manifest(path: str, content: str) -> list[DependencySpec]:
    """Dispatch manifest parsing by filename."""
    name = PurePosixPath(path).name.lower()
    if name == "package.json":
        return parse_package_json(content)
    if name == "pyproject.toml":
        return parse_pyproject_toml(content)
    if name == "requirements.txt" or (name.startswith("requirements-") and name.endswith(".txt")):
        return parse_requirements_txt(content)
    return []


def extract_manifest_dependencies(files: dict[str, str]) -> tuple[list[DependencySpec], list[str]]:
    """Parse all supported manifests and deduplicate by (ecosystem, normalized name)."""
    seen: set[tuple[Ecosystem, str]] = set()
    extracted: list[DependencySpec] = []
    errors: list[str] = []

    for path in sorted(files):
        if not is_manifest_file(path):
            continue
        try:
            deps = parse_manifest(path, files[path])
        except ValueError as exc:
            # Catches both json.JSONDecodeError and tomllib.TOMLDecodeError
            errors.append(f"Failed to parse manifest {path}: {exc}")
            continue
        for dep in deps:
            key = (dep.ecosystem, normalize_package_name(dep.name, dep.ecosystem))
            if key not in seen:
                seen.add(key)
                extracted.append(dep)

    return extracted, errors


def _build_context(lines: list[str], index: int, radius: int = 1) -> str:
    """Return a compact numbered snippet centered on a 0-based line index."""
    start = max(0, index - radius)
    end = min(len(lines), index + radius + 1)
    return "\n".join(f"{idx + 1}: {lines[idx][:200]}" for idx in range(start, end))


def _make_location(
    path: str,
    lines: list[str],
    index: int,
    match_kind: MatchKind,
) -> CodeLocation:
    return CodeLocation(
        path=path,
        line_number=index + 1,
        line_content=lines[index].strip()[:200],
        match_kind=match_kind,
        context=_build_context(lines, index),
    )


def _python_module_candidates(package_name: str) -> tuple[str, ...]:
    norm = normalize_package_name(package_name, "pypi")
    if norm in PYPI_IMPORT_ALIASES:
        return PYPI_IMPORT_ALIASES[norm]
    return (norm.replace("-", "_"),)


def _line_matches_python_import(line: str, modules: tuple[str, ...]) -> bool:
    stripped = line.lstrip()
    if stripped.startswith("#"):
        return False
    for mod in modules:
        # Matches `import mod`, `import mod as x`, `from mod.sub import y` without matching `mod_x`
        direct_pat = rf"^\s*(?:import|from)\s+{re.escape(mod)}(?:\s|\.|,|;|:|$)"
        if re.search(direct_pat, line):
            return True
        # Matches `from google import generativeai` for dotted module names
        if "." in mod:
            parent, child = mod.rsplit(".", maxsplit=1)
            from_pat = (
                rf"^\s*from\s+{re.escape(parent)}\s+import(?:\s+|\s*\()"
                rf"[^#;]*(?<=[\s,(]){re.escape(child)}(?=$|,|\s|#|\)|;)"
            )
            if re.search(from_pat, line):
                return True
    return False


def _line_matches_js_import(line: str, package_name: str) -> bool:
    stripped = line.lstrip()
    if stripped.startswith("//"):
        return False
    pattern = (
        rf"(?:from\s+|import\s*\(\s*|import\s+|require\s*\(\s*)"
        rf"""["']{re.escape(package_name)}(?:["'/])"""
    )
    return re.search(pattern, line) is not None


def _line_matches_manifest(path: str, line: str, finding: DriftFinding) -> bool:
    name = PurePosixPath(path).name.lower()
    if finding.ecosystem == "npm" and name == "package.json":
        return re.search(rf'"{re.escape(finding.package)}"\s*:', line) is not None

    if finding.ecosystem == "pypi" and name != "package.json":
        target = normalize_package_name(finding.package, "pypi")
        if name == "pyproject.toml":
            for match in _TOML_STR_PKG_RE.finditer(line):
                if normalize_package_name(match.group(1), "pypi") == target:
                    return True
            return False
        token_match = _MANIFEST_PY_TOKEN_RE.match(line)
        if token_match is None:
            return False
        return normalize_package_name(token_match.group(1), "pypi") == target

    return False


def trace_drift_impacts(
    files: dict[str, str],
    findings: list[DriftFinding],
) -> list[TracedImpact]:
    """Map every drift finding to exact manifest and source-code line locations."""
    file_lines = {path: content.splitlines() for path, content in files.items()}
    manifest_paths = [p for p in sorted(files) if is_manifest_file(p)]
    source_paths = [p for p in sorted(files) if is_source_file(p)]

    impacts: list[TracedImpact] = []
    for finding in findings:
        manifest_hits: list[CodeLocation] = []
        import_hits: list[CodeLocation] = []

        for path in manifest_paths:
            lines = file_lines[path]
            for idx, line in enumerate(lines):
                if _line_matches_manifest(path, line, finding):
                    manifest_hits.append(_make_location(path, lines, idx, "manifest"))

        if finding.ecosystem == "pypi":
            py_modules = _python_module_candidates(finding.package)
            for path in source_paths:
                if not path.endswith(".py"):
                    continue
                lines = file_lines[path]
                for idx, line in enumerate(lines):
                    if _line_matches_python_import(line, py_modules):
                        import_hits.append(_make_location(path, lines, idx, "import"))
        else:
            for path in source_paths:
                if path.endswith(".py"):
                    continue
                lines = file_lines[path]
                for idx, line in enumerate(lines):
                    if _line_matches_js_import(line, finding.package):
                        import_hits.append(_make_location(path, lines, idx, "import"))

        impacts.append(
            TracedImpact(
                finding=finding,
                manifest_locations=manifest_hits,
                import_locations=import_hits,
                total_hits=len(manifest_hits) + len(import_hits),
            )
        )

    return impacts

def _decode_safe_text(raw: bytes, max_bytes: int) -> str | None:
    """Decode UTF-8 source text while rejecting oversized or binary payloads."""
    if len(raw) > max_bytes or b"\x00" in raw:
        return None
    return raw.decode("utf-8", errors="replace")

def validate_github_repo(repo: str) -> str:
    """Validate owner/repo format to prevent path traversal or malformed URLs."""
    cleaned = repo.strip().strip("/")
    if not _GITHUB_REPO_RE.match(cleaned) or ".." in cleaned:
        raise ValueError(f"Invalid GitHub repository identifier: {repo!r}. Expected 'owner/repo'.")
    return cleaned


async def fetch_github_repo(
    repo: str,
    *,
    ref: str | None = None,
    token: str = "",
    client: httpx.AsyncClient | None = None,
    max_source_files: int = 40,
    max_file_bytes: int = 100_000,
    timeout_seconds: float = 15.0,
) -> tuple[str, dict[str, str], list[str]]:
    """Fetch manifest and source files from GitHub while conserving REST rate limits."""
    safe_repo = validate_github_repo(repo)
    api_headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "Watchtower-MCP/0.1.0",
    }
    if token:
        api_headers["Authorization"] = f"Bearer {token}"

    async def _run(active_client: httpx.AsyncClient) -> tuple[str, dict[str, str], list[str]]:
        branch = ref
        if not branch:
            meta_resp = await active_client.get(
                f"{GITHUB_API_BASE}/repos/{safe_repo}", headers=api_headers
            )
            meta_resp.raise_for_status()
            branch = meta_resp.json().get("default_branch") or "main"

        tree_resp = await active_client.get(
            f"{GITHUB_API_BASE}/repos/{safe_repo}/git/trees/{quote(branch, safe='')}?recursive=1",
            headers=api_headers,
        )
        tree_resp.raise_for_status()
        tree = tree_resp.json().get("tree") or []

        manifest_paths: list[str] = []
        source_paths: list[str] = []
        for entry in tree:
            if entry.get("type") != "blob":
                continue
            path = entry.get("path")
            size = entry.get("size") or 0
            if not isinstance(path, str) or is_ignored_path(path) or size > max_file_bytes:
                continue
            if is_manifest_file(path):
                manifest_paths.append(path)
            elif is_source_file(path):
                source_paths.append(path)

        selected = manifest_paths[:20] + source_paths[:max_source_files]
        semaphore = asyncio.Semaphore(8)
        errors: list[str] = []
        files: dict[str, str] = {}

        async def _download(path: str) -> None:
            encoded_path = quote(path, safe="/")
            encoded_branch = quote(branch, safe="")
            async with semaphore:
                try:
                    if token:
                        url = (
                            f"{GITHUB_API_BASE}/repos/{safe_repo}/contents/"
                            f"{encoded_path}?ref={encoded_branch}"
                        )
                        raw_headers = {**api_headers, "Accept": "application/vnd.github.raw+json"}
                        resp = await active_client.get(url, headers=raw_headers)
                    else:
                        # Uses raw.githubusercontent.com to avoid burning 60 req/hr core REST quota
                        url = f"{GITHUB_RAW_BASE}/{safe_repo}/{encoded_branch}/{encoded_path}"
                        resp = await active_client.get(
                            url, headers={"User-Agent": "Watchtower-MCP/0.1.0"}
                        )
                    resp.raise_for_status()
                    decoded = _decode_safe_text(resp.content, max_file_bytes)
                    if decoded is None:
                        errors.append(f"Skipped binary or oversized file: {path}")
                        return
                    files[path] = decoded
                except httpx.HTTPError as exc:
                    errors.append(f"Failed to fetch {path}: {exc}")

        await asyncio.gather(*(_download(p) for p in selected))
        return branch, files, errors

    if client is not None:
        return await _run(client)

    async with httpx.AsyncClient(timeout=timeout_seconds, follow_redirects=True) as managed:
        return await _run(managed)


def load_local_repo(
    root: Path,
    *,
    max_source_files: int = 40,
    max_file_bytes: int = 100_000,
) -> dict[str, str]:
    """Load manifests and source files from a local repository directory."""
    files: dict[str, str] = {}
    source_count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in sorted(dirnames) if d not in _IGNORED_DIRS]
        for filename in sorted(filenames):
            full_path = Path(dirpath) / filename
            rel_posix = full_path.relative_to(root).as_posix()
            if is_ignored_path(rel_posix):
                continue
            is_manifest = is_manifest_file(rel_posix)
            if not is_manifest and (
                not is_source_file(rel_posix) or source_count >= max_source_files
            ):
                continue
            try:
                if full_path.stat().st_size > max_file_bytes:
                    continue
                decoded = _decode_safe_text(full_path.read_bytes(), max_file_bytes)
                if decoded is None:
                    continue
                files[rel_posix] = decoded
            except OSError:
                continue
            if not is_manifest:
                source_count += 1
    return files


async def audit_files(
    repo: str,
    branch: str,
    files: dict[str, str],
    *,
    registry_client: httpx.AsyncClient | None = None,
) -> RepoAuditReport:
    """Run full manifest parse -> live drift scan -> code impact trace on a file map."""
    deps, parse_errors = extract_manifest_dependencies(files)
    drift_report = await scan_dependencies(deps, client=registry_client)
    impacts = trace_drift_impacts(files, drift_report.findings)
    return RepoAuditReport(
        repo=repo,
        branch=branch,
        files_scanned=len(files),
        dependencies_extracted=len(deps),
        drift_report=drift_report,
        impacts=impacts,
        errors=[*parse_errors, *drift_report.errors],
    )


async def scan_github_repo(
    repo: str,
    *,
    ref: str | None = None,
    token: str = "",
    github_client: httpx.AsyncClient | None = None,
    registry_client: httpx.AsyncClient | None = None,
) -> RepoAuditReport:
    """Fetch a GitHub repo and run a full dependency drift and impact audit."""
    branch, files, fetch_errors = await fetch_github_repo(
        repo, ref=ref, token=token, client=github_client
    )
    report = await audit_files(repo, branch, files, registry_client=registry_client)
    if fetch_errors:
        report.errors = [*fetch_errors, *report.errors]
    return report


def _demo_cli() -> None:
    """Audit this watchtower-mcp local repo live against PyPI/npm."""
    local_root = Path(__file__).resolve().parents[3]
    files = load_local_repo(local_root)
    report = asyncio.run(audit_files("local/watchtower-mcp", "main", files))
    print(json.dumps(report.model_dump(mode="json"), indent=2))


if __name__ == "__main__":
    _demo_cli()
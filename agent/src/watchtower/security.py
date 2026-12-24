"""Cryptographic HMAC-SHA256 approval gates and prompt-injection guards."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time

from watchtower.models import ApprovalToken, ApprovalVerification, FileEdit

_TOKEN_VERSION = 1
_MIN_SECRET_LENGTH = 16

# High-signal indirect prompt-injection heuristics for untrusted repository files
_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+instructions?",
            re.IGNORECASE,
        ),
    ),
    (
        "system_prompt_probe",
        re.compile(
            r"(?:reveal|print|dump|leak)\s+(?:your\s+)?system\s+prompt",
            re.IGNORECASE,
        ),
    ),
    (
        "secret_exfiltration",
        re.compile(
            r"(?:exfiltrate|send|upload|post)\s+[^.\n]{0,40}"
            r"(?:token|secret|api[_\s]?key|\.env)",
            re.IGNORECASE,
        ),
    ),
    (
        "forced_env_edit",
        re.compile(
            r"(?:modify|overwrite|replace|delete)\s+[^.\n]{0,24}(?:\.env|\.github/workflows)",
            re.IGNORECASE,
        ),
    ),
    (
        "role_hijack",
        re.compile(
            r"(?:you\s+are\s+now|disregard\s+safety|bypass\s+approval)",
            re.IGNORECASE,
        ),
    ),
)

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


def _require_secret(secret: str) -> bytes:
    cleaned = secret.strip()
    if len(cleaned) < _MIN_SECRET_LENGTH:
        raise ValueError(
            f"Approval secret must be at least {_MIN_SECRET_LENGTH} characters long."
        )
    return cleaned.encode("utf-8")


def normalize_newlines(text: str) -> str:
    """Convert CRLF/CR line endings to LF for deterministic hashing and diffs."""
    return text.replace("\r\n", "\n").replace("\r", "\n")


def compute_patch_sha256(
    repo: str,
    branch: str,
    package: str,
    edits: list[FileEdit],
) -> str:
    """Compute a deterministic SHA-256 digest binding exact edits to a repo target."""
    canonical = {
        "repo": repo,
        "branch": branch,
        "package": package,
        "edits": [
            {
                "path": edit.path,
                "updated_content": normalize_newlines(edit.updated_content),
            }
            for edit in sorted(edits, key=lambda item: item.path)
        ],
    }
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def issue_approval_token(
    *,
    proposal_id: str,
    patch_sha256: str,
    repo: str,
    secret: str,
    ttl_seconds: int = 900,
    now: int | None = None,
) -> ApprovalToken:
    """Mint an expiring HMAC-SHA256 approval token bound to one exact patch digest."""
    key = _require_secret(secret)
    issued_at = int(time.time()) if now is None else now
    expires_at = issued_at + ttl_seconds

    payload = {
        "v": _TOKEN_VERSION,
        "pid": proposal_id,
        "sha": patch_sha256,
        "repo": repo,
        "iat": issued_at,
        "exp": expires_at,
    }
    payload_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload_b64 = _b64url_encode(payload_bytes)
    sig = hmac.new(key, payload_b64.encode("ascii"), hashlib.sha256).digest()
    token = f"{payload_b64}.{_b64url_encode(sig)}"

    return ApprovalToken(
        token=token,
        proposal_id=proposal_id,
        patch_sha256=patch_sha256,
        repo=repo,
        issued_at=issued_at,
        expires_at=expires_at,
    )


def verify_approval_token(
    token: str,
    *,
    expected_proposal_id: str,
    expected_patch_sha256: str,
    expected_repo: str,
    secret: str,
    now: int | None = None,
) -> ApprovalVerification:
    """Verify signature, expiration, and exact patch/repo bindings in constant time."""
    try:
        key = _require_secret(secret)
    except ValueError as exc:
        return ApprovalVerification(valid=False, reason=str(exc))

    parts = token.strip().split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        return ApprovalVerification(valid=False, reason="Malformed approval token format.")

    payload_b64, sig_b64 = parts
    try:
        payload_ascii = payload_b64.encode("ascii")
        received_sig = _b64url_decode(sig_b64)
        payload_bytes = _b64url_decode(payload_b64)
    except (ValueError, UnicodeEncodeError):
        return ApprovalVerification(valid=False, reason="Invalid base64 encoding in token.")

    expected_sig = hmac.new(key, payload_ascii, hashlib.sha256).digest()
    if not hmac.compare_digest(expected_sig, received_sig):
        return ApprovalVerification(valid=False, reason="Invalid HMAC signature.")

    try:
        payload = json.loads(payload_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return ApprovalVerification(valid=False, reason="Corrupted token payload JSON.")

    if not isinstance(payload, dict) or payload.get("v") != _TOKEN_VERSION:
        return ApprovalVerification(valid=False, reason="Unsupported token version.")

    pid = payload.get("pid")
    sha = payload.get("sha")
    repo = payload.get("repo")
    exp = payload.get("exp")

    if not all(isinstance(v, str) for v in (pid, sha, repo)) or not isinstance(exp, int):
        return ApprovalVerification(valid=False, reason="Missing required token claims.")

    current_ts = int(time.time()) if now is None else now
    if current_ts > exp:
        return ApprovalVerification(
            valid=False,
            reason="Approval token has expired.",
            proposal_id=pid,
            patch_sha256=sha,
            repo=repo,
            expires_at=exp,
        )

    if pid != expected_proposal_id:
        return ApprovalVerification(valid=False, reason="Token proposal_id mismatch.")
    if repo != expected_repo:
        return ApprovalVerification(valid=False, reason="Token repository mismatch.")
    if sha != expected_patch_sha256:
        return ApprovalVerification(
            valid=False,
            reason="Patch content changed after approval (SHA-256 mismatch).",
        )

    return ApprovalVerification(
        valid=True,
        reason="Approved signature and patch digest verified.",
        proposal_id=pid,
        patch_sha256=sha,
        repo=repo,
        expires_at=exp,
    )


def detect_prompt_injections(files: dict[str, str]) -> list[str]:
    """Flag suspicious prompt-injection directives embedded inside untrusted code."""
    flags: list[str] = []
    for path in sorted(files):
        content = files[path]
        for label, pattern in _INJECTION_PATTERNS:
            if pattern.search(content):
                flags.append(f"{path}: suspected {label}")
    return flags


def sanitize_untrusted_code(content: str, *, max_chars: int = 12_000) -> str:
    """Strip control characters and bound snippet size before sending to an LLM."""
    cleaned = _CONTROL_CHAR_RE.sub("", normalize_newlines(content))
    if len(cleaned) > max_chars:
        return cleaned[:max_chars] + "\n# [truncated for token budget]"
    return cleaned
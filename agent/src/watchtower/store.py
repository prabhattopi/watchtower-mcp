"""Audit trail & proposal persistence (atomic JSON default + optional Neon Postgres)."""

from __future__ import annotations

import asyncio
import json
import os
import threading
import uuid
from pathlib import Path
from typing import Any

from watchtower.models import (
    AuditAction,
    AuditEvent,
    AuditStatus,
    PatchProposal,
    RepoAuditReport,
)

_MAX_EVENTS = 200
_MAX_PROPOSALS = 50
_MAX_CACHED_AUDITS = 10


class WatchtowerStore:
    """Thread-safe store keeping audit events, proposals, and cached repo snapshots.

    Uses atomic local JSON persistence by default and mirrors audit events and proposals
    to Neon Postgres when a valid DATABASE_URL is configured.
    """

    def __init__(
        self,
        *,
        state_path: Path | None = None,
        database_url: str = "",
    ) -> None:
        self._lock = threading.Lock()
        self._state_path = state_path or (
            Path(__file__).resolve().parents[2] / "tmp" / "watchtower_state.json"
        )
        cleaned_db = database_url.strip()
        self._database_url = (
            cleaned_db
            if cleaned_db.startswith(("postgres://", "postgresql://"))
            else ""
        )
        self._events: list[AuditEvent] = []
        self._proposals: dict[str, PatchProposal] = {}
        self._audits: dict[str, tuple[RepoAuditReport, dict[str, str]]] = {}

        if self._database_url:
            self._init_postgres()
            self.backend = "postgres"
        else:
            self._load_json()
            self.backend = "json"

    def _load_json(self) -> None:
        if not self._state_path.exists():
            return
        try:
            raw = json.loads(self._state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if not isinstance(raw, dict):
            return
        for item in raw.get("events", []):
            try:
                self._events.append(AuditEvent.model_validate(item))
            except ValueError:
                continue
        for item in raw.get("proposals", []):
            try:
                proposal = PatchProposal.model_validate(item)
                self._proposals[proposal.proposal_id] = proposal
            except ValueError:
                continue

    def _save_json_locked(self) -> None:
        self._state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "events": [ev.model_dump(mode="json") for ev in self._events[-_MAX_EVENTS:]],
            "proposals": [
                p.model_dump(mode="json")
                for p in list(self._proposals.values())[-_MAX_PROPOSALS:]
            ],
        }
        tmp_path = self._state_path.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(tmp_path, self._state_path)

    def _init_postgres(self) -> None:
        import psycopg

        with psycopg.connect(self._database_url) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS watchtower_audit_events (
                    event_id TEXT PRIMARY KEY,
                    action TEXT NOT NULL,
                    repo TEXT NOT NULL,
                    package TEXT,
                    status TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
                    created_at TIMESTAMPTZ NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS watchtower_proposals (
                    proposal_id TEXT PRIMARY KEY,
                    payload JSONB NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL
                )
                """
            )
            conn.commit()

    def _record_event_sync(
        self,
        *,
        action: AuditAction,
        repo: str,
        status: AuditStatus,
        summary: str,
        package: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> AuditEvent:
        event = AuditEvent(
            event_id=f"ev-{uuid.uuid4().hex[:10]}",
            action=action,
            repo=repo,
            package=package,
            status=status,
            summary=summary,
            metadata=metadata or {},
        )
        if self._database_url:
            import psycopg

            with psycopg.connect(self._database_url) as conn:
                conn.execute(
                    """
                    INSERT INTO watchtower_audit_events
                        (event_id, action, repo, package, status, summary, metadata, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s)
                    """,
                    (
                        event.event_id,
                        event.action,
                        event.repo,
                        event.package,
                        event.status,
                        event.summary,
                        json.dumps(event.metadata),
                        event.created_at,
                    ),
                )
                conn.commit()
            return event

        with self._lock:
            self._events.append(event)
            if len(self._events) > _MAX_EVENTS:
                self._events = self._events[-_MAX_EVENTS:]
            self._save_json_locked()
        return event

    async def record_event(
        self,
        *,
        action: AuditAction,
        repo: str,
        status: AuditStatus,
        summary: str,
        package: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> AuditEvent:
        return await asyncio.to_thread(
            self._record_event_sync,
            action=action,
            repo=repo,
            status=status,
            summary=summary,
            package=package,
            metadata=metadata,
        )

    def _list_events_sync(self, limit: int = 50) -> list[AuditEvent]:
        bounded = min(max(limit, 1), 200)
        if self._database_url:
            import psycopg

            with psycopg.connect(self._database_url) as conn:
                rows = conn.execute(
                    """
                    SELECT event_id, action, repo, package, status, summary, metadata, created_at
                    FROM watchtower_audit_events
                    ORDER BY created_at DESC
                    LIMIT %s
                    """,
                    (bounded,),
                ).fetchall()
            return [
                AuditEvent(
                    event_id=row[0],
                    action=row[1],
                    repo=row[2],
                    package=row[3],
                    status=row[4],
                    summary=row[5],
                    metadata=row[6] if isinstance(row[6], dict) else {},
                    created_at=row[7],
                )
                for row in rows
            ]

        with self._lock:
            return list(reversed(self._events[-bounded:]))

    async def list_events(self, limit: int = 50) -> list[AuditEvent]:
        return await asyncio.to_thread(self._list_events_sync, limit)

    def _save_proposal_sync(self, proposal: PatchProposal) -> None:
        if self._database_url:
            import psycopg

            with psycopg.connect(self._database_url) as conn:
                conn.execute(
                    """
                    INSERT INTO watchtower_proposals (proposal_id, payload, created_at)
                    VALUES (%s, %s::jsonb, %s)
                    ON CONFLICT (proposal_id) DO UPDATE SET payload = EXCLUDED.payload
                    """,
                    (
                        proposal.proposal_id,
                        proposal.model_dump_json(),
                        proposal.created_at,
                    ),
                )
                conn.commit()
            return

        with self._lock:
            self._proposals[proposal.proposal_id] = proposal
            while len(self._proposals) > _MAX_PROPOSALS:
                oldest_key = next(iter(self._proposals))
                self._proposals.pop(oldest_key, None)
            self._save_json_locked()

    async def save_proposal(self, proposal: PatchProposal) -> None:
        await asyncio.to_thread(self._save_proposal_sync, proposal)

    def _get_proposal_sync(self, proposal_id: str) -> PatchProposal | None:
        if self._database_url:
            import psycopg

            with psycopg.connect(self._database_url) as conn:
                row = conn.execute(
                    "SELECT payload FROM watchtower_proposals WHERE proposal_id = %s",
                    (proposal_id,),
                ).fetchone()
            if row is None:
                return None
            raw = row[0]
            if isinstance(raw, str):
                return PatchProposal.model_validate_json(raw)
            return PatchProposal.model_validate(raw)

        with self._lock:
            return self._proposals.get(proposal_id)

    async def get_proposal(self, proposal_id: str) -> PatchProposal | None:
        return await asyncio.to_thread(self._get_proposal_sync, proposal_id)

    def _list_proposals_sync(self, limit: int = 25) -> list[PatchProposal]:
        bounded = min(max(limit, 1), 50)
        if self._database_url:
            import psycopg

            with psycopg.connect(self._database_url) as conn:
                rows = conn.execute(
                    """
                    SELECT payload FROM watchtower_proposals
                    ORDER BY created_at DESC
                    LIMIT %s
                    """,
                    (bounded,),
                ).fetchall()
            results: list[PatchProposal] = []
            for row in rows:
                raw = row[0]
                if isinstance(raw, str):
                    results.append(PatchProposal.model_validate_json(raw))
                else:
                    results.append(PatchProposal.model_validate(raw))
            return results

        with self._lock:
            return list(reversed(list(self._proposals.values())[-bounded:]))

    async def list_proposals(self, limit: int = 25) -> list[PatchProposal]:
        return await asyncio.to_thread(self._list_proposals_sync, limit)

    def cache_audit(self, report: RepoAuditReport, files: dict[str, str]) -> None:
        key = f"{report.repo}@{report.branch}"
        with self._lock:
            self._audits[key] = (report, dict(files))
            while len(self._audits) > _MAX_CACHED_AUDITS:
                oldest_key = next(iter(self._audits))
                self._audits.pop(oldest_key, None)

    def get_cached_audit(
        self, repo: str, branch: str | None = None
    ) -> tuple[RepoAuditReport, dict[str, str]] | None:
        with self._lock:
            if branch:
                return self._audits.get(f"{repo}@{branch}")
            prefix = f"{repo}@"
            for key in reversed(list(self._audits.keys())):
                if key.startswith(prefix):
                    return self._audits[key]
            return None

    def latest_audit(self) -> RepoAuditReport | None:
        with self._lock:
            if not self._audits:
                return None
            last_key = list(self._audits.keys())[-1]
            return self._audits[last_key][0]
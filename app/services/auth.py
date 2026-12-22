"""Who may do what (FR-18, FR-19).

Every service function that reads or changes case data receives an Actor and
calls require(). The check is here, not in the templates, so hiding a button is
never the control. A refused attempt is written to the audit log.
"""
import json
import sqlite3
from dataclasses import dataclass

from ..db import utc_now

ROLES = {"admin": "Administrator", "analyst": "VA analyst", "owner": "Asset owner", "auditor": "Auditor"}

PERMISSIONS = {
    "manage_users": {"admin"},
    "view_audit": {"admin"},
    "view_assets": {"admin", "analyst", "auditor"},
    "view_overview": {"admin", "analyst", "auditor"},
    "view_cases": {"admin", "analyst", "auditor", "owner"},  # owners: own assets only
    "import_scan": {"analyst"},
    "record_verdict": {"analyst"},
    "add_evidence": {"analyst"},
    "download_evidence": {"analyst"},
}


class PermissionDenied(PermissionError):
    """The signed-in user is not allowed to do this."""


@dataclass(frozen=True)
class Actor:
    id: int
    username: str
    role: str

    @property
    def role_label(self) -> str:
        return ROLES[self.role]

    def can(self, permission: str) -> bool:
        return self.role in PERMISSIONS[permission]


def audit(conn: sqlite3.Connection, actor_id: int | None, event_type: str, entity: str,
          entity_id: int | None = None, **detail) -> None:
    """Add one audit event. The caller owns the transaction."""
    conn.execute(
        "INSERT INTO audit_events (actor_id, event_type, entity, entity_id, at, detail) VALUES (?, ?, ?, ?, ?, ?)",
        (actor_id, event_type, entity, entity_id, utc_now(), json.dumps(detail) if detail else None),
    )


def record_denial(conn: sqlite3.Connection, actor: Actor, permission: str, entity: str,
                  entity_id: int | None = None) -> None:
    with conn:
        audit(conn, actor.id, "access_denied", entity, entity_id, permission=permission, role=actor.role)


def require(conn: sqlite3.Connection, actor: Actor, permission: str, entity: str,
            entity_id: int | None = None) -> None:
    if not actor.can(permission):
        record_denial(conn, actor, permission, entity, entity_id)
        raise PermissionDenied(f"{actor.role_label} accounts cannot do this")

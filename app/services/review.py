"""Record evidence and verdicts (FR-08, FR-10).

Rules from CLAUDE.md section 6:

* Confirmed and False positive must cite at least one piece of evidence.
* Unverified must say what is missing and who will follow it up.
* A new verdict is added after the old one. Nothing is edited or removed.
"""
import hashlib
import sqlite3
import uuid
from pathlib import Path

from ..db import to_utc_text, utc_now
from .auth import Actor, audit, require
from .cases import VERDICT_LABELS

EVIDENCE_KINDS = {
    "package_history": "Package history",
    "configuration": "Configuration record",
    "build_record": "Build record",
    "vendor_advisory": "Vendor advisory",
    "service_check": "Local service check",
    "other": "Other",
}
ALLOWED_SUFFIXES = {".txt", ".log", ".csv", ".json", ".conf", ".pdf", ".png", ".jpg", ".jpeg"}


class ReviewError(ValueError):
    """The form is incomplete or out of date. The message is safe to show."""


def _case_exists(conn, case_id: int) -> None:
    if conn.execute("SELECT 1 FROM case_records WHERE id = ?", (case_id,)).fetchone() is None:
        raise LookupError("unknown case")


def add_evidence(conn: sqlite3.Connection, actor: Actor, case_id: int, *, evidence_dir: Path, data: bytes,
                 file_name: str, title: str, kind: str, captured_at: str, max_bytes: int) -> int:
    require(conn, actor, "add_evidence", "case_records", case_id)
    _case_exists(conn, case_id)
    title = title.strip()
    original = Path(file_name.replace("\\", "/")).name[:200]
    if not title or len(title) > 200:
        raise ReviewError("Give the evidence a title of up to 200 characters.")
    if kind not in EVIDENCE_KINDS:
        raise ReviewError("Choose what kind of evidence this is.")
    if Path(original).suffix.lower() not in ALLOWED_SUFFIXES:
        raise ReviewError("Allowed file types: " + ", ".join(sorted(ALLOWED_SUFFIXES)) + ".")
    if not data:
        raise ReviewError("The evidence file is empty.")
    if len(data) > max_bytes:
        raise ReviewError(f"The evidence file is larger than {max_bytes // (1024 * 1024)} MB.")
    try:
        captured = to_utc_text(captured_at)
    except ValueError:
        raise ReviewError("Enter the date and time the evidence was captured, in UTC.") from None
    if captured > utc_now():
        raise ReviewError("The capture time is in the future.")

    # The stored name is random, so an uploaded name can never choose a path.
    stored = uuid.uuid4().hex
    evidence_dir.mkdir(parents=True, exist_ok=True)
    path = evidence_dir / stored
    path.write_bytes(data)
    try:
        with conn:
            digest = hashlib.sha256(data).hexdigest()
            eid = conn.execute(
                "INSERT INTO evidence (case_id, kind, storage_path, sha256, captured_at, added_by, title,"
                " original_name, added_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (case_id, kind, stored, digest, captured, actor.id, title, original, utc_now()),
            ).lastrowid
            audit(conn, actor.id, "evidence_added", "evidence", eid, case_id=case_id, sha256=digest)
    except sqlite3.Error:
        path.unlink(missing_ok=True)
        raise
    return eid


def read_evidence(conn: sqlite3.Connection, actor: Actor, evidence_id: int, evidence_dir: Path) -> tuple[str, bytes]:
    """Return (original name, content) after checking that the file has not changed."""
    require(conn, actor, "download_evidence", "evidence", evidence_id)
    row = conn.execute("SELECT storage_path, original_name, sha256 FROM evidence WHERE id = ?",
                       (evidence_id,)).fetchone()
    if row is None:
        raise LookupError("unknown evidence")
    try:
        data = (evidence_dir / row["storage_path"]).read_bytes()
    except FileNotFoundError:
        raise ReviewError("The evidence file is missing from storage.") from None
    if hashlib.sha256(data).hexdigest() != row["sha256"]:
        raise ReviewError("The evidence file no longer matches its recorded SHA-256, so it was not opened.")
    with conn:
        audit(conn, actor.id, "evidence_downloaded", "evidence", evidence_id)
    return row["original_name"], data


def follow_up_choices(conn: sqlite3.Connection, case_id: int) -> list[sqlite3.Row]:
    """Active analysts, plus the owner of this case's asset."""
    return conn.execute(
        "SELECT u.id, u.username, r.role FROM users u JOIN user_roles r ON r.user_id = u.id AND r.revoked_at IS NULL"
        " WHERE u.is_active = 1 AND (r.role = 'analyst' OR u.id = (SELECT a.owner_user_id FROM case_records c"
        " JOIN assets a ON a.id = c.asset_id WHERE c.id = ?)) ORDER BY u.username", (case_id,)).fetchall()


def record_decision(conn: sqlite3.Connection, actor: Actor, case_id: int, *, verdict: str, rationale: str,
                    evidence_ids: list[int], missing_evidence: str = "", follow_up_user_id: int | None = None,
                    expected_previous_id: int | None = None) -> int:
    """Append one verdict. expected_previous_id is the latest decision the reviewer saw."""
    require(conn, actor, "record_verdict", "case_records", case_id)
    _case_exists(conn, case_id)
    rationale, missing_evidence = rationale.strip(), missing_evidence.strip()
    evidence_ids = sorted(set(evidence_ids))
    if verdict not in VERDICT_LABELS:
        raise ReviewError("Choose a verdict.")
    if not rationale:
        raise ReviewError("Explain the reason for this verdict.")
    if verdict == "unverified":
        if not missing_evidence:
            raise ReviewError("Say which evidence is missing.")
        if follow_up_user_id not in {u["id"] for u in follow_up_choices(conn, case_id)}:
            raise ReviewError("Choose who will follow up the missing evidence.")
    else:
        if not evidence_ids:
            raise ReviewError(f"A {VERDICT_LABELS[verdict]} verdict must cite at least one piece of evidence.")
        missing_evidence, follow_up_user_id = None, None

    with conn:
        conn.execute("BEGIN IMMEDIATE")  # nobody else can decide between the check and the insert
        latest = conn.execute("SELECT MAX(id) FROM decisions WHERE case_id = ?", (case_id,)).fetchone()[0]
        if latest != expected_previous_id:
            raise ReviewError("Someone recorded a verdict after you opened this page. Read it before you decide.")
        known = {r[0] for r in conn.execute("SELECT id FROM evidence WHERE case_id = ?", (case_id,))}
        if not set(evidence_ids) <= known:
            raise ReviewError("Only evidence attached to this case can be cited.")
        did = conn.execute(
            "INSERT INTO decisions (case_id, verdict, rationale, reviewer_id, decided_at, supersedes_id,"
            " missing_evidence, follow_up_user_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (case_id, verdict, rationale, actor.id, utc_now(), latest, missing_evidence, follow_up_user_id),
        ).lastrowid
        conn.executemany("INSERT INTO decision_evidence (decision_id, evidence_id) VALUES (?, ?)",
                         [(did, e) for e in evidence_ids])
        conn.execute("UPDATE case_records SET workflow_state = 'reviewed' WHERE id = ?", (case_id,))
        audit(conn, actor.id, "verdict_recorded", "case_records", case_id, decision_id=did, verdict=verdict,
              replaces=latest)
    return did

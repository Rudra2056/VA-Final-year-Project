"""Read the case register (FR-13, FR-14). Asset owners only ever see their own assets."""
import sqlite3
from datetime import date, timedelta

from .auth import Actor, record_denial, require

SEVERITIES = ("info", "low", "medium", "high", "critical")
VERDICT_LABELS = {"confirmed": "Confirmed", "false_positive": "False positive", "unverified": "Unverified"}
PER_PAGE = 25

# One row per case. The verdict comes from the latest decision only.
_REGISTER = """
SELECT c.id, c.case_key, c.condition_key, c.condition_title, c.service_context, c.workflow_state,
       a.asset_key, a.name AS asset_name, a.owner_user_id, s.assessment_key,
       d.verdict, d.decided_at,
       (SELECT COUNT(*) FROM observations o WHERE o.case_id = c.id) AS sources,
       (SELECT MAX(o.observed_at) FROM observations o WHERE o.case_id = c.id) AS last_observed,
       (SELECT MAX(CASE o.reported_severity WHEN 'info' THEN 0 WHEN 'low' THEN 1 WHEN 'medium' THEN 2
               WHEN 'high' THEN 3 WHEN 'critical' THEN 4 END) FROM observations o WHERE o.case_id = c.id) AS severity_rank
FROM case_records c
JOIN assets a ON a.id = c.asset_id
JOIN assessments s ON s.id = c.assessment_id
LEFT JOIN decisions d ON d.id = (SELECT MAX(id) FROM decisions WHERE case_id = c.id)
"""


def _present(row: sqlite3.Row) -> dict:
    case = dict(row)
    rank = case.pop("severity_rank")
    case["severity"] = SEVERITIES[rank] if rank is not None else None
    return case


def _day(text: str) -> date | None:
    try:
        return date.fromisoformat(text)
    except ValueError:
        return None


def list_cases(conn: sqlite3.Connection, actor: Actor, *, assessment: str = "", asset: str = "", verdict: str = "",
               observed_from: str = "", observed_to: str = "", q: str = "", page: int = 1) -> dict:
    require(conn, actor, "view_cases", "case_records")
    where, args = ["1 = 1"], []
    if actor.role == "owner":
        where.append("owner_user_id = ?")
        args.append(actor.id)
    visible = conn.execute(f"SELECT COUNT(*) FROM ({_REGISTER}) WHERE {' AND '.join(where)}", args).fetchone()[0]

    if assessment:
        where.append("assessment_key = ?")
        args.append(assessment)
    if asset:
        where.append("asset_key = ?")
        args.append(asset)
    if verdict == "pending":
        where.append("verdict IS NULL")
    elif verdict in VERDICT_LABELS:
        where.append("verdict = ?")
        args.append(verdict)
    if start := _day(observed_from):
        where.append("last_observed >= ?")
        args.append(start.isoformat())
    if (end := _day(observed_to)) and end < date.max:
        where.append("last_observed < ?")
        args.append((end + timedelta(days=1)).isoformat())
    if q := q.strip():
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        cols = ("case_key", "condition_title", "condition_key", "asset_key", "asset_name", "service_context")
        where.append("(" + " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in cols) + ")")
        args += [like] * len(cols)

    clause = " AND ".join(where)
    total = conn.execute(f"SELECT COUNT(*) FROM ({_REGISTER}) WHERE {clause}", args).fetchone()[0]
    pages = max(1, -(-total // PER_PAGE))
    page = min(max(1, page), pages)
    rows = conn.execute(f"SELECT * FROM ({_REGISTER}) WHERE {clause} ORDER BY id LIMIT ? OFFSET ?",
                        [*args, PER_PAGE, (page - 1) * PER_PAGE]).fetchall()
    return {"rows": [_present(r) for r in rows], "total": total, "visible": visible, "page": page, "pages": pages}


def filter_choices(conn: sqlite3.Connection, actor: Actor) -> dict:
    require(conn, actor, "view_cases", "case_records")
    scope, args = ("WHERE a.owner_user_id = ?", [actor.id]) if actor.role == "owner" else ("", [])
    return {
        "assets": conn.execute(f"SELECT asset_key, name FROM assets a {scope} ORDER BY asset_key", args).fetchall(),
        "assessments": [r[0] for r in conn.execute(
            f"SELECT DISTINCT s.assessment_key FROM assessments s JOIN case_records c ON c.assessment_id = s.id"
            f" JOIN assets a ON a.id = c.asset_id {scope} ORDER BY 1", args)],
    }


def get_case(conn: sqlite3.Connection, actor: Actor, case_id: int) -> dict:
    """One case with its observations, evidence and full decision history.

    Raises LookupError both when the case does not exist and when it belongs to
    another owner, so an owner cannot find out which case numbers are in use.
    """
    require(conn, actor, "view_cases", "case_records", case_id)
    row = conn.execute(f"SELECT * FROM ({_REGISTER}) WHERE id = ?", (case_id,)).fetchone()
    if row is None:
        raise LookupError("unknown case")
    if actor.role == "owner" and row["owner_user_id"] != actor.id:
        record_denial(conn, actor, "view_cases", "case_records", case_id)
        raise LookupError("unknown case")
    case = _present(row)
    case["observations"] = conn.execute(
        "SELECT o.*, b.file_name FROM observations o JOIN import_batches b ON b.id = o.batch_id"
        " WHERE o.case_id = ? ORDER BY o.id", (case_id,)).fetchall()
    case["evidence"] = conn.execute(
        "SELECT e.id, e.title, e.kind, e.original_name, e.sha256, e.captured_at, e.added_at, u.username"
        " FROM evidence e JOIN users u ON u.id = e.added_by WHERE e.case_id = ? ORDER BY e.id", (case_id,)).fetchall()
    decisions = [dict(d) for d in conn.execute(
        "SELECT d.*, u.username AS reviewer, f.username AS follow_up FROM decisions d"
        " JOIN users u ON u.id = d.reviewer_id LEFT JOIN users f ON f.id = d.follow_up_user_id"
        " WHERE d.case_id = ? ORDER BY d.id", (case_id,))]
    for d in decisions:
        d["evidence"] = conn.execute(
            "SELECT e.id, e.title FROM decision_evidence x JOIN evidence e ON e.id = x.evidence_id"
            " WHERE x.decision_id = ? ORDER BY e.id", (d["id"],)).fetchall()
    case["decisions"] = decisions
    return case

"""Count queries shared by the dashboard, and later by the report (FR-14).

Source observation totals and unique case totals are always reported
separately. Verdict totals use each case's latest decision only. 'pending' is a
workflow state and is never counted as a verdict.
"""
import sqlite3

VERDICTS = ("confirmed", "false_positive", "unverified")


def assessment_counts(conn: sqlite3.Connection, assessment_id: int) -> dict:
    one = lambda sql, *p: conn.execute(sql, (assessment_id, *p)).fetchone()[0]
    counts = {
        "observations": one("SELECT COUNT(*) FROM observations WHERE assessment_id = ?"),
        "linked_duplicates": one("SELECT COUNT(*) FROM observations WHERE assessment_id = ? AND is_duplicate = 1"),
        "rejected_rows": one(
            "SELECT COUNT(*) FROM rejected_rows r JOIN import_batches b ON b.id = r.batch_id WHERE b.assessment_id = ?"),
        "excluded_rows": one("SELECT COALESCE(SUM(rows_excluded), 0) FROM import_batches WHERE assessment_id = ?"),
        "batches": one("SELECT COUNT(*) FROM import_batches WHERE assessment_id = ?"),
        "unique_cases": one("SELECT COUNT(*) FROM case_records WHERE assessment_id = ?"),
        "pending_review": one(
            "SELECT COUNT(*) FROM case_records WHERE assessment_id = ? AND workflow_state = 'pending'"),
        "reviewed": one(
            "SELECT COUNT(*) FROM case_records WHERE assessment_id = ? AND workflow_state = 'reviewed'"),
    }
    latest = conn.execute(
        """
        SELECT d.verdict, COUNT(*) FROM decisions d
        JOIN case_records c ON c.id = d.case_id
        WHERE c.assessment_id = ?
          AND d.id = (SELECT MAX(d2.id) FROM decisions d2 WHERE d2.case_id = d.case_id)
        GROUP BY d.verdict
        """,
        (assessment_id,),
    ).fetchall()
    by_verdict = {v: 0 for v in VERDICTS}
    for verdict, n in latest:
        by_verdict[verdict] = n
    counts["verdicts"] = by_verdict
    return counts


def overview(conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute(
        "SELECT id, assessment_key, scope_note, snapshot_at FROM assessments ORDER BY snapshot_at, id"
    ).fetchall()
    return [{**dict(r), "counts": assessment_counts(conn, r["id"])} for r in rows]


def coverage(conn: sqlite3.Connection, assessment_id: int) -> list[sqlite3.Row]:
    """Every approved asset, including those with nothing observed. No observation is a gap, not a clean result."""
    return conn.execute(
        """
        SELECT a.asset_key, a.name, a.authorised_until, u.username AS owner,
               COUNT(o.id) AS observations, COUNT(DISTINCT o.case_id) AS cases, MAX(o.observed_at) AS last_observed
        FROM assets a JOIN users u ON u.id = a.owner_user_id
        LEFT JOIN case_records c ON c.asset_id = a.id AND c.assessment_id = ?
        LEFT JOIN observations o ON o.case_id = c.id
        GROUP BY a.id ORDER BY a.asset_key
        """, (assessment_id,)).fetchall()


def import_history(conn: sqlite3.Connection, assessment_id: int) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT b.*, u.username FROM import_batches b JOIN users u ON u.id = b.imported_by"
        " WHERE b.assessment_id = ? ORDER BY b.id DESC", (assessment_id,)).fetchall()


def rejection_reasons(conn: sqlite3.Connection, assessment_id: int) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT r.reason_code, COUNT(*) AS n FROM rejected_rows r JOIN import_batches b ON b.id = r.batch_id"
        " WHERE b.assessment_id = ? GROUP BY r.reason_code ORDER BY n DESC, r.reason_code", (assessment_id,)).fetchall()


def verdicts_by_asset(conn: sqlite3.Connection, assessment_id: int) -> list[sqlite3.Row]:
    """Latest verdict of each case, per approved asset. Pending cases are counted separately."""
    return conn.execute(
        """
        SELECT a.asset_key,
               COALESCE(SUM(d.verdict = 'confirmed'), 0) AS confirmed,
               COALESCE(SUM(d.verdict = 'false_positive'), 0) AS false_positive,
               COALESCE(SUM(d.verdict = 'unverified'), 0) AS unverified,
               COUNT(c.id) - COUNT(d.id) AS pending
        FROM assets a
        LEFT JOIN case_records c ON c.asset_id = a.id AND c.assessment_id = ?
        LEFT JOIN decisions d ON d.id = (SELECT MAX(id) FROM decisions WHERE case_id = c.id)
        GROUP BY a.id ORDER BY a.asset_key
        """, (assessment_id,)).fetchall()


def cases_by_severity(conn: sqlite3.Connection, assessment_id: int) -> dict[str, int]:
    """Unique cases by the highest severity the scanner reported. This is not a verdict or a priority."""
    counts = dict.fromkeys(("low", "medium", "high", "critical"), 0)
    for rank, n in conn.execute(
        """
        SELECT severity_rank, COUNT(*) FROM (
            SELECT MAX(CASE o.reported_severity WHEN 'low' THEN 1 WHEN 'medium' THEN 2
                       WHEN 'high' THEN 3 WHEN 'critical' THEN 4 ELSE 0 END) AS severity_rank
            FROM case_records c JOIN observations o ON o.case_id = c.id
            WHERE c.assessment_id = ? GROUP BY c.id)
        GROUP BY severity_rank
        """, (assessment_id,)):
        counts[("info", "low", "medium", "high", "critical")[rank]] = n
    return counts


def first_reviews_by_day(conn: sqlite3.Connection, assessment_id: int) -> list[tuple[str, int]]:
    """(UTC day, running total of cases with a first verdict). A revised verdict does not count twice."""
    total, days = 0, []
    for day, n in conn.execute(
        """
        SELECT day, COUNT(*) FROM (
            SELECT substr(MIN(d.decided_at), 1, 10) AS day FROM decisions d
            JOIN case_records c ON c.id = d.case_id WHERE c.assessment_id = ? GROUP BY c.id)
        GROUP BY day ORDER BY day
        """, (assessment_id,)):
        total += n
        days.append((day, total))
    return days

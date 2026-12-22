"""Import service: turn a parsed scan file into observations, cases and rejections.

Layer 2 (processing and storage). Rules, all from CLAUDE.md sections 5 and 6:

* The importer never records a verdict. New cases start in workflow state
  'pending', which is not a verdict.
* One case = one asset + one condition + one service context + one assessment.
* A second observation of the same case is kept as its own row, flagged as a
  linked duplicate, and counted inside the accepted total.
* Re-importing the same source record creates nothing new (idempotent).
* A rejected row stores only its row number, a reason code and a hash.
* The whole file is one transaction: it lands completely or not at all.
"""
import hashlib
import json
import sqlite3
from dataclasses import dataclass, field

from ..collection import nessus, scope
from ..db import utc_now

REQUIRED_FIELDS = ("address", "port", "protocol", "plugin_id", "plugin_name")


@dataclass
class ImportResult:
    batch_id: int
    repeat_of_batch_id: int | None
    total: int = 0
    accepted: int = 0
    duplicate: int = 0
    rejected: int = 0
    excluded: int = 0
    already_imported: int = 0
    new_cases: int = 0
    reasons: dict = field(default_factory=dict)


def _row_hash(item: dict) -> str:
    key = "|".join(str(item.get(k, "")) for k in ("row_number", "address", "port", "protocol", "plugin_id"))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def import_nessus(conn: sqlite3.Connection, *, data: bytes, file_name: str, assessment_key: str,
                  imported_by: str, max_bytes: int, include_informational: bool = False) -> ImportResult:
    if len(data) > max_bytes:
        raise nessus.InvalidScanFile(f"file is larger than the {max_bytes} byte limit")
    parsed = nessus.parse(data)  # raises InvalidScanFile before any write

    assessment = conn.execute(
        "SELECT id, assessment_key FROM assessments WHERE assessment_key = ?", (assessment_key,)
    ).fetchone()
    if assessment is None:
        raise LookupError(f"unknown assessment {assessment_key!r}")
    user = conn.execute(
        "SELECT u.id FROM users u JOIN user_roles r ON r.user_id = u.id"
        " WHERE u.username = ? AND u.is_active = 1 AND r.role IN ('analyst','admin') AND r.revoked_at IS NULL",
        (imported_by,),
    ).fetchone()
    if user is None:
        raise PermissionError(f"user {imported_by!r} is not an active analyst or admin")

    sha = hashlib.sha256(data).hexdigest()
    now = utc_now()
    items = parsed["items"]

    with conn:  # one transaction for the whole file
        prior = conn.execute(
            "SELECT id FROM import_batches WHERE assessment_id = ? AND file_sha256 = ? ORDER BY id LIMIT 1",
            (assessment["id"], sha),
        ).fetchone()
        cur = conn.execute(
            "INSERT INTO import_batches (assessment_id, source_tool, file_name, file_sha256, importer_version,"
            " received_at, imported_by, repeat_of_batch_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (assessment["id"], nessus.SOURCE_NAME, file_name, sha, nessus.PARSER_VERSION, now, user["id"],
             prior["id"] if prior else None),
        )
        result = ImportResult(batch_id=cur.lastrowid, repeat_of_batch_id=prior["id"] if prior else None,
                              total=len(items))

        if prior:
            # Identical file already imported into this assessment: record the attempt, change nothing else.
            result.already_imported = len(items)
        else:
            for item in items:
                _import_item(conn, item, parsed["report_name"], assessment, result, now, include_informational)

        conn.execute(
            "UPDATE import_batches SET rows_total = ?, rows_accepted = ?, rows_duplicate = ?, rows_rejected = ?,"
            " rows_excluded = ?, rows_already_imported = ? WHERE id = ?",
            (result.total, result.accepted, result.duplicate, result.rejected, result.excluded,
             result.already_imported, result.batch_id),
        )
        conn.execute(
            "INSERT INTO audit_events (actor_id, event_type, entity, entity_id, at, detail)"
            " VALUES (?, 'import_batch', 'import_batches', ?, ?, ?)",
            (user["id"], result.batch_id, now, json.dumps({
                "file_sha256": sha, "total": result.total, "accepted": result.accepted,
                "duplicate": result.duplicate, "rejected": result.rejected, "excluded": result.excluded,
                "already_imported": result.already_imported, "repeat_of_batch_id": result.repeat_of_batch_id,
            })),
        )
    return result


def _reject(conn, result: ImportResult, item: dict, reason: str) -> None:
    conn.execute(
        "INSERT INTO rejected_rows (batch_id, row_number, reason_code, row_hash) VALUES (?, ?, ?, ?)",
        (result.batch_id, item["row_number"], reason, _row_hash(item)),
    )
    result.rejected += 1
    result.reasons[reason] = result.reasons.get(reason, 0) + 1


def _import_item(conn, item, report_name, assessment, result, now, include_informational) -> None:
    if any(not item.get(f) for f in REQUIRED_FIELDS):
        return _reject(conn, result, item, "missing_field")
    if item["severity"] is None:
        return _reject(conn, result, item, "bad_severity")
    if item["observed_at"] is None:
        return _reject(conn, result, item, "bad_timestamp")
    if item["severity"] == "info" and not include_informational:
        # Informational output (port lists, OS guesses) is not a warning.
        # It is counted so the totals still add up, but no case is created.
        result.excluded += 1
        return None

    asset_id, reason = scope.resolve_asset(conn, item["address"], item["observed_at"])
    if reason:
        return _reject(conn, result, item, reason)

    source_record_id = f"{report_name}|{item['address']}|{item['port']}/{item['protocol']}|{item['plugin_id']}"
    exists = conn.execute(
        "SELECT 1 FROM observations WHERE assessment_id = ? AND source = ? AND source_record_id = ?",
        (assessment["id"], nessus.SOURCE_NAME, source_record_id),
    ).fetchone()
    if exists:
        result.already_imported += 1
        return None

    condition_key = f"nessus-plugin:{item['plugin_id']}"
    service_context = f"{item['port']}/{item['protocol']}"
    case = conn.execute(
        "SELECT id FROM case_records WHERE assessment_id = ? AND asset_id = ? AND condition_key = ?"
        " AND service_context = ?",
        (assessment["id"], asset_id, condition_key, service_context),
    ).fetchone()
    if case:
        case_id = case["id"]
        is_duplicate = 1
    else:
        n = conn.execute("SELECT COUNT(*) FROM case_records WHERE assessment_id = ?",
                         (assessment["id"],)).fetchone()[0] + 1
        cur = conn.execute(
            "INSERT INTO case_records (case_key, assessment_id, asset_id, condition_key, condition_title,"
            " service_context) VALUES (?, ?, ?, ?, ?, ?)",
            (f"{assessment['assessment_key']}-C{n:04d}", assessment["id"], asset_id, condition_key,
             item["plugin_name"], service_context),
        )
        case_id = cur.lastrowid
        is_duplicate = 0
        result.new_cases += 1

    conn.execute(
        "INSERT INTO observations (case_id, batch_id, assessment_id, source, source_record_id, observed_at,"
        " received_at, reported_severity, source_confidence, evidence_ref, is_duplicate)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)",
        (case_id, result.batch_id, assessment["id"], nessus.SOURCE_NAME, source_record_id, item["observed_at"],
         now, item["severity"], f"batch:{result.batch_id}#row:{item['row_number']}", is_duplicate),
    )
    result.accepted += 1
    result.duplicate += is_duplicate
    return None

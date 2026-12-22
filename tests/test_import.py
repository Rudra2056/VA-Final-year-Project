"""End-to-end import tests. These follow CLAUDE.md section 16, steps 1 to 3."""
import pytest

from app.collection.nessus import InvalidScanFile
from app.services import imports, metrics
from tests.conftest import FIXTURES, nessus_xml

LIMIT = 1024 * 1024


def run(conn, path_or_bytes, name="f.nessus", user="analyst1", **kw):
    data = path_or_bytes if isinstance(path_or_bytes, bytes) else path_or_bytes.read_bytes()
    return imports.import_nessus(conn, data=data, file_name=name, assessment_key="ASM-FIX-01",
                                 imported_by=user, max_bytes=LIMIT, **kw)


def counts(conn):
    return metrics.assessment_counts(conn, 1)


def test_milestone1_two_reports_one_case_one_rejection(loaded):
    a = run(loaded, FIXTURES / "scan_a.nessus", "scan_a.nessus")
    assert (a.total, a.accepted, a.duplicate, a.rejected, a.excluded, a.new_cases) == (3, 1, 0, 1, 1, 1)
    assert a.reasons == {"unknown_asset": 1}

    b = run(loaded, FIXTURES / "scan_b.nessus", "scan_b.nessus")
    assert (b.total, b.accepted, b.duplicate, b.rejected, b.new_cases) == (1, 1, 1, 0, 0)

    c = counts(loaded)
    assert c["observations"] == 2          # accepted total includes the duplicate
    assert c["linked_duplicates"] == 1
    assert c["unique_cases"] == 1
    assert c["rejected_rows"] == 1
    assert c["excluded_rows"] == 1
    assert c["pending_review"] == 1
    assert c["verdicts"] == {"confirmed": 0, "false_positive": 0, "unverified": 0}

    # Both observations keep their own source record IDs and point at one case.
    rows = loaded.execute("SELECT case_id, source_record_id, is_duplicate FROM observations ORDER BY id").fetchall()
    assert len({r["case_id"] for r in rows}) == 1
    assert rows[0]["source_record_id"].startswith("FIXTURE scan A|192.0.2.10|80/tcp|900001")
    assert rows[1]["source_record_id"].startswith("FIXTURE scan B|")
    assert [r["is_duplicate"] for r in rows] == [0, 1]


def test_importer_never_creates_a_verdict(loaded):
    run(loaded, FIXTURES / "scan_a.nessus")
    assert loaded.execute("SELECT COUNT(*) FROM decisions").fetchone()[0] == 0


def test_reimport_same_file_changes_nothing_and_is_marked_repeat(loaded):
    first = run(loaded, FIXTURES / "scan_a.nessus")
    run(loaded, FIXTURES / "scan_b.nessus")
    before = counts(loaded)
    again = run(loaded, FIXTURES / "scan_a.nessus")
    assert again.repeat_of_batch_id == first.batch_id
    assert again.already_imported == 3 and again.accepted == 0 and again.rejected == 0
    after = counts(loaded)
    assert {k: v for k, v in after.items() if k != "batches"} == {k: v for k, v in before.items() if k != "batches"}
    assert after["batches"] == before["batches"] + 1   # the attempt itself is recorded


def test_same_records_in_a_different_file_are_not_duplicated(loaded):
    run(loaded, FIXTURES / "scan_a.nessus")
    # Same report name and records, different bytes (extra whitespace), so not a byte-identical repeat.
    data = (FIXTURES / "scan_a.nessus").read_bytes() + b"\n\n"
    r = run(loaded, data)
    assert r.repeat_of_batch_id is None
    assert r.accepted == 0 and r.already_imported == 1
    assert counts(loaded)["observations"] == 1


def test_rejected_row_stores_no_raw_content(loaded):
    run(loaded, FIXTURES / "scan_a.nessus")
    row = loaded.execute("SELECT * FROM rejected_rows").fetchone()
    assert set(row.keys()) == {"id", "batch_id", "row_number", "reason_code", "row_hash"}
    assert row["row_number"] == 3 and len(row["row_hash"]) == 64
    assert "192.0.2.99" not in row["row_hash"]


@pytest.mark.parametrize("epoch, reason", [
    (1798761599, "authorisation_not_started"),  # 2026-12-31T23:59:59Z, before the address is registered
    (1806537600, "authorisation_expired"),      # 2027-04-01T00:00:00Z, after authorised_until
])
def test_out_of_window_rows_are_rejected(loaded, epoch, reason):
    if reason == "authorisation_not_started":
        # Register the address earlier than the authorisation so the asset is found but not yet authorised.
        loaded.execute("UPDATE asset_addresses SET valid_from = '2026-01-01T00:00:00+00:00'")
    r = run(loaded, nessus_xml([("192.0.2.10", epoch, [(80, "tcp", 2, 900001, "x")])]))
    assert r.reasons == {reason: 1} and r.accepted == 0


@pytest.mark.parametrize("hosts, reason", [
    ([("192.0.2.10", None, [(80, "tcp", 2, 900001, "x")])], "bad_timestamp"),
    ([("192.0.2.10", 1799661600, [(80, "tcp", 9, 900001, "x")])], "bad_severity"),
    ([("192.0.2.10", 1799661600, [(80, "tcp", 2, 900001, "")])], "missing_field"),
])
def test_invalid_rows_are_rejected_with_reason(loaded, hosts, reason):
    r = run(loaded, nessus_xml(hosts))
    assert r.reasons == {reason: 1}


def test_different_service_on_same_asset_is_a_separate_case(loaded):
    r = run(loaded, nessus_xml([("192.0.2.10", 1799661600,
                                 [(80, "tcp", 2, 900001, "x"), (8080, "tcp", 2, 900001, "x")])]))
    assert r.new_cases == 2 and r.duplicate == 0


def test_informational_rows_can_be_included_on_request(loaded):
    r = run(loaded, FIXTURES / "scan_a.nessus", include_informational=True)
    assert r.excluded == 0 and r.accepted == 2


def test_invalid_file_writes_nothing(loaded):
    with pytest.raises(InvalidScanFile):
        run(loaded, b"<notnessus/>")
    assert loaded.execute("SELECT COUNT(*) FROM import_batches").fetchone()[0] == 0


def test_oversized_file_is_refused(loaded):
    with pytest.raises(InvalidScanFile, match="limit"):
        imports.import_nessus(loaded, data=b"x" * 11, file_name="f", assessment_key="ASM-FIX-01",
                              imported_by="analyst1", max_bytes=10)


@pytest.mark.parametrize("user", ["admin1", "owner1", "auditor1", "nobody"])
def test_only_an_analyst_can_import(loaded, user):
    with pytest.raises(PermissionError):
        run(loaded, FIXTURES / "scan_a.nessus", user=user)
    assert loaded.execute("SELECT COUNT(*) FROM import_batches").fetchone()[0] == 0


def test_unknown_assessment_is_refused(loaded):
    with pytest.raises(LookupError):
        imports.import_nessus(loaded, data=(FIXTURES / "scan_a.nessus").read_bytes(), file_name="f",
                              assessment_key="ASM-NOPE", imported_by="analyst1", max_bytes=LIMIT)


def test_import_writes_an_audit_event(loaded):
    r = run(loaded, FIXTURES / "scan_a.nessus")
    ev = loaded.execute("SELECT * FROM audit_events WHERE event_type = 'import_batch'").fetchone()
    assert ev["entity_id"] == r.batch_id and ev["actor_id"] == 2

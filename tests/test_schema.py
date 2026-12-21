"""Schema rules from the design: foreign keys, CHECK constraints, append-only tables."""
import sqlite3

import pytest

from app import db

EXPECTED_TABLES = {
    "schema_version", "users", "user_roles", "assets", "asset_addresses", "assessments",
    "import_batches", "rejected_rows", "case_records", "observations", "evidence",
    "decisions", "decision_evidence", "audit_events",
}


def test_all_tables_created_and_version_recorded(conn):
    names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert EXPECTED_TABLES <= names
    assert db.current_version(conn) == 1


def test_migrate_twice_is_a_no_op(conn):
    assert db.migrate(conn) == []
    assert conn.execute("SELECT COUNT(*) FROM schema_version").fetchone()[0] == 1


def test_foreign_keys_enforced_on_every_connection(conn):
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("INSERT INTO user_roles (user_id, role, granted_by, granted_at) VALUES (999, 'admin', 999, 'x')")


def test_pending_is_not_an_accepted_verdict(loaded):
    loaded.execute(
        "INSERT INTO case_records (case_key, assessment_id, asset_id, condition_key, condition_title)"
        " VALUES ('C1', 1, 1, 'k', 't')")
    with pytest.raises(sqlite3.IntegrityError):
        loaded.execute("INSERT INTO decisions (case_id, verdict, rationale, reviewer_id, decided_at)"
                       " VALUES (1, 'pending', 'r', 1, 'now')")


def test_decision_needs_non_blank_rationale(loaded):
    loaded.execute(
        "INSERT INTO case_records (case_key, assessment_id, asset_id, condition_key, condition_title)"
        " VALUES ('C1', 1, 1, 'k', 't')")
    with pytest.raises(sqlite3.IntegrityError):
        loaded.execute("INSERT INTO decisions (case_id, verdict, rationale, reviewer_id, decided_at)"
                       " VALUES (1, 'confirmed', '   ', 1, 'now')")


@pytest.mark.parametrize("stmt", ["UPDATE decisions SET rationale = 'changed'", "DELETE FROM decisions"])
def test_decisions_are_append_only(loaded, stmt):
    loaded.execute(
        "INSERT INTO case_records (case_key, assessment_id, asset_id, condition_key, condition_title)"
        " VALUES ('C1', 1, 1, 'k', 't')")
    loaded.execute("INSERT INTO decisions (case_id, verdict, rationale, reviewer_id, decided_at)"
                   " VALUES (1, 'unverified', 'no package history yet', 2, 'now')")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        loaded.execute(stmt)


@pytest.mark.parametrize("stmt", ["UPDATE audit_events SET detail = 'x'", "DELETE FROM audit_events"])
def test_audit_events_are_append_only(loaded, stmt):
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        loaded.execute(stmt)


def test_failed_migration_rolls_back(tmp_path, monkeypatch):
    bad_dir = tmp_path / "migrations"
    bad_dir.mkdir()
    (bad_dir / "0001_bad.sql").write_text("CREATE TABLE t1 (id INTEGER);\nCREATE TABLE t1 (id INTEGER);")
    monkeypatch.setattr(db, "MIGRATIONS_DIR", bad_dir)
    c = db.connect(tmp_path / "m.db")
    with pytest.raises(sqlite3.OperationalError):
        db.migrate(c)
    assert db.current_version(c) == 0
    assert c.execute("SELECT COUNT(*) FROM sqlite_master WHERE name = 't1'").fetchone()[0] == 0

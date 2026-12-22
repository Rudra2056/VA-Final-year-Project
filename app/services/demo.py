"""Load the synthetic demonstration data into an empty database.

Everything here is invented. It exists so the screens can be shown without
touching lab evidence, and it must never be used in the evaluation.
"""
import secrets
import sqlite3
from pathlib import Path

from . import accounts, imports, inventory, review
from .auth import Actor

DEMO_DIR = Path(__file__).resolve().parents[2] / "fixtures" / "demo"
ASSESSMENT = "ASM-DEMO-01"


def load(conn: sqlite3.Connection, evidence_dir: Path, max_bytes: int) -> dict[str, str]:
    """Returns {username: random password}. The passwords are shown once and not stored."""
    if conn.execute("SELECT 1 FROM users").fetchone():
        raise ValueError("the database already has users. Point VULNCHRONIX_DATABASE at a new file first.")
    inventory.load_inventory(conn, DEMO_DIR / "inventory.json")
    passwords = {}
    for (username,) in conn.execute("SELECT username FROM users ORDER BY id").fetchall():
        passwords[username] = secrets.token_urlsafe(12)
        accounts.set_password_cli(conn, username, passwords[username])
    for name in ("scan_a.nessus", "scan_b.nessus"):
        imports.import_nessus(conn, data=(DEMO_DIR / name).read_bytes(), file_name=name, assessment_key=ASSESSMENT,
                              imported_by="analyst.01", max_bytes=max_bytes)

    row = conn.execute("SELECT id FROM users WHERE username = 'analyst.01'").fetchone()
    analyst = Actor(row["id"], "analyst.01", "analyst")

    def case(plugin: int) -> int:
        return conn.execute("SELECT id FROM case_records WHERE condition_key = ?",
                            (f"nessus-plugin:{plugin}",)).fetchone()[0]

    def evidence(case_id: int, file: str, title: str, kind: str, captured: str) -> int:
        return review.add_evidence(conn, analyst, case_id, evidence_dir=evidence_dir,
                                   data=(DEMO_DIR / "evidence" / file).read_bytes(), file_name=file, title=title,
                                   kind=kind, captured_at=captured, max_bytes=max_bytes)

    # The worked example from CLAUDE.md section 6: unverified first, then a false positive once dated proof exists.
    ssh = case(910001)
    first = review.record_decision(
        conn, analyst, ssh, verdict="unverified", evidence_ids=[], follow_up_user_id=analyst.id,
        rationale="Both reports repeat the same banner. A banner shows the upstream version, not the vendor patch level.",
        missing_evidence="Package history showing when the vendor correction was installed.")
    log = evidence(ssh, "ssh_package_history.txt", "Synthetic package history for the SSH service", "package_history",
                   "2026-12-11T09:00:00+00:00")
    review.record_decision(
        conn, analyst, ssh, verdict="false_positive", evidence_ids=[log], expected_previous_id=first,
        rationale="The package history shows the vendor correction was installed on 2 December, before the"
                  " 10 December scan. The reported condition was already absent when it was observed.")
    tls = case(910002)
    config = evidence(tls, "tls_configuration.txt", "Synthetic web server TLS configuration", "configuration",
                      "2026-12-10T12:00:00+00:00")
    review.record_decision(
        conn, analyst, tls, verdict="confirmed", evidence_ids=[config],
        rationale="The configuration captured on the day of the scan still lists the old protocol version as enabled.")
    review.record_decision(
        conn, analyst, case(910003), verdict="unverified", evidence_ids=[], follow_up_user_id=analyst.id,
        rationale="The version string matches the warning, but nothing dated shows which build was running.",
        missing_evidence="Installed package version on the database server at the scan time.")
    return passwords

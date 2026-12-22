"""Verdicts, evidence and role limits (CLAUDE.md section 16, steps 4 and 5; AT-04, AT-05)."""
from io import BytesIO
from pathlib import Path

import pytest

from tests.conftest import query, sign_in

CASE = "/cases/1"


def add_evidence(client, content=b"2027-01-02 upgrade", name="history.txt", captured="2026-12-01T10:00", title="Package history"):
    return client.post(CASE + "/evidence", data={"title": title, "kind": "package_history", "captured_at": captured,
                                                 "file": (BytesIO(content), name)})


def unverified(app, **changes):
    analyst = query(app, "SELECT id FROM users WHERE username = 'analyst1'")[0][0]
    return {"verdict": "unverified", "rationale": "No dated record", "missing_evidence": "Package history",
            "follow_up_user_id": analyst, "previous_id": "", **changes}


def test_revised_verdict_keeps_the_first_one(scanned):
    client = sign_in(scanned, "analyst1")
    assert client.post(CASE + "/decisions", data=unverified(scanned)).status_code == 302
    assert add_evidence(client).status_code == 302
    r = client.post(CASE + "/decisions", data={"verdict": "false_positive", "rationale": "Fixed before the scan",
                                               "evidence": "1", "previous_id": "1"})
    assert r.status_code == 302
    rows = query(scanned, "SELECT verdict, supersedes_id FROM decisions ORDER BY id")
    assert [tuple(r) for r in rows] == [("unverified", None), ("false_positive", 1)]
    assert [tuple(r) for r in query(scanned, "SELECT * FROM decision_evidence")] == [(2, 1)]
    page = client.get(CASE).get_data(as_text=True)
    assert "No dated record" in page and "Fixed before the scan" in page
    overview = client.get("/").get_data(as_text=True)
    assert "1 reviewed, 0 waiting" in overview     # one case, although it has two decisions


@pytest.mark.parametrize("data", [
    {"verdict": "confirmed", "rationale": "I think so", "previous_id": ""},            # no evidence
    {"verdict": "false_positive", "rationale": "I think so", "previous_id": ""},
    {"verdict": "confirmed", "rationale": " ", "evidence": "1", "previous_id": ""},    # no reason
    {"verdict": "pending", "rationale": "x", "evidence": "1", "previous_id": ""},
    {"verdict": "confirmed", "rationale": "x", "evidence": "99", "previous_id": ""},   # not on this case
    {"verdict": "unverified", "rationale": "x", "previous_id": ""},                    # nothing said to be missing
    {"verdict": "unverified", "rationale": "x", "missing_evidence": "y", "follow_up_user_id": "1", "previous_id": ""},
])
def test_incomplete_verdicts_are_refused(scanned, data):
    client = sign_in(scanned, "analyst1")
    add_evidence(client)
    assert client.post(CASE + "/decisions", data=data).status_code == 400
    assert not query(scanned, "SELECT 1 FROM decisions")
    assert query(scanned, "SELECT workflow_state FROM case_records")[0][0] == "pending"


def test_second_reviewer_must_see_the_first_verdict(scanned):
    client = sign_in(scanned, "analyst1")
    client.post(CASE + "/decisions", data=unverified(scanned))
    r = client.post(CASE + "/decisions", data=unverified(scanned, rationale="stale page"))
    assert r.status_code == 400 and "after you opened this page" in r.get_data(as_text=True)
    assert len(query(scanned, "SELECT 1 FROM decisions")) == 1


@pytest.mark.parametrize("user", ["owner1", "auditor1", "admin1"])
def test_only_the_analyst_can_write_and_attempts_are_logged(scanned, user):
    client = sign_in(scanned, user)
    assert client.get(CASE).status_code == 200
    assert client.post(CASE + "/decisions", data=unverified(scanned)).status_code == 403
    assert add_evidence(client).status_code == 403
    assert client.post("/imports/new").status_code == 403
    assert not query(scanned, "SELECT 1 FROM decisions UNION ALL SELECT 1 FROM evidence")
    denied = query(scanned, "SELECT u.username FROM audit_events e JOIN users u ON u.id = e.actor_id"
                            " WHERE event_type = 'access_denied'")
    assert [r[0] for r in denied] == [user] * 3


@pytest.mark.parametrize("user, urls", [
    ("analyst1", ["/admin/users", "/admin/audit"]),
    ("auditor1", ["/admin/users", "/admin/audit"]),
    ("owner1", ["/admin/users", "/admin/audit", "/assets"]),
])
def test_admin_pages_are_refused(scanned, user, urls):
    client = sign_in(scanned, user)
    for url in urls:
        assert client.get(url).status_code == 403


def test_owner_sees_only_their_own_assets(scanned):
    assert "1 of 1 case" in sign_in(scanned, "owner1").get("/cases").get_data(as_text=True)
    other = sign_in(scanned, "owner2")
    assert "AST-001" not in other.get("/cases").get_data(as_text=True)
    assert other.get(CASE).status_code == 404 == other.get("/cases/999").status_code
    assert other.get("/").location == "/cases"


def test_evidence_download_is_exact_private_and_checked(scanned):
    client = sign_in(scanned, "analyst1")
    add_evidence(client, b"<script>alert(1)</script>", "../../evil name.txt")
    r = client.get("/evidence/1")
    assert r.data == b"<script>alert(1)</script>"
    assert r.headers["Content-Disposition"].startswith("attachment") and r.mimetype == "application/octet-stream"
    folder = Path(scanned.config["EVIDENCE_DIR"])
    stored = query(scanned, "SELECT storage_path, original_name FROM evidence")[0]
    assert stored["original_name"] == "evil name.txt" and [p.name for p in folder.iterdir()] == [stored["storage_path"]]
    for user in ("owner1", "auditor1", "admin1"):
        assert sign_in(scanned, user).get("/evidence/1").status_code == 403
    (folder / stored["storage_path"]).write_bytes(b"changed")
    assert client.get("/evidence/1").status_code == 409


@pytest.mark.parametrize("kwargs", [
    {"name": "page.html"}, {"content": b""}, {"title": " "}, {"captured": ""}, {"captured": "2999-01-01T00:00"},
    {"content": b"x" * (5 * 1024 * 1024 + 1)},
])
def test_bad_evidence_is_refused(scanned, kwargs):
    assert add_evidence(sign_in(scanned, "analyst1"), **kwargs).status_code == 400
    assert not query(scanned, "SELECT 1 FROM evidence")


def test_demo_data_loads_once_with_random_passwords(tmp_path):
    from app import create_app
    app = create_app({"TESTING": True, "SECRET_KEY": "t", "DATABASE": str(tmp_path / "demo.db")})
    run = app.test_cli_runner().invoke
    out = run(args=["vc", "load-demo"])
    assert out.exit_code == 0 and "analyst.01" in out.output, out.output
    assert query(app, "SELECT COUNT(*) FROM observations")[0][0] == 10
    assert query(app, "SELECT COUNT(*) FROM case_records")[0][0] == 7
    assert run(args=["vc", "load-demo"]).exit_code != 0

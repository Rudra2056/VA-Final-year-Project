"""The Sprint 0 web layer is read-only and shows the same totals as the service."""
from app.services import imports
from tests.conftest import FIXTURES


def test_empty_overview_renders(app):
    html = app.test_client().get("/").get_data(as_text=True)
    assert "ASM-FIX-01" in html and "Pending review" in html


def test_overview_shows_import_totals(app):
    with app.app_context():
        c = app.get_db()
        for name in ("scan_a.nessus", "scan_b.nessus"):
            imports.import_nessus(c, data=(FIXTURES / name).read_bytes(), file_name=name,
                                  assessment_key="ASM-FIX-01", imported_by="analyst1", max_bytes=10**6)
    html = app.test_client().get("/").get_data(as_text=True)
    assert "<td>Unique cases</td><td>1</td>" in html
    assert "<td>of which linked duplicates</td><td>1</td>" in html
    assert "<td>Rejected rows</td><td>1</td>" in html


def test_health(app):
    body = app.test_client().get("/health").get_json()
    assert body["status"] == "ok" and body["schema_version"] == 1


def test_no_write_routes_exposed(app):
    client = app.test_client()
    assert client.post("/").status_code == 405
    write_methods = {m for rule in app.url_map.iter_rules() for m in rule.methods} - {"GET", "HEAD", "OPTIONS"}
    assert write_methods == set()

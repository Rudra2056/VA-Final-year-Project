"""Pages show the same totals as the service, and nothing is public except sign-in and the health check."""
import re

from app import create_app, db
from tests.conftest import FIXTURES, sign_in


def test_every_page_needs_sign_in(scanned):
    client = scanned.test_client()
    for rule in scanned.url_map.iter_rules():
        if rule.endpoint in ("static", "session.login", "overview.health"):
            continue
        url = re.sub(r"<int:\w+>", "1", rule.rule)
        for method in rule.methods - {"HEAD", "OPTIONS"}:
            r = client.open(url, method=method)
            assert (r.status_code, r.location) == (302, "/login"), (method, url)


def test_overview_shows_import_totals(scanned):
    html = sign_in(scanned, "analyst1").get("/").get_data(as_text=True)
    assert "1 unique case from 2 source observations" in html
    assert "unknown asset: 1" in html
    assert "0 reviewed, 1 waiting" in html


def test_health(app):
    body = app.test_client().get("/health").get_json()
    assert body["status"] == "ok" and body["schema_version"] == db.latest_version()


def test_page_explains_when_the_database_is_missing(tmp_path):
    app = create_app({"TESTING": True, "SECRET_KEY": "t", "DATABASE": str(tmp_path / "new.db")})
    r = app.test_client().get("/")
    assert r.status_code == 503 and "init-db" in r.get_data(as_text=True)


def test_security_headers(app):
    r = app.test_client().get("/login")
    assert "default-src 'none'" in r.headers["Content-Security-Policy"]
    assert r.headers["Cache-Control"] == "no-store" and r.headers["X-Content-Type-Options"] == "nosniff"


def test_forms_without_a_csrf_token_are_refused(tmp_path):
    app = create_app({"SECRET_KEY": "t", "DATABASE": str(tmp_path / "c.db")})
    with app.app_context():
        db.migrate(app.get_db())
    r = app.test_client().post("/login", data={"username": "a", "password": "b"})
    assert r.status_code == 400 and "form has expired" in r.get_data(as_text=True)


def upload(client, name, assessment="ASM-FIX-01"):
    with open(FIXTURES / name, "rb") as f:
        return client.post("/imports/new", data={"assessment": assessment, "file": (f, name)}).get_data(as_text=True)


def test_analyst_can_import_and_repeat_adds_nothing(app):
    client = sign_in(app, "analyst1")
    assert "Import 1 finished" in upload(client, "scan_a.nessus")
    assert "already imported" in upload(client, "scan_a.nessus")
    assert "1 of 1 case matches" in client.get("/cases").get_data(as_text=True)
    assert "Nothing was imported" in upload(client, "inventory.json")


def test_search_and_filters(scanned):
    client = sign_in(scanned, "analyst1")
    def count(qs):
        return int(re.search(r"(\d+) of 1 case", client.get("/cases?" + qs).get_data(as_text=True)).group(1))
    assert count("q=web+server") == count("q=C0001") == count("q=900001") == count("asset=AST-001") == 1
    assert count("verdict=pending") == 1 and count("verdict=confirmed") == 0
    assert count("observed_from=2027-01-11&observed_to=2027-01-11") == 1
    assert count("observed_from=2027-01-12") == count("observed_to=2027-01-10") == 0
    assert count("q=%25") == count("q=_") == 0      # wildcards are searched for literally
    assert count("q='+OR+1=1--") == 0
    assert count("observed_from=nonsense&page=-4") == 1


def test_imported_text_is_escaped(scanned):
    with scanned.app_context():
        c = scanned.get_db()
        with c:
            c.execute("UPDATE case_records SET condition_title = '<script>x</script>'")
    client = sign_in(scanned, "analyst1")
    for url in ("/cases", "/cases/1"):
        assert "<script>x" not in client.get(url).get_data(as_text=True)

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


def test_overview_without_data_shows_dashes_not_zeros(tmp_path):
    from app.services import accounts
    app = create_app({"TESTING": True, "SECRET_KEY": "t", "WTF_CSRF_ENABLED": False, "DATABASE": str(tmp_path / "e.db")})
    with app.app_context():
        db.migrate(app.get_db())
        accounts.create_user_cli(app.get_db(), "admin1", "correct horse battery", "admin")
    html = sign_in(app, "admin1").get("/").get_data(as_text=True)
    assert "No results yet" in html and "No assessment is registered yet" in html
    figures = re.findall(r'<span class="figure[^>]*>(.*?)</span>', html)
    assert len(figures) == 10 and all("—" in f for f in figures)


def test_registered_assessment_without_an_import_is_not_shown_as_zero(app):
    html = sign_in(app, "analyst1").get("/").get_data(as_text=True)
    assert "ASM-FIX-01" in html and "No results yet" in html
    assert all("—" in f for f in re.findall(r'<span class="figure[^>]*>(.*?)</span>', html))


def test_dashboard_charts_match_the_database(tmp_path):
    from app.services import demo, metrics
    app = create_app({"TESTING": True, "SECRET_KEY": "t", "DATABASE": str(tmp_path / "d.db")})
    with app.app_context():
        conn = app.get_db()
        db.migrate(conn)
        demo.load(conn, tmp_path / "evidence", 10**6)
        a = metrics.overview(conn)[-1]
        c, rows = a["counts"], metrics.verdicts_by_asset(conn, a["id"])
        for verdict in metrics.VERDICTS:
            assert sum(r[verdict] for r in rows) == c["verdicts"][verdict]
        assert sum(r["pending"] for r in rows) == c["pending_review"]
        assert sum(metrics.cases_by_severity(conn, a["id"]).values()) == c["unique_cases"]
        # The demo revises one verdict; the running total must still count that case once.
        assert metrics.first_reviews_by_day(conn, a["id"])[-1][1] == c["reviewed"]


def test_dashboard_never_claims_precision_or_recall_and_has_no_inline_style(scanned):
    html = sign_in(scanned, "analyst1").get("/").get_data(as_text=True)
    assert html.count("Not measured yet") == 2
    assert "style=" not in html and "<style" not in html and "<script" not in html


def test_chart_geometry():
    from app.web import charts
    assert [charts.axis_max(n) for n in (0, 1, 4, 5, 9, 60, 81)] == [4, 4, 4, 8, 20, 80, 200]
    chart = charts.columns([("A", [("confirmed", 1), ("unverified", 3)]), ("B", [("confirmed", 0)])])
    assert sum(b["h"] for b in chart["bars"]) == charts.HEIGHT      # 4 of 4 fills the axis
    named = charts.columns([(f"ASSET-NAME-{i}", []) for i in range(5)])
    assert named["labels"][1]["x"] - named["labels"][0]["x"] >= 7 * len("ASSET-NAME-0")  # labels do not overlap
    line = charts.running_total([("2027-01-01", 1), ("2027-01-02", 2), ("2027-01-11", 4)])["points"]
    assert line[1]["x"] - line[0]["x"] < line[2]["x"] - line[1]["x"]  # calendar spacing
    assert charts.running_total([])["points"] == []

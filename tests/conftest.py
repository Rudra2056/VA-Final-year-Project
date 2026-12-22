"""Shared fixtures. Every test gets a fresh temporary database. No network."""
from pathlib import Path

import pytest

from app import create_app, db
from app.services import accounts, imports, inventory

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "milestone1"
PASSWORD = "correct horse battery"


@pytest.fixture
def conn(tmp_path):
    c = db.connect(tmp_path / "test.db")
    db.migrate(c)
    yield c
    c.close()


@pytest.fixture
def loaded(conn):
    inventory.load_inventory(conn, FIXTURES / "inventory.json")
    return conn


@pytest.fixture
def app(tmp_path):
    application = create_app({"TESTING": True, "SECRET_KEY": "test", "WTF_CSRF_ENABLED": False,
                              "DATABASE": str(tmp_path / "web.db")})
    with application.app_context():
        c = application.get_db()
        db.migrate(c)
        inventory.load_inventory(c, FIXTURES / "inventory.json")
        for name in ("admin1", "analyst1", "owner1", "auditor1"):
            accounts.set_password_cli(c, name, PASSWORD)
        accounts.create_user_cli(c, "owner2", PASSWORD, "owner")  # owns nothing
    return application


@pytest.fixture
def scanned(app):
    """The web app with both Milestone 1 scans imported: one case, two observations."""
    with app.app_context():
        for name in ("scan_a.nessus", "scan_b.nessus"):
            imports.import_nessus(app.get_db(), data=(FIXTURES / name).read_bytes(), file_name=name,
                                  assessment_key="ASM-FIX-01", imported_by="analyst1", max_bytes=10**6)
    return app


def sign_in(app, username, password=PASSWORD):
    client = app.test_client()
    client.sign_in_response = client.post("/login", data={"username": username, "password": password})
    return client


def query(app, sql, *args):
    with app.app_context():
        return app.get_db().execute(sql, args).fetchall()


def nessus_xml(hosts: list[tuple[str, str | None, list[tuple]]], report="TEST report") -> bytes:
    """Build a small .nessus document. hosts = [(ip, epoch_or_None, [(port, proto, sev, plugin, name), ...])]."""
    parts = [f'<?xml version="1.0"?><NessusClientData_v2><Report name="{report}">']
    for ip, epoch, items in hosts:
        parts.append(f'<ReportHost name="{ip}"><HostProperties><tag name="host-ip">{ip}</tag>')
        if epoch is not None:
            parts.append(f'<tag name="HOST_START_TIMESTAMP">{epoch}</tag>')
        parts.append("</HostProperties>")
        for port, proto, sev, plugin, name in items:
            parts.append(f'<ReportItem port="{port}" protocol="{proto}" severity="{sev}" '
                         f'pluginID="{plugin}" pluginName="{name}"/>')
        parts.append("</ReportHost>")
    parts.append("</Report></NessusClientData_v2>")
    return "".join(parts).encode()

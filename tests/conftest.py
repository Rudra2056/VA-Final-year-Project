"""Shared fixtures. Every test gets a fresh temporary database. No network."""
from pathlib import Path

import pytest

from app import create_app, db
from app.services import inventory

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "milestone1"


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
    application = create_app({"TESTING": True, "DATABASE": str(tmp_path / "web.db")})
    with application.app_context():
        c = application.get_db()
        db.migrate(c)
        inventory.load_inventory(c, FIXTURES / "inventory.json")
    return application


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

"""Inventory loading: times are normalised so text comparison in the scope check is safe."""
import json

import pytest

from app.services import imports, inventory
from tests.conftest import FIXTURES


def write_inventory(tmp_path, **asset_times):
    spec = json.loads((FIXTURES / "inventory.json").read_text())
    spec["assets"][0].update({k: v for k, v in asset_times.items() if k.startswith("authorised")})
    if "valid_from" in asset_times:
        spec["assets"][0]["addresses"][0]["valid_from"] = asset_times["valid_from"]
    p = tmp_path / "inv.json"
    p.write_text(json.dumps(spec))
    return p


def test_z_suffix_and_offsets_are_normalised_to_utc(conn, tmp_path):
    p = write_inventory(tmp_path, authorised_from="2027-01-01T05:45:00+05:45",
                        authorised_until="2027-03-31T23:59:59Z", valid_from="2027-01-01T00:00:00Z")
    inventory.load_inventory(conn, p)
    a = conn.execute("SELECT authorised_from, authorised_until FROM assets").fetchone()
    assert tuple(a) == ("2027-01-01T00:00:00+00:00", "2027-03-31T23:59:59+00:00")
    assert conn.execute("SELECT valid_from FROM asset_addresses").fetchone()[0] == "2027-01-01T00:00:00+00:00"
    # The scope check still accepts the fixture row after normalisation.
    r = imports.import_nessus(conn, data=(FIXTURES / "scan_a.nessus").read_bytes(), file_name="a",
                              assessment_key="ASM-FIX-01", imported_by="analyst1", max_bytes=10**6)
    assert r.accepted == 1


def test_time_without_zone_is_refused(conn, tmp_path):
    p = write_inventory(tmp_path, authorised_from="2027-01-01T00:00:00")
    with pytest.raises(ValueError, match="time zone"):
        inventory.load_inventory(conn, p)
    assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0  # whole load rolled back

"""Parser tests: valid layout, refusal of non-Nessus and unsafe XML, timestamp handling."""
import pytest

from app.collection import nessus
from tests.conftest import FIXTURES, nessus_xml


def test_parses_fixture_items_in_order():
    parsed = nessus.parse((FIXTURES / "scan_a.nessus").read_bytes())
    assert parsed["report_name"] == "FIXTURE scan A"
    assert [i["row_number"] for i in parsed["items"]] == [1, 2, 3]
    web = parsed["items"][1]
    assert (web["address"], web["port"], web["protocol"], web["plugin_id"], web["severity"]) == \
        ("192.0.2.10", "80", "tcp", "900001", "medium")
    assert web["observed_at"] == "2027-01-11T10:00:00+00:00"


def test_missing_epoch_gives_no_observed_time():
    parsed = nessus.parse(nessus_xml([("192.0.2.10", None, [(80, "tcp", 2, 1, "x")])]))
    assert parsed["items"][0]["observed_at"] is None


@pytest.mark.parametrize("data, message", [
    (b"<notnessus/>", "NessusClientData_v2"),
    (b"<NessusClientData_v2></NessusClientData_v2>", "no Report"),
    (b"<NessusClientData_v2><Report/></NessusClientData_v2>", "no name"),
    (b"<NessusClientData_v2><Report", "well-formed"),
])
def test_invalid_files_are_refused(data, message):
    with pytest.raises(nessus.InvalidScanFile, match=message):
        nessus.parse(data)


def test_external_entity_is_refused():
    xxe = (b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
           b'<NessusClientData_v2><Report name="&x;"/></NessusClientData_v2>')
    with pytest.raises(nessus.InvalidScanFile, match="unsafe"):
        nessus.parse(xxe)


def test_entity_expansion_is_refused():
    bomb = (b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]>'
            b'<NessusClientData_v2><Report name="&b;"/></NessusClientData_v2>')
    with pytest.raises(nessus.InvalidScanFile, match="unsafe"):
        nessus.parse(bomb)

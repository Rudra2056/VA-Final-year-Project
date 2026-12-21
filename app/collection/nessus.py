"""Parser for Nessus v2 XML exports (.nessus files).

Layer 1 (evidence collection). This module only reads a file the student has
already produced inside the authorised lab. It never contacts a scanner and it
never writes to the database. It turns each ReportItem into a plain dict that
the import service then checks for scope.

defusedxml is used instead of xml.etree so that a hostile file cannot use
external entities or entity expansion ("billion laughs") against the parser.
"""
from datetime import datetime, timezone

from defusedxml import ElementTree as SafeET
from defusedxml.common import DefusedXmlException

SOURCE_NAME = "nessus"
PARSER_VERSION = "nessus-v2/0.1.0"

# Nessus severity numbers. 0 is "Info", which is not a warning.
SEVERITY_LABELS = {"0": "info", "1": "low", "2": "medium", "3": "high", "4": "critical"}


class InvalidScanFile(ValueError):
    """The whole file is unusable. Nothing is imported and no batch is created."""


def _parse_host_start(props: dict) -> str | None:
    """Return the host scan start as UTC ISO-8601, or None if it cannot be trusted.

    Only HOST_START_TIMESTAMP (Unix epoch seconds) is accepted. The text form
    HOST_START is written in the scanner's local time with no zone, so turning
    it into UTC would be a guess. A row without a trustworthy time is rejected.
    """
    epoch = (props.get("HOST_START_TIMESTAMP") or "").strip()
    if epoch.isdigit():
        return datetime.fromtimestamp(int(epoch), tz=timezone.utc).isoformat()
    return None


def parse(data: bytes) -> dict:
    """Parse a .nessus file.

    Returns {"report_name": str, "items": [dict, ...]}. Each item keeps the
    row number (1-based, in file order) so a rejection can be explained
    without storing the row's content.
    """
    try:
        root = SafeET.fromstring(data)
    except DefusedXmlException as exc:
        raise InvalidScanFile(f"unsafe XML construct refused: {type(exc).__name__}") from exc
    except SafeET.ParseError as exc:
        raise InvalidScanFile(f"not well-formed XML: {exc}") from exc

    if root.tag != "NessusClientData_v2":
        raise InvalidScanFile("root element is not NessusClientData_v2")
    report = root.find("Report")
    if report is None:
        raise InvalidScanFile("no Report element")
    report_name = (report.get("name") or "").strip()
    if not report_name:
        raise InvalidScanFile("Report element has no name")

    items = []
    row_number = 0
    for host in report.findall("ReportHost"):
        props = {}
        hp = host.find("HostProperties")
        if hp is not None:
            for tag in hp.findall("tag"):
                if tag.get("name"):
                    props[tag.get("name")] = (tag.text or "").strip()
        address = props.get("host-ip") or (host.get("name") or "").strip()
        observed_at = _parse_host_start(props)

        for item in host.findall("ReportItem"):
            row_number += 1
            severity_raw = (item.get("severity") or "").strip()
            items.append({
                "row_number": row_number,
                "address": address,
                "observed_at": observed_at,
                "port": (item.get("port") or "").strip(),
                "protocol": (item.get("protocol") or "").strip().lower(),
                "service": (item.get("svc_name") or "").strip(),
                "plugin_id": (item.get("pluginID") or "").strip(),
                "plugin_name": (item.get("pluginName") or "").strip(),
                "severity_raw": severity_raw,
                "severity": SEVERITY_LABELS.get(severity_raw),
                "cves": [c.text.strip() for c in item.findall("cve") if c.text and c.text.strip()],
            })
    return {"report_name": report_name, "items": items}

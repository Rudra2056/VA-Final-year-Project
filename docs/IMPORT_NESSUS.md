# Nessus v2 XML import (FR-03, FR-02, FR-07)

Command: `flask --app app vc import-nessus --assessment KEY --user ANALYST FILE.nessus`

## Why Nessus first

The research question compares structured review with accepting every unique
scanner warning. Nessus exports carry discrete warnings (plugin ID, severity,
port, CVE references). An Nmap XML file mostly lists open ports and service
banners, which are not warnings by themselves. An Nmap adapter can follow if a
permitted sample is available.

## Field mapping

| Stored field | Nessus source |
| --- | --- |
| Asset | `HostProperties/tag[@name="host-ip"]`, falling back to `ReportHost/@name`, resolved through `asset_addresses` |
| `observed_at` | `HostProperties/tag[@name="HOST_START_TIMESTAMP"]` (Unix seconds, converted to UTC) |
| `condition_key` | `nessus-plugin:` + `ReportItem/@pluginID` |
| `condition_title` | `ReportItem/@pluginName` |
| `service_context` | `ReportItem/@port` + `/` + `@protocol` |
| `reported_severity` | `ReportItem/@severity` 0-4 mapped to info, low, medium, high, critical |
| `source_record_id` | report name, address, port/protocol and plugin ID joined with `|` |
| `source_confidence` | Left empty. Nessus does not supply one and the importer will not invent one. |

CVE references are parsed but not stored yet. They are linked in Sprint 3 with the
threat intelligence tables.

## Row outcomes

Every row of a file ends in exactly one outcome, so
`total = accepted + rejected + excluded + already imported`.

| Outcome | When |
| --- | --- |
| Accepted | In scope and new. Creates a case, or links to an existing case as a duplicate. |
| Rejected | `missing_field`, `bad_severity`, `bad_timestamp`, `unknown_asset`, `ambiguous_address`, `authorisation_not_started`, `authorisation_expired`. Only row number, reason and a hash are kept. |
| Excluded | Severity 0 (informational). Use `--include-informational` to accept them. |
| Already imported | The same source record is already stored for this assessment. |

A file that is not well-formed, is not `NessusClientData_v2`, contains a DTD
entity, or exceeds 20 MB is refused before anything is written. The file is
parsed with `defusedxml`.

## Known limits (unverified)

* Tested only against hand-written synthetic fixtures. It has **not** yet been run on a real Nessus Essentials export from the lab. The first real export should be imported into a disposable database and checked by hand.
* The text field `HOST_START` is ignored because it has no time zone. If a real export lacks `HOST_START_TIMESTAMP`, every row will be rejected as `bad_timestamp`, and the parser will need a documented zone setting.
* The same weakness reported by Nessus and by another tool will have different condition keys, so it will not merge into one case automatically. Cross-tool linking is a later decision, not a silent merge.

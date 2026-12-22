# Progress log

Actual dates and outcomes only. Planned dates live in the proposal.

## 21 December 2026 — Sprint 0 skeleton

Done:

* Flask application factory, read-only overview (`/`) and `/health`.
* Migration runner and `0001_initial.sql` from the approved design DDL, with additions recorded in `DATABASE.md`.
* Approved inventory loading from JSON (`vc load-inventory`).
* Nessus v2 XML import end to end (`vc import-nessus`): scope guard, rejection reasons, linked duplicates, idempotent re-import, audit event per batch.
* 43 pytest tests, all passing, offline, temporary database per test. GitHub Actions runs them on every pull request.
* Review fixes: inventory times are normalised to UTC (a `Z` suffix would otherwise break the text comparison in the scope check), and a failed migration now rolls back cleanly.
* Reference set template and labelling guide. No labels entered.

Covers: FR-02, FR-03, FR-07, FR-14 (partial), FR-08 and FR-10 (schema constraints only), FR-19 (audit table only).

Not done or not verified:

* No login, roles or CSRF in the web layer yet (Sprint 2). Writes happen only through the CLI.
* The importer has only been tested on synthetic fixtures, not on a real lab export.
* Milestone 1 steps 4 to 8 (decisions, permissions, actions, retests, report) are not started.

## 22 December 2026: website, first working version

Done, using synthetic data only:

* Sign-in, 30 minute idle limit, lock after five wrong passwords, CSRF protection, four roles checked in the services (FR-18). Refused attempts are written to the audit log (FR-19).
* Overview read from the database: totals, verdict counts, asset coverage, imports (FR-14).
* Case register with search and filters by asset, verdict and date (FR-13). Owners see only their own assets.
* Nessus upload in the browser (FR-03). Import is now limited to analysts; administrators could import in Sprint 0.
* Evidence upload with SHA-256, and verdicts that need a reason, reviewer and evidence. A revised verdict is added after the earlier one (FR-08, FR-10).
* Account page and audit log for administrators.
* Migration 0002, with an upgrade test.

Milestone 1 (CLAUDE.md section 16): steps 1 to 5 have passing tests. Steps 6 to 8 are not started.

Not done or not verified:

* No real Nessus export has been imported yet.
* Intelligence, Remediation, Evaluation and Reporting are not built. The menu says so.
* Assets are still registered from the inventory file, not from a form (FR-01 partial).
* Accessibility was checked by screenshot at 360 and 1,280 pixels, not with a screen reader or a full audit (NFR-05 open).
* HTTPS and performance have not been tested (NFR-02, NFR-04 open).

## 22 December 2026: Overview dashboard

* The Overview is now a dark dashboard: source records, rows not imported, verdict totals, review progress, verdicts by asset, cases by reported severity and cases reviewed over time (FR-14).
* Charts are SVG drawn on the server (`app/web/charts.py`), so the security policy did not change and no JavaScript was added.
* Until a scan is imported the page shows dashes, not zeros.
* Precision and recall say "Not measured yet". They need the labelled reference set and the evaluation script, neither of which exists.
* Checked with synthetic data at 360 and 1,280 pixels. Not checked with real lab data or a screen reader.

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

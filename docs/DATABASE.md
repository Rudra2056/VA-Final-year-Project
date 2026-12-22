# Database design notes

Schema source: `app/migrations/0001_initial.sql`, taken from the approved design
(`design/diagrams/ddl.sql`) with the additions below. SQLite, foreign keys enabled
on every connection by `app/db.py`, all times stored as UTC ISO-8601 text.

## Changes from the design DDL

| Change | Reason |
| --- | --- |
| Added `asset_addresses` | The importer must map a scanned IP to an asset. CLAUDE.md section 6 keeps the stable asset identity separate from a mutable address. This table was in the architecture plan but missing from the DDL. |
| Added `audit_events` with append-only triggers | FR-19. Each import batch writes an event. It was in the plan's Milestone 1 tables but not in the DDL. |
| `import_batches.file_name`, `rows_excluded`, `rows_already_imported`, `repeat_of_batch_id` | Make every row of a file accountable: total = accepted + rejected + excluded + already imported. A byte-identical repeat file is recorded but changes nothing (AT-03). |
| `observations.is_duplicate` | Lets the dashboard count linked duplicates without guessing from row order. |
| `idx_addresses_lookup` | The scope check looks up addresses on every imported row. |
| `schema_version` created in `db.py` | So the migration runner can read the version before the first migration. |

Not yet migrated (planned for later sprints): `actions`, `action_events`, `retests`,
`cves`, `case_cves`, `intel_snapshots`, `attack_techniques`, `attack_mappings`,
`priority_reviews`, `report_versions`, `source_checks`, `alerts`, `alert_acks`.
Each will arrive as a new numbered migration, never by editing `0001`.

## Rules the schema enforces

* `decisions.verdict` accepts only `confirmed`, `false_positive` or `unverified`. `pending` is a workflow state on `case_records`.
* A decision needs a non-blank rationale.
* `decisions` and `audit_events` reject UPDATE and DELETE.
* One case per (assessment, asset, condition, service context).
* One observation per (assessment, source, source record ID), which makes re-import idempotent.

## Backup and rollback

There is no working database yet, so no migration has been run against real data.
Before any future migration on a working database: copy it with the SQLite online
backup API, record `schema_version` and row counts, run the migration on the copy,
compare counts, then apply. Rollback means restoring the copy.

## Migration 0002: sign-in and evidence review

`0002_accounts_and_review.sql` only adds columns, triggers and indexes.

| Change | Reason |
| --- | --- |
| `users`: `failed_logins`, `locked_until`, `last_login_at`, `session_epoch`, `must_change_password` | Lock an account after five wrong passwords, end old sessions after a reset, and make a user replace a password that somebody else chose (FR-18). |
| `evidence`: `title`, `original_name`, `added_at` | Show what the evidence is. The stored file has a random name. |
| `decisions`: `missing_evidence`, `follow_up_user_id`, with a trigger | An unverified verdict must say what is missing and who follows it up (CLAUDE.md section 6). |
| Append-only triggers on `evidence` and `decision_evidence` | A verdict is only as reliable as the evidence it cites. |
| One active role per user (unique index) | An administrator cannot also be the analyst on one account. |

**Before upgrading a database that matters:** stop the site, copy `vulnchronix.db` and
its `vulnchronix_evidence` folder, then run `vc init-db`. A test upgrades a version 1
database and checks that rows and links survive. The upgrade stops and changes nothing
if an account has two active roles; revoke one first.

**Rollback:** stop the site and put the copied files back. There is no down-migration.

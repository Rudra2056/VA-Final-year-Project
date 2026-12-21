# VulnChronix: First Review, Architecture, Database Design and Roadmap

Status: **Approved.** Prepared 20 December 2026 under CLAUDE.md Section 2. The student approved decisions D1 to D6 as written on 21 December 2026.
Sections describing the empty repository reflect its state on 20 December 2026. See `PROGRESS_LOG.md` for what has been built since.

---

## 0. What I inspected

| Item | Finding |
| --- | --- |
| Branch and working tree | `main`, one commit `9f48b85` ("Add Claude Code project guidance for VulnChronix"), clean tree |
| Files in repository | `CLAUDE.md` only (30 KB) |
| README, dependency files, schema, migrations, Python modules, templates, API, tests, fixtures, deployment config | **None exist** |
| Primary specification `docs/VulnChronix_VA_Proposal.docx` | **Not in the repository and not attached.** I have not reviewed it. This plan is based on CLAUDE.md alone. |
| Supervisor feedback | Only what CLAUDE.md Section 3 paraphrases ("practical evidence, explicit false-positive counts, controlled comparisons, explainable priorities, audit-ready report") |

No commands that touch networks, services or databases were run. There was nothing to run.

---

## 1. What works and what is documented only

**Works:** nothing. There is no code.

**Documented only (in CLAUDE.md):** research questions, scope and safety rules, the three-layer data flow, case and verdict rules, threat-intelligence rules, priority categories, remediation states, a conceptual ERD, FR-01 to FR-21, NFR-01 to NFR-07, evaluation metrics, the sprint calendar and the first milestone.

This is a greenfield build. Section 2 items 2 and 5 of CLAUDE.md (explain the existing architecture; keep, improve, replace, retire) have nothing to act on. Per the project instructions, nothing is copied from the previous project.

---

## 2. Gap table

Every requirement is **Missing**, because no code exists. I have not written "Unverified" anywhere, since that status means "built but untested". Priority reflects delivery order, not MoSCoW.

| Requirement | Current behaviour and evidence | Gap | Status | Priority | Proposed change and reason | Affected files (proposed) | Objective | Test and acceptance criterion |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| FR-01 Register assets, owners, expiry | None | No asset table or form | Missing | Critical | `assets` + `asset_addresses` tables, admin form | `app/services/assets.py`, `0001_initial.sql` | O1 | AT-01: fixture asset loads with owner and expiry |
| FR-02 Reject unknown/expired refs | None | No scope guard | Missing | Critical | Scope check in importer before any write | `app/collection/scope.py` | O1, O2 | AT-02: out-of-scope row lands in `rejected_rows` with reason code |
| FR-03 Import with provenance | None | No importer | Missing | Critical | One documented CSV schema (v1) | `app/collection/csv_importer.py`, `docs/CSV_SCHEMA.md` | O2 | AT-02, AT-03 |
| FR-07 Link duplicates | None | No case/observation split | Missing | Critical | Natural key on case; observations keep source IDs | `app/services/cases.py` | O2 | AT-02: 2 accepted, 1 duplicate linked, 1 case |
| FR-08 Preserve history | None | No append-only design | Missing | Critical | Append-only tables guarded by SQLite triggers | `0001_initial.sql` | O3 | AT-04: UPDATE/DELETE on `decisions` raises |
| FR-10 Verdict with reason, reviewer, evidence | None | — | Missing | Critical | `decisions` + `decision_evidence` with CHECK constraints | `app/services/decisions.py` | O3 | AT-04 |
| FR-18 Analyst permissions, owner assignment | None | No auth | Missing | Critical | Server-side role checks in services, not templates | `app/services/auth.py`, `app/web/*` | O5 | AT-05: owner verdict attempt returns 403 and writes audit event |
| FR-19 Read-only auditor, log permission changes | None | — | Missing | Critical | Auditor role, `audit_events` | `app/services/audit.py` | O5 | AT-05 |
| FR-20 Actions, owners, deadlines | None | — | Missing | High | `actions` + `action_events` | `app/services/actions.py` | O5 | AT-06 |
| FR-21 Retest evidence for closure, recurrence | None | — | Missing | High | Closure only via passed retest; `previous_case_id` link | `app/services/actions.py` | O5 | AT-06, AT-07 |
| FR-14 Unique cases vs source counts | None | — | Missing | High | Count queries on one snapshot | `app/services/metrics.py` | O2 | AT-08: dashboard = DB = report |
| FR-15 Redacted PDF | None | — | Missing | High | ReportLab render from same query as screen | `app/services/reports.py` | O5 | AT-08: no private fields in PDF text |
| FR-13 Filter by asset, verdict, date | None | — | Missing | Medium | Parameterised filter builder | `app/web/cases.py` | O2 | Filter returns expected IDs on fixture |
| FR-09 Restore backup, reconcile counts | None | — | Missing | Medium | `sqlite3` online backup API + row-count manifest | `app/cli.py backup/restore` | Sprint 5 | Restore on copy, counts match manifest |
| FR-12 CVE, severity, EPSS, KEV context | None | — | Missing | Medium | Offline snapshot importers (NVD JSON, EPSS CSV, KEV JSON) | `app/services/intel.py` | O4 | EPSS history keeps two dates for one CVE |
| FR-11 ATT&CK mappings and unmapped cases | None | — | Missing | Medium | Versioned STIX import, manual mapping with justification | `app/services/attack.py` | O4 | Unmapped case saves; mapping without justification rejected |
| FR-04 ICMP and Syslog observations | None | — | Missing | Medium | **Redesign proposed:** import recorded ping/syslog files, not live listeners (see D4) | `app/collection/icmp.py`, `syslog.py` | O2 | Replayed file produces timed observations |
| FR-16 Overdue vs missing observations | None | — | Missing | Medium | `source_checks` table, separate counters | `app/services/metrics.py` | Sprint 4 | NFR-01 replay flags 3 missed intervals |
| FR-17 Group alerts, acknowledgements | None | — | Missing | Low | `alerts` + `alert_acks` | — | Sprint 4 | — |
| FR-05 SNMPv3 counters | None | — | Missing | Low | Defer until Must items pass | — | — | — |
| FR-06 NetFlow summaries | None | — | Deferred | Future | First thing cut if time slips | — | — | — |

---

## 3. Proposed architecture (three layers)

A single modular Flask application. No microservices, no task queue, no ORM (see D2). That is enough for one student, one lab and about 1,000 observations.

```mermaid
flowchart LR
  subgraph L1[Layer 1: Evidence collection - proposed]
    CSV[CSV importer v1] --> SC[Scope and schema validator]
    REC[Recorded ICMP / Syslog files] --> SC
    INTEL[Offline intel snapshots: NVD, EPSS, KEV, ATT&CK] --> IV[Snapshot validator]
  end
  subgraph L2[Layer 2: Processing and storage - proposed]
    SC -->|rejected| RJ[(rejected_rows)]
    SC -->|accepted| CS[Case service]
    CS --> DS[Decision service]
    DS --> PS[Priority service]
    PS --> AS[Action and retest service]
    IV --> IS[Intel service]
    IS --> PS
    AU[Audit service]
    CS & DS & PS & AS --> AU
    DB[(SQLite, FK on, WAL)]
  end
  subgraph L3[Layer 3: Presentation and reporting - proposed]
    WEB[Role-gated Flask views] --> CS
    WEB --> DS
    API[Read-only JSON API] --> RQ[Report query]
    PDF[PDF + screen preview] --> RQ
  end
```

**Rules that make the layers real, not decorative**

1. Views never write SQL. They call a service function, which checks the role and record ownership, then runs one transaction.
2. Services take a plain `actor` object (user ID + roles) so they are testable without Flask or a browser.
3. The importer never creates a verdict. It only creates observations, cases (workflow state `pending`) or rejections.
4. The report and the dashboard call the same query function for a given snapshot and filter, so totals cannot drift.
5. Nothing in Layer 1 makes a network call during evaluation. Intel arrives as dated files you download once and freeze.

**Trust boundaries**

| Boundary | Untrusted input | Control |
| --- | --- | --- |
| File upload to importer | CSV/JSON content, filenames | Size cap, UTF-8 check, header schema check, scope check, no raw row stored in rejection table (hash + reason only) |
| Browser to Flask | Form fields, IDs in URLs | Session auth, CSRF token, server-side role and ownership check, Jinja autoescape |
| Evidence files | Uploaded attachments | Stored under `instance/evidence/` outside `static/`, served only through an authorised download route, SHA-256 recorded |
| Report export | Filter parameters | Redaction applied in the query layer, not the template |

### Proposed folder structure

```
VA-Final-year-Project/
├── app/
│   ├── __init__.py            # create_app(), registers blueprints
│   ├── config.py
│   ├── db.py                  # connect(), PRAGMA foreign_keys=ON, migrate()
│   ├── migrations/0001_initial.sql
│   ├── collection/            # Layer 1
│   │   ├── csv_importer.py
│   │   ├── scope.py
│   │   └── intel_loaders.py
│   ├── services/              # Layer 2
│   │   ├── auth.py  assets.py  cases.py  decisions.py
│   │   ├── priority.py  actions.py  intel.py  attack.py
│   │   ├── metrics.py  reports.py  audit.py
│   ├── web/                   # Layer 3 blueprints
│   │   ├── auth.py  overview.py  cases.py  remediation.py
│   │   ├── reports.py  admin.py  api.py
│   ├── templates/  static/
│   └── cli.py                 # flask vc import / backup / restore
├── fixtures/milestone1/       # sanitised, synthetic
├── instance/                  # gitignored: vulnchronix.db, evidence/
├── tests/
├── docs/
├── requirements.txt  README.md  .gitignore
```

---

## 4. Proposed database design

### 4.1 Entity relationship diagram

```mermaid
erDiagram
  USERS ||--o{ USER_ROLES : holds
  USERS ||--o{ ASSETS : owns
  ASSETS ||--o{ ASSET_ADDRESSES : "addressed as"
  ASSESSMENTS ||--o{ IMPORT_BATCHES : receives
  IMPORT_BATCHES ||--o{ OBSERVATIONS : produced
  IMPORT_BATCHES ||--o{ REJECTED_ROWS : rejected
  ASSESSMENTS ||--o{ CASE_RECORDS : groups
  ASSETS ||--o{ CASE_RECORDS : affects
  CASE_RECORDS ||--o{ OBSERVATIONS : collects
  CASE_RECORDS ||--o{ EVIDENCE : holds
  CASE_RECORDS ||--o{ DECISIONS : records
  DECISIONS ||--o{ DECISION_EVIDENCE : cites
  EVIDENCE ||--o{ DECISION_EVIDENCE : "cited by"
  CASE_RECORDS ||--o{ CASE_CVES : links
  CVES ||--o{ CASE_CVES : describes
  CVES ||--o{ INTEL_SNAPSHOTS : tracks
  CASE_RECORDS ||--o{ ATTACK_MAPPINGS : contextualises
  ATTACK_TECHNIQUES ||--o{ ATTACK_MAPPINGS : "used in"
  CASE_RECORDS ||--o{ PRIORITY_REVIEWS : explains
  CASE_RECORDS ||--o{ ACTIONS : requires
  ACTIONS ||--o{ ACTION_EVENTS : history
  ACTIONS ||--o{ RETESTS : verifies
  CASE_RECORDS |o--o| CASE_RECORDS : "previous snapshot"
  USERS ||--o{ AUDIT_EVENTS : performs
  ASSESSMENTS ||--o{ REPORT_VERSIONS : reported
```

### 4.2 Tables (Milestone 1 tables marked ★)

| Table | Key columns | Constraints and reason |
| --- | --- | --- |
| `schema_version` ★ | version, applied_at | Migration tracking (CLAUDE.md §9) |
| `users` ★ | id, username UNIQUE, password_hash, is_active, created_at | Werkzeug hash, no plaintext |
| `user_roles` ★ | user_id, role CHECK IN (admin, analyst, owner, auditor), granted_by, granted_at, revoked_at | Revocation keeps history (FR-19) |
| `assets` ★ | id, asset_key UNIQUE (pseudonym, e.g. `AST-001`), name, owner_user_id FK, criticality, authorised_from, authorised_until | Stable identity separate from address (§6) |
| `asset_addresses` ★ | asset_id FK, address, valid_from, valid_to | An IP can change without changing the asset |
| `assessments` ★ | id, assessment_key UNIQUE, scope_note, authorisation_ref, snapshot_at | One snapshot per assessment |
| `import_batches` ★ | id, assessment_id FK, source_tool, file_sha256, importer_version, received_at, imported_by, rows_total/accepted/duplicate/rejected | Provenance per file (FR-03) |
| `rejected_rows` ★ | batch_id FK, row_number, reason_code, row_hash | No raw content stored (§5 input rule) |
| `case_records` ★ | id, case_key UNIQUE, assessment_id FK, asset_id FK, condition_key, condition_title, service_context, workflow_state CHECK IN (pending, reviewed), previous_case_id FK NULL | UNIQUE(assessment_id, asset_id, condition_key, service_context) gives one case per asset + condition + snapshot + service |
| `observations` ★ | id, case_id FK, batch_id FK, source, source_record_id, observed_at, received_at, reported_severity, source_confidence, evidence_ref | UNIQUE(source, source_record_id, assessment) makes re-import idempotent (FR-07, AT-03) |
| `evidence` ★ | id, case_id FK, kind, storage_path, sha256, captured_at, added_by, is_private | Files live outside `static/` |
| `decisions` ★ | id, case_id FK, verdict CHECK IN (confirmed, false_positive, unverified), rationale NOT NULL CHECK(length>0), reviewer_id FK, decided_at, supersedes_id FK NULL | Append-only: triggers block UPDATE and DELETE (FR-08, FR-10) |
| `decision_evidence` ★ | decision_id FK, evidence_id FK | A verdict cites specific evidence |
| `actions` ★ | id, case_id FK, owner_user_id FK, recommended_action, advisory_ref, patch_ref, assigned_at, due_at, state CHECK IN (8 states from §8) | State changes only via service |
| `action_events` ★ | action_id FK, from_state, to_state, actor_id, note, at | Append-only history |
| `retests` ★ | action_id FK, performed_by, performed_at, result CHECK IN (passed, failed, incomplete), evidence_id FK, note | Closure requires a `passed` row (FR-21) |
| `audit_events` ★ | id, actor_id, event_type, entity, entity_id, at, detail | Append-only; records denied attempts too |
| `cves` | cve_id PK, published_at, cwe_ids | — |
| `case_cves` | case_id, cve_id, link_basis | A case can exist with no CVE |
| `intel_snapshots` | cve_id, source CHECK IN (nvd, epss, kev), source_version, effective_date, retrieved_at, cvss_base, cvss_vector, epss_score, epss_percentile, kev_date_added, ransomware_use | UNIQUE(cve_id, source, effective_date) keeps daily EPSS history; NULL means unknown, never 0 |
| `attack_techniques` | technique_id, name, tactic, dataset_version | From official versioned STIX |
| `attack_mappings` | case_id, technique_id NULL, status CHECK IN (mapped, unmapped, unsupported, disputed), basis CHECK IN (possible, observed), justification, confidence, mitigation_ref, reviewer_id, supersedes_id | Unmapped is a valid row (FR-11) |
| `priority_reviews` | case_id, action_category CHECK IN (urgent_review, planned_correction, further_impact_review), severity_basis, exposure, importance, known_exploited, evidence_quality, explanation, reviewer_id, intel_snapshot_date | Factors stored separately, no invented weights (§8) |
| `source_checks`, `alerts`, `alert_acks` | — | Sprint 4 (FR-16, FR-17) |
| `report_versions` | assessment_id, version, filters_json, generated_by, generated_at, file_sha256, totals_json | Lets you prove report totals matched the DB on that date |

Every connection runs `PRAGMA foreign_keys = ON`. All times are stored as UTC ISO-8601 text. Indexes are added only for queries we actually run (case list by assessment, verdict, asset; observations by case).

**Verdict vs workflow vs action state.** Three separate columns in three separate tables. `pending` is a workflow state on the case, never a verdict. Action states are never shown as verdicts. This is the single most common way projects like this get muddled, and an examiner will probe it.

---

## 5. Missing requirements, data risks and fallbacks

| Risk | Why it matters | Fallback |
| --- | --- | --- |
| **The 60 labelled cases (30 present, 30 absent) do not exist yet** | This is your research result. Without independent labels you cannot report recall or FP rate at all. Code is the easy part. | Start building the lab and the sealed answer key in Sprint 1, not Sprint 3. If you reach fewer than 60, report the real number and widen confidence caveats. Never top up with simulated cases. |
| Proposal file missing from repo | I cannot check IDs, weights or lab targets against it | Commit the approved proposal to `docs/` so every later session can read it |
| Scope is large for a solo build in ten weeks | ICMP, Syslog, SNMPv3, NetFlow, NVD, EPSS, KEV, ATT&CK, four roles, PDF, API | Cut order: NetFlow, SNMPv3, alert grouping, charts, API extras. Protect evaluation weeks. |
| Live monitoring (NFR-01, NFR-06 eight-hour run) | A live poller on a Windows laptop is fragile and eats time | Controlled replay of recorded files meets the acceptance test wording |
| Single reviewer bias | You label and review the same cases | Ask a peer or supervisor to second-review disputed cases; record it |
| NVD/EPSS availability | APIs change and rate-limit | Download dated snapshots once, store checksums, evaluate offline |

---

## 6. Roadmap mapped to the CLAUDE.md calendar

| Period | Engineering work | Research work (do not skip) | Exit evidence |
| --- | --- | --- | --- |
| Now to 23 Dec | Nothing. Submit the proposal. | Proposal | Submitted proposal, committed to `docs/` |
| 24 Dec to 3 Jan (O1) | Repo scaffold, `0001_initial.sql`, `db.py`, pytest setup, CSV schema v1 doc | Authorised inventory, lab boundary, review policy | `pytest` green on empty schema tests |
| Sprint 1, 4 to 17 Jan (O2) | **Milestone 1 steps 1 to 3**: importer, scope guard, duplicates, idempotency, counts | Reconcile 30 pilot rows; interim report | AT-01 to AT-03 pass |
| Sprint 2, 18 to 31 Jan (O3) | Milestone 1 steps 4 to 5: decisions, auth, roles, audit | Freeze case rules and reference labels | AT-04, AT-05 pass |
| Sprint 3, 1 to 14 Feb (O4) | Intel snapshot loaders, ATT&CK mapping, priority reviews | Review 10 pilot cases for ATT&CK applicability | Verdict revision tests, mapping tests |
| Sprint 4, 15 to 28 Feb (O5) | Milestone 1 steps 6 to 8: actions, retests, owner view, PDF, alerts | Five remediation histories | AT-06 to AT-08 pass |
| Sprint 5, 1 to 14 Mar | Role tests, backup/restore, NFR-02/05 checks, integration | — | FR-09 restore test, NFR results |
| 15 to 28 Mar (O6) | Code freeze. Bug fixes only. | Paired evaluation, independent recalculation | Both confusion matrices |
| 29 Mar to 25 Apr | — | Analysis and final report | Report submitted 25 Apr |

Note that Milestone 1 is deliberately spread across four sprints, but steps 1 to 5 should be finished by end of January. If they are not, cut scope immediately.

---

## 7. Milestone 1 acceptance tests (CLAUDE.md §16)

Fixture: one approved asset `AST-001`, two observations of the same condition from two sources, one row referencing unknown asset `AST-999`.

| ID | Test | Pass criterion |
| --- | --- | --- |
| AT-01 | Load fixture inventory | 1 asset, owner set, expiry in future |
| AT-02 | Import 3 rows | accepted = 2, of which duplicate = 1; unique cases = 1; rejected = 1 with reason `unknown_asset` |
| AT-03 | Import the same file again | Observation, case and rejection counts unchanged; batch recorded as repeat |
| AT-04 | Record `unverified`, then `confirmed` with evidence | 2 decision rows; second has `supersedes_id`; direct SQL UPDATE on `decisions` fails |
| AT-05 | Owner tries to set verdict; auditor tries any write | Both denied at service layer (403 in web), denial written to `audit_events` |
| AT-06 | Action, submitted fix, `incomplete` retest | Action state is not Verified Fixed or Closed |
| AT-07 | Add `passed` retest | Action moves to Verified Fixed; original verdict still readable |
| AT-08 | Compare dashboard, DB query and PDF | Same totals; PDF text contains no `storage_path`, password hash or private evidence field |

All tests run offline against a temporary database created per test. No live network.

---

## 8. What you can demonstrate now, and what needs your decision

**Demonstrable now:** nothing runnable. You can show this plan and CLAUDE.md.

**Decisions I need from you before I write code:**

| # | Decision | My recommendation | Why |
| --- | --- | --- | --- |
| D1 | Write interface | Private Flask forms with login, CSRF and server-side role checks (not CLI-only) | FR-18/19 need roles anyway; examiners expect to see the owner/auditor denial |
| D2 | Data access | Plain `sqlite3` with hand-written SQL and numbered `.sql` migrations, no SQLAlchemy | You can explain every query and constraint in the viva; triggers and CHECKs are visible |
| D3 | Dependencies | Python 3.12, Flask, Flask-WTF (CSRF), ReportLab (PDF), pytest | ReportLab installs cleanly on Windows; WeasyPrint needs GTK |
| D4 | ICMP/Syslog (FR-04) | Import recorded files with timestamps, no live listener in the core build | Keeps evaluation reproducible and safe; live polling becomes a Should |
| D5 | Threat intel | Offline dated snapshots, frozen before evaluation | Reproducibility, no API dependency on demo day |
| D6 | Committing | Commit this plan as `docs/GAP_ANALYSIS.md` and `docs/ARCHITECTURE.md` on a branch with a PR | CLAUDE.md §2 and §1 need your explicit go-ahead |

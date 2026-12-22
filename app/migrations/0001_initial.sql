-- VulnChronix migration 0001: initial schema.
-- Source: design/diagrams/ddl.sql from the approved design documentation.
-- Additions made in Sprint 0 are marked "ADDED" and explained in docs/DATABASE.md.
-- schema_version is created by app/db.py before any migration runs.

CREATE TABLE users (
  id             INTEGER PRIMARY KEY,
  username       TEXT NOT NULL UNIQUE,
  password_hash  TEXT NOT NULL,
  is_active      INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
  created_at     TEXT NOT NULL
);

CREATE TABLE user_roles (
  id          INTEGER PRIMARY KEY,
  user_id     INTEGER NOT NULL REFERENCES users(id),
  role        TEXT NOT NULL CHECK (role IN ('admin','analyst','owner','auditor')),
  granted_by  INTEGER NOT NULL REFERENCES users(id),
  granted_at  TEXT NOT NULL,
  revoked_at  TEXT
);

CREATE TABLE assets (
  id                INTEGER PRIMARY KEY,
  asset_key         TEXT NOT NULL UNIQUE,
  name              TEXT NOT NULL,
  owner_user_id     INTEGER NOT NULL REFERENCES users(id),
  criticality       TEXT NOT NULL,
  authorised_from   TEXT NOT NULL,
  authorised_until  TEXT NOT NULL,
  CHECK (authorised_until > authorised_from)
);

-- ADDED: the stable asset identity is kept separate from its mutable address
-- (CLAUDE.md section 6). The importer needs this to map a scanned IP to an asset.
CREATE TABLE asset_addresses (
  id          INTEGER PRIMARY KEY,
  asset_id    INTEGER NOT NULL REFERENCES assets(id),
  address     TEXT NOT NULL,
  valid_from  TEXT NOT NULL,
  valid_to    TEXT,
  CHECK (valid_to IS NULL OR valid_to > valid_from)
);

CREATE TABLE assessments (
  id                 INTEGER PRIMARY KEY,
  assessment_key     TEXT NOT NULL UNIQUE,
  scope_note         TEXT NOT NULL,
  authorisation_ref  TEXT NOT NULL,
  snapshot_at        TEXT NOT NULL
);

CREATE TABLE import_batches (
  id                     INTEGER PRIMARY KEY,
  assessment_id          INTEGER NOT NULL REFERENCES assessments(id),
  source_tool            TEXT NOT NULL,
  file_name              TEXT NOT NULL,                       -- ADDED
  file_sha256            TEXT NOT NULL,
  importer_version       TEXT NOT NULL,
  received_at            TEXT NOT NULL,
  imported_by            INTEGER NOT NULL REFERENCES users(id),
  rows_total             INTEGER NOT NULL DEFAULT 0,
  rows_accepted          INTEGER NOT NULL DEFAULT 0,
  rows_duplicate         INTEGER NOT NULL DEFAULT 0,
  rows_rejected          INTEGER NOT NULL DEFAULT 0,
  rows_excluded          INTEGER NOT NULL DEFAULT 0,         -- ADDED: informational items
  rows_already_imported  INTEGER NOT NULL DEFAULT 0,         -- ADDED: idempotent re-import
  repeat_of_batch_id     INTEGER REFERENCES import_batches(id) -- ADDED: same file seen before
);

CREATE TABLE rejected_rows (
  id           INTEGER PRIMARY KEY,
  batch_id     INTEGER NOT NULL REFERENCES import_batches(id),
  row_number   INTEGER NOT NULL,
  reason_code  TEXT NOT NULL,
  row_hash     TEXT NOT NULL
);

CREATE TABLE case_records (
  id                INTEGER PRIMARY KEY,
  case_key          TEXT NOT NULL UNIQUE,
  assessment_id     INTEGER NOT NULL REFERENCES assessments(id),
  asset_id          INTEGER NOT NULL REFERENCES assets(id),
  condition_key     TEXT NOT NULL,
  condition_title   TEXT NOT NULL,
  service_context   TEXT NOT NULL DEFAULT '',
  workflow_state    TEXT NOT NULL DEFAULT 'pending'
                    CHECK (workflow_state IN ('pending','reviewed')),
  previous_case_id  INTEGER REFERENCES case_records(id),
  UNIQUE (assessment_id, asset_id, condition_key, service_context)
);

CREATE TABLE observations (
  id                 INTEGER PRIMARY KEY,
  case_id            INTEGER NOT NULL REFERENCES case_records(id),
  batch_id           INTEGER NOT NULL REFERENCES import_batches(id),
  assessment_id      INTEGER NOT NULL REFERENCES assessments(id),
  source             TEXT NOT NULL,
  source_record_id   TEXT NOT NULL,
  observed_at        TEXT NOT NULL,
  received_at        TEXT NOT NULL,
  reported_severity  TEXT,
  source_confidence  TEXT,
  evidence_ref       TEXT,
  is_duplicate       INTEGER NOT NULL DEFAULT 0 CHECK (is_duplicate IN (0, 1)), -- ADDED
  UNIQUE (assessment_id, source, source_record_id)
);

CREATE TABLE evidence (
  id           INTEGER PRIMARY KEY,
  case_id      INTEGER NOT NULL REFERENCES case_records(id),
  kind         TEXT NOT NULL,
  storage_path TEXT NOT NULL,
  sha256       TEXT NOT NULL,
  captured_at  TEXT NOT NULL,
  added_by     INTEGER NOT NULL REFERENCES users(id),
  is_private   INTEGER NOT NULL DEFAULT 1 CHECK (is_private IN (0, 1))
);

CREATE TABLE decisions (
  id             INTEGER PRIMARY KEY,
  case_id        INTEGER NOT NULL REFERENCES case_records(id),
  verdict        TEXT NOT NULL
                 CHECK (verdict IN ('confirmed','false_positive','unverified')),
  rationale      TEXT NOT NULL CHECK (length(trim(rationale)) > 0),
  reviewer_id    INTEGER NOT NULL REFERENCES users(id),
  decided_at     TEXT NOT NULL,
  supersedes_id  INTEGER REFERENCES decisions(id)
);

CREATE TABLE decision_evidence (
  decision_id  INTEGER NOT NULL REFERENCES decisions(id),
  evidence_id  INTEGER NOT NULL REFERENCES evidence(id),
  PRIMARY KEY (decision_id, evidence_id)
);

-- ADDED: append-only audit trail (FR-19). Import batches write here in Sprint 0.
CREATE TABLE audit_events (
  id          INTEGER PRIMARY KEY,
  actor_id    INTEGER REFERENCES users(id),
  event_type  TEXT NOT NULL,
  entity      TEXT NOT NULL,
  entity_id   INTEGER,
  at          TEXT NOT NULL,
  detail      TEXT
);

CREATE TRIGGER decisions_no_update BEFORE UPDATE ON decisions
BEGIN SELECT RAISE(ABORT, 'decisions are append-only'); END;

CREATE TRIGGER decisions_no_delete BEFORE DELETE ON decisions
BEGIN SELECT RAISE(ABORT, 'decisions are append-only'); END;

CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;

CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;

CREATE INDEX idx_cases_assessment ON case_records(assessment_id, asset_id);
CREATE INDEX idx_observations_case ON observations(case_id);
CREATE INDEX idx_decisions_case ON decisions(case_id, decided_at);
CREATE INDEX idx_addresses_lookup ON asset_addresses(address);

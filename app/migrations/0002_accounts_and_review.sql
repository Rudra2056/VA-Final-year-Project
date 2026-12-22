-- VulnChronix migration 0002: sign-in and evidence review.
-- Only adds columns and triggers, so every existing row is kept as it is.

-- Sign-in state (FR-18). session_epoch goes up when a password is reset or an
-- account is disabled, which ends every session that was opened before it.
ALTER TABLE users ADD COLUMN failed_logins INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN locked_until TEXT;
ALTER TABLE users ADD COLUMN last_login_at TEXT;
ALTER TABLE users ADD COLUMN session_epoch INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0
  CHECK (must_change_password IN (0, 1));

-- What the evidence is and what the file was called when it was uploaded.
ALTER TABLE evidence ADD COLUMN title TEXT NOT NULL DEFAULT '';
ALTER TABLE evidence ADD COLUMN original_name TEXT NOT NULL DEFAULT '';
ALTER TABLE evidence ADD COLUMN added_at TEXT;

-- An unverified verdict must say what is missing and who will follow it up
-- (CLAUDE.md section 6).
ALTER TABLE decisions ADD COLUMN missing_evidence TEXT;
ALTER TABLE decisions ADD COLUMN follow_up_user_id INTEGER REFERENCES users(id);

CREATE TRIGGER decisions_unverified_needs_follow_up BEFORE INSERT ON decisions
WHEN NEW.verdict = 'unverified'
 AND (length(trim(COALESCE(NEW.missing_evidence, ''))) = 0 OR NEW.follow_up_user_id IS NULL)
BEGIN SELECT RAISE(ABORT, 'an unverified verdict needs the missing evidence and a follow-up person'); END;

-- A decision is only as trustworthy as the evidence it cites, so evidence rows
-- and the links to them are append-only as well.
CREATE TRIGGER evidence_no_update BEFORE UPDATE ON evidence
BEGIN SELECT RAISE(ABORT, 'evidence is append-only'); END;
CREATE TRIGGER evidence_no_delete BEFORE DELETE ON evidence
BEGIN SELECT RAISE(ABORT, 'evidence is append-only'); END;
CREATE TRIGGER decision_evidence_no_update BEFORE UPDATE ON decision_evidence
BEGIN SELECT RAISE(ABORT, 'decision evidence is append-only'); END;
CREATE TRIGGER decision_evidence_no_delete BEFORE DELETE ON decision_evidence
BEGIN SELECT RAISE(ABORT, 'decision evidence is append-only'); END;

-- One active role per account.
CREATE UNIQUE INDEX idx_one_active_role ON user_roles(user_id) WHERE revoked_at IS NULL;
CREATE INDEX idx_evidence_case ON evidence(case_id);

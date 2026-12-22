"""Accounts, passwords and sign-in. There is no public sign-up (FR-18, FR-19).

The first administrator is created from the command line. After that an
administrator creates accounts, and each new user must replace the password they
were given. That way the administrator never knows the password behind a verdict.
"""
import re
import sqlite3
from datetime import datetime, timedelta, timezone

from werkzeug.security import check_password_hash, generate_password_hash

from ..db import utc_now
from .auth import ROLES, Actor, audit, require

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 256
MAX_FAILED_LOGINS = 5
LOCK_MINUTES = 15
USERNAME_RULE = re.compile(r"[a-z0-9][a-z0-9._-]{2,31}")

# Checked when the username is unknown, so both failures take about the same time.
_DUMMY_HASH = generate_password_hash("not a real password")


class AccountError(ValueError):
    """The request is not valid. The message is safe to show."""


def _check_password_rule(password: str) -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise AccountError(f"The password needs at least {MIN_PASSWORD_LENGTH} characters.")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise AccountError(f"The password can have at most {MAX_PASSWORD_LENGTH} characters.")


def get_actor(conn: sqlite3.Connection, user_id: int, session_epoch: int) -> tuple[Actor, bool] | None:
    """Return (actor, must_change_password) for a live session, or None if it has ended."""
    row = conn.execute(
        "SELECT u.id, u.username, u.must_change_password, r.role FROM users u"
        " JOIN user_roles r ON r.user_id = u.id AND r.revoked_at IS NULL"
        " WHERE u.id = ? AND u.is_active = 1 AND u.session_epoch = ?",
        (user_id, session_epoch),
    ).fetchone()
    if row is None:
        return None
    return Actor(row["id"], row["username"], row["role"]), bool(row["must_change_password"])


def authenticate(conn: sqlite3.Connection, username: str, password: str) -> sqlite3.Row | None:
    """Check a sign-in. Returns the user row, or None without saying why."""
    password = password[:MAX_PASSWORD_LENGTH + 1]
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username.strip().lower(),)).fetchone()
        now = utc_now()
        locked = bool(user and user["locked_until"] and user["locked_until"] > now)
        usable = user is not None and user["password_hash"].count("$") >= 2
        matches = check_password_hash(user["password_hash"] if usable else _DUMMY_HASH, password)

        if user is None:
            # The typed name is not stored: people sometimes type a password there.
            audit(conn, None, "sign_in_failed", "users", None, reason="unknown username")
            return None
        if locked or not usable or not user["is_active"]:
            reason = "locked" if locked else "no password set" if not usable else "disabled"
            audit(conn, None, "sign_in_failed", "users", user["id"], reason=reason)
            return None
        if not matches:
            failed = user["failed_logins"] + 1
            until = None
            if failed >= MAX_FAILED_LOGINS:
                until = (datetime.now(timezone.utc).replace(microsecond=0)
                         + timedelta(minutes=LOCK_MINUTES)).isoformat()
                failed = 0
            conn.execute("UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?",
                         (failed, until, user["id"]))
            audit(conn, None, "account_locked" if until else "sign_in_failed", "users", user["id"],
                  reason="wrong password")
            return None
        conn.execute("UPDATE users SET failed_logins = 0, locked_until = NULL, last_login_at = ? WHERE id = ?",
                     (now, user["id"]))
        audit(conn, user["id"], "sign_in", "users", user["id"])
        return user


def _insert_user(conn, username: str, password: str, role: str, granted_by: int | None, must_change: bool) -> int:
    username = username.strip().lower()
    if not USERNAME_RULE.fullmatch(username):
        raise AccountError("Usernames have 3 to 32 characters: lower-case letters, numbers, dot, dash or underscore.")
    if role not in ROLES:
        raise AccountError("Choose one of the four roles.")
    _check_password_rule(password)
    if conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
        raise AccountError(f"The username {username} is already taken.")
    now = utc_now()
    uid = conn.execute(
        "INSERT INTO users (username, password_hash, created_at, must_change_password) VALUES (?, ?, ?, ?)",
        (username, generate_password_hash(password), now, int(must_change)),
    ).lastrowid
    # An account made on the command line has no signed-in creator, so it is its own grantor.
    conn.execute("INSERT INTO user_roles (user_id, role, granted_by, granted_at) VALUES (?, ?, ?, ?)",
                 (uid, role, granted_by or uid, now))
    return uid


def create_user_cli(conn: sqlite3.Connection, username: str, password: str, role: str) -> int:
    """Used by the command line only. Whoever can run it already controls the database file."""
    with conn:
        uid = _insert_user(conn, username, password, role, None, must_change=False)
        audit(conn, None, "user_created", "users", uid, role=role, via="command line")
    return uid


def set_password_cli(conn: sqlite3.Connection, username: str, password: str) -> None:
    _check_password_rule(password)
    user = conn.execute("SELECT id FROM users WHERE username = ?", (username.strip().lower(),)).fetchone()
    if user is None:
        raise AccountError(f"There is no user called {username}.")
    with conn:
        _store_password(conn, user["id"], password, must_change=False)
        audit(conn, None, "password_reset", "users", user["id"], via="command line")


def _store_password(conn, user_id: int, password: str, must_change: bool) -> None:
    conn.execute(
        "UPDATE users SET password_hash = ?, must_change_password = ?, session_epoch = session_epoch + 1,"
        " failed_logins = 0, locked_until = NULL WHERE id = ?",
        (generate_password_hash(password), int(must_change), user_id),
    )


def create_user(conn: sqlite3.Connection, actor: Actor, username: str, password: str, role: str) -> int:
    require(conn, actor, "manage_users", "users")
    with conn:
        uid = _insert_user(conn, username, password, role, actor.id, must_change=True)
        audit(conn, actor.id, "user_created", "users", uid, role=role)
    return uid


def _target(conn, user_id: int) -> sqlite3.Row:
    row = conn.execute(
        "SELECT u.*, r.role FROM users u LEFT JOIN user_roles r ON r.user_id = u.id AND r.revoked_at IS NULL"
        " WHERE u.id = ?", (user_id,)).fetchone()
    if row is None:
        raise LookupError("unknown user")
    return row


def reset_password(conn: sqlite3.Connection, actor: Actor, user_id: int, password: str) -> None:
    require(conn, actor, "manage_users", "users", user_id)
    _target(conn, user_id)
    if user_id == actor.id:
        raise AccountError("Use Change password for your own account.")
    _check_password_rule(password)
    with conn:
        _store_password(conn, user_id, password, must_change=True)
        audit(conn, actor.id, "password_reset", "users", user_id)


def change_role(conn: sqlite3.Connection, actor: Actor, user_id: int, role: str) -> None:
    require(conn, actor, "manage_users", "users", user_id)
    target = _target(conn, user_id)
    if role not in ROLES:
        raise AccountError("Choose one of the four roles.")
    if user_id == actor.id:
        raise AccountError("You cannot change your own role. Ask another administrator.")
    if role == target["role"]:
        return
    if target["role"] == "owner" and conn.execute(
            "SELECT 1 FROM assets WHERE owner_user_id = ?", (user_id,)).fetchone():
        raise AccountError(f"{target['username']} still owns assets, so the role must stay Asset owner.")
    now = utc_now()
    with conn:
        conn.execute("UPDATE user_roles SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL", (now, user_id))
        conn.execute("INSERT INTO user_roles (user_id, role, granted_by, granted_at) VALUES (?, ?, ?, ?)",
                     (user_id, role, actor.id, now))
        audit(conn, actor.id, "role_changed", "users", user_id, before=target["role"], after=role)


def set_active(conn: sqlite3.Connection, actor: Actor, user_id: int, active: bool) -> None:
    require(conn, actor, "manage_users", "users", user_id)
    _target(conn, user_id)
    if user_id == actor.id:
        raise AccountError("You cannot disable your own account.")
    with conn:
        conn.execute("UPDATE users SET is_active = ?, session_epoch = session_epoch + 1 WHERE id = ?",
                     (int(active), user_id))
        audit(conn, actor.id, "user_enabled" if active else "user_disabled", "users", user_id)


def change_own_password(conn: sqlite3.Connection, actor: Actor, current: str, new: str) -> int:
    """Change the signed-in user's password. Returns the new session epoch."""
    user = _target(conn, actor.id)
    if not check_password_hash(user["password_hash"], current[:MAX_PASSWORD_LENGTH + 1]):
        with conn:
            audit(conn, actor.id, "password_change_failed", "users", actor.id)
        raise AccountError("The current password is not correct.")
    _check_password_rule(new)
    if new == current:
        raise AccountError("Choose a password that is different from the current one.")
    with conn:
        _store_password(conn, actor.id, new, must_change=False)
        audit(conn, actor.id, "password_changed", "users", actor.id)
    return conn.execute("SELECT session_epoch FROM users WHERE id = ?", (actor.id,)).fetchone()[0]


def list_users(conn: sqlite3.Connection, actor: Actor) -> list[sqlite3.Row]:
    require(conn, actor, "manage_users", "users")
    # The password hash is deliberately not selected.
    return conn.execute(
        "SELECT u.id, u.username, u.is_active, u.last_login_at, u.must_change_password, r.role,"
        " (u.password_hash = '!') AS no_password,"
        " (SELECT group_concat(asset_key, ', ') FROM assets WHERE owner_user_id = u.id) AS assets"
        " FROM users u LEFT JOIN user_roles r ON r.user_id = u.id AND r.revoked_at IS NULL ORDER BY u.username"
    ).fetchall()


def list_audit(conn: sqlite3.Connection, actor: Actor, page: int = 1, per_page: int = 50) -> tuple[list, int]:
    require(conn, actor, "view_audit", "audit_events")
    total = conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
    rows = conn.execute(
        "SELECT e.*, u.username FROM audit_events e LEFT JOIN users u ON u.id = e.actor_id"
        " ORDER BY e.id DESC LIMIT ? OFFSET ?", (per_page, (page - 1) * per_page)).fetchall()
    return rows, total

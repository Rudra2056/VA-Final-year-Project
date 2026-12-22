"""Sign-in, sessions and account management (FR-18, FR-19)."""
import pytest

from tests.conftest import PASSWORD, query, sign_in


def test_sign_in_and_out(app):
    client = sign_in(app, "analyst1")
    assert client.get("/").status_code == 200
    client.post("/logout")
    assert client.get("/").location == "/login"


@pytest.mark.parametrize("username, password", [("analyst1", "wrong"), ("nobody", PASSWORD), ("", "")])
def test_failed_sign_in_gives_the_same_message(app, username, password):
    r = sign_in(app, username, password).sign_in_response
    assert r.status_code == 401 and "Sign-in failed" in r.get_data(as_text=True)


def test_unknown_username_is_not_written_to_the_log(app):
    sign_in(app, "my-secret-typed-in-the-wrong-box")
    assert not query(app, "SELECT 1 FROM audit_events WHERE detail LIKE '%secret%'")


def test_account_locks_after_five_wrong_passwords(app):
    for _ in range(5):
        sign_in(app, "analyst1", "wrong")
    assert sign_in(app, "analyst1").sign_in_response.status_code == 401
    assert query(app, "SELECT 1 FROM audit_events WHERE event_type = 'account_locked'")
    with app.app_context():
        c = app.get_db()
        with c:
            c.execute("UPDATE users SET locked_until = '2020-01-01T00:00:00+00:00'")
    assert sign_in(app, "analyst1").sign_in_response.status_code == 302


def test_idle_session_ends(app):
    client = sign_in(app, "analyst1")
    with client.session_transaction() as s:
        s["seen"] -= 31 * 60
    assert client.get("/").location == "/login"


def test_inventory_account_without_a_password_cannot_sign_in(app):
    with app.app_context():
        c = app.get_db()
        with c:
            c.execute("UPDATE users SET password_hash = '!' WHERE username = 'analyst1'")
    for attempt in ("!", "", PASSWORD):
        assert sign_in(app, "analyst1", attempt).sign_in_response.status_code == 401


def test_passwords_are_hashed(app):
    for (stored,) in query(app, "SELECT password_hash FROM users"):
        assert stored.startswith("scrypt:") and PASSWORD not in stored


def uid(app, name):
    return query(app, "SELECT id FROM users WHERE username = ?", name)[0][0]


def test_new_user_must_replace_the_given_password(app):
    admin = sign_in(app, "admin1")
    admin.post("/admin/users", data={"username": "Analyst2", "password": "temporary pass 1", "role": "analyst"})
    client = sign_in(app, "analyst2", "temporary pass 1")
    assert client.get("/cases").location == "/account/password"
    r = client.post("/account/password", data={"current": "temporary pass 1", "new": "my own password", "again": "my own password"})
    assert r.status_code == 302 and client.get("/cases").status_code == 200


@pytest.mark.parametrize("data", [
    {"username": "ab", "password": "long enough password", "role": "analyst"},
    {"username": "analyst1", "password": "long enough password", "role": "analyst"},
    {"username": "newuser", "password": "short", "role": "analyst"},
    {"username": "newuser", "password": "long enough password", "role": "root"},
])
def test_bad_account_details_are_refused(app, data):
    before = query(app, "SELECT COUNT(*) FROM users")[0][0]
    sign_in(app, "admin1").post("/admin/users", data=data)
    assert query(app, "SELECT COUNT(*) FROM users")[0][0] == before


def test_role_change_applies_at_once_and_keeps_history(app):
    analyst, admin = sign_in(app, "analyst1"), sign_in(app, "admin1")
    assert analyst.get("/imports/new").status_code == 200
    admin.post(f"/admin/users/{uid(app, 'analyst1')}/role", data={"role": "auditor"})
    assert analyst.get("/imports/new").status_code == 403
    rows = query(app, "SELECT role, revoked_at IS NULL FROM user_roles WHERE user_id = ? ORDER BY id", uid(app, "analyst1"))
    assert [tuple(r) for r in rows] == [("analyst", 0), ("auditor", 1)]
    assert query(app, "SELECT detail FROM audit_events WHERE event_type = 'role_changed'")[0][0] == \
        '{"before": "analyst", "after": "auditor"}'


def test_disable_and_reset_end_open_sessions(app):
    admin = sign_in(app, "admin1")
    analyst = sign_in(app, "analyst1")
    admin.post(f"/admin/users/{uid(app, 'analyst1')}/password", data={"password": "temporary pass 1"})
    assert analyst.get("/").location == "/login"
    auditor = sign_in(app, "auditor1")
    admin.post(f"/admin/users/{uid(app, 'auditor1')}/active", data={"active": "0"})
    assert auditor.get("/").location == "/login"
    assert sign_in(app, "auditor1").sign_in_response.status_code == 401


def test_admin_cannot_lock_themselves_out_or_strand_an_asset(app):
    admin = sign_in(app, "admin1")
    me, owner = uid(app, "admin1"), uid(app, "owner1")
    admin.post(f"/admin/users/{me}/role", data={"role": "auditor"})
    admin.post(f"/admin/users/{me}/active", data={"active": "0"})
    admin.post(f"/admin/users/{owner}/role", data={"role": "analyst"})
    assert admin.get("/admin/users").status_code == 200
    assert query(app, "SELECT role FROM user_roles WHERE user_id = ? AND revoked_at IS NULL", owner)[0][0] == "owner"

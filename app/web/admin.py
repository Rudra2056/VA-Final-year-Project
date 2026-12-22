"""Administration: accounts and roles, approved assets, audit log."""
from flask import Blueprint, current_app, flash, g, redirect, render_template, request, url_for

from ..services import accounts
from ..services.auth import PERMISSIONS, ROLES, require

bp = Blueprint("admin", __name__)

PERMISSION_LABELS = {
    "manage_users": "Manage accounts and roles",
    "view_audit": "Read the audit log",
    "view_assets": "View approved assets and scope",
    "view_overview": "View assessment totals",
    "view_cases": "View cases and decision history",
    "import_scan": "Import scan files",
    "add_evidence": "Add evidence",
    "record_verdict": "Record a verdict",
    "download_evidence": "Download evidence files",
}


@bp.get("/admin/users")
def users():
    return render_template("users.html", users=accounts.list_users(current_app.get_db(), g.actor), roles=ROLES,
                           permissions=PERMISSIONS, labels=PERMISSION_LABELS, min_length=accounts.MIN_PASSWORD_LENGTH)


def _change(action, message: str):
    try:
        action()
    except accounts.AccountError as exc:
        flash(str(exc), "error")
    else:
        flash(message)
    return redirect(url_for("admin.users"))


@bp.post("/admin/users")
def create():
    f = request.form
    return _change(lambda: accounts.create_user(current_app.get_db(), g.actor, f.get("username", ""),
                                                f.get("password", ""), f.get("role", "")),
                   "Account created. The user must choose a new password at first sign-in.")


@bp.post("/admin/users/<int:user_id>/role")
def role(user_id):
    return _change(lambda: accounts.change_role(current_app.get_db(), g.actor, user_id, request.form.get("role", "")),
                   "Role saved.")


@bp.post("/admin/users/<int:user_id>/password")
def reset(user_id):
    return _change(lambda: accounts.reset_password(current_app.get_db(), g.actor, user_id,
                                                   request.form.get("password", "")),
                   "Password reset. The user was signed out and must choose a new one.")


@bp.post("/admin/users/<int:user_id>/active")
def active(user_id):
    enable = request.form.get("active") == "1"
    return _change(lambda: accounts.set_active(current_app.get_db(), g.actor, user_id, enable),
                   "Account enabled." if enable else "Account disabled and signed out.")


@bp.get("/assets")
def assets():
    conn = current_app.get_db()
    require(conn, g.actor, "view_assets", "assets")
    rows = conn.execute(
        "SELECT a.*, u.username AS owner, (SELECT group_concat(address, ', ') FROM asset_addresses"
        " WHERE asset_id = a.id AND valid_to IS NULL) AS addresses"
        " FROM assets a JOIN users u ON u.id = a.owner_user_id ORDER BY a.asset_key").fetchall()
    return render_template("assets.html", assets=rows)


@bp.get("/admin/audit")
def audit():
    page = max(1, request.args.get("page", 1, type=int))
    rows, total = accounts.list_audit(current_app.get_db(), g.actor, page)
    return render_template("audit.html", events=rows, total=total, page=page, pages=max(1, -(-total // 50)))

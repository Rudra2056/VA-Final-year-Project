"""Sign-in, sign-out and the check that runs before every other page.

Access is refused by default: a new page is private until its name is added to
PUBLIC. The role is read from the database on every request, so a role change or
a disabled account takes effect at once.
"""
import time

from flask import Blueprint, current_app, flash, g, redirect, render_template, request, session, url_for

from .. import db
from ..services import accounts

bp = Blueprint("session", __name__)

PUBLIC = {"session.login", "overview.health", "static"}


@bp.before_app_request
def check_session():
    g.actor = None
    if request.endpoint in ("static", "overview.health"):
        return None
    conn = current_app.get_db()
    if db.current_version(conn) < db.latest_version():
        return render_template("error.html", title="The database is not ready",
                               text="Run: flask --app app vc init-db, then reload this page."), 503

    must_change = False
    if "uid" in session:
        idle = time.time() - session.get("seen", 0)
        found = accounts.get_actor(conn, session["uid"], session.get("epoch", -1))
        if found is None or idle > current_app.config["IDLE_MINUTES"] * 60:
            session.clear()
            flash("Your session has ended. Sign in again.")
        else:
            g.actor, must_change = found
            session["seen"] = int(time.time())

    if g.actor is None:
        return None if request.endpoint in PUBLIC else redirect(url_for("session.login"))
    if must_change and request.endpoint not in ("session.password", "session.logout"):
        return redirect(url_for("session.password"))
    return None


@bp.app_context_processor
def template_context():
    return {"actor": g.get("actor")}


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.actor:
        return redirect(url_for("overview.index"))
    if request.method == "POST":
        user = accounts.authenticate(current_app.get_db(), request.form.get("username", ""),
                                     request.form.get("password", ""))
        if user:
            session.clear()
            session.update(uid=user["id"], epoch=user["session_epoch"], seen=int(time.time()))
            return redirect(url_for("overview.index"))
        flash("Sign-in failed. Check the username and password. "
              f"After {accounts.MAX_FAILED_LOGINS} wrong passwords an account locks for "
              f"{accounts.LOCK_MINUTES} minutes.", "error")
        return render_template("login.html"), 401
    return render_template("login.html")


@bp.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("session.login"))


@bp.route("/account/password", methods=["GET", "POST"])
def password():
    if request.method == "POST":
        new = request.form.get("new", "")
        try:
            if new != request.form.get("again", ""):
                raise accounts.AccountError("The two new passwords do not match.")
            session["epoch"] = accounts.change_own_password(
                current_app.get_db(), g.actor, request.form.get("current", ""), new)
        except accounts.AccountError as exc:
            flash(str(exc), "error")
            return render_template("password.html"), 400
        flash("Your password has been changed. Other open sessions were signed out.")
        return redirect(url_for("overview.index"))
    return render_template("password.html")

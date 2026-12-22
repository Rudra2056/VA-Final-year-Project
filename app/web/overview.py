"""Overview of one assessment, read from the database on every load."""
from flask import Blueprint, current_app, g, jsonify, redirect, render_template, request, url_for

from .. import __version__
from ..db import current_version
from ..services import metrics
from ..services.auth import require

bp = Blueprint("overview", __name__)


@bp.get("/")
def index():
    if g.actor.role == "owner":  # totals cover every asset, so owners start at their own cases
        return redirect(url_for("cases.register"))
    conn = current_app.get_db()
    require(conn, g.actor, "view_overview", "assessments")
    assessments = metrics.overview(conn)
    if not assessments:
        return render_template("overview.html", assessments=[], a=None)
    key = request.args.get("assessment", "")
    a = next((x for x in assessments if x["assessment_key"] == key), assessments[-1])
    return render_template("overview.html", assessments=assessments, a=a, c=a["counts"],
                           coverage=metrics.coverage(conn, a["id"]), imports=metrics.import_history(conn, a["id"]),
                           reasons=metrics.rejection_reasons(conn, a["id"]))


@bp.get("/health")
def health():
    conn = current_app.get_db()
    return jsonify(status="ok", schema_version=current_version(conn), app_version=__version__)

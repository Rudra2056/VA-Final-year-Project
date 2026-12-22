"""Overview of one assessment, read from the database on every load."""
from flask import Blueprint, current_app, g, jsonify, redirect, render_template, request, url_for

from .. import __version__
from ..db import current_version
from ..services import metrics
from ..services.auth import require
from . import charts

bp = Blueprint("overview", __name__)


@bp.get("/")
def index():
    if g.actor.role == "owner":  # totals cover every asset, so owners start at their own cases
        return redirect(url_for("cases.register"))
    conn = current_app.get_db()
    require(conn, g.actor, "view_overview", "assessments")
    assessments = metrics.overview(conn)
    key = request.args.get("assessment", "")
    a = next((x for x in assessments if x["assessment_key"] == key), assessments[-1] if assessments else None)
    # Until a file is imported nothing has been measured, so the page shows dashes instead of zeros.
    c = a["counts"] if a and a["counts"]["batches"] else None
    by_asset = metrics.verdicts_by_asset(conn, a["id"]) if c else []
    severity = metrics.cases_by_severity(conn, a["id"]) if c else {}
    days = metrics.first_reviews_by_day(conn, a["id"]) if c else []
    return render_template(
        "overview.html", assessments=assessments, a=a, c=c, by_asset=by_asset, severity=severity,
        coverage=metrics.coverage(conn, a["id"]) if a else [],
        imports=metrics.import_history(conn, a["id"]) if a else [],
        reasons=metrics.rejection_reasons(conn, a["id"]) if a else [],
        asset_chart=charts.columns([(r["asset_key"], [(v, r[v]) for v in metrics.VERDICTS]) for r in by_asset]),
        severity_chart=charts.columns([(k.capitalize(), [("cases", n)]) for k, n in severity.items()]),
        review_chart=charts.running_total(days))


@bp.get("/health")
def health():
    conn = current_app.get_db()
    return jsonify(status="ok", schema_version=current_version(conn), app_version=__version__)

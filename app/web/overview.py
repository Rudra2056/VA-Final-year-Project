"""Read-only overview pages. Sprint 0 has no login yet, so nothing here writes."""
from flask import Blueprint, current_app, jsonify, render_template

from .. import __version__
from ..db import current_version
from ..services import metrics

bp = Blueprint("overview", __name__)


@bp.get("/")
def index():
    conn = current_app.get_db()
    return render_template("overview.html", assessments=metrics.overview(conn),
                           schema_version=current_version(conn), app_version=__version__)


@bp.get("/health")
def health():
    conn = current_app.get_db()
    return jsonify(status="ok", schema_version=current_version(conn), app_version=__version__)

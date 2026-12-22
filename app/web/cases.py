"""Network VA: the case register, one case, scan import, evidence and verdicts."""
from io import BytesIO
from pathlib import Path

from flask import Blueprint, current_app, flash, g, redirect, render_template, request, send_file, url_for

from ..collection.nessus import InvalidScanFile
from ..services import cases, imports, review
from ..services.auth import require

bp = Blueprint("cases", __name__)

FILTERS = ("assessment", "asset", "verdict", "observed_from", "observed_to", "q")


@bp.get("/cases")
def register():
    conn = current_app.get_db()
    filters = {name: request.args.get(name, "") for name in FILTERS}
    result = cases.list_cases(conn, g.actor, **filters, page=request.args.get("page", 1, type=int))
    active = {k: v for k, v in filters.items() if v}
    return render_template("cases.html", result=result, filters=filters, active=active,
                           choices=cases.filter_choices(conn, g.actor), verdicts=cases.VERDICT_LABELS)


def _case_page(case_id: int, form=None, status: int = 200):
    conn = current_app.get_db()
    case = cases.get_case(conn, g.actor, case_id)
    follow_up = review.follow_up_choices(conn, case_id) if g.actor.can("record_verdict") else []
    return render_template("case.html", case=case, form=form or {}, verdicts=cases.VERDICT_LABELS,
                           kinds=review.EVIDENCE_KINDS, follow_up=follow_up,
                           cited=form.getlist("evidence") if form else [],
                           accept=",".join(sorted(review.ALLOWED_SUFFIXES))), status


@bp.get("/cases/<int:case_id>")
def detail(case_id):
    return _case_page(case_id)


@bp.post("/cases/<int:case_id>/evidence")
def add_evidence(case_id):
    conn = current_app.get_db()
    require(conn, g.actor, "add_evidence", "case_records", case_id)
    limit = current_app.config["MAX_EVIDENCE_BYTES"]
    upload = request.files.get("file")
    try:
        if not upload or not upload.filename:
            raise review.ReviewError("Choose an evidence file.")
        captured = request.form.get("captured_at", "")
        review.add_evidence(
            conn, g.actor, case_id, evidence_dir=Path(current_app.config["EVIDENCE_DIR"]),
            data=upload.stream.read(limit + 1), file_name=upload.filename, title=request.form.get("title", ""),
            kind=request.form.get("kind", ""), captured_at=captured + "+00:00" if captured else "", max_bytes=limit)
    except review.ReviewError as exc:
        flash(str(exc), "error")
        return _case_page(case_id, request.form, 400)
    flash("Evidence added. You can now cite it in a verdict.")
    return redirect(url_for("cases.detail", case_id=case_id, _anchor="evidence"))


@bp.post("/cases/<int:case_id>/decisions")
def decide(case_id):
    form = request.form
    try:
        review.record_decision(
            current_app.get_db(), g.actor, case_id, verdict=form.get("verdict", ""),
            rationale=form.get("rationale", ""), evidence_ids=form.getlist("evidence", type=int),
            missing_evidence=form.get("missing_evidence", ""),
            follow_up_user_id=form.get("follow_up_user_id", type=int),
            expected_previous_id=form.get("previous_id", type=int))
    except review.ReviewError as exc:
        flash(str(exc), "error")
        return _case_page(case_id, form, 400)
    flash("Verdict recorded. Earlier verdicts are kept in the history.")
    return redirect(url_for("cases.detail", case_id=case_id, _anchor="history"))


@bp.get("/evidence/<int:evidence_id>")
def evidence(evidence_id):
    try:
        name, data = review.read_evidence(current_app.get_db(), g.actor, evidence_id,
                                          Path(current_app.config["EVIDENCE_DIR"]))
    except review.ReviewError as exc:
        return render_template("error.html", title="Evidence not available", text=str(exc)), 409
    # Always a download, never shown inside the site, so an uploaded file cannot run here.
    return send_file(BytesIO(data), mimetype="application/octet-stream", as_attachment=True, download_name=name)


@bp.route("/imports/new", methods=["GET", "POST"])
def import_scan():
    conn = current_app.get_db()
    require(conn, g.actor, "import_scan", "import_batches")
    assessments = conn.execute(
        "SELECT assessment_key, snapshot_at, scope_note FROM assessments ORDER BY snapshot_at DESC").fetchall()
    result, status = None, 200
    if request.method == "POST":
        upload = request.files.get("file")
        limit = current_app.config["MAX_IMPORT_BYTES"]
        try:
            if not upload or not upload.filename:
                raise InvalidScanFile("choose a .nessus file")
            result = imports.import_nessus(
                conn, data=upload.stream.read(limit + 1),
                file_name=Path(upload.filename.replace("\\", "/")).name[:200],
                assessment_key=request.form.get("assessment", ""), imported_by=g.actor.username, max_bytes=limit)
        except InvalidScanFile as exc:
            flash(f"Nothing was imported: {exc}.", "error")
            status = 400
        except LookupError:
            flash("Nothing was imported: choose a registered assessment.", "error")
            status = 400
    return render_template("import.html", assessments=assessments, result=result,
                           chosen=request.form.get("assessment", "")), status

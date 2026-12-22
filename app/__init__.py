"""VulnChronix Flask application factory."""
import os
import secrets
from datetime import datetime
from pathlib import Path

from flask import Flask, g, render_template
from flask_wtf.csrf import CSRFError, CSRFProtect

from . import db
from .services.auth import PermissionDenied

__version__ = "0.2.0"

csrf = CSRFProtect()


def _secret_key(instance_path: Path) -> str:
    """Use the environment key, or keep a random one in instance/ (never in Git).

    Session cookies are signed with this key, so a fixed default in the source
    code would let anyone who read the repository sign in as any user.
    """
    if key := os.environ.get("VULNCHRONIX_SECRET_KEY"):
        return key
    path = instance_path / "secret_key"
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return path.read_text(encoding="utf-8")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(secrets.token_hex(32))
    return path.read_text(encoding="utf-8")


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__, instance_relative_config=True)
    instance = Path(app.instance_path)
    instance.mkdir(parents=True, exist_ok=True)
    app.config.from_mapping(
        DATABASE=os.environ.get("VULNCHRONIX_DATABASE", str(instance / "vulnchronix.db")),
        MAX_IMPORT_BYTES=20 * 1024 * 1024,
        MAX_EVIDENCE_BYTES=5 * 1024 * 1024,
        MAX_CONTENT_LENGTH=21 * 1024 * 1024,
        IDLE_MINUTES=30,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        # Set VULNCHRONIX_HTTPS=1 whenever the site is reached over a network.
        SESSION_COOKIE_SECURE=os.environ.get("VULNCHRONIX_HTTPS") == "1",
    )
    if test_config:
        app.config.update(test_config)
    if not app.config.get("SECRET_KEY"):
        app.config["SECRET_KEY"] = _secret_key(instance)
    # Evidence sits beside the database it belongs to, outside static/.
    app.config.setdefault("EVIDENCE_DIR", str(Path(app.config["DATABASE"]).with_suffix("")) + "_evidence")
    csrf.init_app(app)

    def get_db():
        if "db" not in g:
            g.db = db.connect(app.config["DATABASE"])
        return g.db

    app.get_db = get_db

    @app.teardown_appcontext
    def close_db(_exc):
        conn = g.pop("db", None)
        if conn is not None:
            conn.close()

    @app.template_filter("utc")
    def utc(value: str | None) -> str:
        """Show a stored UTC time as '11 Jan 2027, 10:00'."""
        if not value:
            return "Not recorded"
        t = datetime.fromisoformat(value)
        return f"{t.day} {t:%b %Y, %H:%M}"

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; script-src 'self';"
            " form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        if response.mimetype != "text/css" and not response.mimetype.startswith("font/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def error_page(code, title, text):
        return render_template("error.html", title=title, text=text), code

    app.register_error_handler(PermissionDenied, lambda e: error_page(
        403, "You are not allowed to do this", f"{e}. The attempt was written to the audit log."))
    app.register_error_handler(LookupError, lambda e: error_page(
        404, "Not found", "This record does not exist, or it is not one of yours."))
    app.register_error_handler(404, lambda e: error_page(404, "Not found", "There is no page at this address."))
    app.register_error_handler(413, lambda e: error_page(
        413, "The file is too large", "Scan files can be up to 20 MB and evidence files up to 5 MB."))
    app.register_error_handler(CSRFError, lambda e: error_page(
        400, "This form has expired", "Go back, reload the page and send the form again."))

    from .web import admin, cases, overview, session
    for module in (session, overview, cases, admin):
        app.register_blueprint(module.bp)

    from .cli import vc
    app.cli.add_command(vc)

    return app

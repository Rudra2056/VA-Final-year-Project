"""VulnChronix Flask application factory."""
import os
from pathlib import Path

from flask import Flask, g

from . import db

__version__ = "0.1.0-sprint0"


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("VULNCHRONIX_SECRET_KEY", "dev-only-change-me"),
        DATABASE=str(Path(app.instance_path) / "vulnchronix.db"),
        MAX_IMPORT_BYTES=20 * 1024 * 1024,
    )
    if test_config:
        app.config.update(test_config)
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)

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

    from .web.overview import bp as overview_bp
    app.register_blueprint(overview_bp)

    from .cli import vc
    app.cli.add_command(vc)

    return app

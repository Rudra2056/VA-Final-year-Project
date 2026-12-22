"""Command-line tools for setup and for work that does not need a browser.

    flask --app app vc init-db
    flask --app app vc create-user NAME --role admin
    flask --app app vc set-password NAME
    flask --app app vc load-demo
    flask --app app vc load-inventory fixtures/milestone1/inventory.json
    flask --app app vc import-nessus --assessment ASM-LAB-01 --user analyst1 FILE.nessus
    flask --app app vc counts
"""
from pathlib import Path

import click
from flask import current_app
from flask.cli import with_appcontext

from . import db
from .collection.nessus import InvalidScanFile
from .services import accounts, demo, imports, inventory, metrics
from .services.auth import ROLES


@click.group()
def vc():
    """VulnChronix commands."""


@vc.command("init-db")
@with_appcontext
def init_db():
    """Create the database or apply new migrations. Never drops data."""
    conn = current_app.get_db()
    applied = db.migrate(conn)
    click.echo(f"Applied migrations: {applied or 'none'}. Schema version {db.current_version(conn)}.")


@vc.command("load-inventory")
@click.argument("path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@with_appcontext
def load_inventory_cmd(path):
    """Load approved users, assets, addresses and assessments from JSON."""
    created = inventory.load_inventory(current_app.get_db(), path)
    click.echo(f"Created: {created}")


@vc.command("import-nessus")
@click.option("--assessment", "assessment_key", required=True)
@click.option("--user", "username", required=True, help="Analyst recording the import.")
@click.option("--include-informational", is_flag=True, default=False)
@click.argument("path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@with_appcontext
def import_nessus_cmd(assessment_key, username, include_informational, path):
    """Import a .nessus (v2 XML) file the student produced inside the lab."""
    try:
        r = imports.import_nessus(
            current_app.get_db(), data=path.read_bytes(), file_name=path.name,
            assessment_key=assessment_key, imported_by=username,
            max_bytes=current_app.config["MAX_IMPORT_BYTES"], include_informational=include_informational,
        )
    except (InvalidScanFile, LookupError, PermissionError) as exc:
        raise click.ClickException(str(exc))
    click.echo(
        f"Batch {r.batch_id}: total {r.total}, accepted {r.accepted} (duplicates {r.duplicate}), "
        f"rejected {r.rejected} {r.reasons or ''}, excluded {r.excluded}, already imported {r.already_imported}, "
        f"new cases {r.new_cases}" + (f", repeat of batch {r.repeat_of_batch_id}" if r.repeat_of_batch_id else "")
    )


@vc.command("counts")
@with_appcontext
def counts_cmd():
    """Print the same totals the overview page shows."""
    for a in metrics.overview(current_app.get_db()):
        click.echo(f"{a['assessment_key']}: {a['counts']}")


@vc.command("create-user")
@click.argument("username")
@click.option("--role", required=True, type=click.Choice(list(ROLES)))
@click.password_option(help="Leave this out and type the password when asked.")
@with_appcontext
def create_user_cmd(username, role, password):
    """Create an account. Needed once, for the first administrator."""
    try:
        accounts.create_user_cli(current_app.get_db(), username, password, role)
    except accounts.AccountError as exc:
        raise click.ClickException(str(exc))
    click.echo(f"Created {username} ({ROLES[role]}).")


@vc.command("set-password")
@click.argument("username")
@click.password_option(help="Leave this out and type the password when asked.")
@with_appcontext
def set_password_cmd(username, password):
    """Set the password of an account that came from the inventory file."""
    try:
        accounts.set_password_cli(current_app.get_db(), username, password)
    except accounts.AccountError as exc:
        raise click.ClickException(str(exc))
    click.echo(f"Password set for {username}.")


@vc.command("load-demo")
@with_appcontext
def load_demo_cmd():
    """Fill an EMPTY database with synthetic data and print one-time passwords."""
    conn = current_app.get_db()
    db.migrate(conn)
    try:
        passwords = demo.load(conn, Path(current_app.config["EVIDENCE_DIR"]), current_app.config["MAX_IMPORT_BYTES"])
    except ValueError as exc:
        raise click.ClickException(str(exc))
    click.echo("Synthetic data loaded. These passwords are shown once:")
    for username, password in passwords.items():
        click.echo(f"  {username:<12} {password}")

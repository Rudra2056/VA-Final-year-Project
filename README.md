# VulnChronix

Evidence-based vulnerability case register for a small IT team. It imports scanner
output from an authorised lab, links repeated warnings to one case, and keeps a
dated, append-only history of review decisions. Final Year Project, CS6P05NI.

**Status: version 0.2.** Working now: sign-in with four roles, the Overview, the case
register with search and filters, Nessus file import (browser or command line),
evidence upload, verdicts with a full history, account management and the audit log.
Not built yet: threat intelligence, ATT&CK mapping, priorities, remediation and
retests, evaluation script, PDF report, CSV, ICMP and Syslog import, backup command.

## Setup

```bash
python3 -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Look at the site with synthetic data

The demo uses its own database file, so it never mixes with real records.

```bash
export VULNCHRONIX_DATABASE=instance/demo.db      # PowerShell: $env:VULNCHRONIX_DATABASE="instance/demo.db"
flask --app app vc load-demo                      # prints a random password for each demo account, once
flask --app app run                               # http://127.0.0.1:5000/
```

To start again, delete `instance/demo.db` and the `instance/demo_evidence` folder.

## Set up a real lab instance

Unset `VULNCHRONIX_DATABASE` first if you ran the demo in the same terminal.

```bash
flask --app app vc init-db
flask --app app vc create-user admin.01 --role admin     # asks for a password
flask --app app vc load-inventory YOUR_INVENTORY.json    # users, assets, assessments
flask --app app run
```

People listed in the inventory cannot sign in until an administrator resets their
password on the Users page, or you run `vc set-password NAME`.

| Setting | Use |
| --- | --- |
| `VULNCHRONIX_DATABASE` | Path of the database. Evidence is kept in a folder beside it. |
| `VULNCHRONIX_SECRET_KEY` | Signs session cookies. Without it, a random key is created in `instance/secret_key`. |
| `VULNCHRONIX_HTTPS=1` | Sends the session cookie over HTTPS only. Set it whenever the site is reached over a network. |

`flask run` is a development server for your own computer. Do not expose it to a network.

## Run the Milestone 1 fixture end to end

All fixture data is synthetic and uses RFC 5737 documentation addresses.

```bash
flask --app app vc init-db
flask --app app vc load-inventory fixtures/milestone1/inventory.json
flask --app app vc import-nessus --assessment ASM-FIX-01 --user analyst1 fixtures/milestone1/scan_a.nessus
flask --app app vc import-nessus --assessment ASM-FIX-01 --user analyst1 fixtures/milestone1/scan_b.nessus
flask --app app vc import-nessus --assessment ASM-FIX-01 --user analyst1 fixtures/milestone1/scan_a.nessus   # repeat: changes nothing
flask --app app vc counts
flask --app app run             # http://127.0.0.1:5000/  (set a password first)
```

Expected totals: 2 accepted observations, 1 of them a linked duplicate, 1 unique
case pending review, 1 rejected row (`unknown_asset`), 1 informational row excluded.

The database lives in `instance/vulnchronix.db`, which is ignored by Git.

## Tests

```bash
python -m pytest -q
```

Tests use a fresh temporary database each time and make no network calls.

## Layout

| Path | Layer | Purpose |
| --- | --- | --- |
| `app/collection/` | 1 Evidence collection | Nessus parser (`nessus.py`), scope guard (`scope.py`) |
| `app/services/` | 2 Processing and storage | Permissions, accounts, inventory, import, case register, evidence and verdicts, counts |
| `app/web/`, `app/templates/` | 3 Presentation | Sign-in, Overview, Network VA and administration pages |
| `app/migrations/` | Storage | Numbered SQL migrations |
| `app/cli.py` | Setup commands | `flask --app app vc ...` commands |
| `fixtures/milestone1/` | Test data | Synthetic inventory and two `.nessus` files |
| `fixtures/demo/` | Test data | Larger synthetic set for demonstrations, never for the evaluation |
| `docs/` | Documentation | Gap analysis, database notes, import spec, evaluation templates |

## Safety

The application reads files you have already produced. It never runs a scan,
contacts a scanner or makes a network call. Keep real scan files, the working
database and the filled reference set out of this repository.

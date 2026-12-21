# VulnChronix

Evidence-based vulnerability case register for a small IT team. It imports scanner
output from an authorised lab, links repeated warnings to one case, and keeps a
dated, append-only history of review decisions. Final Year Project, CS6P05NI.

**Status: Sprint 0 skeleton.** Working now: schema, migrations, approved inventory
loading, Nessus v2 XML import with scope checks, duplicate linking and idempotent
re-import, and a read-only overview page. Not built yet: login and roles in the web
layer, review decisions, threat intelligence, ATT&CK mapping, remediation, PDF report.

## Setup

```bash
python3 -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Run the Milestone 1 fixture end to end

All fixture data is synthetic and uses RFC 5737 documentation addresses.

```bash
flask --app app vc init-db
flask --app app vc load-inventory fixtures/milestone1/inventory.json
flask --app app vc import-nessus --assessment ASM-FIX-01 --user analyst1 fixtures/milestone1/scan_a.nessus
flask --app app vc import-nessus --assessment ASM-FIX-01 --user analyst1 fixtures/milestone1/scan_b.nessus
flask --app app vc import-nessus --assessment ASM-FIX-01 --user analyst1 fixtures/milestone1/scan_a.nessus   # repeat: changes nothing
flask --app app vc counts
flask --app app run             # http://127.0.0.1:5000/  (read-only)
```

Expected totals: 2 accepted observations, 1 of them a linked duplicate, 1 unique
case pending review, 1 rejected row (`unknown_asset`), 1 informational row excluded.

The database lives in `instance/vulnchronix.db`, which is ignored by Git. Set
`VULNCHRONIX_SECRET_KEY` before running the web app anywhere other than your laptop.

## Tests

```bash
python -m pytest -q
```

Tests use a fresh temporary database each time and make no network calls.

## Layout

| Path | Layer | Purpose |
| --- | --- | --- |
| `app/collection/` | 1 Evidence collection | Nessus parser (`nessus.py`), scope guard (`scope.py`) |
| `app/services/` | 2 Processing and storage | Inventory loading, import transaction, count queries |
| `app/web/`, `app/templates/` | 3 Presentation | Read-only overview and health check |
| `app/migrations/` | Storage | Numbered SQL migrations |
| `app/cli.py` | Write path for Sprint 0 | `flask --app app vc ...` commands |
| `fixtures/milestone1/` | Test data | Synthetic inventory and two `.nessus` files |
| `docs/` | Documentation | Gap analysis, database notes, import spec, evaluation templates |

## Safety

The application reads files you have already produced. It never runs a scan,
contacts a scanner or makes a network call. Keep real scan files, the working
database and the filled reference set out of this repository.

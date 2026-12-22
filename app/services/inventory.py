"""Load an approved inventory (users, assets, addresses, assessments) from JSON.

There is no asset form yet, so the inventory arrives as a reviewed JSON file.
Loading is idempotent: an existing key is left unchanged, never overwritten.
Users created here get an unusable password marker ("!"), so nobody can log in
with them until a password is set with `vc set-password` or by an administrator.
"""
import json
import sqlite3
from pathlib import Path

from ..db import to_utc_text, utc_now

UNUSABLE_PASSWORD = "!"


def load_inventory(conn: sqlite3.Connection, path: Path) -> dict:
    spec = json.loads(Path(path).read_text(encoding="utf-8"))
    created = {"users": 0, "assets": 0, "addresses": 0, "assessments": 0}
    now = utc_now()
    with conn:
        for u in spec.get("users", []):
            row = conn.execute("SELECT id FROM users WHERE username = ?", (u["username"],)).fetchone()
            if row:
                continue
            if len(u.get("roles", [])) != 1:
                raise ValueError(f"user {u['username']}: give exactly one role")
            cur = conn.execute(
                "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
                (u["username"], UNUSABLE_PASSWORD, now),
            )
            uid = cur.lastrowid
            for role in u.get("roles", []):
                # The first account grants its own role: there is no earlier admin.
                conn.execute(
                    "INSERT INTO user_roles (user_id, role, granted_by, granted_at) VALUES (?, ?, ?, ?)",
                    (uid, role, uid, now),
                )
            conn.execute(
                "INSERT INTO audit_events (actor_id, event_type, entity, entity_id, at, detail)"
                " VALUES (NULL, 'inventory_user_created', 'users', ?, ?, ?)",
                (uid, now, json.dumps({"roles": u.get("roles", [])})),
            )
            created["users"] += 1

        for a in spec.get("assets", []):
            row = conn.execute("SELECT id FROM assets WHERE asset_key = ?", (a["asset_key"],)).fetchone()
            if row:
                asset_id = row["id"]
            else:
                owner = conn.execute("SELECT id FROM users WHERE username = ?", (a["owner"],)).fetchone()
                if owner is None:
                    raise ValueError(f"asset {a['asset_key']}: owner {a['owner']!r} is not a listed user")
                cur = conn.execute(
                    "INSERT INTO assets (asset_key, name, owner_user_id, criticality, authorised_from, authorised_until)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (a["asset_key"], a["name"], owner["id"], a["criticality"],
                     to_utc_text(a["authorised_from"]), to_utc_text(a["authorised_until"])),
                )
                asset_id = cur.lastrowid
                created["assets"] += 1
            for addr in a.get("addresses", []):
                valid_from = to_utc_text(addr["valid_from"])
                valid_to = to_utc_text(addr["valid_to"]) if addr.get("valid_to") else None
                exists = conn.execute(
                    "SELECT 1 FROM asset_addresses WHERE asset_id = ? AND address = ? AND valid_from = ?",
                    (asset_id, addr["address"], valid_from),
                ).fetchone()
                if not exists:
                    conn.execute(
                        "INSERT INTO asset_addresses (asset_id, address, valid_from, valid_to) VALUES (?, ?, ?, ?)",
                        (asset_id, addr["address"], valid_from, valid_to),
                    )
                    created["addresses"] += 1

        for s in spec.get("assessments", []):
            row = conn.execute("SELECT id FROM assessments WHERE assessment_key = ?", (s["assessment_key"],)).fetchone()
            if row:
                continue
            conn.execute(
                "INSERT INTO assessments (assessment_key, scope_note, authorisation_ref, snapshot_at) VALUES (?, ?, ?, ?)",
                (s["assessment_key"], s["scope_note"], s["authorisation_ref"], to_utc_text(s["snapshot_at"])),
            )
            created["assessments"] += 1
    return created

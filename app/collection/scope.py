"""Scope guard (FR-02): map an observed address to an approved asset.

A row is in scope only if its address belongs to a registered asset at the
observed time AND that asset's authorisation window covers the observed time.
The function returns either an asset id or a rejection reason code. It never
writes, so it can be tested on its own.
"""
import sqlite3

UNKNOWN_ASSET = "unknown_asset"
AUTHORISATION_EXPIRED = "authorisation_expired"
NOT_YET_AUTHORISED = "authorisation_not_started"


def resolve_asset(conn: sqlite3.Connection, address: str, observed_at: str) -> tuple[int | None, str | None]:
    rows = conn.execute(
        """
        SELECT a.id, a.authorised_from, a.authorised_until
        FROM asset_addresses aa JOIN assets a ON a.id = aa.asset_id
        WHERE aa.address = ?
          AND aa.valid_from <= ?
          AND (aa.valid_to IS NULL OR aa.valid_to > ?)
        """,
        (address, observed_at, observed_at),
    ).fetchall()
    if not rows:
        return None, UNKNOWN_ASSET
    if len(rows) > 1:
        # Two assets claiming one address at one time is an inventory error.
        # Refusing is safer than picking one.
        return None, "ambiguous_address"
    asset_id, auth_from, auth_until = rows[0]
    if observed_at < auth_from:
        return None, NOT_YET_AUTHORISED
    if observed_at >= auth_until:
        return None, AUTHORISATION_EXPIRED
    return asset_id, None

# SPDX-License-Identifier: MIT
"""Check a database seeded with tests/migrations/seed_0_4_21.sql after
``alembic upgrade head`` (CI ``migrations`` job).

Exits 0 when every row is what migrations 053 to 055 should have made of
it, else prints each mismatch and exits 1. Reads ``DATABASE_URL`` and the
``LEGACY_BOLTZ_*``, ``BOLTZ_*_URL``, ``BOLTZ_USE_TOR`` and ``LND_TOR_PROXY``
variables the upgrade ran with (the expected URLs depend
on them). The expectations are written out here, independently of the
migration code.
"""

from __future__ import annotations

import asyncio
import os
import sys

import sqlalchemy as sa
from sqlalchemy.ext.asyncio import create_async_engine

BOLTZ_ONION = "http://boltzzzbnus4m7mta3cxmflnps4fp7dueu2tgurstbvrbt6xswzcocyd.onion/api/v2"
BOLTZ_API = "https://api.boltz.exchange/v2"
MIDDLEWAY_ONION = "http://middlwayksj5gak7pgaag32kcslzkjrpois57qtquiydpaqpy5fhzhqd.onion/v2"
ELDAMAR_ONION = "http://mnyazp2duhs3jewqzw7g6vv44g73ijiujdmk5z6js72fn3epybup2yqd.onion/v2"


def _env(name: str) -> str:
    return (os.environ.get(name) or "").strip().strip("'\"").strip().rstrip("/")


def expected_swaps() -> dict[str, tuple[str, str, str | None]]:
    """boltz_swap_id -> (provider_id, provider_base_url, managed_by)."""
    # 0.4.21 sent the wallet's Boltz traffic to BOLTZ_ONION_URL whenever
    # BOLTZ_USE_TOR was not false and LND_TOR_PROXY was set, whatever
    # BOLTZ_API_URL said; to BOLTZ_API_URL only without Tor.
    used_tor = _env("BOLTZ_USE_TOR").lower() not in ("false", "0", "no", "off") and bool(_env("LND_TOR_PROXY"))
    if used_tor:
        wallet = _env("LEGACY_BOLTZ_ONION_URL") or _env("BOLTZ_ONION_URL") or BOLTZ_ONION
    else:
        wallet = _env("LEGACY_BOLTZ_API_URL") or _env("BOLTZ_API_URL") or BOLTZ_API
    reverse_pin = _env("LEGACY_BOLTZ_REVERSE_ONION_URL") or _env("LEGACY_BOLTZ_ONION_URL") or BOLTZ_ONION
    submarine_pin = _env("LEGACY_BOLTZ_SUBMARINE_ONION_URL") or _env("LEGACY_BOLTZ_ONION_URL") or BOLTZ_ONION
    return {
        "wallet-completed": ("boltz-canonical", wallet, None),
        "wallet-created": ("boltz-canonical", wallet, None),
        "wallet-paid": ("boltz-canonical", wallet, None),
        "braiins-extln": ("boltz-canonical", wallet, "external_payer"),
        "braiins-submarine": ("boltz-canonical", wallet, "submarine"),
        "anon-s1-reverse": ("middleway", MIDDLEWAY_ONION, "anonymize"),
        "anon-s1-submarine": ("eldamar", ELDAMAR_ONION, "anonymize"),
        "anon-s2-reverse": ("eldamar", ELDAMAR_ONION, "anonymize"),
        "anon-s3-reverse": ("boltz-canonical", reverse_pin, "anonymize"),
        "anon-s4-submarine": ("boltz-canonical", submarine_pin, "anonymize"),
        "anon-s5-reverse": ("boltz-canonical", reverse_pin, "anonymize"),
        "anon-orphan": ("boltz-canonical", BOLTZ_ONION, "anonymize"),
    }


EXPECTED_SESSION_STATUS = {
    "b0000000-0000-0000-0000-000000000001": "completed",
    "b0000000-0000-0000-0000-000000000002": "exiting",
    "b0000000-0000-0000-0000-000000000003": "completed",
    "b0000000-0000-0000-0000-000000000004": "funding",
    "b0000000-0000-0000-0000-000000000005": "completed",
    "b0000000-0000-0000-0000-000000000006": "failed",
}


async def _check() -> list[str]:
    engine = create_async_engine(os.environ["DATABASE_URL"])
    problems: list[str] = []
    async with engine.connect() as conn:
        rows = {
            r.boltz_swap_id: (r.provider_id, r.provider_base_url, r.managed_by)
            for r in await conn.execute(
                sa.text("SELECT boltz_swap_id, provider_id, provider_base_url, managed_by FROM boltz_swaps")
            )
        }
        want = expected_swaps()
        if set(rows) != set(want):
            problems.append(f"swap rows: got {sorted(rows)}, want {sorted(want)}")
        for swap_id, expected in want.items():
            got = rows.get(swap_id)
            if got != expected:
                problems.append(f"{swap_id}: got {got}, want {expected}")

        nullable = (
            await conn.execute(
                sa.text(
                    "SELECT is_nullable FROM information_schema.columns "
                    "WHERE table_name = 'boltz_swaps' AND column_name = 'provider_id'"
                )
            )
        ).scalar()
        if nullable != "NO":
            problems.append(f"boltz_swaps.provider_id nullable: {nullable}")

        sessions = {
            str(r.id): (r.status, r.last_error)
            for r in await conn.execute(sa.text("SELECT id, status, last_error FROM anonymize_session"))
        }
        for sid, status in EXPECTED_SESSION_STATUS.items():
            got = sessions.get(sid)
            if got is None or got[0] != status:
                problems.append(f"session {sid}: status {got[0] if got else None}, want {status}")
        liquid = sessions.get("b0000000-0000-0000-0000-000000000006")
        if liquid is None or "Liquid option was removed" not in (liquid[1] or ""):
            problems.append(f"Liquid-wait session last_error: {liquid[1] if liquid else None}")

        tables = set(await conn.run_sync(lambda c: sa.inspect(c).get_table_names()))
        for gone in ("braiins_deposit_sessions", "liquid_residual_outputs"):
            if gone in tables:
                problems.append(f"table {gone} still exists")
        types = {
            r[0]
            for r in await conn.execute(
                sa.text("SELECT typname FROM pg_type WHERE typname LIKE 'braiins_deposit_%' AND typtype = 'e'")
            )
        }
        if types:
            problems.append(f"Braiins enum types still exist: {sorted(types)}")
    await engine.dispose()
    return problems


def main() -> int:
    problems = asyncio.run(_check())

    for p in problems:
        print("MISMATCH:", p)
    if problems:
        return 1
    print(f"OK: {len(expected_swaps())} swap rows and {len(EXPECTED_SESSION_STATUS)} sessions as expected")
    return 0


if __name__ == "__main__":
    sys.exit(main())

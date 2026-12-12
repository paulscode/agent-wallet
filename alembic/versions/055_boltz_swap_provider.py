# SPDX-License-Identifier: MIT
"""Record the swap provider on every swap row.

Revision ID: 055_boltz_swap_provider
Revises: 054_remove_braiins_deposit
Create Date: 2026-12-12 00:00:00.000000

Swaps used to go to whatever ``BOLTZ_API_URL`` said at the time of each
call, so changing it pointed status, claim and refund of existing swaps at
the wrong service. From now on each row records the provider it was made
with (``provider_id``) and the URL it used (``provider_base_url``), and every
later call on that swap goes there, whatever the provider registry says.

Backfill:

* Anonymize's rows (``managed_by = 'anonymize'``) take the operator id their
  session recorded for that leg: ``submarine_operator_id`` /
  ``reverse_operator_id``, else the same key in ``pipeline_json``, else
  ``boltz-canonical`` (what the hop dispatcher fell back to). A session
  names its swaps by Boltz id in ``pipeline_json`` (``reverse_swap_id`` /
  ``submarine_swap_id``) or, rarely, by row id in the columns of the same
  names; both are matched.
* Every other row: ``boltz-canonical``.
* ``provider_base_url``: the operator's URL from the 0.4.x registry, written
  here as constants because ``eldamar`` has left the registry. Anonymize
  always used the onion. An operator id not in the list keeps a NULL URL,
  and the wallet then looks the provider up in the registry.
* The wallet's own rows get the URL 0.4.21 actually sent their traffic to.
  0.4.21 used ``BOLTZ_ONION_URL`` whenever it used Tor for Boltz
  (``BOLTZ_USE_TOR`` not false and ``LND_TOR_PROXY`` set), whatever
  ``BOLTZ_API_URL`` said, and ``BOLTZ_API_URL`` only without Tor. So:
  with Tor, ``LEGACY_BOLTZ_ONION_URL`` (``start.sh`` moves a non-default
  ``BOLTZ_ONION_URL`` there on upgrade), or ``BOLTZ_ONION_URL`` if it is
  still set (an upgrade without ``start.sh``), else Boltz's onion; without
  Tor, ``LEGACY_BOLTZ_API_URL`` (a non-default ``BOLTZ_API_URL``), or
  ``BOLTZ_API_URL`` if it is still set, else Boltz's clearnet API. The
  ``migrate`` service in ``docker-compose.yml`` gets the same
  ``LND_TOR_PROXY`` as the API, so this can tell.
* Anonymize rows whose session recorded no operator for that leg were made
  at the leg's pinned onion: ``LEGACY_BOLTZ_REVERSE_ONION_URL`` /
  ``LEGACY_BOLTZ_SUBMARINE_ONION_URL`` (``start.sh`` moves non-default
  ``BOLTZ_REVERSE_ONION_URL`` / ``BOLTZ_SUBMARINE_ONION_URL`` there), else
  ``LEGACY_BOLTZ_ONION_URL``; they get that URL (with ``boltz-canonical``
  as the provider id). Without these, Boltz's onion, as before.

No enum column is compared with a literal (``managed_by`` is a plain
string), so the migration also runs on an empty database in one
transaction (see 052).

Then ``provider_id`` becomes NOT NULL. The downgrade drops both columns.
"""

from __future__ import annotations

import os
from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op

revision: str = "055_boltz_swap_provider"
down_revision: Union[str, None] = "054_remove_braiins_deposit"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# 0.4.x registry URLs. Kept in step with
# ``app.services.swap_providers.KNOWN_PROVIDER_URLS``.
ONION_URLS: dict[str, str] = {
    "boltz-canonical": "http://boltzzzbnus4m7mta3cxmflnps4fp7dueu2tgurstbvrbt6xswzcocyd.onion/api/v2",
    "middleway": "http://middlwayksj5gak7pgaag32kcslzkjrpois57qtquiydpaqpy5fhzhqd.onion/v2",
    "eldamar": "http://mnyazp2duhs3jewqzw7g6vv44g73ijiujdmk5z6js72fn3epybup2yqd.onion/v2",
}
BOLTZ_CLEARNET_URL = "https://api.boltz.exchange/v2"


def _env_url(*names: str) -> str | None:
    """The first of ``names`` set in the environment, cleaned up."""
    for name in names:
        value = (os.environ.get(name) or "").strip().strip("'\"").strip().rstrip("/")
        if value:
            return value
    return None


def boltz_used_tor() -> bool:
    """Whether the 0.4.x install sent its Boltz traffic through Tor: it did
    when ``BOLTZ_USE_TOR`` was not set to a false value *and*
    ``LND_TOR_PROXY`` was set (0.4.21 needed both to use the onion)."""
    value = (os.environ.get("BOLTZ_USE_TOR") or "").strip().strip("'\"").strip().lower()
    return value not in ("false", "0", "no", "off") and bool(_env_url("LND_TOR_PROXY"))


def wallet_rows_url() -> str:
    """The URL the wallet's own swaps were made with in 0.4.21: with Tor for
    Boltz, its onion (``BOLTZ_ONION_URL``, whatever ``BOLTZ_API_URL`` said);
    without, its ``BOLTZ_API_URL``. Each defaults to Boltz's own."""
    if boltz_used_tor():
        return _env_url("LEGACY_BOLTZ_ONION_URL", "BOLTZ_ONION_URL") or ONION_URLS["boltz-canonical"]
    return _env_url("LEGACY_BOLTZ_API_URL", "BOLTZ_API_URL") or BOLTZ_CLEARNET_URL


def anonymize_leg_url(leg: str) -> str | None:
    """The onion a 0.4.x install pinned for Anonymize's ``leg``
    (``reverse`` or ``submarine``), or ``None`` (Boltz's onion)."""
    return _env_url(f"LEGACY_BOLTZ_{leg.upper()}_ONION_URL", "LEGACY_BOLTZ_ONION_URL")


def upgrade() -> None:
    op.add_column("boltz_swaps", sa.Column("provider_id", sa.String(length=64), nullable=True))
    op.add_column("boltz_swaps", sa.Column("provider_base_url", sa.String(length=512), nullable=True))

    # Anonymize rows: the operator the session recorded for the leg this
    # swap is. NULLIF(..., '') treats an empty id like a missing one.
    op.execute(
        """
        UPDATE boltz_swaps AS b SET provider_id = COALESCE(
            (
                SELECT COALESCE(
                    NULLIF(s.reverse_operator_id, ''),
                    NULLIF(s.pipeline_json->>'reverse_operator_id', '')
                )
                FROM anonymize_session AS s
                WHERE s.pipeline_json->>'reverse_swap_id' = b.boltz_swap_id
                   OR s.reverse_swap_id = b.id
                LIMIT 1
            ),
            (
                SELECT COALESCE(
                    NULLIF(s.submarine_operator_id, ''),
                    NULLIF(s.pipeline_json->>'submarine_operator_id', '')
                )
                FROM anonymize_session AS s
                WHERE s.pipeline_json->>'submarine_swap_id' = b.boltz_swap_id
                   OR s.submarine_swap_id = b.id
                LIMIT 1
            )
        )
        WHERE b.managed_by = 'anonymize'
        """
    )

    # Anonymize rows with no operator recorded for their leg: the onion the
    # install pinned for that leg, when it pinned one.
    conn = op.get_bind()
    for leg in ("reverse", "submarine"):
        url = anonymize_leg_url(leg)
        if not url:
            continue
        conn.execute(
            sa.text(
                f"""
                UPDATE boltz_swaps AS b SET provider_base_url = :url
                WHERE b.managed_by = 'anonymize'
                  AND b.provider_id IS NULL
                  AND b.provider_base_url IS NULL
                  AND EXISTS (
                      SELECT 1 FROM anonymize_session AS s
                      WHERE s.pipeline_json->>'{leg}_swap_id' = b.boltz_swap_id
                         OR s.{leg}_swap_id = b.id
                  )
                """
            ),
            {"url": url},
        )

    op.execute("UPDATE boltz_swaps SET provider_id = 'boltz-canonical' WHERE provider_id IS NULL")

    for provider_id, url in ONION_URLS.items():
        conn.execute(
            sa.text(
                "UPDATE boltz_swaps SET provider_base_url = :url "
                "WHERE provider_id = :pid AND managed_by = 'anonymize' AND provider_base_url IS NULL"
            ),
            {"url": url, "pid": provider_id},
        )
    conn.execute(
        sa.text(
            "UPDATE boltz_swaps SET provider_base_url = :url "
            "WHERE provider_id = 'boltz-canonical' AND provider_base_url IS NULL"
        ),
        {"url": wallet_rows_url()},
    )

    op.alter_column("boltz_swaps", "provider_id", existing_type=sa.String(length=64), nullable=False)


def downgrade() -> None:
    op.drop_column("boltz_swaps", "provider_base_url")
    op.drop_column("boltz_swaps", "provider_id")

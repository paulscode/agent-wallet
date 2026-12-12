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
  always used the onion; the wallet's rows get Boltz's clearnet API, which
  works with or without Tor (its onion was not answering when this was
  written). An operator id not in the list keeps a NULL URL, and the wallet
  then looks the provider up in the registry.
* An install that pointed ``BOLTZ_API_URL`` somewhere else (testnet,
  regtest, a self-hosted backend) made its wallet swaps there, so those
  rows get that URL instead: ``LEGACY_BOLTZ_API_URL`` from the environment
  (``start.sh`` moves a non-default ``BOLTZ_API_URL`` there on upgrade), or
  ``BOLTZ_API_URL`` if it is still set.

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


def wallet_rows_url() -> str:
    """The URL the wallet's own swaps were made with: the install's old
    ``BOLTZ_API_URL`` when it set one, else Boltz's mainnet API."""
    for name in ("LEGACY_BOLTZ_API_URL", "BOLTZ_API_URL"):
        value = (os.environ.get(name) or "").strip().strip("'\"").strip().rstrip("/")
        if value:
            return value
    return BOLTZ_CLEARNET_URL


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
            ),
            'boltz-canonical'
        )
        WHERE b.managed_by = 'anonymize'
        """
    )
    op.execute("UPDATE boltz_swaps SET provider_id = 'boltz-canonical' WHERE provider_id IS NULL")

    conn = op.get_bind()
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

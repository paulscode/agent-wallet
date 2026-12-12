# SPDX-License-Identifier: MIT
"""Mark Boltz swap rows that the wallet's swap processor must not drive.

Revision ID: 052_boltz_swap_managed_by
Revises: 051_mix_run_digest_not_unique
Create Date: 2026-12-11 00:00:00.000000

Startup recovery re-queued every ``boltz_swaps`` row in CREATED into
``process_boltz_swap``, which pays the swap's invoice and later claims it.
Anonymize writes its swaps to this table in CREATED and drives them itself
(it never moves the row's status), and submarine swaps carry our own invoice.
So every restart handed Anonymize's swaps, past and in flight, to the
wallet's processor: paying outside Anonymize's payment policy and claiming
through the wallet's Boltz and LND. ``managed_by`` marks those rows; the
processor and recovery skip them.

Backfill: Anonymize's rows are "anonymize". A session records its swaps by
Boltz id in ``pipeline_json`` (``reverse_swap_id`` / ``submarine_swap_id``);
the UUID columns of the same names are never written by the hops, but are
matched too. Sessions past retention may have lost those keys, so rows
Anonymize's egress wrote are also matched by what it always writes and the
wallet never does: ``fee_percentage = '0'`` with ``miner_fee_sats = 0`` (the
wallet records Boltz's quoted fees, and Boltz's miner fees are never zero),
in status "created", which Anonymize never moves. A wallet swap that matched
anyway (a zero-fee test Boltz) would be one nobody paid, so marking it cannot
strand funds.
Other rows created as submarine swaps (status_history kind "submarine") are
"submarine", and the reverse swaps of Braiins external-Lightning deposits are
"external_payer" (the user pays the invoice; the processor must not, but the
wallet still claims it).
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op

revision: str = "052_boltz_swap_managed_by"
down_revision: Union[str, None] = "051_mix_run_digest_not_unique"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("boltz_swaps", sa.Column("managed_by", sa.String(length=32), nullable=True))
    op.execute(
        """
        UPDATE boltz_swaps SET managed_by = 'anonymize'
        WHERE boltz_swap_id IN (
            SELECT pipeline_json->>'reverse_swap_id' FROM anonymize_session
            WHERE pipeline_json->>'reverse_swap_id' IS NOT NULL
            UNION
            SELECT pipeline_json->>'submarine_swap_id' FROM anonymize_session
            WHERE pipeline_json->>'submarine_swap_id' IS NOT NULL
        )
        OR id IN (
            SELECT submarine_swap_id FROM anonymize_session WHERE submarine_swap_id IS NOT NULL
            UNION
            SELECT reverse_swap_id FROM anonymize_session WHERE reverse_swap_id IS NOT NULL
        )
        -- status::text: compare as text, not as the enum (see the
        -- source_kind note below).
        OR (fee_percentage = '0' AND miner_fee_sats = 0 AND status::text = 'created')
        """
    )
    op.execute(
        """
        UPDATE boltz_swaps SET managed_by = 'submarine'
        WHERE managed_by IS NULL
          AND status_history IS NOT NULL
          AND EXISTS (
              SELECT 1 FROM jsonb_array_elements(
                  CASE WHEN jsonb_typeof(status_history::jsonb) = 'array'
                       THEN status_history::jsonb ELSE '[]'::jsonb END
              ) AS e
              WHERE e->>'kind' = 'submarine'
          )
        """
    )
    # Braiins' external-Lightning deposit: the user pays the reverse swap's
    # invoice from another wallet. Left unmarked in CREATED, startup recovery
    # paid it from our LND.
    op.execute(
        """
        UPDATE boltz_swaps SET managed_by = 'external_payer'
        WHERE managed_by IS NULL
          AND id IN (
              SELECT boltz_swap_id FROM braiins_deposit_sessions
              -- As text: on a fresh install every migration runs in one
              -- transaction, and PostgreSQL refuses an enum value added
              -- earlier in that transaction (ext_lightning, 030).
              WHERE source_kind::text = 'ext_lightning' AND boltz_swap_id IS NOT NULL
          )
        """
    )


def downgrade() -> None:
    op.drop_column("boltz_swaps", "managed_by")

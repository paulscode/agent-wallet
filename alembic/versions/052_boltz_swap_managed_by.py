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

Backfill: rows an Anonymize session references are "anonymize"; other rows
created as submarine swaps (status_history kind "submarine") are "submarine".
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
        WHERE id IN (
            SELECT submarine_swap_id FROM anonymize_session WHERE submarine_swap_id IS NOT NULL
            UNION
            SELECT reverse_swap_id FROM anonymize_session WHERE reverse_swap_id IS NOT NULL
        )
        """
    )
    op.execute(
        """
        UPDATE boltz_swaps SET managed_by = 'submarine'
        WHERE managed_by IS NULL
          AND status_history IS NOT NULL
          AND jsonb_typeof(status_history::jsonb) = 'array'
          AND EXISTS (
              SELECT 1 FROM jsonb_array_elements(status_history::jsonb) AS e
              WHERE e->>'kind' = 'submarine'
          )
        """
    )


def downgrade() -> None:
    op.drop_column("boltz_swaps", "managed_by")

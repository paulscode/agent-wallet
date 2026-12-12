# SPDX-License-Identifier: MIT
"""Remove the Liquid option's data.

Revision ID: 053_remove_liquid
Revises: 052_boltz_swap_managed_by
Create Date: 2026-12-12 00:00:00.000000

The Liquid option is removed. It never ran: nothing moved a session into
``awaiting_liquid_dwell``, so sessions that chose it ran as plain sessions
and no L-BTC was ever held. ``scripts/check_liquid_sessions.py`` lists any
rows this migration touches, so an install can be checked before upgrading.

Data:

* A session in ``awaiting_liquid_dwell`` (none expected) moves to
  ``failed`` with a ``last_error`` saying why. Nothing can advance it any
  more. Sessions that chose Liquid but sit in a normal Bitcoin state keep
  their status; they were plain sessions all along.
* The ``liquid_reverse_operator_id``, ``liquid_submarine_operator_id`` and
  ``liquid_blinding_seed_enc`` columns and the ``liquid_residual_outputs``
  table are dropped.

The status value itself stays readable (the dashboard keeps a label for it);
it is just never produced. The downgrade recreates the columns and the table
empty; it does not move failed sessions back.
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "053_remove_liquid"
down_revision: Union[str, None] = "052_boltz_swap_managed_by"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

DWELL_FAILED_ERROR = (
    "The Liquid option was removed. This session was waiting in the Liquid step, "
    "which never ran, so it was stopped. No Liquid funds were ever held."
)


def upgrade() -> None:
    anonymize_session = sa.table(
        "anonymize_session",
        sa.column("status", sa.Text()),
        sa.column("last_error", sa.Text()),
        sa.column("updated_at", sa.DateTime(timezone=True)),
    )
    op.execute(
        anonymize_session.update()
        .where(anonymize_session.c.status == "awaiting_liquid_dwell")
        .values(status="failed", last_error=DWELL_FAILED_ERROR, updated_at=sa.func.now())
    )

    op.drop_index("uq_liquid_residual_recovered_swap_id", table_name="liquid_residual_outputs")
    op.drop_index("ix_liquid_residual_outputs_session_id", table_name="liquid_residual_outputs")
    op.drop_index("ix_liquid_residual_outputs_recovered_at", table_name="liquid_residual_outputs")
    op.drop_index("ix_liquid_residual_outputs_pending", table_name="liquid_residual_outputs")
    op.drop_table("liquid_residual_outputs")

    op.drop_column("anonymize_session", "liquid_blinding_seed_enc")
    op.drop_column("anonymize_session", "liquid_submarine_operator_id")
    op.drop_column("anonymize_session", "liquid_reverse_operator_id")


def downgrade() -> None:
    op.add_column("anonymize_session", sa.Column("liquid_reverse_operator_id", sa.Text(), nullable=True))
    op.add_column("anonymize_session", sa.Column("liquid_submarine_operator_id", sa.Text(), nullable=True))
    op.add_column("anonymize_session", sa.Column("liquid_blinding_seed_enc", sa.LargeBinary(), nullable=True))

    op.create_table(
        "liquid_residual_outputs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "session_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("anonymize_session.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("txid", sa.Text(), nullable=False),
        sa.Column("vout", sa.Integer(), nullable=False),
        sa.Column("asset_id", sa.Text(), nullable=False),
        sa.Column("value_sat", sa.BigInteger(), nullable=False),
        sa.Column("address", sa.Text(), nullable=False),
        sa.Column("derivation_path", sa.Text(), nullable=False),
        sa.Column("discovered_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("recovered_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("recovered_swap_id", sa.Text(), nullable=True),
        sa.Column("dust_acknowledged_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("value_sat > 0", name="ck_liquid_residual_value_positive"),
        sa.CheckConstraint("vout >= 0", name="ck_liquid_residual_vout_nonneg"),
        sa.UniqueConstraint("txid", "vout", name="uq_liquid_residual_outpoint"),
    )
    op.create_index(
        "ix_liquid_residual_outputs_pending",
        "liquid_residual_outputs",
        ["discovered_at"],
        postgresql_where=sa.text("recovered_at IS NULL AND dust_acknowledged_at IS NULL"),
    )
    op.create_index(
        "ix_liquid_residual_outputs_recovered_at",
        "liquid_residual_outputs",
        ["recovered_at"],
        postgresql_where=sa.text("recovered_at IS NOT NULL"),
    )
    op.create_index(
        "ix_liquid_residual_outputs_session_id",
        "liquid_residual_outputs",
        ["session_id"],
        postgresql_where=sa.text("session_id IS NOT NULL"),
    )
    op.create_index(
        "uq_liquid_residual_recovered_swap_id",
        "liquid_residual_outputs",
        ["recovered_swap_id"],
        unique=True,
        postgresql_where=sa.text("recovered_swap_id IS NOT NULL"),
    )

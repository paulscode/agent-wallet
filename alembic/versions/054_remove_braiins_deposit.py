# SPDX-License-Identifier: MIT
"""Remove the Braiins deposit data.

Revision ID: 054_remove_braiins_deposit
Revises: 053_remove_liquid
Create Date: 2026-12-12 00:00:00.000000

The Braiins Hashpower deposit feature is removed. This drops
``braiins_deposit_sessions`` and its three enum types
(``braiins_deposit_status``, ``braiins_deposit_source_kind``,
``braiins_deposit_funding_strategy``).

What stays:

* The ``boltz_swaps`` rows of deposits. A submarine deposit's swap
  (``managed_by='submarine'``) keeps everything a refund needs (keys, swap
  tree, timeout, lockup address); the lockup check finds those whose
  lockup still holds funds and offers the refund. An external-Lightning
  deposit's reverse swap (``managed_by='external_payer'``) is still driven
  and claimed to the wallet by swap recovery.
* Audit log rows (the log is an HMAC chain; rewriting it would break
  verification) and ``address_purpose`` rows.

Sessions that were not finished are written to the migration log once,
so an operator can see what was open. In every other state the funds are
already the wallet's (a UTXO, a channel) or still with the payer.

The downgrade recreates the table and types empty.
"""

from __future__ import annotations

import logging
from typing import Sequence, Union

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID as PGUUID

from alembic import op

revision: str = "054_remove_braiins_deposit"
down_revision: Union[str, None] = "053_remove_liquid"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

logger = logging.getLogger("alembic.runtime.migration")

_TABLE = "braiins_deposit_sessions"

_STATUS_VALUES = (
    "created",
    "swapping",
    "funded",
    "sending",
    "broadcast",
    "completed",
    "refunded",
    "failed",
    "cancelled",
    "submarine_swapping",
    "awaiting_ln_funds",
    "awaiting_onchain_funds",
    "awaiting_fee_reduction",
    "opening_channel",
)
_SOURCE_KIND_VALUES = ("lightning", "onchain", "ext_lightning", "ext_onchain")
_FUNDING_STRATEGY_VALUES = ("swap", "channel")
_TERMINAL_STATUSES = ("completed", "refunded", "failed", "cancelled")

_INDEXES = (
    "ix_braiins_deposit_sessions_submarine_boltz_swap_id",
    "ix_braiins_deposit_sessions_boltz_swap_id",
    "ix_braiins_deposit_sessions_status",
    "ix_braiins_deposit_sessions_api_key_id_status",
)


def _log_open_sessions() -> None:
    # status::text etc.: compare and read as text, never as the enum (a
    # fresh install runs every migration in one transaction, and PostgreSQL
    # refuses enum values added earlier in it; see 052).
    rows = (
        op.get_bind()
        .execute(
            sa.text(
                "SELECT id, CAST(status AS TEXT) AS status, CAST(source_kind AS TEXT) AS source_kind, "
                "boltz_swap_id, submarine_boltz_swap_id, submarine_lockup_address "
                f"FROM {_TABLE} WHERE CAST(status AS TEXT) NOT IN :terminal"
            ).bindparams(sa.bindparam("terminal", expanding=True)),
            {"terminal": list(_TERMINAL_STATUSES)},
        )
        .fetchall()
    )
    for row in rows:
        logger.warning(
            "Braiins deposit %s was open (status %s, source %s, swap %s, submarine swap %s, lockup %s); "
            "the feature is removed. A submarine lockup that still holds funds shows a refund banner; "
            "an external-Lightning swap is claimed to the wallet by swap recovery.",
            row.id,
            row.status,
            row.source_kind,
            row.boltz_swap_id,
            row.submarine_boltz_swap_id,
            row.submarine_lockup_address,
        )


def upgrade() -> None:
    bind = op.get_bind()
    _log_open_sessions()
    for name in _INDEXES:
        op.drop_index(name, table_name=_TABLE)
    op.drop_table(_TABLE)
    if bind.dialect.name == "postgresql":
        op.execute("DROP TYPE IF EXISTS braiins_deposit_status")
        op.execute("DROP TYPE IF EXISTS braiins_deposit_source_kind")
        op.execute("DROP TYPE IF EXISTS braiins_deposit_funding_strategy")


def downgrade() -> None:
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"
    uuid_type: sa.types.TypeEngine = PGUUID(as_uuid=True) if is_pg else sa.String(36)

    status_enum = sa.Enum(*_STATUS_VALUES, name="braiins_deposit_status", native_enum=is_pg)
    source_kind_enum = sa.Enum(*_SOURCE_KIND_VALUES, name="braiins_deposit_source_kind", native_enum=is_pg)
    funding_strategy_enum = sa.Enum(
        *_FUNDING_STRATEGY_VALUES, name="braiins_deposit_funding_strategy", native_enum=is_pg
    )

    op.create_table(
        _TABLE,
        sa.Column("id", uuid_type, primary_key=True),
        sa.Column("api_key_id", uuid_type, nullable=False),
        sa.Column("deposit_amount_sats", sa.BigInteger(), nullable=False),
        sa.Column("destination_address", sa.String(128), nullable=False),
        sa.Column("fresh_address", sa.String(128), nullable=True),
        sa.Column(
            "boltz_swap_id",
            uuid_type,
            sa.ForeignKey("boltz_swaps.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("fresh_utxo_txid", sa.String(64), nullable=True),
        sa.Column("fresh_utxo_vout", sa.Integer(), nullable=True),
        sa.Column("fresh_utxo_amount_sats", sa.BigInteger(), nullable=True),
        sa.Column("send_txid", sa.String(64), nullable=True),
        sa.Column("send_confirmations", sa.Integer(), nullable=True),
        sa.Column("broadcast_block_height", sa.Integer(), nullable=True),
        sa.Column("status", status_enum, nullable=False, server_default="created"),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("status_history", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        # 030
        sa.Column("source_kind", source_kind_enum, nullable=False, server_default="lightning"),
        sa.Column(
            "submarine_boltz_swap_id",
            uuid_type,
            sa.ForeignKey("boltz_swaps.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("submarine_lockup_address", sa.String(128), nullable=True),
        sa.Column("submarine_lockup_amount_sats", sa.BigInteger(), nullable=True),
        sa.Column("submarine_funding_txid", sa.String(64), nullable=True),
        sa.Column("submarine_payment_hash_hex", sa.String(64), nullable=True),
        # 031
        sa.Column("ext_intake_address", sa.String(128), nullable=True),
        sa.Column("ext_intake_amount_sats", sa.BigInteger(), nullable=True),
        sa.Column("ext_intake_received_sats", sa.BigInteger(), nullable=True, server_default="0"),
        sa.Column("ext_intake_txids", sa.JSON(), nullable=True),
        sa.Column("ext_funds_received_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("refund_address", sa.String(128), nullable=True),
        sa.Column("refund_txid", sa.String(64), nullable=True),
        # 032
        sa.Column("actual_sent_sats", sa.BigInteger(), nullable=True),
        sa.Column("send_infeasible_reason", sa.String(length=128), nullable=True),
        # 033
        sa.Column("include_extras", sa.Boolean(), nullable=False, server_default=sa.true()),
        # 043
        sa.Column("funding_strategy", funding_strategy_enum, nullable=False, server_default="swap"),
        sa.Column("channel_peer_pubkey", sa.String(66), nullable=True),
        sa.Column("channel_open_txid", sa.String(64), nullable=True),
        sa.Column("channel_open_output_index", sa.Integer(), nullable=True),
        sa.Column("channel_capacity_sats", sa.BigInteger(), nullable=True),
    )
    op.create_index("ix_braiins_deposit_sessions_api_key_id_status", _TABLE, ["api_key_id", "status"])
    op.create_index("ix_braiins_deposit_sessions_status", _TABLE, ["status"])
    op.create_index("ix_braiins_deposit_sessions_boltz_swap_id", _TABLE, ["boltz_swap_id"])
    op.create_index("ix_braiins_deposit_sessions_submarine_boltz_swap_id", _TABLE, ["submarine_boltz_swap_id"])

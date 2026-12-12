# SPDX-License-Identifier: MIT
"""Pre-upgrade check for the removal of the Liquid option (migration 053).

Usage (inside the api container, with venv active), before upgrading:

    python scripts/check_liquid_sessions.py

Lists what migration 053 touches or drops, so you can confirm an install
first:

* sessions in ``awaiting_liquid_dwell`` (053 moves them to ``failed``),
* unfinished sessions that chose Liquid (``uses_liquid``; they keep their
  status, as they ran as plain sessions),
* sessions with a stored ``liquid_swap_state_enc`` (Liquid swap state),
* sessions with a ``liquid_blinding_seed_enc`` value and rows in
  ``liquid_residual_outputs`` (053 drops both).

The Liquid step never ran, so all of these are expected to be empty or
harmless. Read-only: it runs in a read-only transaction and changes
nothing. Works before and after the upgrade (dropped columns and tables are
reported as absent, and after the upgrade it says so instead of "safe to
upgrade"). Exits 0 when nothing needs a look, 1 when something
was found.
"""

from __future__ import annotations

import asyncio
import json
import sys
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import inspect, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.anonymize_session import ANONYMIZE_TERMINAL_STATUSES

DWELL_STATUS = "awaiting_liquid_dwell"


@dataclass
class LiquidReport:
    dwell_sessions: list[tuple[str, str]] = field(default_factory=list)
    unfinished_uses_liquid: list[tuple[str, str]] = field(default_factory=list)
    swap_state_sessions: list[tuple[str, str]] = field(default_factory=list)
    blinding_seed_count: int | None = None
    residual_output_count: int | None = None

    @property
    def already_upgraded(self) -> bool:
        """Migration 053 has run: the column and table it drops are gone."""
        return self.blinding_seed_count is None and self.residual_output_count is None

    @property
    def needs_attention(self) -> bool:
        return bool(
            self.dwell_sessions or self.unfinished_uses_liquid or self.swap_state_sessions or self.residual_output_count
        )


def _pipeline(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, (str, bytes)):
        try:
            value = json.loads(raw)
        except ValueError:
            return {}
        return value if isinstance(value, dict) else {}
    return {}


async def collect(db: AsyncSession) -> LiquidReport:
    """Gather the report. Issues SELECTs only."""
    report = LiquidReport()

    def _schema(sync_conn: Any) -> tuple[set[str], bool]:
        insp = inspect(sync_conn)
        columns = {c["name"] for c in insp.get_columns("anonymize_session")}
        return columns, insp.has_table("liquid_residual_outputs")

    conn = await db.connection()
    columns, has_residual_table = await conn.run_sync(_schema)

    rows = (await db.execute(text("SELECT id, status, pipeline_json FROM anonymize_session"))).all()
    for session_id, status, raw_pipeline in rows:
        sid, st = str(session_id), str(status)
        pipeline = _pipeline(raw_pipeline)
        if st == DWELL_STATUS:
            report.dwell_sessions.append((sid, st))
        elif pipeline.get("uses_liquid") and st not in ANONYMIZE_TERMINAL_STATUSES:
            report.unfinished_uses_liquid.append((sid, st))
        if pipeline.get("liquid_swap_state_enc"):
            report.swap_state_sessions.append((sid, st))

    if "liquid_blinding_seed_enc" in columns:
        report.blinding_seed_count = int(
            (
                await db.execute(
                    text("SELECT COUNT(*) FROM anonymize_session WHERE liquid_blinding_seed_enc IS NOT NULL")
                )
            ).scalar_one()
        )
    if has_residual_table:
        report.residual_output_count = int(
            (await db.execute(text("SELECT COUNT(*) FROM liquid_residual_outputs"))).scalar_one()
        )
    return report


def render(report: LiquidReport) -> str:
    lines: list[str] = []

    def _section(title: str, items: list[tuple[str, str]], note: str) -> None:
        lines.append(f"{title}: {len(items)}")
        for sid, status in items:
            lines.append(f"  {sid}  status={status}")
        if items:
            lines.append(f"  -> {note}")

    _section(
        f"Sessions in {DWELL_STATUS}",
        report.dwell_sessions,
        "migration 053 moves these to failed.",
    )
    _section(
        "Unfinished sessions that chose Liquid",
        report.unfinished_uses_liquid,
        "they keep their status; the Liquid step never ran for them.",
    )
    _section(
        "Sessions with stored Liquid swap state (liquid_swap_state_enc)",
        report.swap_state_sessions,
        "check these by hand before upgrading.",
    )
    if report.blinding_seed_count is None:
        lines.append("Sessions with liquid_blinding_seed_enc: column already dropped")
    else:
        lines.append(
            f"Sessions with liquid_blinding_seed_enc: {report.blinding_seed_count} (an index only; dropped by 053)"
        )
    if report.residual_output_count is None:
        lines.append("liquid_residual_outputs rows: table already dropped")
    else:
        lines.append(f"liquid_residual_outputs rows: {report.residual_output_count}")
    lines.append("")
    if report.already_upgraded:
        lines.append(
            "This database is already upgraded (migration 053 has run)"
            + (": the sessions above are as the upgrade left them." if report.needs_attention else ".")
        )
    else:
        lines.append(
            "Something above needs a look before upgrading."
            if report.needs_attention
            else "Nothing to act on: safe to upgrade."
        )
    return "\n".join(lines)


async def main() -> int:
    from app.core.database import get_session_maker

    async with get_session_maker()() as db:
        if db.bind.dialect.name == "postgresql":
            await db.execute(text("SET TRANSACTION READ ONLY"))
        report = await collect(db)
        await db.rollback()
    print(render(report))
    return 1 if report.needs_attention else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))

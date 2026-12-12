# SPDX-License-Identifier: MIT
"""scripts/check_liquid_sessions.py: the read-only pre-upgrade check for
migration 053 (removal of the Liquid option)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from uuid import uuid4

import pytest

from app.models.anonymize_session import AnonymizeSession

_SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check_liquid_sessions.py"


def _load():
    spec = importlib.util.spec_from_file_location("check_liquid_sessions", _SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    # dataclasses look the module up in sys.modules while building.
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _session(status: str, pipeline: dict) -> AnonymizeSession:
    return AnonymizeSession(
        id=uuid4(),
        status=status,
        source_kind="onchain-self",
        requested_amount_sat=250_000,
        bin_amount_sat=250_000,
        pipeline_json=pipeline,
        quote_hmac=b"z" * 32,
        destination_address_enc=b"ct",
        destination_script_type="p2tr",
        pipeline_schema_version=10,
        destination_address_blake2b_keyed=uuid4().bytes * 2,
        destination_reuse_key_generation=0,
    )


@pytest.mark.asyncio
async def test_empty_install_needs_nothing(db_session) -> None:
    mod = _load()
    report = await mod.collect(db_session)
    assert not report.needs_attention
    # The test schema is built from the current models: the Liquid
    # column and table are already gone, and the report says so.
    assert report.blinding_seed_count is None
    assert report.residual_output_count is None
    # Run after the upgrade, it says so instead of "safe to upgrade".
    assert report.already_upgraded
    text = mod.render(report)
    assert "safe to upgrade" not in text and "already upgraded" in text


def test_before_the_upgrade_it_says_safe_to_upgrade() -> None:
    mod = _load()
    report = mod.LiquidReport(blinding_seed_count=0, residual_output_count=0)
    assert not report.already_upgraded
    assert "safe to upgrade" in mod.render(report)
    report.dwell_sessions.append(("s1", "awaiting_liquid_dwell"))
    assert "needs a look before upgrading" in mod.render(report)


@pytest.mark.asyncio
async def test_lists_dwell_unfinished_liquid_and_swap_state(db_session) -> None:
    mod = _load()
    dwell = _session("awaiting_liquid_dwell", {})
    hopping = _session("hopping", {"uses_liquid": True})
    finished = _session("completed", {"uses_liquid": True, "liquid_swap_state_enc": "x"})
    plain = _session("hopping", {})
    db_session.add_all([dwell, hopping, finished, plain])
    await db_session.commit()

    report = await mod.collect(db_session)

    assert report.dwell_sessions == [(str(dwell.id), "awaiting_liquid_dwell")]
    assert report.unfinished_uses_liquid == [(str(hopping.id), "hopping")]
    assert report.swap_state_sessions == [(str(finished.id), "completed")]
    assert report.needs_attention
    text = mod.render(report)
    assert str(dwell.id) in text and "moves these to failed" in text
    assert str(plain.id) not in text

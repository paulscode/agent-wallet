# SPDX-License-Identifier: MIT
"""Submarine refund sweep: timed-out lockups of sessions the hop can no
longer reach (the hop refunds only from LN_HOLDING)."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.models.anonymize_session import AnonymizeSession, AnonymizeStatus
from app.services.anonymize import chain_egress, hop_dispatcher
from app.services.anonymize import service as anon_service
from app.services.anonymize.hops.submarine import SubmarineHopDeps

TIMEOUT = 900_100


def _row(status: str, *, swap_status: str = "transaction.mempool") -> AnonymizeSession:
    return AnonymizeSession(
        id=uuid4(),
        status=status,
        source_kind="onchain-self",
        requested_amount_sat=250_000,
        bin_amount_sat=250_000,
        pipeline_json={
            "exit": {"destination_address": "bcrt1ptest"},
            "submarine_swap_id": "sub-1",
            "submarine_invoice": "lnbcrt1invoice",
            "submarine_timeout_block_height": TIMEOUT,
            "submarine_funding_tx_hex": "0200funding",
            "submarine_swap_status": swap_status,
        },
        quote_hmac=b"x" * 32,
        destination_address_enc=b"ct",
        destination_script_type="p2tr",
        pipeline_schema_version=10,
        destination_address_blake2b_keyed=b"\xab" * 32,
        destination_reuse_key_generation=0,
    )


@pytest.fixture
def harness(db_engine, monkeypatch):
    factory = async_sessionmaker(db_engine, expire_on_commit=False)
    monkeypatch.setattr("app.core.database.get_session_maker", lambda: factory)
    state = {"tip": TIMEOUT, "invoice_state": "OPEN", "refund_seen": True, "refund_confs": 0, "resent": []}
    refund = AsyncMock(return_value=("0200refund", None))
    broadcast = AsyncMock(return_value=("ab" * 32, None))
    deps = SubmarineHopDeps(
        boltz_create_submarine_swap=AsyncMock(),
        boltz_get_swap_status=AsyncMock(),
        lnd_add_invoice=AsyncMock(),
        build_and_broadcast_funding_tx=AsyncMock(),
        run_refund_subprocess=refund,
        chain_broadcast_tx=broadcast,
    )
    monkeypatch.setattr(hop_dispatcher, "build_default_submarine_hop_deps", lambda: deps)

    async def _tip():
        return state["tip"], None

    monkeypatch.setattr(chain_egress, "get_anonymize_tip_height", _tip)

    async def _confs(txid, **_):
        return {
            "txid": txid,
            "seen": state["refund_seen"],
            "confirmed": state["refund_confs"] > 0,
            "confirmations": state["refund_confs"],
            "block_height": None,
        }, None

    async def _resend(tx_hex, **_):
        state["resent"].append(tx_hex)
        return "cd" * 32, None

    monkeypatch.setattr(chain_egress, "get_anonymize_tx_confirmations", _confs)
    monkeypatch.setattr(chain_egress, "anonymize_broadcast_tx", _resend)
    monkeypatch.setattr("app.core.bolt11.payment_hash_from_bolt11", lambda inv: "cd" * 32)
    lnd = MagicMock()

    async def _lookup(_hash):
        st = state["invoice_state"]
        return {"settled": st == "SETTLED", "state": st}, None

    lnd.lookup_invoice = _lookup
    monkeypatch.setattr("app.services.lnd_service.lnd_service", lnd)

    async def _add(row):
        async with factory() as db:
            db.add(row)
            await db.commit()

    return state, refund, broadcast, _add


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [AnonymizeStatus.FAILED.value, AnonymizeStatus.AWAITING_RECONCILIATION.value])
async def test_refunds_a_timed_out_lockup_the_hop_cannot_reach(harness, status) -> None:
    _state, refund, broadcast, add = harness
    await add(_row(status))

    await anon_service._submarine_refund_sweep_run()

    refund.assert_awaited_once()
    broadcast.assert_awaited_once_with("0200refund")


@pytest.mark.asyncio
async def test_refunds_only_once(harness) -> None:
    _state, refund, _broadcast, add = harness
    await add(_row(AnonymizeStatus.FAILED.value))

    await anon_service._submarine_refund_sweep_run()
    await anon_service._submarine_refund_sweep_run()

    refund.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("invoice_state", ["SETTLED", "ACCEPTED"])
async def test_no_refund_when_the_operator_paid_us(harness, invoice_state) -> None:
    state, refund, _broadcast, add = harness
    state["invoice_state"] = invoice_state
    await add(_row(AnonymizeStatus.FAILED.value))

    await anon_service._submarine_refund_sweep_run()

    refund.assert_not_awaited()


@pytest.mark.asyncio
async def test_no_refund_before_the_timeout(harness) -> None:
    state, refund, _broadcast, add = harness
    state["tip"] = TIMEOUT - 1
    await add(_row(AnonymizeStatus.FAILED.value))

    await anon_service._submarine_refund_sweep_run()

    refund.assert_not_awaited()


@pytest.mark.asyncio
async def test_no_refund_after_an_observed_settlement(harness) -> None:
    _state, refund, _broadcast, add = harness
    await add(_row(AnonymizeStatus.FAILED.value, swap_status="transaction.claimed"))

    await anon_service._submarine_refund_sweep_run()

    refund.assert_not_awaited()


@pytest.mark.asyncio
async def test_leaves_sessions_the_hop_still_drives(harness) -> None:
    _state, refund, _broadcast, add = harness
    await add(_row(AnonymizeStatus.LN_HOLDING.value))

    await anon_service._submarine_refund_sweep_run()

    refund.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_refund_the_chain_lost_is_resent_not_resigned(harness, db_engine) -> None:
    """A broadcast that never got out (or a backend that dropped it): the
    same signed refund is sent again; a second, different refund would
    double-spend the first."""
    state, refund, _broadcast, add = harness
    row = _row(AnonymizeStatus.FAILED.value)
    await add(row)
    await anon_service._submarine_refund_sweep_run()
    refund.assert_awaited_once()

    state["refund_seen"] = False
    await anon_service._submarine_refund_sweep_run()

    refund.assert_awaited_once()  # not signed again
    assert state["resent"] == ["0200refund"]


@pytest.mark.asyncio
async def test_a_confirmed_refund_is_marked_and_left_alone(harness, db_engine) -> None:
    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import async_sessionmaker

    state, _refund, _broadcast, add = harness
    row = _row(AnonymizeStatus.FAILED.value)
    await add(row)
    await anon_service._submarine_refund_sweep_run()
    state["refund_confs"] = 2
    await anon_service._submarine_refund_sweep_run()

    async with async_sessionmaker(db_engine)() as db:
        got = (await db.execute(select(AnonymizeSession).where(AnonymizeSession.id == row.id))).scalar_one()
    assert got.pipeline_json["submarine_refund_confirmed"] is True
    assert got.pipeline_json["submarine_refund_tx_hex"] == "0200refund"

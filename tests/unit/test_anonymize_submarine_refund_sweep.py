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
FUNDING_TXID = "fa" * 32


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
            "submarine_funding_txid": FUNDING_TXID,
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
    state = {
        "tip": TIMEOUT,
        "invoice_state": "OPEN",
        "refund_seen": True,
        "refund_confs": 0,
        "funding_seen": True,
        "resent": [],
        "resend_error": None,
    }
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
        if txid == FUNDING_TXID:
            return {"txid": txid, "seen": state["funding_seen"], "confirmed": True, "confirmations": 6}, None
        return {
            "txid": txid,
            "seen": state["refund_seen"],
            "confirmed": state["refund_confs"] > 0,
            "confirmations": state["refund_confs"],
            "block_height": None,
        }, None

    async def _resend(tx_hex, **_):
        state["resent"].append(tx_hex)
        if state["resend_error"]:
            return None, state["resend_error"]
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


@pytest.mark.asyncio
async def test_no_refund_when_the_funding_never_reached_the_chain(harness) -> None:
    state, refund, _broadcast, add = harness
    state["funding_seen"] = False
    await add(_row(AnonymizeStatus.FAILED.value))

    await anon_service._submarine_refund_sweep_run()

    refund.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_refund_the_hop_completed_before_refunds_were_stored_is_not_repeated(harness, db_engine) -> None:
    """Sessions refunded by an older version have no stored refund; their
    completed refund attempt keeps them out of the sweep."""
    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import async_sessionmaker

    _state, refund, _broadcast, add = harness
    row = _row(AnonymizeStatus.FAILED.value)
    await add(row)
    await anon_service._submarine_refund_sweep_run()
    async with async_sessionmaker(db_engine)() as db:
        got = (await db.execute(select(AnonymizeSession).where(AnonymizeSession.id == row.id))).scalar_one()
        got.pipeline_json = {
            k: v for k, v in got.pipeline_json.items() if k not in ("submarine_refund_tx_hex", "submarine_refund_txid")
        }
        await db.commit()

    await anon_service._submarine_refund_sweep_run()

    refund.assert_awaited_once()


@pytest.mark.asyncio
async def test_a_refund_that_can_never_confirm_stops_being_resent(harness, db_engine) -> None:
    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import async_sessionmaker

    state, _refund, _broadcast, add = harness
    row = _row(AnonymizeStatus.FAILED.value)
    await add(row)
    await anon_service._submarine_refund_sweep_run()
    state["refund_seen"] = False
    state["resend_error"] = "sendrawtransaction RPC error: bad-txns-inputs-missingorspent"
    await anon_service._submarine_refund_sweep_run()
    await anon_service._submarine_refund_sweep_run()

    assert state["resent"] == ["0200refund"]
    async with async_sessionmaker(db_engine)() as db:
        got = (await db.execute(select(AnonymizeSession).where(AnonymizeSession.id == row.id))).scalar_one()
    assert "missingorspent" in got.pipeline_json["submarine_refund_abandoned"]


@pytest.mark.asyncio
async def test_a_confirmed_refund_output_is_kept_out_of_normal_spends(harness, db_engine, monkeypatch) -> None:
    """The hop labels the refund output only after a broadcast it saw
    succeed; the sweep labels it on confirmation as well (once)."""
    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import async_sessionmaker

    from app.models.utxo_label import UtxoLabel

    monkeypatch.setattr("app.services.anonymize.coin_control.refund_lockdown_enabled", lambda: True)
    state, refund, broadcast, add = harness
    signed = (
        "02000000" + "01" + "11" * 32 + "00000000" + "00" + "fdffffff" + "01" + "e803000000000000" + "0151" + "00000000"
    )
    refund.return_value = (signed, None)
    broadcast.return_value = (None, "tor timeout")  # the answer is lost
    await add(_row(AnonymizeStatus.FAILED.value))
    await anon_service._submarine_refund_sweep_run()
    state["refund_confs"] = 3
    for _ in range(2):
        await anon_service._submarine_refund_sweep_run()

    async with async_sessionmaker(db_engine)() as db:
        labels = (await db.execute(select(UtxoLabel))).scalars().all()
    assert len(labels) == 1 and labels[0].vout == 0


def test_resend_answers_are_read_correctly() -> None:
    from app.services.anonymize.hops.submarine import refund_already_broadcast, refund_inputs_gone

    assert refund_already_broadcast('{"code":-27,"message":"Transaction already in block chain"}')
    assert refund_already_broadcast("txn-already-in-mempool")
    assert not refund_already_broadcast("bad-txns-inputs-missingorspent")
    assert refund_inputs_gone("bad-txns-inputs-missingorspent")
    assert not refund_inputs_gone("connection reset")


# ── 0.5.0 review: a vanished expired invoice, unavailable mode, the script ──


def _lookup_error(monkeypatch, err: str) -> None:
    from app.services import lnd_service as lnd_mod

    async def _lookup(_hash):
        return None, err

    lnd_mod.lnd_service.lookup_invoice = _lookup


def _with_invoice(row: AnonymizeSession, invoice: str) -> AnonymizeSession:
    row.pipeline_json = {**row.pipeline_json, "submarine_invoice": invoice}
    return row


@pytest.mark.asyncio
async def test_refunds_when_lnd_no_longer_has_our_expired_invoice(harness, monkeypatch) -> None:
    """LND never deletes a settled invoice: one it does not know whose
    expiry has passed was never paid, and the lockup is ours (before, the
    lookup error skipped the session forever)."""
    from tests._bolt11_fixtures import BIND_INVOICE

    _state, refund, broadcast, add = harness
    _lookup_error(monkeypatch, "LND error (404): unable to locate invoice")
    await add(_with_invoice(_row(AnonymizeStatus.FAILED.value), BIND_INVOICE))

    await anon_service._submarine_refund_sweep_run()

    refund.assert_awaited_once()
    broadcast.assert_awaited_once_with("0200refund")


@pytest.mark.asyncio
@pytest.mark.parametrize("expired", [False, True])
async def test_other_invoice_lookup_answers_still_skip(harness, monkeypatch, expired) -> None:
    from app.core.bolt11 import expiry_unix_from_bolt11
    from app.services import submarine_lockup_service as sls
    from tests._bolt11_fixtures import BIND_INVOICE

    _state, refund, _broadcast, add = harness
    if expired:
        _lookup_error(monkeypatch, "Connection failed: refused")
    else:
        _lookup_error(monkeypatch, "LND error (404): unable to locate invoice")
        monkeypatch.setattr(sls, "_now", lambda: float(expiry_unix_from_bolt11(BIND_INVOICE) - 1))
    await add(_with_invoice(_row(AnonymizeStatus.FAILED.value), BIND_INVOICE))

    await anon_service._submarine_refund_sweep_run()

    refund.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [AnonymizeStatus.LN_HOLDING.value, AnonymizeStatus.FUNDING.value])
async def test_while_unavailable_an_active_sessions_timed_out_lockup_is_refunded(harness, status) -> None:
    """No hop runs while Anonymize is unavailable, so the recovery sweep
    takes active sessions too (same checks)."""
    _state, refund, broadcast, add = harness
    await add(_row(status))

    await anon_service._submarine_refund_sweep_run()  # Anonymize running: the hop's job
    refund.assert_not_awaited()

    await anon_service._submarine_refund_sweep_unavailable_run()
    refund.assert_awaited_once()
    broadcast.assert_awaited_once_with("0200refund")


@pytest.mark.asyncio
async def test_while_unavailable_the_same_checks_hold(harness) -> None:
    state, refund, _broadcast, add = harness
    await add(_row(AnonymizeStatus.LN_HOLDING.value, swap_status="invoice.settled"))
    state["tip"] = TIMEOUT - 1
    await add(_row(AnonymizeStatus.LN_HOLDING.value))
    await anon_service._submarine_refund_sweep_unavailable_run()
    state["tip"] = TIMEOUT
    state["invoice_state"] = "ACCEPTED"
    await anon_service._submarine_refund_sweep_unavailable_run()
    refund.assert_not_awaited()


@pytest.mark.asyncio
async def test_unavailable_mode_registers_the_sweep_that_takes_active_sessions(monkeypatch) -> None:
    registered = []

    class _Svc:
        async def stop(self):
            pass

        def register_recurring(self, task):
            registered.append(task)

        async def start(self):
            pass

    monkeypatch.setattr(anon_service, "get_anonymize_service", lambda: _Svc())
    monkeypatch.setattr(anon_service, "reset_anonymize_service", lambda: None)
    await anon_service.start_anonymize_recovery_sweeps()
    sweep = [t for t in registered if t.name == "submarine_refund_sweep"]
    assert [t.run_fn for t in sweep] == [anon_service._submarine_refund_sweep_unavailable_run]


@pytest.mark.asyncio
async def test_recover_script_refunds_an_anonymize_submarine_swap(harness, db_engine, monkeypatch, capsys) -> None:
    """``scripts/recover_submarine_swap.py refund`` of a ``managed_by =
    'anonymize'`` row runs the sweep for that session alone, with its
    checks, also for an active session."""
    import importlib.util
    from pathlib import Path

    from app.models.boltz_swap import BoltzSwap, SwapStatus

    _state, refund, broadcast, add = harness
    other = _row(AnonymizeStatus.FAILED.value)
    other.pipeline_json = {**other.pipeline_json, "submarine_swap_id": "sub-other"}
    await add(other)
    await add(_row(AnonymizeStatus.LN_HOLDING.value))
    swap_id = uuid4()
    await add(
        BoltzSwap(
            id=swap_id,
            api_key_id=uuid4(),
            boltz_swap_id="sub-1",
            status=SwapStatus.CREATED,
            managed_by="anonymize",
            invoice_amount_sats=250_000,
            destination_address="bcrt1qdest",
            status_history=[],
            timeout_block_height=TIMEOUT,
        )
    )
    path = Path(__file__).resolve().parents[2] / "scripts" / "recover_submarine_swap.py"
    spec = importlib.util.spec_from_file_location("recover_submarine_swap", path)
    assert spec and spec.loader
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)

    assert await script._list() == 0
    assert f"{swap_id}  Anonymize session" in capsys.readouterr().out

    assert await script._refund(swap_id) == 0
    refund.assert_awaited_once()  # only the session of this swap
    broadcast.assert_awaited_once_with("0200refund")
    assert "refund_broadcast" in capsys.readouterr().out

    # Run again: the signed refund is followed, not signed again.
    assert await script._refund(swap_id) == 0
    refund.assert_awaited_once()

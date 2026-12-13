# SPDX-License-Identifier: MIT
"""Swap safety when Boltz is gone or a swap belongs to another feature.

Covers the 0.4.20 fixes:

* rows another feature drives (``managed_by``: Anonymize, submarine swaps)
  are never paid, advanced or claimed by the wallet's reverse-swap processor;
* the lockup tx comes from the chain when Boltz cannot be asked, so the
  fallback claim and refund still work;
* a swap we paid is not marked FAILED when polling Boltz runs out of retries,
  and one that already was can still be claimed if our payment went through;
* wallet claims and refunds pay a current fee rate, and a caller on its own
  channel (Anonymize) gets a signed, unbroadcast transaction;
* inbound plans are not offered against a Boltz that is not answering.
"""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest

from app.models.boltz_swap import BoltzSwap, SwapStatus
from app.services.boltz_service import BoltzSwapService


def _row(**kw) -> BoltzSwap:
    base = dict(
        id=uuid4(),
        api_key_id=uuid4(),
        boltz_swap_id=f"s-{uuid4().hex[:8]}",
        status=SwapStatus.CREATED,
        invoice_amount_sats=100_000,
        destination_address="bcrt1qdest",
        timeout_block_height=850_000,
        boltz_lockup_address="bcrt1pyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3qnswg0v",
        status_history=[],
        preimage_hex="enc",
        claim_private_key_hex="enc",
    )
    base.update(kw)
    return BoltzSwap(**base)


# ── managed rows are left alone ──────────────────────────────────────


@pytest.mark.asyncio
async def test_recovery_skips_rows_another_feature_drives(db_session):
    svc = BoltzSwapService()
    ours = _row(boltz_swap_id="wallet-swap")
    anon = _row(boltz_swap_id="anon-swap", managed_by="anonymize")
    sub = _row(boltz_swap_id="sub-swap", managed_by="submarine", status=SwapStatus.INVOICE_PAID)
    db_session.add_all([ours, anon, sub])
    await db_session.commit()

    delay = MagicMock()
    with (
        patch("app.tasks.boltz_tasks.process_boltz_swap.delay", delay),
        patch.object(svc, "advance_swap", new_callable=AsyncMock) as advance,
    ):
        results = await svc.recover_pending_swaps(db_session)

    assert [r["boltz_swap_id"] for r in results] == ["wallet-swap"]
    delay.assert_called_once_with(str(ours.id))
    advance.assert_not_called()


@pytest.mark.asyncio
async def test_advance_swap_is_a_noop_for_managed_rows():
    svc = BoltzSwapService()
    swap = _row(managed_by="anonymize")
    with patch.object(svc, "get_swap_status_from_boltz", new_callable=AsyncMock) as poll:
        result, err = await svc.advance_swap(MagicMock(), swap)
    assert (result, err) == (swap, None)
    poll.assert_not_called()


@pytest.mark.asyncio
async def test_manual_claim_retries_refuse_managed_rows():
    svc = BoltzSwapService()
    swap = _row(managed_by="anonymize", status=SwapStatus.CLAIMING)
    for call in (svc.retry_cooperative_claim, svc.retry_unilateral_claim):
        txid, err = await call(MagicMock(), swap)
        assert txid is None and "managed by anonymize" in err


@pytest.mark.asyncio
async def test_an_externally_paid_swap_is_still_driven_and_claimable():
    """An externally paid swap (the old pool deposit's external-Lightning
    rows): the processor must not pay it, but advance_swap and the manual
    claims still work."""
    from app.services.boltz_service import MANAGED_BY_EXTERNAL_PAYER

    svc = BoltzSwapService()
    swap = _row(managed_by=MANAGED_BY_EXTERNAL_PAYER)
    with patch.object(
        svc, "get_swap_status_from_boltz", new_callable=AsyncMock, return_value=(None, None, "boltz down")
    ) as poll:
        await svc.advance_swap(MagicMock(), swap)
    poll.assert_called_once()
    swap.status = SwapStatus.CLAIMING
    with patch.object(svc, "_lockup_tx_hex", new_callable=AsyncMock, return_value=(None, "no lockup yet")):
        _txid, err = await svc.retry_unilateral_claim(MagicMock(), swap)
    assert "managed by" not in (err or "")


@pytest.mark.asyncio
@pytest.mark.parametrize("managed_by", ["anonymize", "external_payer"])
async def test_process_task_skips_managed_rows(db_session, db_engine, monkeypatch, managed_by):
    from contextlib import asynccontextmanager

    from sqlalchemy.ext.asyncio import async_sessionmaker

    from app.tasks import boltz_tasks

    swap = _row(managed_by=managed_by)
    db_session.add(swap)
    await db_session.commit()
    factory = async_sessionmaker(db_engine, expire_on_commit=False)

    @asynccontextmanager
    async def _ctx():
        async with factory() as s:
            yield s

    monkeypatch.setattr("app.core.database.get_db_context", _ctx)
    with patch("app.services.lnd_service.LNDService.send_payment_v2", new_callable=AsyncMock) as pay:
        result = await boltz_tasks._run_process_swap(str(swap.id))
    assert result == {"status": "skipped", "detail": f"managed_by:{managed_by}"}
    pay.assert_not_called()


# ── lockup from the chain ────────────────────────────────────────────


@pytest.mark.asyncio
async def test_lockup_comes_from_the_chain_when_boltz_cannot_be_asked():
    svc = BoltzSwapService()
    swap = _row(
        boltz_lockup_address="bcrt1pyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3qnswg0v",
        onchain_amount_sats=99_000,
    )
    fee_svc = MagicMock()
    fee_svc.get_address_utxos = AsyncMock(
        return_value=([{"txid": "aa" * 32, "value_sats": 5_000}, {"txid": "bb" * 32, "value_sats": 99_000}], None)
    )
    fee_svc.get_transaction_hex = AsyncMock(return_value=("0200lockup", None))
    with (
        patch.object(svc, "get_lockup_transaction", new_callable=AsyncMock, return_value=(None, "boltz down")),
        patch("app.services.mempool_fee_service.mempool_fee_service", fee_svc),
    ):
        hex_, err = await svc._lockup_tx_hex(swap, submarine=False)
    assert (hex_, err) == ("0200lockup", None)
    # The output closest to the expected amount, not the first one.
    fee_svc.get_transaction_hex.assert_awaited_once_with("bb" * 32)


@pytest.mark.asyncio
async def test_lockup_prefers_boltz_and_reports_both_failures():
    svc = BoltzSwapService()
    swap = _row(boltz_lockup_address="bcrt1pyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3qnswg0v")
    with patch.object(svc, "get_lockup_transaction", new_callable=AsyncMock, return_value=("0200boltz", None)):
        assert await svc._lockup_tx_hex(swap, submarine=False) == ("0200boltz", None)

    fee_svc = MagicMock()
    fee_svc.get_address_utxos = AsyncMock(return_value=([], None))
    with (
        patch.object(svc, "get_lockup_transaction", new_callable=AsyncMock, return_value=(None, "boltz down")),
        patch("app.services.mempool_fee_service.mempool_fee_service", fee_svc),
    ):
        hex_, err = await svc._lockup_tx_hex(swap, submarine=False)
    assert hex_ is None and "boltz down" in err and "no unspent output" in err


# ── swaps we paid are not given up ───────────────────────────────────


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("pay_status", "expected"),
    [("SUCCEEDED", True), ("IN_FLIGHT", True), ("FAILED", False), ("UNKNOWN", False), ("NOT_INITIATED", False)],
)
async def test_failed_while_paid_requires_our_payment(pay_status, expected):
    svc = BoltzSwapService()
    swap = _row(status=SwapStatus.FAILED, error_message="Max retries exceeded", lnd_payment_hash="cd" * 32)
    lnd = MagicMock()
    lnd.track_payment = AsyncMock(return_value=({"status": pay_status}, None))
    with patch("app.services.lnd_service.lnd_service", lnd):
        assert await svc._failed_while_paid(swap) is expected


@pytest.mark.asyncio
async def test_failed_while_paid_looks_the_payment_up_by_hash():
    """By hash, not in LND's last 100 payments: an older held payment counts."""
    svc = BoltzSwapService()
    swap = _row(status=SwapStatus.FAILED, error_message="Max retries exceeded", lnd_payment_hash="cd" * 32)
    lnd = MagicMock()
    lnd.track_payment = AsyncMock(return_value=({"status": "IN_FLIGHT"}, None))
    lnd.lookup_payment = AsyncMock(return_value=({"status": "UNKNOWN"}, None))
    with patch("app.services.lnd_service.lnd_service", lnd):
        assert await svc._failed_while_paid(swap) is True
    lnd.track_payment.assert_awaited_once_with("cd" * 32)
    lnd.lookup_payment.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(("pay_status", "expected"), [("SUCCEEDED", True), ("FAILED", False)])
async def test_the_payment_decides_not_the_recorded_reason(pay_status, expected):
    """A failed fallback attempt rewrites nothing that gates the next one:
    whatever the swap's error text, our settled payment makes the lockup ours."""
    svc = BoltzSwapService()
    swap = _row(status=SwapStatus.FAILED, error_message="claim script timed out (120s)", lnd_payment_hash="cd" * 32)
    lnd = MagicMock()
    lnd.track_payment = AsyncMock(return_value=({"status": pay_status}, None))
    with patch("app.services.lnd_service.lnd_service", lnd):
        assert await svc._failed_while_paid(swap) is expected


@pytest.mark.asyncio
async def test_a_failed_fallback_claim_can_be_retried(db_session):
    """The first attempt fails (Tor timeout); the second must still be allowed,
    and the recovery panel must still offer it."""
    from app.services.boltz_recovery import ACTION_UNILATERAL_CLAIM, classify_recovery_state

    svc = BoltzSwapService()
    swap = _row(status=SwapStatus.FAILED, error_message="Max retries exceeded", lnd_payment_hash="cd" * 32)
    db_session.add(swap)
    await db_session.commit()
    lnd = MagicMock()
    lnd.track_payment = AsyncMock(return_value=({"status": "SUCCEEDED"}, None))
    claim = AsyncMock(side_effect=[(None, "claim script timed out (120s)"), ("ab" * 32, None)])
    with (
        patch("app.services.lnd_service.lnd_service", lnd),
        patch.object(svc, "_lockup_tx_hex", new_callable=AsyncMock, return_value=("0200lockup", None)),
        patch.object(svc, "unilateral_claim", claim),
    ):
        txid, err = await svc.retry_unilateral_claim(db_session, swap)
        assert txid is None and "timed out" in err
        assert ACTION_UNILATERAL_CLAIM in classify_recovery_state(swap).actions
        txid, err = await svc.retry_unilateral_claim(db_session, swap)
    assert (txid, err) == ("ab" * 32, None)
    assert swap.status == SwapStatus.CLAIMED


@pytest.mark.asyncio
async def test_mark_failed_keeps_a_paid_swap(db_session, db_engine, monkeypatch):
    from contextlib import asynccontextmanager

    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import async_sessionmaker

    from app.tasks import boltz_tasks

    paid = _row(status=SwapStatus.INVOICE_PAID)
    unpaid = _row(status=SwapStatus.PAYING_INVOICE)
    db_session.add_all([paid, unpaid])
    await db_session.commit()
    factory = async_sessionmaker(db_engine, expire_on_commit=False)

    @asynccontextmanager
    async def _ctx():
        async with factory() as s:
            yield s

    monkeypatch.setattr("app.core.database.get_db_context", _ctx)
    for row in (paid, unpaid):
        await boltz_tasks._mark_swap_failed(str(row.id), "Max retries exceeded", keep_if_paid=True)

    async with factory() as s:
        got = {r.id: r for r in (await s.execute(select(BoltzSwap))).scalars()}
    assert got[paid.id].status == SwapStatus.INVOICE_PAID
    assert "fallback claim" in got[paid.id].error_message
    assert got[unpaid.id].status == SwapStatus.FAILED


def test_recovery_panel_offers_the_fallback_claim_when_boltz_went_silent():
    from app.services.boltz_recovery import ACTION_UNILATERAL_CLAIM, classify_recovery_state

    swap = _row(status=SwapStatus.FAILED, error_message="Max retries exceeded")
    hint = classify_recovery_state(swap)
    assert hint.headline == "The swap service stopped answering"
    assert ACTION_UNILATERAL_CLAIM in hint.actions


# ── fee rate and sign-only mode ──────────────────────────────────────


def _spawn_capturing(captured: dict, event: dict):
    proc = MagicMock()
    proc.returncode = 0

    async def _communicate(input=None):  # noqa: A002
        captured.update(json.loads(input.decode()))
        return json.dumps(event).encode(), b""

    proc.communicate = _communicate
    return AsyncMock(return_value=proc)


@pytest.mark.asyncio
async def test_wallet_claim_uses_a_current_fee_rate():
    svc = BoltzSwapService()
    swap = _row(
        boltz_refund_public_key_hex="02" + "ff" * 32,
        boltz_swap_tree_json={"claimLeaf": {}},
    )
    captured: dict = {}
    with (
        patch("app.services.boltz_service.CLAIM_SCRIPT_PATH") as path,
        patch("app.services.boltz_service.decrypt_field", side_effect=lambda x: x),
        patch.object(svc, "_wallet_fee_rate", new_callable=AsyncMock, return_value=12.0),
        patch("app.services.boltz_service.asyncio.create_subprocess_exec", _spawn_capturing(captured, {})),
        patch.object(svc, "_finish_boltz_script", new_callable=AsyncMock, return_value=("t", "h", None)),
    ):
        path.exists.return_value = True
        await svc.cooperative_claim(swap, _LOCKUP_HEX)
    assert captured["feeRate"] == 12.0
    assert captured["broadcast"] is True
    from app.services.swap_providers import endpoint_for_swap

    assert captured["boltzUrl"] == endpoint_for_swap(swap).base_url


@pytest.mark.asyncio
async def test_own_channel_claim_is_signed_only_and_never_relayed():
    svc = BoltzSwapService()
    swap = _row(
        boltz_refund_public_key_hex="02" + "ff" * 32,
        boltz_swap_tree_json={"claimLeaf": {}},
    )
    captured: dict = {}
    finish = AsyncMock(return_value=("t", "h", None))
    with (
        patch("app.services.boltz_service.CLAIM_SCRIPT_PATH") as path,
        patch("app.services.boltz_service.decrypt_field", side_effect=lambda x: x),
        patch.object(svc, "_wallet_fee_rate", new_callable=AsyncMock) as wallet_fee,
        patch("app.services.boltz_service.asyncio.create_subprocess_exec", _spawn_capturing(captured, {})),
        patch.object(svc, "_finish_boltz_script", finish),
    ):
        path.exists.return_value = True
        await svc.cooperative_claim_with_hex(
            swap,
            _LOCKUP_HEX,
            publish_via_lnd=False,
            broadcast=False,
            boltz_url="http://operator.onion/v2",
            socks_proxy="socks5://u:p@127.0.0.1:9051",
            fee_rate_sat_vb=4.0,
        )
    assert captured["boltzUrl"] == "http://operator.onion/v2"
    assert captured["socksProxy"] == "socks5://u:p@127.0.0.1:9051"
    assert captured["broadcast"] is False
    assert captured["feeRate"] == 4.0
    wallet_fee.assert_not_called()
    assert finish.await_args.kwargs["publish_via_lnd"] is False


@pytest.mark.asyncio
async def test_own_channel_refund_never_asks_the_wallets_boltz():
    svc = BoltzSwapService()
    swap = _row(
        boltz_swap_tree_json={"claimLeaf": {}},
        boltz_claim_public_key_hex="02" + "ee" * 32,
        claim_public_key_hex="02" + "cd" * 32,
        timeout_block_height=800_000,
    )
    captured: dict = {}
    with (
        patch("app.services.boltz_service.REFUND_SCRIPT_PATH") as path,
        patch("app.services.boltz_service.decrypt_field", side_effect=lambda x: x),
        patch.object(svc, "get_submarine_lockup_transaction", new_callable=AsyncMock) as boltz_lookup,
        patch.object(svc, "get_submarine_swap_info", new_callable=AsyncMock) as boltz_info,
        patch("app.services.boltz_service.asyncio.create_subprocess_exec", _spawn_capturing(captured, {})),
        patch.object(svc, "_finish_boltz_script", new_callable=AsyncMock, return_value=("t", "h", None)) as finish,
    ):
        path.exists.return_value = True
        txid, tx_hex, err = await svc.refund_submarine_with_hex(
            swap,
            mode="unilateral",
            refund_address="bcrt1prefund",
            current_block_height=800_010,
            lockup_tx_hex=_LOCKUP_HEX,
            broadcast=False,
            boltz_url="http://operator.onion/v2",
            socks_proxy="socks5://u:p@127.0.0.1:9050",
        )
    assert (txid, tx_hex, err) == ("t", "h", None)
    boltz_lookup.assert_not_called()
    boltz_info.assert_not_called()
    assert captured["broadcast"] is False
    assert captured["currentBlockHeight"] == 800_010
    assert finish.await_args.kwargs["publish_via_lnd"] is False


@pytest.mark.asyncio
@pytest.mark.real_chain_lookups
async def test_wallet_fee_rate_is_clamped_and_optional():
    svc = BoltzSwapService()
    fee_svc = MagicMock()
    fee_svc.get_fee_for_priority = AsyncMock(return_value=10_000_000)
    with patch("app.services.mempool_fee_service.mempool_fee_service", fee_svc):
        capped = await svc._wallet_fee_rate()
    from app.services.boltz_service import WALLET_SWAP_TX_MAX_FEE_SATS, WALLET_SWAP_TX_MAX_VBYTES

    # The fee stays under the claim output check's 25,000-sat allowance.
    assert capped == WALLET_SWAP_TX_MAX_FEE_SATS / WALLET_SWAP_TX_MAX_VBYTES
    assert capped * WALLET_SWAP_TX_MAX_VBYTES < 25_000
    fee_svc.get_fee_for_priority = AsyncMock(return_value=40)
    with patch("app.services.mempool_fee_service.mempool_fee_service", fee_svc):
        assert await svc._wallet_fee_rate() == 40.0
    fee_svc.get_fee_for_priority = AsyncMock(return_value=None)
    with patch("app.services.mempool_fee_service.mempool_fee_service", fee_svc):
        assert await svc._wallet_fee_rate() is None


# ── availability ─────────────────────────────────────────────────────


@pytest.mark.asyncio
@pytest.mark.real_chain_lookups
@pytest.mark.parametrize(
    ("info", "err", "expected"),
    [
        ({"min": 1, "max": 9, "fees_percentage": 0.5, "fees_miner_lockup": 1, "fees_miner_claim": 1}, None, True),
        (
            {"min": 1, "max": 9, "fees_percentage": 0.5, "fees_miner_lockup": 1, "fees_miner_claim": 1, "stale": True},
            None,
            False,
        ),
        (None, "down", False),
    ],
)
async def test_boltz_available_means_answering_now(info, err, expected):
    from app.api import channel_mix

    with patch(
        "app.services.boltz_service.boltz_service.get_reverse_pair_info",
        new_callable=AsyncMock,
        return_value=(info, err),
    ):
        assert await channel_mix._resolve_boltz_available() is expected


@pytest.mark.asyncio
@pytest.mark.real_chain_lookups
async def test_tip_for_timeout_check_prefers_the_cached_tip():
    svc = BoltzSwapService()
    fee_svc = MagicMock()
    fee_svc.cached_tip_height = 900_000
    fee_svc.get_block_tip_height = AsyncMock()
    with patch("app.services.mempool_fee_service.mempool_fee_service", fee_svc):
        assert await svc._tip_height_for_check() == 900_000
    fee_svc.get_block_tip_height.assert_not_called()
    fee_svc.cached_tip_height = None
    fee_svc.get_block_tip_height = AsyncMock(return_value=(None, "down"))
    with patch("app.services.mempool_fee_service.mempool_fee_service", fee_svc):
        assert await svc._tip_height_for_check() is None


# ── the preimage waits for a real lockup ─────────────────────────────

_LOCKUP_HEX = (
    "02000000"
    + "01"
    + "11" * 32
    + "00000000"
    + "00"
    + "fdffffff"
    + "01"
    + (99_000).to_bytes(8, "little").hex()
    + "22"
    + "5120"
    + "22" * 32  # pays the lockup address below
    + "00000000"
)


def _lockup_txid() -> str:
    from app.services.anonymize.txpolicy import compute_txid_from_hex

    return compute_txid_from_hex(_LOCKUP_HEX)


@pytest.mark.asyncio
@pytest.mark.real_chain_lookups
@pytest.mark.parametrize(
    ("utxos", "err", "expect"),
    [
        ([{"txid": "LOCKUP", "value_sats": 99_000, "confirmed": True}], None, None),
        ([{"txid": "LOCKUP", "value_sats": 99_000, "confirmed": False}], None, "waiting for the lockup to confirm"),
        ([{"txid": "LOCKUP", "value_sats": 99_000}], None, "waiting for the lockup to confirm"),  # no field: wait
        ([{"txid": "LOCKUP", "value_sats": 70_000, "confirmed": True}], None, "no unspent lockup"),  # short-funded
        (
            [{"txid": "ff" * 32, "value_sats": 99_000, "confirmed": True}],
            None,
            "no unspent lockup",
        ),  # not the tx we'd spend
        ([], None, "no unspent lockup"),  # made up, or already refunded
        (None, "electrum down", "cannot check the lockup"),
    ],
)
async def test_reverse_lockup_must_be_on_chain_in_full(utxos, err, expect):
    svc = BoltzSwapService()
    swap = _row(
        boltz_lockup_address="bcrt1pyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3qnswg0v",
        onchain_amount_sats=99_000,
    )
    if utxos:
        utxos = [{**u, "txid": _lockup_txid() if u["txid"] == "LOCKUP" else u["txid"]} for u in utxos]
    fee_svc = MagicMock()
    fee_svc.get_address_utxos = AsyncMock(return_value=(utxos, err))
    with patch("app.services.mempool_fee_service.mempool_fee_service", fee_svc):
        problem = await svc._reverse_lockup_problem(swap, _LOCKUP_HEX)
    assert problem is None if expect is None else expect in problem


@pytest.mark.asyncio
async def test_no_cooperative_claim_until_the_lockup_checks_out(db_session):
    """Revealing the preimage for a lockup the chain does not show would let
    Boltz settle our payment for nothing."""
    svc = BoltzSwapService()
    swap = _row(
        status=SwapStatus.CLAIMING,
        boltz_lockup_address="bcrt1pyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3qnswg0v",
        onchain_amount_sats=99_000,
    )
    db_session.add(swap)
    await db_session.commit()
    with (
        patch.object(
            svc,
            "get_swap_status_from_boltz",
            new_callable=AsyncMock,
            return_value=("transaction.mempool", {"status": "transaction.mempool"}, None),
        ),
        patch.object(svc, "get_lockup_transaction", new_callable=AsyncMock, return_value=(_LOCKUP_HEX, None)),
        patch.object(
            svc,
            "_reverse_lockup_problem",
            new_callable=AsyncMock,
            return_value="the chain shows no unspent lockup of at least 99000 sats",
        ),
        patch.object(svc, "cooperative_claim", new_callable=AsyncMock) as claim,
    ):
        _swap, err = await svc.advance_swap(db_session, swap)
        txid, retry_err = await svc.retry_cooperative_claim(db_session, swap)
    claim.assert_not_called()
    assert "no unspent lockup" in err and txid is None and "no unspent lockup" in retry_err


@pytest.mark.asyncio
@pytest.mark.real_chain_lookups
async def test_an_unconfirmed_lockup_waits_without_an_error(db_session):
    """The cooperative claim hands the provider our preimage. On a lockup
    still in the mempool it could settle our payment and then replace the
    lockup, so the claim waits for a confirmation: no claim, no error."""
    svc = BoltzSwapService()
    swap = _row(
        status=SwapStatus.CLAIMING,
        boltz_lockup_address="bcrt1pyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3qnswg0v",
        onchain_amount_sats=99_000,
    )
    db_session.add(swap)
    await db_session.commit()
    fee_svc = MagicMock()
    fee_svc.get_address_utxos = AsyncMock(
        return_value=([{"txid": _lockup_txid(), "value_sats": 99_000, "confirmed": False}], None)
    )
    fee_svc.optional_verify_tx = AsyncMock(return_value=None)
    with (
        patch("app.services.mempool_fee_service.mempool_fee_service", fee_svc),
        patch.object(svc, "_claim_tip_height", new_callable=AsyncMock, return_value=800_000),
        patch.object(
            svc,
            "get_swap_status_from_boltz",
            new_callable=AsyncMock,
            return_value=("transaction.mempool", {"status": "transaction.mempool"}, None),
        ),
        patch.object(svc, "get_lockup_transaction", new_callable=AsyncMock, return_value=(_LOCKUP_HEX, None)),
        patch.object(svc, "cooperative_claim", new_callable=AsyncMock) as claim,
    ):
        got, err = await svc.advance_swap(db_session, swap)
        claim.assert_not_called()
        assert err is None and got.status == SwapStatus.CLAIMING and not got.error_message
        # The operator's retry button says why instead of claiming.
        txid, retry_err = await svc.retry_cooperative_claim(db_session, swap)
        assert txid is None and "confirm" in retry_err
        claim.assert_not_called()
        # The fallback claim (no provider) does not wait for a confirmation.
        assert await svc._reverse_lockup_problem(swap, _LOCKUP_HEX, require_full_amount=False) is None
        # Confirmed: the cooperative claim runs.
        fee_svc.get_address_utxos = AsyncMock(
            return_value=([{"txid": _lockup_txid(), "value_sats": 99_000, "confirmed": True}], None)
        )
        claim.return_value = ("cd" * 32, None)
        got, err = await svc.advance_swap(db_session, swap)
    claim.assert_awaited_once()
    assert err is None and got.status == SwapStatus.CLAIMED


@pytest.mark.asyncio
async def test_recovery_drives_externally_paid_swaps_without_paying_them(db_session):
    """An externally paid swap: nothing pays it from our node,
    but recovery keeps driving it (to the claim, and to completed)."""
    from app.services.boltz_service import MANAGED_BY_EXTERNAL_PAYER

    svc = BoltzSwapService()
    waiting = _row(boltz_swap_id="ext-created", managed_by=MANAGED_BY_EXTERNAL_PAYER)
    claimed = _row(boltz_swap_id="ext-claimed", managed_by=MANAGED_BY_EXTERNAL_PAYER, status=SwapStatus.CLAIMED)
    db_session.add_all([waiting, claimed])
    await db_session.commit()

    delay = MagicMock()
    with (
        patch("app.tasks.boltz_tasks.process_boltz_swap.delay", delay),
        patch.object(svc, "advance_swap", new_callable=AsyncMock, return_value=(None, None)) as advance,
    ):
        results = await svc.recover_pending_swaps(db_session)

    delay.assert_not_called()
    assert sorted(r["boltz_swap_id"] for r in results) == ["ext-claimed", "ext-created"]
    assert advance.await_count == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("managed_by", ["anonymize", "external_payer"])
async def test_running_out_of_retries_never_fails_a_managed_swap(db_session, db_engine, monkeypatch, managed_by):
    from contextlib import asynccontextmanager

    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import async_sessionmaker

    from app.tasks import boltz_tasks

    row = _row(managed_by=managed_by)
    db_session.add(row)
    await db_session.commit()
    factory = async_sessionmaker(db_engine, expire_on_commit=False)

    @asynccontextmanager
    async def _ctx():
        async with factory() as s:
            yield s

    monkeypatch.setattr("app.core.database.get_db_context", _ctx)
    await boltz_tasks._mark_swap_failed(str(row.id), "Max retries exceeded", keep_if_paid=True)
    async with factory() as s:
        got = (await s.execute(select(BoltzSwap).where(BoltzSwap.id == row.id))).scalar_one()
    assert got.status == SwapStatus.CREATED


def test_a_skipped_swap_is_not_retried(monkeypatch):
    from app.tasks import boltz_tasks

    monkeypatch.setattr(boltz_tasks, "_run_async", lambda coro: (coro.close(), {"status": "skipped"})[1])
    task = boltz_tasks.process_boltz_swap
    retry = MagicMock(side_effect=AssertionError("a skipped swap must not be retried"))
    monkeypatch.setattr(task, "retry", retry)
    assert task.run("00000000-0000-0000-0000-000000000001") == {"status": "skipped"}


@pytest.mark.asyncio
@pytest.mark.real_chain_lookups
async def test_the_fallback_claim_takes_a_short_lockup_but_not_a_spent_one():
    """By the fallback claim our payment may be settled already: what is in
    the lockup is better claimed than left. A spent lockup is still refused."""
    svc = BoltzSwapService()
    swap = _row(
        boltz_lockup_address="bcrt1pyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3qnswg0v",
        onchain_amount_sats=99_000,
    )
    fee_svc = MagicMock()
    with patch("app.services.mempool_fee_service.mempool_fee_service", fee_svc):
        fee_svc.get_address_utxos = AsyncMock(return_value=([{"txid": _lockup_txid(), "value_sats": 70_000}], None))
        assert await svc._reverse_lockup_problem(swap, _LOCKUP_HEX, require_full_amount=False) is None
        assert await svc._reverse_lockup_problem(swap, _LOCKUP_HEX) is not None
        fee_svc.get_address_utxos = AsyncMock(return_value=([], None))
        assert "no unspent lockup" in await svc._reverse_lockup_problem(swap, _LOCKUP_HEX, require_full_amount=False)

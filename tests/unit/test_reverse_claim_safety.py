# SPDX-License-Identifier: MIT
"""H1 / H4: a reverse swap's claim when the provider may hold our preimage.

The cooperative claim request carries our preimage before the provider
co-signs. These tests drive the real ``advance_swap`` / retry paths, the
real lockup checks and the real claim-script plumbing; only the edges are
faked: the provider's status, the chain backend, our LND and the Node
subprocess (which records the mode it was asked for).
"""

from __future__ import annotations

import json
from typing import Any, Optional
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest

from app.core.encryption import encrypt_field
from app.models.boltz_swap import BoltzSwap, SwapStatus
from app.services.anonymize.txpolicy import compute_txid_from_hex
from app.services.boltz_service import PROVIDER_KEPT_PAYMENT_MARK, BoltzSwapService
from app.services.chain.electrum_protocol import address_to_script_pubkey

pytestmark = [pytest.mark.asyncio, pytest.mark.real_chain_lookups]

TIMEOUT = 850_000
LOCKUP_ADDR = "bcrt1plockup"
DEST = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"
PAY_HASH = "ab" * 32


def _tx(prev_txid_hex: str, value: int, spk: str = "51") -> str:
    """A minimal 1-in 1-out transaction spending ``prev_txid_hex``:0 to
    the output script ``spk``."""
    return (
        "02000000"
        + "01"
        + bytes.fromhex(prev_txid_hex)[::-1].hex()
        + "00000000"
        + "00"
        + "fdffffff"
        + "01"
        + value.to_bytes(8, "little").hex()
        + f"{len(spk) // 2:02x}"
        + spk
        + "00000000"
    )


DEST_SPK = address_to_script_pubkey(DEST, "regtest").hex()
LOCKUP_HEX = _tx("11" * 32, 99_000)
LOCKUP_TXID = compute_txid_from_hex(LOCKUP_HEX)
OUR_CLAIM_HEX = _tx(LOCKUP_TXID, 98_000, DEST_SPK)
OUR_CLAIM_TXID = compute_txid_from_hex(OUR_CLAIM_HEX)
# The provider's refund: spends the lockup, pays elsewhere.
REFUND_HEX = _tx(LOCKUP_TXID, 98_500)
REFUND_TXID = compute_txid_from_hex(REFUND_HEX)
# Our claim's output, spent onward from the destination.
ONWARD_HEX = _tx(OUR_CLAIM_TXID, 97_000)
ONWARD_TXID = compute_txid_from_hex(ONWARD_HEX)
OTHER_HEX = _tx("22" * 32, 98_000, DEST_SPK)
OTHER_TXID = compute_txid_from_hex(OTHER_HEX)


def _swap(**kw: Any) -> BoltzSwap:
    base: dict[str, Any] = dict(
        id=uuid4(),
        api_key_id=uuid4(),
        boltz_swap_id=f"rev-{uuid4().hex[:8]}",
        provider_id="test-provider",
        provider_base_url="http://boltz.test/v2",
        status=SwapStatus.CLAIMING,
        boltz_status="transaction.confirmed",
        invoice_amount_sats=100_000,
        onchain_amount_sats=99_000,
        destination_address=DEST,
        preimage_hex=encrypt_field("00" * 32),
        claim_private_key_hex=encrypt_field("11" * 32),
        boltz_refund_public_key_hex="03" + "ef" * 32,
        boltz_swap_tree_json={"claimLeaf": {}, "refundLeaf": {}},
        boltz_lockup_address=LOCKUP_ADDR,
        lnd_payment_hash=PAY_HASH,
        timeout_block_height=TIMEOUT,
        status_history=[],
    )
    base.update(kw)
    return BoltzSwap(**base)


class _Chain:
    """Our chain backend: UTXOs per address, raw transactions per txid."""

    def __init__(self) -> None:
        self.utxos: dict[str, list[dict]] = {}
        self.txs: dict[str, str] = {
            h_txid: h_hex
            for h_txid, h_hex in (
                (LOCKUP_TXID, LOCKUP_HEX),
                (OUR_CLAIM_TXID, OUR_CLAIM_HEX),
                (REFUND_TXID, REFUND_HEX),
                (ONWARD_TXID, ONWARD_HEX),
                (OTHER_TXID, OTHER_HEX),
            )
        }
        self.history: dict[str, list[str]] = {}
        self.down = False

    def lockup_spent_by(self, txid: str) -> None:
        self.utxos.pop(LOCKUP_ADDR, None)
        self.history[LOCKUP_ADDR] = [LOCKUP_TXID, txid]

    async def get_address_txids(self, address: str):
        if self.down:
            return None, "electrum down"
        return list(self.history.get(address, [])), None

    def lockup_unspent(self, *, confirmed: bool = True, value: int = 99_000) -> None:
        self.utxos[LOCKUP_ADDR] = [{"txid": LOCKUP_TXID, "vout": 0, "value_sats": value, "confirmed": confirmed}]

    async def get_address_utxos(self, address: str):
        if self.down:
            return None, "electrum down"
        return list(self.utxos.get(address, [])), None

    async def get_transaction_hex(self, txid: str):
        if self.down:
            return None, "electrum down"
        hex_ = self.txs.get(txid)
        return (hex_, None) if hex_ else (None, "not found")

    async def optional_verify_tx(self, _txid: str):
        return None


class _Node:
    """The claim subprocess: records each mode, answers from a script."""

    def __init__(self, *results: tuple[int, Optional[str]]) -> None:
        self.modes: list[str] = []
        self._results = list(results)

    async def __call__(self, _path, payload: dict, *, label: str, proxied: bool):
        self.modes.append(payload["mode"])
        code, txid = self._results.pop(0) if self._results else (1, None)
        if code != 0:
            return code, b"", b'{"error": "Boltz claim request failed (400)"}', None
        return 0, json.dumps({"event": "claim_broadcast_complete", "txid": txid}).encode(), b"", None


@pytest.fixture
def chain(monkeypatch):
    fake = _Chain()
    svc = MagicMock()
    svc.get_address_utxos = fake.get_address_utxos
    svc.get_transaction_hex = fake.get_transaction_hex
    svc.get_address_txids = fake.get_address_txids
    svc.optional_verify_tx = fake.optional_verify_tx
    monkeypatch.setattr("app.services.mempool_fee_service.mempool_fee_service", svc)
    return fake


def _service(*, tip: Optional[int], provider_status: Optional[str] = "transaction.confirmed") -> BoltzSwapService:
    svc = BoltzSwapService()
    svc._claim_tip_height = AsyncMock(return_value=tip)  # type: ignore[method-assign]
    svc._wallet_fee_rate = AsyncMock(return_value=None)  # type: ignore[method-assign]
    if provider_status is None:
        svc.get_swap_status_from_boltz = AsyncMock(return_value=(None, None, "provider unreachable"))  # type: ignore[method-assign]
        svc.get_lockup_transaction = AsyncMock(return_value=(None, "provider unreachable"))  # type: ignore[method-assign]
    else:
        svc.get_swap_status_from_boltz = AsyncMock(  # type: ignore[method-assign]
            return_value=(provider_status, {"status": provider_status}, None)
        )
        svc.get_lockup_transaction = AsyncMock(return_value=(LOCKUP_HEX, None))  # type: ignore[method-assign]
    return svc


def _lnd(monkeypatch, status: str, wallet_utxos: Optional[list] = None) -> AsyncMock:
    from app.services.lnd_service import lnd_service

    track = AsyncMock(return_value=({"status": status}, None))
    monkeypatch.setattr(lnd_service, "track_payment", track)
    monkeypatch.setattr(lnd_service, "list_unspent", AsyncMock(return_value=(wallet_utxos or [], None)))
    monkeypatch.setattr(lnd_service, "publish_transaction", AsyncMock(return_value=(True, None)))
    return track


async def _persist(db, swap: BoltzSwap) -> BoltzSwap:
    db.add(swap)
    await db.commit()
    return swap


# ── (a) minimum blocks left ──────────────────────────────────────────


async def test_close_to_the_timeout_the_claim_skips_the_provider(db_session, chain, monkeypatch):
    chain.lockup_unspent()
    _lnd(monkeypatch, "IN_FLIGHT")
    swap = await _persist(db_session, _swap())
    svc = _service(tip=TIMEOUT - 5)  # 5 < BOLTZ_CLAIM_MIN_BLOCKS_LEFT (12)
    node = _Node((0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        swap, err = await svc.advance_swap(db_session, swap)
    assert err is None
    assert node.modes == ["unilateral"]
    assert swap.status == SwapStatus.CLAIMED and swap.claim_txid == OUR_CLAIM_TXID
    assert not BoltzSwapService._preimage_maybe_revealed(_swap())  # the fresh row had not sent it


async def test_the_minimum_is_a_setting(db_session, chain, monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "boltz_claim_min_blocks_left", 30)
    chain.lockup_unspent()
    _lnd(monkeypatch, "IN_FLIGHT")
    swap = await _persist(db_session, _swap())
    svc = _service(tip=TIMEOUT - 20)
    node = _Node((0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        await svc.advance_swap(db_session, swap)
    assert node.modes == ["unilateral"]


async def test_far_from_the_timeout_the_claim_is_cooperative_and_recorded_first(db_session, chain, monkeypatch):
    chain.lockup_unspent()
    _lnd(monkeypatch, "IN_FLIGHT")
    swap = await _persist(db_session, _swap())
    svc = _service(tip=TIMEOUT - 100)
    node = _Node((0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        swap, err = await svc.advance_swap(db_session, swap)
    assert err is None and node.modes == ["cooperative"]
    assert any(e.get("event") == "cooperative_claim_sent" for e in swap.status_history)
    assert swap.lockup_txid == LOCKUP_TXID


async def test_at_the_timeout_with_the_preimage_never_sent_no_claim(db_session, chain, monkeypatch):
    chain.lockup_unspent()
    _lnd(monkeypatch, "IN_FLIGHT")
    swap = await _persist(db_session, _swap())
    svc = _service(tip=TIMEOUT)
    node = _Node()
    with patch.object(svc, "_run_node_script", node):
        swap, err = await svc.advance_swap(db_session, swap)
    assert node.modes == []
    assert swap.status == SwapStatus.CLAIMING and "timeout" in err


async def test_an_unknown_tip_sends_no_cooperative_claim(db_session, chain, monkeypatch):
    chain.lockup_unspent()
    _lnd(monkeypatch, "IN_FLIGHT")
    swap = await _persist(db_session, _swap())
    svc = _service(tip=None)
    node = _Node()
    with patch.object(svc, "_run_node_script", node):
        _swap_, err = await svc.advance_swap(db_session, swap)
    assert node.modes == [] and "not known" in err


# ── (b) after a cooperative attempt ──────────────────────────────────


async def test_a_refused_cooperative_claim_falls_back_in_the_same_tick(db_session, chain, monkeypatch):
    chain.lockup_unspent()
    _lnd(monkeypatch, "SUCCEEDED")  # the provider settled with our preimage
    swap = await _persist(db_session, _swap())
    svc = _service(tip=TIMEOUT - 100)
    node = _Node((1, None), (0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        swap, err = await svc.advance_swap(db_session, swap)
    assert node.modes == ["cooperative", "unilateral"]
    assert err is None and swap.status == SwapStatus.CLAIMED and swap.claim_txid == OUR_CLAIM_TXID


async def test_once_sent_every_later_tick_claims_without_the_provider(db_session, chain, monkeypatch):
    """Even far from the timeout, and even when the provider stops answering
    (its lockup tx then comes from our chain backend)."""
    chain.lockup_unspent()
    _lnd(monkeypatch, "IN_FLIGHT")
    swap = await _persist(
        db_session, _swap(status_history=[{"event": "cooperative_claim_sent"}], lockup_txid=LOCKUP_TXID)
    )
    svc = _service(tip=TIMEOUT - 100, provider_status=None)
    node = _Node((1, None), (0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        swap, err = await svc.advance_swap(db_session, swap)
        assert node.modes == ["unilateral"] and swap.status == SwapStatus.CLAIMING and err
        swap, err = await svc.advance_swap(db_session, swap)
    assert node.modes == ["unilateral", "unilateral"]
    assert swap.status == SwapStatus.CLAIMED and swap.claim_txid == OUR_CLAIM_TXID


async def test_once_sent_the_manual_cooperative_retry_claims_without_the_provider(db_session, chain, monkeypatch):
    chain.lockup_unspent()
    _lnd(monkeypatch, "IN_FLIGHT")
    swap = await _persist(db_session, _swap(status_history=[{"event": "cooperative_claim_sent"}]))
    svc = _service(tip=TIMEOUT - 100)
    node = _Node((0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        txid, err = await svc.retry_cooperative_claim(db_session, swap)
    assert node.modes == ["unilateral"] and txid == OUR_CLAIM_TXID and err is None


# ── (c) invoice.settled without our claim ────────────────────────────


async def test_settled_with_the_lockup_unspent_claims_it(db_session, chain, monkeypatch):
    chain.lockup_unspent(confirmed=False, value=90_000)  # SUCCEEDED: take what is there
    _lnd(monkeypatch, "SUCCEEDED")
    swap = await _persist(db_session, _swap(lockup_txid=LOCKUP_TXID))
    svc = _service(tip=TIMEOUT - 100, provider_status="invoice.settled")
    node = _Node((0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        swap, err = await svc.advance_swap(db_session, swap)
    assert node.modes == ["unilateral"]
    assert swap.status == SwapStatus.CLAIMED and swap.claim_txid == OUR_CLAIM_TXID


async def test_settled_with_the_lockup_spent_by_our_claim_completes(db_session, chain, monkeypatch):
    chain.utxos[DEST] = [{"txid": OUR_CLAIM_TXID, "vout": 0, "value_sats": 98_000, "confirmed": False}]
    _lnd(monkeypatch, "SUCCEEDED")
    swap = await _persist(db_session, _swap(lockup_txid=LOCKUP_TXID))
    svc = _service(tip=TIMEOUT - 100, provider_status="invoice.settled")
    with patch.object(svc, "_run_node_script", _Node()):
        swap, err = await svc.advance_swap(db_session, swap)
    assert err is None
    assert swap.status == SwapStatus.COMPLETED and swap.claim_txid == OUR_CLAIM_TXID


async def test_settled_with_the_lockup_spent_by_something_else_fails_with_an_alert(db_session, chain, monkeypatch):
    # The destination holds an unrelated output, which must not count.
    chain.utxos[DEST] = [{"txid": OTHER_TXID, "vout": 0, "value_sats": 98_000, "confirmed": True}]
    chain.lockup_spent_by(REFUND_TXID)
    _lnd(monkeypatch, "SUCCEEDED", wallet_utxos=[{"address": DEST, "outpoint": {"txid_str": OTHER_TXID}}])
    alert = AsyncMock()
    monkeypatch.setattr("app.services.alert_service.send_alert", alert)
    swap = await _persist(db_session, _swap(lockup_txid=LOCKUP_TXID))
    svc = _service(tip=TIMEOUT - 100, provider_status="invoice.settled")
    swap, err = await svc.advance_swap(db_session, swap)
    assert swap.status == SwapStatus.FAILED and swap.claim_txid is None
    assert swap.error_message.startswith(PROVIDER_KEPT_PAYMENT_MARK)
    alert.assert_awaited_once()
    assert alert.await_args.args[0] == "swap_provider_kept_payment"


async def test_settled_while_the_chain_cannot_be_asked_waits(db_session, chain, monkeypatch):
    chain.down = True
    _lnd(monkeypatch, "SUCCEEDED")
    swap = await _persist(db_session, _swap(lockup_txid=LOCKUP_TXID))
    svc = _service(tip=TIMEOUT - 100, provider_status="invoice.settled")
    swap, err = await svc.advance_swap(db_session, swap)
    assert swap.status == SwapStatus.CLAIMING and err


# ── (d) transaction.refunded ─────────────────────────────────────────


async def test_refunded_after_our_payment_succeeded_is_reported_honestly(db_session, chain, monkeypatch):
    chain.lockup_spent_by(REFUND_TXID)
    track = _lnd(monkeypatch, "SUCCEEDED")
    alert = AsyncMock()
    monkeypatch.setattr("app.services.alert_service.send_alert", alert)
    swap = await _persist(db_session, _swap(lockup_txid=LOCKUP_TXID))
    svc = _service(tip=TIMEOUT + 1, provider_status="transaction.refunded")
    swap, err = await svc.advance_swap(db_session, swap)
    track.assert_awaited_with(PAY_HASH)
    assert swap.status == SwapStatus.FAILED
    assert swap.error_message.startswith(PROVIDER_KEPT_PAYMENT_MARK)
    assert "channel balance" not in swap.error_message
    alert.assert_awaited_once()


async def test_refunded_after_our_payment_succeeded_claims_an_unspent_lockup(db_session, chain, monkeypatch):
    chain.lockup_unspent()
    _lnd(monkeypatch, "SUCCEEDED")
    swap = await _persist(db_session, _swap(lockup_txid=LOCKUP_TXID))
    svc = _service(tip=TIMEOUT - 3, provider_status="transaction.refunded")
    node = _Node((0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        swap, err = await svc.advance_swap(db_session, swap)
    assert node.modes == ["unilateral"]
    assert swap.status == SwapStatus.CLAIMED


async def test_refunded_while_our_payment_is_pending_waits(db_session, chain, monkeypatch):
    chain.lockup_spent_by(REFUND_TXID)
    _lnd(monkeypatch, "IN_FLIGHT")
    swap = await _persist(db_session, _swap(lockup_txid=LOCKUP_TXID))
    svc = _service(tip=TIMEOUT + 1, provider_status="transaction.refunded")
    swap, err = await svc.advance_swap(db_session, swap)
    assert swap.status == SwapStatus.CLAIMING
    assert "pending" in swap.error_message


async def test_refunded_with_the_lookup_failing_waits(db_session, chain, monkeypatch):
    from app.services.lnd_service import lnd_service

    monkeypatch.setattr(lnd_service, "track_payment", AsyncMock(return_value=(None, "LND down")))
    swap = await _persist(db_session, _swap())
    svc = _service(tip=TIMEOUT + 1, provider_status="transaction.refunded")
    swap, err = await svc.advance_swap(db_session, swap)
    assert swap.status == SwapStatus.CLAIMING and err == "LND down"


# ── H4: the manual script-path claim ─────────────────────────────────


@pytest.mark.parametrize(
    ("payment", "confirmed", "value", "claims"),
    [
        ("IN_FLIGHT", False, 99_000, False),  # unconfirmed: wait
        ("IN_FLIGHT", True, 90_000, False),  # short: refuse
        ("IN_FLIGHT", True, 99_000, True),
        ("SUCCEEDED", False, 90_000, True),  # the preimage is out: take what is there
    ],
)
async def test_manual_unilateral_claim_needs_full_and_confirmed_unless_paid(
    db_session, chain, monkeypatch, payment, confirmed, value, claims
):
    chain.lockup_unspent(confirmed=confirmed, value=value)
    _lnd(monkeypatch, payment)
    swap = await _persist(db_session, _swap())
    svc = _service(tip=TIMEOUT - 100)
    node = _Node((0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        txid, err = await svc.retry_unilateral_claim(db_session, swap)
    assert (txid == OUR_CLAIM_TXID) is claims
    assert node.modes == (["unilateral"] if claims else [])
    if not claims:
        assert err


async def test_manual_unilateral_claim_with_the_chain_down_only_once_paid(db_session, chain, monkeypatch):
    chain.down = True
    _lnd(monkeypatch, "IN_FLIGHT")
    swap = await _persist(db_session, _swap())
    svc = _service(tip=TIMEOUT - 100)
    node = _Node((0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        txid, err = await svc.retry_unilateral_claim(db_session, swap)
        assert txid is None and node.modes == []
        _lnd(monkeypatch, "SUCCEEDED")
        txid, err = await svc.retry_unilateral_claim(db_session, swap)
    assert txid == OUR_CLAIM_TXID


# ── review follow-ups ────────────────────────────────────────────────


async def test_settled_after_the_timeout_with_the_preimage_never_sent_does_not_claim(db_session, chain, monkeypatch):
    """A provider that never reported its lockup, then says "settled" after
    the timeout while our payment is still pending: a claim now would show
    it the preimage while it can refund, so none is made."""
    chain.lockup_unspent()
    _lnd(monkeypatch, "IN_FLIGHT")
    swap = await _persist(db_session, _swap(status=SwapStatus.INVOICE_PAID))
    svc = _service(tip=TIMEOUT + 3, provider_status="invoice.settled")
    node = _Node((0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        swap, err = await svc.advance_swap(db_session, swap)
    assert node.modes == []
    assert swap.status == SwapStatus.CLAIMING and swap.claim_txid is None and "timeout" in err


@pytest.mark.parametrize("provider_status", ["transaction.failed", "swap.expired", "invoice.expired", "weird.new"])
async def test_once_sent_any_provider_status_keeps_the_script_path_claim(
    db_session, chain, monkeypatch, provider_status
):
    chain.lockup_unspent()
    _lnd(monkeypatch, "IN_FLIGHT")
    swap = await _persist(
        db_session, _swap(status_history=[{"event": "cooperative_claim_sent"}], lockup_txid=LOCKUP_TXID)
    )
    svc = _service(tip=TIMEOUT - 100, provider_status=provider_status)
    node = _Node((0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        swap, err = await svc.advance_swap(db_session, swap)
    assert node.modes == ["unilateral"]
    assert swap.status == SwapStatus.CLAIMED and swap.claim_txid == OUR_CLAIM_TXID


@pytest.mark.parametrize(
    ("payment", "status", "kept"), [("SUCCEEDED", SwapStatus.FAILED, True), ("FAILED", SwapStatus.FAILED, False)]
)
async def test_a_provider_ending_a_claiming_swap_is_checked_against_lnd(
    db_session, chain, monkeypatch, payment, status, kept
):
    chain.lockup_spent_by(REFUND_TXID)
    _lnd(monkeypatch, payment)
    alert = AsyncMock()
    monkeypatch.setattr("app.services.alert_service.send_alert", alert)
    swap = await _persist(db_session, _swap(lockup_txid=LOCKUP_TXID))
    svc = _service(tip=TIMEOUT + 1, provider_status="swap.expired")
    swap, err = await svc.advance_swap(db_session, swap)
    assert swap.status == status
    assert swap.error_message.startswith(PROVIDER_KEPT_PAYMENT_MARK) is kept
    assert (alert.await_count == 1) is kept
    if not kept:
        assert "came back" in swap.error_message


async def test_settled_finds_our_claim_after_its_output_was_spent_onward(db_session, chain, monkeypatch):
    """Our claim broadcast but its txid was lost, and the destination output
    has since been spent: the lockup's history shows our claim."""
    chain.lockup_spent_by(OUR_CLAIM_TXID)
    chain.history[DEST] = [OUR_CLAIM_TXID, ONWARD_TXID]
    _lnd(monkeypatch, "SUCCEEDED")
    alert = AsyncMock()
    monkeypatch.setattr("app.services.alert_service.send_alert", alert)
    swap = await _persist(db_session, _swap(lockup_txid=LOCKUP_TXID))
    svc = _service(tip=TIMEOUT - 100, provider_status="invoice.settled")
    swap, err = await svc.advance_swap(db_session, swap)
    assert err is None
    assert swap.status == SwapStatus.COMPLETED and swap.claim_txid == OUR_CLAIM_TXID
    alert.assert_not_awaited()


async def test_a_spender_we_cannot_find_waits_instead_of_failing(db_session, chain, monkeypatch):
    chain.lockup_spent_by(REFUND_TXID)
    del chain.txs[REFUND_TXID]
    _lnd(monkeypatch, "SUCCEEDED")
    swap = await _persist(db_session, _swap(lockup_txid=LOCKUP_TXID))
    svc = _service(tip=TIMEOUT - 100, provider_status="invoice.settled")
    swap, err = await svc.advance_swap(db_session, swap)
    assert swap.status == SwapStatus.CLAIMING and err


async def test_provider_silent_and_our_lost_claim_spent_the_lockup_completes(db_session, chain, monkeypatch):
    chain.lockup_spent_by(OUR_CLAIM_TXID)
    _lnd(monkeypatch, "SUCCEEDED")
    swap = await _persist(
        db_session, _swap(status_history=[{"event": "cooperative_claim_sent"}], lockup_txid=LOCKUP_TXID)
    )
    svc = _service(tip=TIMEOUT - 100, provider_status=None)
    node = _Node()
    with patch.object(svc, "_run_node_script", node):
        swap, err = await svc.advance_swap(db_session, swap)
    assert node.modes == []
    assert swap.status == SwapStatus.COMPLETED and swap.claim_txid == OUR_CLAIM_TXID


@pytest.mark.parametrize(("left", "revealed", "claims"), [(2, False, False), (3, False, True), (1, True, True)])
async def test_no_first_reveal_in_the_last_blocks(db_session, chain, monkeypatch, left, revealed, claims):
    chain.lockup_unspent()
    _lnd(monkeypatch, "IN_FLIGHT")
    history = [{"event": "cooperative_claim_sent"}] if revealed else []
    swap = await _persist(db_session, _swap(status_history=history, lockup_txid=LOCKUP_TXID))
    svc = _service(tip=TIMEOUT - left)
    node = _Node((0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        swap, err = await svc.advance_swap(db_session, swap)
    assert node.modes == (["unilateral"] if claims else [])
    assert (swap.claim_txid == OUR_CLAIM_TXID) is claims

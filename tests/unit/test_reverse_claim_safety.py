# SPDX-License-Identifier: MIT
"""H1 / H4: a reverse swap's claim when the provider may hold our preimage.

The cooperative claim request carries our preimage before the provider
co-signs. These tests drive the real ``advance_swap`` / retry paths, the
real lockup checks and the real claim-script plumbing; only the edges are
faked: the provider's status, the chain backend, our LND and the Node
subprocess (which records the mode it was asked for).
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Optional
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest

from app.core.encryption import encrypt_field
from app.models.boltz_swap import BoltzSwap, SwapStatus
from app.services.anonymize.txpolicy import compute_txid_from_hex
from app.services.boltz_lockup_verify import ripemd160
from app.services.boltz_service import PROVIDER_KEPT_PAYMENT_MARK, BoltzSwapService
from app.services.chain.electrum_protocol import address_to_script_pubkey

pytestmark = [pytest.mark.asyncio, pytest.mark.real_chain_lookups]

TIMEOUT = 850_000
LOCKUP_ADDR = "bcrt1pyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3qnswg0v"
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
LOCKUP_SPK = "5120" + "22" * 32
LOCKUP_HEX = _tx("11" * 32, 99_000, LOCKUP_SPK)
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
        # Outpoint -> the transaction spending it (block or mempool).
        self.spends: dict[tuple[str, int], str] = {}
        self.confs: dict[str, int] = {}
        self.down = False
        self.outspend_down = False
        self.queried: list[str] = []

    def lockup_spent_by(self, txid: str) -> None:
        self.utxos.pop(LOCKUP_ADDR, None)
        self.spends[(LOCKUP_TXID, 0)] = txid

    async def get_outspend(self, txid: str, vout: int, address=None):
        if self.down or self.outspend_down:
            return None, "electrum down"
        spender = self.spends.get((txid, vout))
        return {"spent": spender is not None, "txid": spender}, None

    async def get_transaction_confirmations(self, txid: str):
        if self.down:
            return None, "electrum down"
        if txid not in self.txs:
            return None, "not found"
        return {"txid": txid, "confirmations": self.confs.get(txid, 0)}, None

    def lockup_unspent(self, *, confirmed: bool = True, value: int = 99_000) -> None:
        self.utxos[LOCKUP_ADDR] = [{"txid": LOCKUP_TXID, "vout": 0, "value_sats": value, "confirmed": confirmed}]

    async def get_address_utxos(self, address: str):
        self.queried.append(address)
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
    svc.get_outspend = fake.get_outspend
    svc.get_transaction_confirmations = fake.get_transaction_confirmations
    svc.optional_verify_tx = fake.optional_verify_tx
    svc.optional_confirmations = AsyncMock(return_value=None)
    monkeypatch.setattr("app.services.mempool_fee_service.mempool_fee_service", svc)
    fake.svc = svc  # type: ignore[attr-defined]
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


@pytest.mark.parametrize(("confs", "status"), [(0, SwapStatus.CLAIMED), (3, SwapStatus.COMPLETED)])
async def test_settled_with_the_lockup_spent_by_our_claim_records_it(db_session, chain, monkeypatch, confs, status):
    """Found claim: recorded; complete only once buried (3 confirmations)."""
    chain.lockup_spent_by(OUR_CLAIM_TXID)
    chain.confs[OUR_CLAIM_TXID] = confs
    _lnd(monkeypatch, "SUCCEEDED")
    swap = await _persist(db_session, _swap(lockup_txid=LOCKUP_TXID))
    svc = _service(tip=TIMEOUT - 100, provider_status="invoice.settled")
    with patch.object(svc, "_run_node_script", _Node()):
        swap, err = await svc.advance_swap(db_session, swap)
    assert err is None
    assert swap.status == status and swap.claim_txid == OUR_CLAIM_TXID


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
    chain.spends[(OUR_CLAIM_TXID, 0)] = ONWARD_TXID
    chain.confs[OUR_CLAIM_TXID] = 3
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
        assert swap.status == SwapStatus.CLAIMED and swap.claim_txid == OUR_CLAIM_TXID
        chain.confs[OUR_CLAIM_TXID] = 3
        swap, err = await svc.advance_swap(db_session, swap)
    assert swap.status == SwapStatus.COMPLETED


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


# ── CLAIMED swaps, stale lockups, the manual claim ───────────────────

VANISHED_TXID = "ab" * 32


def _claimed(**kw: Any) -> BoltzSwap:
    from datetime import datetime, timedelta, timezone

    swap = _swap(status=SwapStatus.CLAIMED, lockup_txid=LOCKUP_TXID, **kw)
    swap.claim_broadcast_at = datetime.now(timezone.utc) - timedelta(hours=2)
    return swap


@pytest.mark.parametrize("provider_status", ["swap.expired", "transaction.refunded"])
async def test_an_unconfirmed_claim_past_the_timeout_stays_claimed(db_session, chain, monkeypatch, provider_status):
    """Our claim spends the lockup but is unconfirmed past the timeout: the
    provider's refund could still replace it, so no COMPLETED yet."""
    chain.lockup_spent_by(OUR_CLAIM_TXID)
    _lnd(monkeypatch, "SUCCEEDED")
    swap = await _persist(db_session, _claimed(claim_txid=OUR_CLAIM_TXID))
    svc = _service(tip=TIMEOUT + 2, provider_status=provider_status)
    swap, err = await svc.advance_swap(db_session, swap)
    assert swap.status == SwapStatus.CLAIMED and swap.claim_txid == OUR_CLAIM_TXID
    chain.confs[OUR_CLAIM_TXID] = 3
    swap, err = await svc.advance_swap(db_session, swap)
    assert swap.status == SwapStatus.COMPLETED


async def test_a_recorded_claim_that_is_not_the_actual_spender_does_not_count(db_session, chain, monkeypatch):
    """Our recorded claim is fetchable and spends the lockup to us, but the
    provider's refund replaced it: the actual spender decides."""
    chain.lockup_spent_by(REFUND_TXID)
    chain.confs[OUR_CLAIM_TXID] = 5  # a stale view of the replaced claim
    _lnd(monkeypatch, "SUCCEEDED")
    alert = AsyncMock()
    monkeypatch.setattr("app.services.alert_service.send_alert", alert)
    swap = await _persist(db_session, _claimed(claim_txid=OUR_CLAIM_TXID))
    svc = _service(tip=TIMEOUT + 2, provider_status="swap.expired")
    swap, err = await svc.advance_swap(db_session, swap)
    assert swap.status == SwapStatus.FAILED
    assert swap.error_message.startswith(PROVIDER_KEPT_PAYMENT_MARK)
    alert.assert_awaited_once()


@pytest.mark.parametrize("provider_status", ["transaction.refunded", "swap.expired", "transaction.confirmed"])
async def test_a_vanished_claim_is_made_again(db_session, chain, monkeypatch, provider_status):
    """Our claim left the mempool (not in our backend's view) while the
    lockup is confirmed and unspent: cleared and claimed again by the
    script path, whatever the provider reports."""
    chain.lockup_unspent()
    _lnd(monkeypatch, "SUCCEEDED")
    swap = await _persist(db_session, _claimed(claim_txid=VANISHED_TXID))
    svc = _service(tip=TIMEOUT - 20, provider_status=provider_status)
    node = _Node((0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        swap, err = await svc.advance_swap(db_session, swap)
    assert node.modes == ["unilateral"]
    assert swap.status == SwapStatus.CLAIMED and swap.claim_txid == OUR_CLAIM_TXID
    assert any(e.get("event") == "claim_vanished" for e in swap.status_history)


async def test_a_just_broadcast_claim_is_given_time_to_show_up(db_session, chain, monkeypatch):
    from datetime import datetime, timezone

    chain.lockup_unspent()
    _lnd(monkeypatch, "SUCCEEDED")
    swap = _claimed(claim_txid=VANISHED_TXID)
    swap.claim_broadcast_at = datetime.now(timezone.utc)
    swap = await _persist(db_session, swap)
    svc = _service(tip=TIMEOUT - 20, provider_status="transaction.confirmed")
    node = _Node((0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        swap, err = await svc.advance_swap(db_session, swap)
    assert node.modes == [] and swap.claim_txid == VANISHED_TXID


@pytest.mark.parametrize(
    ("left", "payment", "claims"),
    [(2, "IN_FLIGHT", False), (-1, "IN_FLIGHT", False), (2, "SUCCEEDED", True), (3, "IN_FLIGHT", True)],
)
async def test_the_manual_claim_makes_no_first_reveal_in_the_last_blocks(
    db_session, chain, monkeypatch, left, payment, claims
):
    chain.lockup_unspent()
    _lnd(monkeypatch, payment)
    swap = await _persist(db_session, _swap())
    svc = _service(tip=TIMEOUT - left)
    node = _Node((0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        txid, err = await svc.retry_unilateral_claim(db_session, swap, btc_tip_height=TIMEOUT - left)
    assert (txid == OUR_CLAIM_TXID) is claims
    if not claims:
        assert node.modes == [] and "first claim" in err


@pytest.mark.parametrize("left", [2, 0, -5])
async def test_the_recovery_panel_offers_no_first_claim_in_the_last_blocks(left):
    from app.services.boltz_recovery import ACTION_UNILATERAL_CLAIM, classify_recovery_state

    hint = classify_recovery_state(_swap(), btc_tip_height=TIMEOUT - left)
    assert ACTION_UNILATERAL_CLAIM not in hint.actions
    assert "payment" in hint.detail and "comes back" in hint.detail
    hint = classify_recovery_state(_swap(), btc_tip_height=TIMEOUT - 4)
    assert hint.actions == (ACTION_UNILATERAL_CLAIM,)


async def test_a_stale_lockup_txid_is_refreshed_and_claimed(db_session, chain, monkeypatch):
    """The recorded lockup txid is gone (reorg, or a re-broadcast lockup);
    the lockup at the address under its new txid is claimed."""
    chain.lockup_unspent()
    _lnd(monkeypatch, "SUCCEEDED")
    swap = await _persist(db_session, _swap(lockup_txid="cd" * 32))
    svc = _service(tip=TIMEOUT - 100, provider_status="invoice.settled")
    node = _Node((0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        swap, err = await svc.advance_swap(db_session, swap)
    assert swap.lockup_txid == LOCKUP_TXID
    assert node.modes == ["unilateral"] and swap.claim_txid == OUR_CLAIM_TXID


async def test_a_tx_spending_another_output_of_the_lockup_tx_is_not_our_claim(db_session, chain, monkeypatch):
    """With the outspend lookup down, a destination output whose transaction
    spends a different output of the lockup transaction does not count."""
    crafted = _tx(LOCKUP_TXID, 1_000, DEST_SPK)
    # Input vout sits after version (8 hex), count (2) and prev txid (64).
    crafted = crafted[:74] + (1).to_bytes(4, "little").hex() + crafted[82:]
    crafted_txid = compute_txid_from_hex(crafted)
    chain.txs[crafted_txid] = crafted
    chain.utxos[DEST] = [{"txid": crafted_txid, "vout": 0, "value_sats": 1_000, "confirmed": True}]
    chain.outspend_down = True
    _lnd(monkeypatch, "SUCCEEDED")
    swap = await _persist(db_session, _swap(lockup_txid=LOCKUP_TXID))
    svc = _service(tip=TIMEOUT - 100, provider_status="invoice.settled")
    swap, err = await svc.advance_swap(db_session, swap)
    assert swap.claim_txid is None and swap.status == SwapStatus.CLAIMING and err


async def test_settled_with_no_lockup_on_record_is_flagged_for_review(db_session, chain, monkeypatch):
    _lnd(monkeypatch, "SUCCEEDED")
    alert = AsyncMock()
    monkeypatch.setattr("app.services.alert_service.send_alert", alert)
    swap = await _persist(db_session, _swap(status=SwapStatus.INVOICE_PAID))
    svc = _service(tip=TIMEOUT - 100, provider_status="invoice.settled")
    svc.get_lockup_transaction = AsyncMock(return_value=(None, "gone"))  # type: ignore[method-assign]
    swap, err = await svc.advance_swap(db_session, swap)
    assert swap.status == SwapStatus.FAILED and swap.error_message.startswith("This swap needs review:")
    alert.assert_awaited_once()


async def test_esplora_outspend_and_electrum_history_scan():
    from app.services.chain.electrum import ElectrumChainBackend
    from app.services.chain.mempool_http import MempoolHttpBackend

    http = MempoolHttpBackend.__new__(MempoolHttpBackend)
    http._request = AsyncMock(return_value=({"spent": True, "txid": OUR_CLAIM_TXID}, None))  # type: ignore[method-assign]
    assert await http.get_outspend(LOCKUP_TXID, 0) == ({"spent": True, "txid": OUR_CLAIM_TXID}, None)
    http._request.assert_awaited_once_with(f"/api/tx/{LOCKUP_TXID}/outspend/0")

    el = ElectrumChainBackend.__new__(ElectrumChainBackend)
    el._network = "regtest"

    async def _rpc(method, params=None):
        if method == "blockchain.scripthash.get_history":
            return [{"tx_hash": LOCKUP_TXID}, {"tx_hash": OTHER_TXID}, {"tx_hash": OUR_CLAIM_TXID}], None
        vins = {OTHER_TXID: [{"txid": LOCKUP_TXID, "vout": 1}], OUR_CLAIM_TXID: [{"txid": LOCKUP_TXID, "vout": 0}]}
        return {"vin": vins[params[0]]}, None

    el._request_or_error = _rpc  # type: ignore[method-assign]
    assert await el.get_outspend(LOCKUP_TXID, 0, LOCKUP_ADDR) == ({"spent": True, "txid": OUR_CLAIM_TXID}, None)
    assert await el.get_outspend(LOCKUP_TXID, 2, LOCKUP_ADDR) == ({"spent": False, "txid": None}, None)


# ── settled CLAIMED swaps, reorged lockups, dust, Electrum privacy ───

LOCKUP2_HEX = _tx("33" * 32, 99_000, LOCKUP_SPK)
LOCKUP2_TXID = compute_txid_from_hex(LOCKUP2_HEX)


@pytest.mark.parametrize(("confs", "status"), [(0, SwapStatus.CLAIMED), (3, SwapStatus.COMPLETED)])
async def test_settled_with_our_claim_completes_only_once_buried(db_session, chain, monkeypatch, confs, status):
    chain.lockup_spent_by(OUR_CLAIM_TXID)
    chain.confs[OUR_CLAIM_TXID] = confs
    _lnd(monkeypatch, "SUCCEEDED")
    swap = await _persist(db_session, _claimed(claim_txid=OUR_CLAIM_TXID))
    svc = _service(tip=TIMEOUT - 1, provider_status="invoice.settled")
    swap, err = await svc.advance_swap(db_session, swap)
    assert swap.status == status and swap.claim_txid == OUR_CLAIM_TXID


async def test_settled_after_our_claim_was_replaced_by_the_refund_is_not_complete(db_session, chain, monkeypatch):
    chain.lockup_spent_by(REFUND_TXID)
    _lnd(monkeypatch, "SUCCEEDED")
    alert = AsyncMock()
    monkeypatch.setattr("app.services.alert_service.send_alert", alert)
    swap = await _persist(db_session, _claimed(claim_txid=OUR_CLAIM_TXID))
    svc = _service(tip=TIMEOUT + 1, provider_status="invoice.settled")
    swap, err = await svc.advance_swap(db_session, swap)
    assert swap.status == SwapStatus.FAILED
    assert swap.error_message.startswith(PROVIDER_KEPT_PAYMENT_MARK)


class _HexNode(_Node):
    def __init__(self, *results):
        super().__init__(*results)
        self.lockup_hexes: list[str] = []

    async def __call__(self, path, payload, *, label, proxied):
        self.lockup_hexes.append(payload["lockupTxHex"])
        return await super().__call__(path, payload, label=label, proxied=proxied)


async def test_a_reorged_lockup_under_a_claimed_swap_is_claimed_again(db_session, chain, monkeypatch):
    """A reorg removed the recorded lockup (and our claim with it); the
    provider's lockup is now another transaction at the same address. The
    claim is made again, on that lockup."""
    del chain.txs[LOCKUP_TXID]
    del chain.txs[OUR_CLAIM_TXID]
    chain.txs[LOCKUP2_TXID] = LOCKUP2_HEX
    chain.utxos[LOCKUP_ADDR] = [{"txid": LOCKUP2_TXID, "vout": 0, "value_sats": 99_000, "confirmed": True}]
    _lnd(monkeypatch, "SUCCEEDED")
    swap = await _persist(db_session, _claimed(claim_txid=OUR_CLAIM_TXID))
    svc = _service(tip=TIMEOUT - 20, provider_status="transaction.confirmed")
    svc.get_lockup_transaction = AsyncMock(return_value=(LOCKUP_HEX, None))  # type: ignore[method-assign]
    node = _HexNode((0, OTHER_TXID))
    with patch.object(svc, "_run_node_script", node):
        swap, err = await svc.advance_swap(db_session, swap)
    assert swap.lockup_txid == LOCKUP2_TXID
    assert node.modes == ["unilateral"] and node.lockup_hexes == [LOCKUP2_HEX]
    assert any(e.get("event") == "claim_vanished" for e in swap.status_history)
    assert swap.claim_txid == OTHER_TXID


async def test_the_refreshed_lockup_is_what_gets_claimed(db_session, chain, monkeypatch):
    """The claim spends the lockup our chain backend shows, not the stale one
    the provider still names."""
    chain.lockup_unspent()
    _lnd(monkeypatch, "SUCCEEDED")
    swap = await _persist(db_session, _swap(lockup_txid="cd" * 32))
    svc = _service(tip=TIMEOUT - 100, provider_status="invoice.settled")
    svc.get_lockup_transaction = AsyncMock(return_value=(LOCKUP2_HEX, None))  # type: ignore[method-assign]
    node = _HexNode((0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        swap, err = await svc.advance_swap(db_session, swap)
    assert node.lockup_hexes == [LOCKUP_HEX]


async def test_dust_at_the_address_is_not_taken_for_the_lockup(db_session, chain, monkeypatch):
    chain.txs[OTHER_TXID] = OTHER_HEX
    chain.utxos[LOCKUP_ADDR] = [{"txid": OTHER_TXID, "vout": 0, "value_sats": 546, "confirmed": True}]
    _lnd(monkeypatch, "SUCCEEDED")
    alert = AsyncMock()
    monkeypatch.setattr("app.services.alert_service.send_alert", alert)
    swap = await _persist(db_session, _swap(status=SwapStatus.INVOICE_PAID))
    svc = _service(tip=TIMEOUT - 100, provider_status="invoice.settled")
    svc.get_lockup_transaction = AsyncMock(return_value=(None, "gone"))  # type: ignore[method-assign]
    node = _Node((0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        swap, err = await svc.advance_swap(db_session, swap)
    assert swap.lockup_txid is None and node.modes == []
    assert swap.error_message.startswith("This swap needs review:")
    assert alert.await_args.args[0] == "swap_needs_review"


async def test_needs_review_alert_is_on_by_default():
    from app.core.config import Settings

    assert "swap_needs_review" in Settings.model_fields["alert_webhook_events"].default.split(",")


async def test_the_electrum_outspend_never_falls_back_to_public_http(monkeypatch):
    from app.services.mempool_fee_service import MempoolFeeService

    svc = MempoolFeeService.__new__(MempoolFeeService)
    electrum = MagicMock()
    electrum.get_outspend = AsyncMock(return_value=(None, "electrum: history fetch failed"))
    svc._electrum = electrum
    svc._mode = "auto"
    http = AsyncMock(return_value=({"spent": False, "txid": None}, None))
    monkeypatch.setattr("app.services.chain.mempool_http.MempoolHttpBackend.get_outspend", http)
    out, err = await svc.get_outspend(LOCKUP_TXID, 0, LOCKUP_ADDR)
    assert out is None and "history fetch failed" in err
    http.assert_not_called()


# ── lockups paying the address twice, early provider endings, privacy ─


def _tx_outputs(prev_txid_hex: str, outputs: list[tuple[int, str]]) -> str:
    body = "".join(v.to_bytes(8, "little").hex() + f"{len(spk) // 2:02x}" + spk for v, spk in outputs)
    return (
        "02000000"
        + "01"
        + bytes.fromhex(prev_txid_hex)[::-1].hex()
        + "00000000"
        + "00"
        + "fdffffff"
        + f"{len(outputs):02x}"
        + body
        + "00000000"
    )


SPLIT_HEX = _tx_outputs("44" * 32, [(20_000, LOCKUP_SPK), (99_000, LOCKUP_SPK)])
SPLIT_TXID = compute_txid_from_hex(SPLIT_HEX)


def _split_lockup(chain) -> None:
    chain.txs[SPLIT_TXID] = SPLIT_HEX
    chain.utxos[LOCKUP_ADDR] = [
        {"txid": SPLIT_TXID, "vout": 0, "value_sats": 20_000, "confirmed": True},
        {"txid": SPLIT_TXID, "vout": 1, "value_sats": 99_000, "confirmed": True},
    ]


async def test_a_lockup_paying_the_address_twice_is_not_claimed(db_session, chain, monkeypatch):
    """vout0 holds 20,000 and vout1 the full 99,000: the claim would take
    vout0, so the preimage is not sent, and the swap is flagged once."""
    _split_lockup(chain)
    _lnd(monkeypatch, "IN_FLIGHT")
    alert = AsyncMock()
    monkeypatch.setattr("app.services.alert_service.send_alert", alert)
    swap = await _persist(db_session, _swap())
    svc = _service(tip=TIMEOUT - 100)
    svc.get_lockup_transaction = AsyncMock(return_value=(SPLIT_HEX, None))  # type: ignore[method-assign]
    node = _Node((0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        swap, err = await svc.advance_swap(db_session, swap)
        swap, err = await svc.advance_swap(db_session, swap)
        txid, retry_err = await svc.retry_unilateral_claim(db_session, swap)
    assert node.modes == [] and txid is None
    assert "more than once" in err and "more than once" in retry_err
    assert not any(e.get("event") == "cooperative_claim_sent" for e in swap.status_history)
    assert alert.await_count == 1 and alert.await_args.args[0] == "swap_needs_review"


async def test_the_amount_is_checked_on_the_output_the_claim_spends(db_session, chain):
    """One output to the lockup address: that output (by vout) must hold the
    full amount, not another UTXO of the same transaction."""
    tx = _tx_outputs("55" * 32, [(99_000, LOCKUP_SPK), (5_000, "51")])
    txid = compute_txid_from_hex(tx)
    chain.utxos[LOCKUP_ADDR] = [{"txid": txid, "vout": 1, "value_sats": 99_000, "confirmed": True}]
    problem = await _service(tip=1)._reverse_lockup_problem(_swap(), tx)
    assert problem and "no unspent lockup" in problem
    chain.utxos[LOCKUP_ADDR] = [{"txid": txid, "vout": 0, "value_sats": 99_000, "confirmed": True}]
    assert await _service(tip=1)._reverse_lockup_problem(_swap(), tx) is None


async def test_anonymize_refuses_a_lockup_paying_the_address_twice():
    from types import SimpleNamespace

    from app.services.anonymize.hop_dispatcher import _lockup_ready_for_claim
    from app.services.boltz_lockup_verify import check_lockup_pays

    problem = check_lockup_pays(SPLIT_HEX, lockup_address=LOCKUP_ADDR, min_amount_sats=99_000, network="regtest")
    assert problem and "2 outputs" in problem
    single = _tx_outputs("66" * 32, [(99_000, LOCKUP_SPK)])
    assert check_lockup_pays(single, lockup_address=LOCKUP_ADDR, min_amount_sats=99_000, network="regtest") is None
    swap = SimpleNamespace(boltz_lockup_address=LOCKUP_ADDR, onchain_amount_sats=99_000, timeout_block_height=TIMEOUT)
    assert "2 outputs" in (await _lockup_ready_for_claim(swap, SPLIT_HEX) or "")


@pytest.mark.parametrize(
    ("payment", "status", "kept"),
    [
        ("IN_FLIGHT", SwapStatus.INVOICE_PAID, False),
        ("FAILED", SwapStatus.FAILED, False),
        ("NOT_INITIATED", SwapStatus.FAILED, False),
        ("SUCCEEDED", SwapStatus.FAILED, True),
    ],
)
async def test_an_early_provider_ending_waits_for_lnd(db_session, chain, monkeypatch, payment, status, kept):
    """swap.expired before we saw the lockup: FAILED only once our payment is
    back; paid, the lockup decides (here, the provider's refund spent it)."""
    chain.lockup_spent_by(REFUND_TXID)
    _lnd(monkeypatch, payment)
    monkeypatch.setattr("app.services.alert_service.send_alert", AsyncMock())
    swap = await _persist(db_session, _swap(status=SwapStatus.INVOICE_PAID))
    svc = _service(tip=TIMEOUT + 1, provider_status="swap.expired")
    swap, err = await svc.advance_swap(db_session, swap)
    assert swap.status == status
    assert (swap.error_message or "").startswith(PROVIDER_KEPT_PAYMENT_MARK) is kept


async def test_the_destination_is_never_asked_of_an_http_only_backend(db_session, chain, monkeypatch):
    chain.svc._electrum = None
    chain.outspend_down = True
    _lnd(monkeypatch, "SUCCEEDED")
    swap = await _persist(db_session, _swap(lockup_txid=LOCKUP_TXID))
    svc = _service(tip=TIMEOUT - 100, provider_status="invoice.settled")
    swap, err = await svc.advance_swap(db_session, swap)
    assert DEST not in chain.queried and err


async def test_claim_checks_do_not_fall_back_to_public_http(monkeypatch):
    from app.services.mempool_fee_service import MempoolFeeService, no_public_fallback

    svc = MempoolFeeService.__new__(MempoolFeeService)
    electrum = MagicMock()
    electrum.get_address_utxos = AsyncMock(return_value=(None, "electrum: timeout"))
    svc._electrum = electrum
    svc._mode = "auto"
    http = AsyncMock(return_value=([], None))
    monkeypatch.setattr("app.services.chain.mempool_http.MempoolHttpBackend.get_address_utxos", http)
    with no_public_fallback():
        assert await svc.get_address_utxos(LOCKUP_ADDR) == (None, "electrum: timeout")
    http.assert_not_called()
    assert await svc.get_address_utxos(LOCKUP_ADDR) == ([], None)  # elsewhere the fallback stays
    http.assert_awaited_once()

    # advance_swap runs inside it.
    seen = []

    async def _status(_swap):
        from app.services.mempool_fee_service import _NO_PUBLIC_FALLBACK

        seen.append(_NO_PUBLIC_FALLBACK.get())
        return None, None, "down"

    boltz = BoltzSwapService()
    boltz.get_swap_status_from_boltz = _status  # type: ignore[method-assign]
    await boltz.advance_swap(MagicMock(), _swap(status=SwapStatus.INVOICE_PAID))
    assert seen == [True]


# ── look-alike outputs of the tweaked key; the scripts get the vout ───


TWEAKED = bytes.fromhex(LOCKUP_SPK)[2:]
P2WSH_LOOKALIKE = "0020" + hashlib.sha256(TWEAKED).hexdigest()
P2SH_LOOKALIKE = "a914" + ripemd160(hashlib.sha256(TWEAKED).digest()).hex() + "87"
P2SH_P2WSH_LOOKALIKE = "a914" + ripemd160(hashlib.sha256(bytes.fromhex(P2WSH_LOOKALIKE)).digest()).hex() + "87"


async def test_ripemd160_matches_the_reference():
    for data in (b"", b"abc", b"a" * 55, b"a" * 56, b"a" * 64, b"x" * 1000):
        try:
            ref = hashlib.new("ripemd160", data).digest()
        except ValueError:  # an OpenSSL without it: the known vector only
            assert ripemd160(b"abc").hex() == "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
            return
        assert ripemd160(data) == ref


@pytest.mark.parametrize("lookalike", [P2WSH_LOOKALIKE, P2SH_LOOKALIKE, P2SH_P2WSH_LOOKALIKE])
async def test_a_lookalike_output_before_the_lockup_is_refused(db_session, chain, monkeypatch, lookalike):
    """A small output paying a P2SH/P2WSH form of the (public) tweaked key
    before the real lockup: boltz-core's detectSwap would take it. The
    preimage is not sent, and the swap is flagged once."""
    tx = _tx_outputs("77" * 32, [(330, lookalike), (99_000, LOCKUP_SPK)])
    txid = compute_txid_from_hex(tx)
    chain.txs[txid] = tx
    chain.utxos[LOCKUP_ADDR] = [{"txid": txid, "vout": 1, "value_sats": 99_000, "confirmed": True}]
    _lnd(monkeypatch, "IN_FLIGHT")
    alert = AsyncMock()
    monkeypatch.setattr("app.services.alert_service.send_alert", alert)
    swap = await _persist(db_session, _swap())
    svc = _service(tip=TIMEOUT - 100)
    svc.get_lockup_transaction = AsyncMock(return_value=(tx, None))  # type: ignore[method-assign]
    node = _Node((0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        swap, err = await svc.advance_swap(db_session, swap)
        swap, err = await svc.advance_swap(db_session, swap)
    assert node.modes == [] and "look-alike" in err
    assert alert.await_count == 1 and alert.await_args.args[0] == "swap_needs_review"


@pytest.mark.parametrize("lookalike", [P2WSH_LOOKALIKE, P2SH_LOOKALIKE, P2SH_P2WSH_LOOKALIKE])
async def test_anonymize_refuses_a_lookalike_output(lookalike):
    from types import SimpleNamespace

    from app.services.anonymize.hop_dispatcher import _lockup_ready_for_claim
    from app.services.boltz_lockup_verify import check_lockup_pays

    tx = _tx_outputs("78" * 32, [(330, lookalike), (99_000, LOCKUP_SPK)])
    problem = check_lockup_pays(tx, lockup_address=LOCKUP_ADDR, min_amount_sats=99_000, network="regtest")
    assert problem and "look-alike" in problem
    swap = SimpleNamespace(boltz_lockup_address=LOCKUP_ADDR, onchain_amount_sats=99_000, timeout_block_height=TIMEOUT)
    assert "look-alike" in (await _lockup_ready_for_claim(swap, tx) or "")


class _PayloadNode(_Node):
    def __init__(self, *results):
        super().__init__(*results)
        self.payloads: list[dict] = []

    async def __call__(self, path, payload, *, label, proxied):
        self.payloads.append(payload)
        return await super().__call__(path, payload, label=label, proxied=proxied)


async def test_the_claim_script_is_given_the_validated_vout(db_session, chain, monkeypatch):
    """The real lockup at vout 1 (change first): the script is told vout 1
    and its value, both for the cooperative claim and the fallback."""
    tx = _tx_outputs("79" * 32, [(5_000, "51"), (99_000, LOCKUP_SPK)])
    txid = compute_txid_from_hex(tx)
    chain.txs[txid] = tx
    chain.utxos[LOCKUP_ADDR] = [{"txid": txid, "vout": 1, "value_sats": 99_000, "confirmed": True}]
    _lnd(monkeypatch, "IN_FLIGHT")
    swap = await _persist(db_session, _swap())
    svc = _service(tip=TIMEOUT - 100)
    svc.get_lockup_transaction = AsyncMock(return_value=(tx, None))  # type: ignore[method-assign]
    node = _PayloadNode((1, None), (0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        swap, err = await svc.advance_swap(db_session, swap)
    assert node.modes == ["cooperative", "unilateral"]
    assert [(p["lockupVout"], p["lockupValue"]) for p in node.payloads] == [(1, 99_000), (1, 99_000)]


async def test_once_paid_the_largest_lockup_output_is_claimed(db_session, chain, monkeypatch):
    """Our payment succeeded (the preimage is out) and the lockup pays the
    address twice: the claim takes the largest output, not the first."""
    _split_lockup(chain)
    _lnd(monkeypatch, "SUCCEEDED")
    swap = await _persist(db_session, _swap())
    svc = _service(tip=TIMEOUT - 100)
    svc.get_lockup_transaction = AsyncMock(return_value=(SPLIT_HEX, None))  # type: ignore[method-assign]
    node = _PayloadNode((0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        txid, err = await svc.retry_unilateral_claim(db_session, swap)
    assert txid == OUR_CLAIM_TXID
    assert (node.payloads[0]["lockupVout"], node.payloads[0]["lockupValue"]) == (1, 99_000)


async def test_the_refund_script_is_given_the_lockup_vout():
    swap = _swap(boltz_claim_public_key_hex="02" + "aa" * 32, claim_public_key_hex="02" + "cd" * 32)
    tx = _tx_outputs("7a" * 32, [(5_000, "51"), (99_000, LOCKUP_SPK)])
    svc = BoltzSwapService()
    node = _PayloadNode((0, OUR_CLAIM_TXID))
    with (
        patch.object(svc, "_run_node_script", node),
        patch("app.services.boltz_service.REFUND_SCRIPT_PATH") as rpath,
        patch.object(svc, "_finish_boltz_script", new_callable=AsyncMock, return_value=("t", "h", None)),
    ):
        rpath.exists.return_value = True
        await svc.refund_submarine_with_hex(
            swap,
            mode="unilateral",
            refund_address=DEST,
            current_block_height=TIMEOUT + 1,
            lockup_tx_hex=tx,
            broadcast=False,
            boltz_url="http://op.test/v2",
        )
    assert (node.payloads[0]["lockupVout"], node.payloads[0]["lockupValue"]) == (1, 99_000)


# ── outpoint, refund output, unparseable destination, manual claim hex ─


async def test_the_claim_tx_must_spend_the_validated_outpoint():
    from app.services.anonymize.cooperative_claim import ClaimTxValidationError, validate_cooperative_claim_tx

    kw = {"tx_hex": OUR_CLAIM_HEX, "expected_output_script_hex": DEST_SPK, "expected_output_band_sat": (1, 200_000)}
    validate_cooperative_claim_tx(**kw, expected_input_outpoint=(LOCKUP_TXID, 0))
    with pytest.raises(ClaimTxValidationError, match="not the validated lockup"):
        validate_cooperative_claim_tx(**kw, expected_input_outpoint=(LOCKUP_TXID, 1))
    with pytest.raises(ClaimTxValidationError, match="not the validated lockup"):
        validate_cooperative_claim_tx(**kw, expected_input_outpoint=(OTHER_TXID, 0))


def _finish_args(tx_hex: str) -> dict:
    out = json.dumps({"event": "claim_broadcast_complete", "txid": compute_txid_from_hex(tx_hex), "txHex": tx_hex})
    return {"label": "script", "returncode": 0, "stdout_bytes": out.encode(), "stderr_bytes": b""}


async def test_a_claim_spending_another_output_is_not_published(monkeypatch):
    from app.services.lnd_service import lnd_service

    publish = AsyncMock(return_value=(True, None))
    monkeypatch.setattr(lnd_service, "publish_transaction", publish)
    monkeypatch.setattr("app.services.alert_service.send_alert", AsyncMock())
    svc = BoltzSwapService()
    txid, _hex, err = await svc._finish_boltz_script(
        _swap(), **_finish_args(OUR_CLAIM_HEX), verify_claim=True, expected_outpoint=(LOCKUP_TXID, 1)
    )
    assert txid is None and "not the validated lockup" in err
    publish.assert_not_called()
    txid, _hex, err = await svc._finish_boltz_script(
        _swap(), **_finish_args(OUR_CLAIM_HEX), verify_claim=True, expected_outpoint=(LOCKUP_TXID, 0)
    )
    assert err is None and txid == OUR_CLAIM_TXID


async def test_a_claim_to_an_unparseable_destination_is_refused(monkeypatch):
    monkeypatch.setattr("app.services.alert_service.send_alert", AsyncMock())
    svc = BoltzSwapService()
    err = await svc._verify_claim_output(_swap(destination_address="not-an-address"), OUR_CLAIM_HEX)
    assert err and "does not parse" in err


REFUND_ADDR = DEST
GOOD_REFUND = _tx(LOCKUP_TXID, 98_000, DEST_SPK)


@pytest.mark.parametrize(
    ("tx", "address", "ok"),
    [
        (GOOD_REFUND, REFUND_ADDR, True),
        (_tx(LOCKUP_TXID, 98_000, "51"), REFUND_ADDR, False),  # pays elsewhere
        (_tx(OTHER_TXID, 98_000, DEST_SPK), REFUND_ADDR, False),  # spends another output
        (_tx(LOCKUP_TXID, 96_000, DEST_SPK), REFUND_ADDR, False),  # a fee above the rate allows
        (_tx(LOCKUP_TXID, 99_000, DEST_SPK), REFUND_ADDR, False),  # no fee at all: not a real refund
        (GOOD_REFUND, "not-an-address", False),
    ],
)
async def test_a_refund_is_checked_before_anyone_broadcasts_it(monkeypatch, tx, address, ok):
    """Refunds now get an output check like claims: one input (the lockup
    output), one output to the refund address, the lockup value less a sane
    fee. Neither LND nor Anonymize gets a refund that fails it."""
    from app.services.lnd_service import lnd_service

    publish = AsyncMock(return_value=(True, None))
    monkeypatch.setattr(lnd_service, "publish_transaction", publish)
    svc = BoltzSwapService()
    for publish_via_lnd in (True, False):
        txid, tx_hex, err = await svc._finish_boltz_script(
            _swap(),
            **_finish_args(tx),
            verify_claim=False,
            publish_via_lnd=publish_via_lnd,
            expected_outpoint=(LOCKUP_TXID, 0),
            verify_refund=(address, 99_000, 2_500),
        )
        assert (err is None) is ok
        assert (tx_hex == tx) is ok
    assert publish.await_count == (1 if ok else 0)


async def test_refund_submarine_with_hex_checks_the_refund_output():
    swap = _swap(boltz_claim_public_key_hex="02" + "aa" * 32, claim_public_key_hex="02" + "cd" * 32)
    bad = _tx(LOCKUP_TXID, 98_000, "51")
    out = json.dumps({"event": "refund_signed", "txid": compute_txid_from_hex(bad), "txHex": bad}).encode()
    svc = BoltzSwapService()
    with (
        patch.object(svc, "_run_node_script", AsyncMock(return_value=(0, out, b"", None))),
        patch("app.services.boltz_service.REFUND_SCRIPT_PATH") as rpath,
    ):
        rpath.exists.return_value = True
        txid, tx_hex, err = await svc.refund_submarine_with_hex(
            swap,
            mode="unilateral",
            refund_address=REFUND_ADDR,
            current_block_height=TIMEOUT + 1,
            lockup_tx_hex=LOCKUP_HEX,
            broadcast=False,
            boltz_url="http://op.test/v2",
        )
    assert txid is None and tx_hex is None and "does not pay the refund address" in err


async def test_the_manual_claim_uses_the_chains_lockup(db_session, chain, monkeypatch):
    """The provider still names a stale lockup; the manual script-path claim
    spends the lockup our chain backend shows."""
    chain.lockup_unspent()
    _lnd(monkeypatch, "IN_FLIGHT")
    swap = await _persist(db_session, _swap(lockup_txid=LOCKUP_TXID))
    svc = _service(tip=TIMEOUT - 100)
    svc.get_lockup_transaction = AsyncMock(return_value=(LOCKUP2_HEX, None))  # type: ignore[method-assign]
    node = _HexNode((0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        txid, err = await svc.retry_unilateral_claim(db_session, swap)
    assert txid == OUR_CLAIM_TXID and node.lockup_hexes == [LOCKUP_HEX]


async def test_the_image_installs_the_script_dependencies_from_the_lockfile():
    from pathlib import Path

    text = (Path(__file__).resolve().parents[2] / "Dockerfile").read_text()
    assert "COPY scripts/package.json scripts/package-lock.json ./" in text
    assert "RUN npm ci --omit=dev" in text
    assert "npm install --production" not in text and "package-lock.json*" not in text


# ── 0.5.0 review: unknown lockup output, unrecorded lockup txid ──────


@pytest.mark.parametrize("recorded", [False, True])
async def test_without_the_lockup_output_only_our_recorded_claim_counts(db_session, chain, monkeypatch, recorded):
    """The lockup hex cannot be fetched, so its output is unknown: a
    transaction at our destination that spends something of the lockup
    transaction (it could be the provider's change, paying us dust) is not
    taken for our claim; the claim we recorded broadcasting still is."""
    del chain.txs[LOCKUP_TXID]
    chain.utxos[DEST] = [{"txid": OUR_CLAIM_TXID, "vout": 0, "value_sats": 98_000}]
    _lnd(monkeypatch, "SUCCEEDED")
    swap = _swap(lockup_txid=LOCKUP_TXID, claim_txid=OUR_CLAIM_TXID if recorded else None)
    svc = _service(tip=TIMEOUT - 100, provider_status=None)
    txid, err = await svc._find_our_claim(swap)
    if recorded:
        assert txid == OUR_CLAIM_TXID and err is None
    else:
        assert txid is None and err


async def test_a_script_path_claim_records_the_lockup_it_spends(db_session, chain, monkeypatch):
    """A claim made with no lockup txid recorded fills it in, so a claim that
    later vanishes is rechecked and made again."""
    # The lockup address cannot be asked (so the lockup state is unknown)
    # and LND shows our payment succeeded: the hex comes from the provider.
    chain.svc.get_address_utxos = AsyncMock(return_value=(None, "electrum down"))
    _lnd(monkeypatch, "SUCCEEDED")
    swap = await _persist(db_session, _swap(lockup_txid=None))
    svc = _service(tip=TIMEOUT - 5)
    node = _Node((0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        swap, err = await svc.advance_swap(db_session, swap)
    assert node.modes == ["unilateral"]
    assert swap.claim_txid == OUR_CLAIM_TXID
    assert swap.lockup_txid == LOCKUP_TXID


@pytest.mark.parametrize("revealed", [False, True])
async def test_external_payer_swap_ends_by_whether_the_preimage_went_out(db_session, chain, monkeypatch, revealed):
    """Paid from another wallet (a legacy Braiins deposit): our LND has no
    record of the payment. The provider refunded its lockup. Preimage never
    sent: the payer's payment fails back. Preimage maybe sent: the provider
    could settle it, so it kept the payment (alert)."""
    chain.lockup_spent_by(REFUND_TXID)
    track = _lnd(monkeypatch, "NOT_INITIATED")
    alert = AsyncMock()
    monkeypatch.setattr("app.services.alert_service.send_alert", alert)
    history = [{"event": "cooperative_claim_sent"}] if revealed else []
    swap = await _persist(
        db_session,
        _swap(
            status=SwapStatus.INVOICE_PAID, managed_by="external_payer", lockup_txid=LOCKUP_TXID, status_history=history
        ),
    )
    svc = _service(tip=TIMEOUT + 2, provider_status="transaction.refunded")
    swap, err = await svc.advance_swap(db_session, swap)
    track.assert_not_awaited()
    if revealed:
        assert swap.status == SwapStatus.FAILED
        assert swap.error_message.startswith(PROVIDER_KEPT_PAYMENT_MARK)
        alert.assert_awaited_once()
    else:
        assert swap.status == SwapStatus.REFUNDED
        assert "paid from another wallet" in swap.error_message
        assert "LND" not in swap.error_message


async def test_external_payer_unspent_lockup_is_claimed_not_ended(db_session, chain, monkeypatch):
    """The provider says it refunded, but the lockup is still unspent and
    confirmed: claimed (usual gates), not ended on our LND's say-so."""
    chain.lockup_unspent()
    _lnd(monkeypatch, "NOT_INITIATED")
    swap = await _persist(
        db_session, _swap(status=SwapStatus.INVOICE_PAID, managed_by="external_payer", lockup_txid=LOCKUP_TXID)
    )
    svc = _service(tip=TIMEOUT - 100, provider_status="transaction.refunded")
    node = _Node((0, OUR_CLAIM_TXID))
    with patch.object(svc, "_run_node_script", node):
        swap, err = await svc.advance_swap(db_session, swap)
    assert swap.status != SwapStatus.REFUNDED
    assert node.modes  # a claim was attempted


async def test_a_failed_script_path_claim_does_not_record_unverified_lockup(db_session, chain, monkeypatch):
    """Hex the chain could not check (here the provider's) is recorded as
    the lockup only once a claim spending it is accepted."""
    chain.svc.get_address_utxos = AsyncMock(return_value=(None, "electrum down"))
    _lnd(monkeypatch, "SUCCEEDED")
    swap = await _persist(db_session, _swap(lockup_txid=None))
    svc = _service(tip=TIMEOUT - 5)
    node = _Node((1, None))
    with patch.object(svc, "_run_node_script", node):
        swap, err = await svc.advance_swap(db_session, swap)
    assert node.modes == ["unilateral"]
    assert swap.claim_txid is None and swap.lockup_txid is None


def _tx_two_outputs(prev_txid_hex: str, outputs: list[tuple[int, str]]) -> str:
    out = (
        "02000000"
        + "01"
        + bytes.fromhex(prev_txid_hex)[::-1].hex()
        + "00000000"
        + "00"
        + "fdffffff"
        + f"{len(outputs):02x}"
    )
    for value, spk in outputs:
        out += value.to_bytes(8, "little").hex() + f"{len(spk) // 2:02x}" + spk
    return out + "00000000"


async def test_a_refund_paying_us_dust_is_not_taken_for_our_claim(db_session, chain, monkeypatch):
    """The provider's refund replaces our unconfirmed claim and adds 546 sats
    to our address: it spends the lockup outpoint and pays our destination,
    but it is not our claim. The provider kept the payment (alert), the swap
    is not completed."""
    dust_refund = _tx_two_outputs(LOCKUP_TXID, [(97_000, "51"), (546, DEST_SPK)])
    dust_txid = compute_txid_from_hex(dust_refund)
    chain.txs[dust_txid] = dust_refund
    chain.lockup_spent_by(dust_txid)
    chain.confs[dust_txid] = 5
    _lnd(monkeypatch, "SUCCEEDED")
    alert = AsyncMock()
    monkeypatch.setattr("app.services.alert_service.send_alert", alert)
    swap = await _persist(db_session, _claimed(claim_txid=OUR_CLAIM_TXID))
    svc = _service(tip=TIMEOUT + 2, provider_status="transaction.refunded")
    swap, err = await svc.advance_swap(db_session, swap)
    assert swap.status == SwapStatus.FAILED
    assert swap.error_message.startswith(PROVIDER_KEPT_PAYMENT_MARK)
    assert swap.claim_txid != dust_txid
    alert.assert_awaited_once()

# SPDX-License-Identifier: MIT
"""Funds in a swap lockup: the check, the refund, the dashboard routes and
banner, the Celery entry and ``scripts/recover_submarine_swap.py``."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from sqlalchemy import select

from app.models.boltz_swap import BoltzSwap, SwapStatus
from app.models.utxo_label import AddressPurpose
from app.services import submarine_lockup_service as sls
from tests._bolt11_fixtures import BIND_INVOICE, BIND_PAYMENT_HASH
from tests.helpers import make_boltz_swap

_REPO = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def _fresh_state():
    sls._reset_for_tests()
    yield
    sls._reset_for_tests()


def _submarine(address: str, *, boltz_id: str, timeout: int = 900_000, managed_by: str | None = "submarine") -> Any:
    swap = make_boltz_swap(boltz_swap_id=boltz_id, timeout_block_height=timeout)
    swap.boltz_lockup_address = address
    swap.managed_by = managed_by
    swap.boltz_invoice = BIND_INVOICE
    return swap


class _Chain:
    """Stands in for ``mempool_fee_service``: UTXOs per address."""

    def __init__(self, utxos: dict[str, Any], tip: int | None = 899_000) -> None:
        self.utxos = utxos
        self.asked: list[str] = []
        self.cached_tip_height = tip
        # txid -> confirmations answer: True (confirmed), False (mempool),
        # or an error string.
        self.txs: dict[str, Any] = {}

    async def get_transaction_confirmations(self, txid: str):
        value = self.txs.get(txid, "not found")
        if isinstance(value, str):
            return None, value
        return {"txid": txid, "confirmed": value, "confirmations": 1 if value else 0}, None

    async def get_address_utxos(self, address: str):
        self.asked.append(address)
        value = self.utxos.get(address, [])
        if isinstance(value, str):
            return None, value
        return value, None

    async def get_block_tip_height(self):
        return self.cached_tip_height, None

    async def get_transaction_hex(self, txid: str):
        return "02" + txid, None


@pytest.fixture
def chain(monkeypatch):
    c = _Chain({})
    monkeypatch.setattr("app.services.mempool_fee_service.mempool_fee_service", c)
    return c


@pytest.mark.asyncio
async def test_lists_only_submarine_rows_with_an_unspent_lockup(db_session, chain):
    funded = _submarine("bcrt1pfunded", boltz_id="sub-funded")
    empty = _submarine("bcrt1pempty", boltz_id="sub-empty")
    broken = _submarine("bcrt1pbroken", boltz_id="sub-broken")
    anonymize = _submarine("bcrt1panon", boltz_id="anon", managed_by="anonymize")
    wallet = _submarine("bcrt1pwallet", boltz_id="wallet", managed_by=None)
    db_session.add_all([funded, empty, broken, anonymize, wallet])
    await db_session.commit()
    chain.utxos = {
        "bcrt1pfunded": [{"txid": "aa" * 32, "vout": 0, "value_sats": 101_000}],
        "bcrt1pbroken": "timeout",
        "bcrt1panon": [{"txid": "bb" * 32, "vout": 0, "value_sats": 5}],
        "bcrt1pwallet": [{"txid": "cc" * 32, "vout": 0, "value_sats": 5}],
    }

    result = await sls.run_check(db_session)

    assert [i["boltz_swap_id"] for i in result["items"]] == ["sub-funded"]
    item = result["items"][0]
    assert item["amount_sats"] == 101_000
    assert item["timeout_block_height"] == 900_000
    assert item["timeout_reached"] is False
    assert "sub-broken" in (result["error"] or "")
    assert set(chain.asked) == {"bcrt1pfunded", "bcrt1pempty", "bcrt1pbroken"}

    # An address seen empty is not asked about again; the others are.
    chain.asked.clear()
    await sls.find_funded_lockups(db_session)
    assert set(chain.asked) == {"bcrt1pfunded", "bcrt1pbroken"}


@pytest.mark.asyncio
async def test_spent_lockup_drops_out(db_session, chain):
    db_session.add(_submarine("bcrt1pfunded", boltz_id="sub-1"))
    await db_session.commit()
    chain.utxos = {"bcrt1pfunded": [{"txid": "aa" * 32, "vout": 0, "value_sats": 1000}]}
    assert len((await sls.list_funded_lockups(db_session))["items"]) == 1

    chain.utxos = {}
    assert (await sls.list_funded_lockups(db_session, max_age_s=0))["items"] == []


@pytest.mark.asyncio
async def test_list_serves_the_last_result_until_it_is_old(db_session, chain):
    db_session.add(_submarine("bcrt1pfunded", boltz_id="sub-1"))
    await db_session.commit()
    chain.utxos = {"bcrt1pfunded": [{"txid": "aa" * 32, "vout": 0, "value_sats": 1000}]}
    await sls.list_funded_lockups(db_session)
    chain.asked.clear()
    await sls.list_funded_lockups(db_session)
    assert chain.asked == []


def _refund_mocks(
    monkeypatch,
    *,
    coop=("ff" * 32, "hex", None),
    uni=("ee" * 32, "hex", None),
    invoice_state: str = "OPEN",
    invoice_err: str | None = None,
):
    calls: list[dict[str, Any]] = []

    async def _refund(swap, **kwargs):
        calls.append(kwargs)
        return coop if kwargs["mode"] == "cooperative" else uni

    boltz = SimpleNamespace(
        refund_submarine_with_hex=_refund,
        _tip_height_for_check=AsyncMock(return_value=None),
        broadcast_submarine_refund=AsyncMock(return_value=(True, None)),
    )
    monkeypatch.setattr("app.services.boltz_service.boltz_service", boltz)
    invoice = None if invoice_err else {"state": invoice_state, "settled": invoice_state == "SETTLED"}
    lnd = SimpleNamespace(
        new_address=AsyncMock(return_value=({"address": "bcrt1prefund"}, None)),
        lookup_invoice=AsyncMock(return_value=(invoice, invoice_err)),
    )
    monkeypatch.setattr("app.services.lnd_service.lnd_service", lnd)
    return boltz, calls


async def _funded_row(db_session, chain, *, timeout: int = 900_000) -> BoltzSwap:
    swap = _submarine("bcrt1pfunded", boltz_id="sub-1", timeout=timeout)
    db_session.add(swap)
    await db_session.commit()
    chain.utxos = {"bcrt1pfunded": [{"txid": "aa" * 32, "vout": 0, "value_sats": 1000}]}
    return swap


@pytest.mark.asyncio
async def test_cooperative_refund_to_a_fresh_wallet_address(db_session, chain, monkeypatch):
    swap = await _funded_row(db_session, chain)
    _, calls = _refund_mocks(monkeypatch)

    txid, err = await sls.refund_lockup(db_session, swap.id)

    assert (txid, err) == ("ff" * 32, None)
    assert [c["mode"] for c in calls] == ["cooperative"]
    assert calls[0]["refund_address"] == "bcrt1prefund"
    await db_session.refresh(swap)
    assert swap.status == SwapStatus.REFUNDED
    assert swap.status_history[-1]["refund_txid"] == "ff" * 32
    assert swap.status_history[-1]["refund_mode"] == "cooperative"
    purpose = (
        (await db_session.execute(select(AddressPurpose).where(AddressPurpose.address == "bcrt1prefund")))
        .scalars()
        .first()
    )
    assert purpose is not None


@pytest.mark.asyncio
async def test_script_path_refund_after_the_timeout(db_session, chain, monkeypatch):
    swap = await _funded_row(db_session, chain, timeout=850_000)
    boltz, calls = _refund_mocks(monkeypatch, coop=(None, None, "provider gone"))
    boltz._tip_height_for_check = AsyncMock(return_value=850_001)

    txid, err = await sls.refund_lockup(db_session, swap.id)

    assert (txid, err) == ("ee" * 32, None)
    assert [c["mode"] for c in calls] == ["cooperative", "unilateral"]
    assert calls[1]["current_block_height"] == 850_001
    await db_session.refresh(swap)
    assert swap.status == SwapStatus.REFUNDED


@pytest.mark.asyncio
async def test_before_the_timeout_without_the_provider_says_when(db_session, chain, monkeypatch):
    swap = await _funded_row(db_session, chain, timeout=900_000)
    boltz, calls = _refund_mocks(monkeypatch, coop=(None, None, "secret upstream detail"))
    boltz._tip_height_for_check = AsyncMock(return_value=899_000)

    txid, err = await sls.refund_lockup(db_session, swap.id)

    assert txid is None
    assert "from block 900000" in (err or "")
    assert "secret upstream detail" not in (err or "")
    assert [c["mode"] for c in calls] == ["cooperative"]
    await db_session.refresh(swap)
    assert swap.status != SwapStatus.REFUNDED


@pytest.mark.asyncio
async def test_spent_lockup_is_not_refunded(db_session, chain, monkeypatch):
    swap = await _funded_row(db_session, chain)
    chain.utxos = {}
    _, calls = _refund_mocks(monkeypatch)

    txid, err = await sls.refund_lockup(db_session, swap.id)

    assert txid is None and "already spent" in (err or "")
    assert calls == []


@pytest.mark.asyncio
async def test_only_submarine_rows_are_refunded(db_session, chain, monkeypatch):
    swap = _submarine("bcrt1pfunded", boltz_id="anon", managed_by="anonymize")
    db_session.add(swap)
    await db_session.commit()
    _, calls = _refund_mocks(monkeypatch)

    txid, err = await sls.refund_lockup(db_session, swap.id)

    assert txid is None and err
    assert calls == []


# ── dashboard routes ────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_routes_list_and_refund(db_session, chain, monkeypatch):
    from app.dashboard.api import swap_lockup_refund, swap_lockups

    swap = await _funded_row(db_session, chain)
    listed = await swap_lockups(db=db_session)
    assert [i["swap_id"] for i in listed["items"]] == [str(swap.id)]

    _refund_mocks(monkeypatch)
    request = MagicMock()
    request.client.host = "127.0.0.1"
    body = await swap_lockup_refund(request, swap.id, db=db_session)
    assert body == {"status": "refunded", "refund_txid": "ff" * 32}


@pytest.mark.asyncio
async def test_refund_route_returns_the_plain_error(db_session, chain, monkeypatch):
    from app.dashboard.api import swap_lockup_refund

    swap = await _funded_row(db_session, chain)
    boltz, _ = _refund_mocks(monkeypatch, coop=(None, None, "nope"))
    boltz._tip_height_for_check = AsyncMock(return_value=1)
    request = MagicMock()
    request.client.host = "127.0.0.1"
    resp = await swap_lockup_refund(request, swap.id, db=db_session)
    assert resp.status_code == 400
    assert b"from block 900000" in resp.body


# ── dashboard banner (regex against source; the SPA has no JS harness) ──


def test_banner_and_refund_action_are_wired() -> None:
    html = (_REPO / "app/dashboard/templates/dashboard.html").read_text(encoding="utf-8")
    js = (_REPO / "app/dashboard/static/dashboard.js").read_text(encoding="utf-8")
    assert 'x-for="item in swapLockups"' in html
    assert "refundSwapLockup(item)" in html
    assert "_poll('swapLockups'" in js
    assert "'/swap-lockups/' + encodeURIComponent(id) + '/refund'" in js
    assert "refundable from block " in js
    # CSP build: no inline statements or short-circuits in the new directives.
    block = html[html.index("FUNDS IN A SWAP LOCKUP") : html.index("BALANCE CARDS")]
    for directive in re.findall(r'(?:x-[a-z]+|@[a-z]+|:[a-z]+)="([^"]*)"', block):
        assert "&&" not in directive and ";" not in directive and "if (" not in directive, directive


# ── Celery ──────────────────────────────────────────────────────────


def test_check_runs_every_ten_minutes() -> None:
    from app.tasks.boltz_tasks import celery_app

    entry = celery_app.conf.beat_schedule["check-submarine-lockups"]
    assert entry["task"] == "check_submarine_lockups"
    assert entry["schedule"] == 600.0
    assert "check_submarine_lockups" in celery_app.tasks


# ── scripts/recover_submarine_swap.py ───────────────────────────────


def _script():
    path = _REPO / "scripts" / "recover_submarine_swap.py"
    spec = importlib.util.spec_from_file_location("recover_submarine_swap", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Maker:
    def __init__(self, db):
        self.db = db

    def __call__(self):
        return self

    async def __aenter__(self):
        return self.db

    async def __aexit__(self, *exc):
        return False


def test_script_usage_errors() -> None:
    script = _script()
    assert script.main(["x"]) == 2
    assert script.main(["x", "refund", "not-a-uuid"]) == 2


@pytest.mark.asyncio
async def test_script_lists_and_refunds(db_session, chain, monkeypatch, capsys) -> None:
    script = _script()
    monkeypatch.setattr("app.core.database.get_session_maker", lambda: _Maker(db_session))
    swap = await _funded_row(db_session, chain)

    assert await script._list() == 1
    out = capsys.readouterr().out
    assert str(swap.id) in out and "refundable from block 900000" in out

    _refund_mocks(monkeypatch)
    assert await script._refund(swap.id) == 0
    assert "refund_txid=" + "ff" * 32 in capsys.readouterr().out


# ── review fixes (0.5.0) ─────────────────────────────────────────────


@pytest.mark.asyncio
async def test_refund_not_run_twice_while_the_first_is_known(db_session, chain, monkeypatch):
    """R1: a recorded refund txid that is waiting or confirmed blocks a
    second refund; one the chain no longer knows (conflicted) does not."""
    swap = await _funded_row(db_session, chain)
    _, calls = _refund_mocks(monkeypatch)
    txid, err = await sls.refund_lockup(db_session, swap.id)
    assert err is None
    # The lockup still shows unspent to a lagging backend; the refund waits.
    chain.txs[txid] = False
    again, err = await sls.refund_lockup(db_session, swap.id)
    assert again is None and "already waiting to confirm" in err
    chain.txs[txid] = True
    again, err = await sls.refund_lockup(db_session, swap.id)
    assert again is None and "already refunded" in err
    chain.txs[txid] = "timeout"
    again, err = await sls.refund_lockup(db_session, swap.id)
    assert again is None and "could not be checked" in err
    assert len(calls) == 1
    # Dropped from the chain (conflicted or evicted): the recorded refund
    # is re-sent first; when that fails a new one may run, to the same
    # address.
    del chain.txs[txid]
    from app.services import boltz_service as boltz_mod
    from app.services import lnd_service as lnd_mod

    boltz_mod.boltz_service.broadcast_submarine_refund = AsyncMock(side_effect=[(False, "conflict"), (True, None)])
    again, err = await sls.refund_lockup(db_session, swap.id)
    assert err is None and len(calls) == 2
    assert calls[1]["refund_address"] == calls[0]["refund_address"] == "bcrt1prefund"
    assert lnd_mod.lnd_service.new_address.await_count == 1


def test_refund_locks_the_row() -> None:
    """R1: the row is read with SELECT ... FOR UPDATE."""
    src = (_REPO / "app/services/submarine_lockup_service.py").read_text(encoding="utf-8")
    body = src[src.index("async def refund_lockup") :]
    assert ".with_for_update()" in body[: body.index("_earlier_refund_problem")]


@pytest.mark.asyncio
@pytest.mark.parametrize("state", ["SETTLED", "ACCEPTED"])
async def test_script_path_refused_when_the_provider_paid_us(db_session, chain, monkeypatch, state):
    """R2: the provider paid our invoice, so the lockup is the provider's:
    no script-path refund."""
    swap = await _funded_row(db_session, chain, timeout=850_000)
    boltz, calls = _refund_mocks(monkeypatch, coop=(None, None, "provider gone"), invoice_state=state)
    boltz._tip_height_for_check = AsyncMock(return_value=850_001)

    txid, err = await sls.refund_lockup(db_session, swap.id)

    assert txid is None
    assert "paid this swap's Lightning invoice" in err
    assert [c["mode"] for c in calls] == ["cooperative"]
    from app.services import lnd_service as lnd_mod

    lnd_mod.lnd_service.lookup_invoice.assert_awaited_once_with(BIND_PAYMENT_HASH)
    await db_session.refresh(swap)
    assert swap.status != SwapStatus.REFUNDED


@pytest.mark.asyncio
async def test_script_path_refused_when_lnd_cannot_say(db_session, chain, monkeypatch):
    swap = await _funded_row(db_session, chain, timeout=850_000)
    boltz, calls = _refund_mocks(monkeypatch, coop=(None, None, "provider gone"), invoice_err="lnd down")
    boltz._tip_height_for_check = AsyncMock(return_value=850_001)
    txid, err = await sls.refund_lockup(db_session, swap.id)
    assert txid is None and "LND could not say" in err
    assert [c["mode"] for c in calls] == ["cooperative"]


# ── F8: re-check empty lockups, record the refund before broadcasting ──


@pytest.mark.asyncio
async def test_address_seen_empty_is_asked_again_after_six_hours(db_session, chain, monkeypatch):
    """One "empty" answer no longer hides a lockup until a restart."""
    db_session.add(_submarine("bcrt1pfunded", boltz_id="sub-1"))
    await db_session.commit()
    now = [1_000.0]
    monkeypatch.setattr(sls.time, "monotonic", lambda: now[0])
    chain.utxos = {}
    assert (await sls.find_funded_lockups(db_session))[0] == []
    # The backend was wrong (or lagging): the funds are there.
    chain.utxos = {"bcrt1pfunded": [{"txid": "aa" * 32, "vout": 0, "value_sats": 1000}]}
    chain.asked.clear()
    now[0] += sls.EMPTY_RECHECK_S - 1
    assert (await sls.find_funded_lockups(db_session))[0] == []
    assert chain.asked == []
    now[0] += 2
    items, _err = await sls.find_funded_lockups(db_session)
    assert [i.boltz_swap_id for i in items] == ["sub-1"]
    assert chain.asked == ["bcrt1pfunded"]


@pytest.mark.asyncio
async def test_refund_is_recorded_before_it_is_broadcast(db_session, chain, monkeypatch):
    swap = await _funded_row(db_session, chain)
    boltz, calls = _refund_mocks(monkeypatch, coop=("ff" * 32, "02signed", None))
    seen_on_row: list[Any] = []

    async def _broadcast(row, tx_hex):
        # At broadcast time the row already holds the address, txid and tx.
        prepared = sls._prepared_refund(row)
        seen_on_row.append((prepared["refund_address"], prepared["refund_txid"], prepared["refund_tx_hex"], tx_hex))
        return True, None

    boltz.broadcast_submarine_refund = _broadcast
    txid, err = await sls.refund_lockup(db_session, swap.id)
    assert (txid, err) == ("ff" * 32, None)
    assert calls[0]["broadcast"] is False
    assert seen_on_row == [("bcrt1prefund", "ff" * 32, "02signed", "02signed")]
    await db_session.refresh(swap)
    assert swap.status == SwapStatus.REFUNDED


@pytest.mark.asyncio
async def test_crash_after_broadcast_resends_the_same_refund(db_session, chain, monkeypatch):
    """A crash between the broadcast and the final commit: the next try
    re-sends the recorded transaction; no second, different refund."""
    swap = await _funded_row(db_session, chain)
    swap_id = swap.id
    boltz, calls = _refund_mocks(monkeypatch, coop=("ff" * 32, "02signed", None))

    async def _crash(*_a, **_kw):
        raise RuntimeError("process died")

    real_mark_refunded = sls._mark_refunded
    monkeypatch.setattr(sls, "_mark_refunded", _crash)
    with pytest.raises(RuntimeError):
        await sls.refund_lockup(db_session, swap_id)
    await db_session.rollback()
    monkeypatch.setattr(sls, "_mark_refunded", real_mark_refunded)
    _boltz2, calls2 = _refund_mocks(monkeypatch, coop=("dd" * 32, "02other", None))
    from app.services import boltz_service as boltz_mod

    sent: list[str] = []

    async def _broadcast(_row, tx_hex):
        sent.append(tx_hex)
        return True, None

    boltz_mod.boltz_service.broadcast_submarine_refund = _broadcast
    # The chain backend does not know the txid yet (it may be in flight).
    txid, err = await sls.refund_lockup(db_session, swap_id)
    assert (txid, err) == ("ff" * 32, None)
    assert sent == ["02signed"] and calls2 == []
    await db_session.refresh(swap)
    assert swap.status == SwapStatus.REFUNDED
    assert swap.status_history[-1]["refund_txid"] == "ff" * 32


@pytest.mark.asyncio
async def test_failed_broadcast_is_retried_with_the_recorded_refund(db_session, chain, monkeypatch):
    swap = await _funded_row(db_session, chain)
    boltz, calls = _refund_mocks(monkeypatch, coop=("ff" * 32, "02signed", None))
    boltz.broadcast_submarine_refund = AsyncMock(side_effect=[(False, "both down"), (True, None)])
    txid, err = await sls.refund_lockup(db_session, swap.id)
    assert txid is None and "re-send" in err
    await db_session.refresh(swap)
    assert swap.status != SwapStatus.REFUNDED
    assert sls._prepared_refund(swap)["refund_txid"] == "ff" * 32

    txid, err = await sls.refund_lockup(db_session, swap.id)
    assert (txid, err) == ("ff" * 32, None)
    assert len(calls) == 1
    assert boltz.broadcast_submarine_refund.await_args_list[1].args[1] == "02signed"


# ── one item, and one refund, per lockup output ─────────────────────


@pytest.mark.asyncio
async def test_a_second_deposit_is_its_own_item_and_refund(db_session, chain, monkeypatch):
    """A refund spends one lockup transaction. Two deposits to the same
    lockup address are two items with their own amounts; refunding the
    first leaves the second refundable (its button does not fail with
    "already refunded")."""
    swap = await _funded_row(db_session, chain)
    first, second = "aa" * 32, "bb" * 32
    chain.utxos = {
        "bcrt1pfunded": [
            {"txid": first, "vout": 0, "value_sats": 1000},
            {"txid": second, "vout": 1, "value_sats": 250},
        ]
    }
    items = (await sls.list_funded_lockups(db_session, max_age_s=0))["items"]
    assert [(i["lockup_txid"], i["lockup_vout"], i["amount_sats"]) for i in items] == [
        (first, 0, 1000),
        (second, 1, 250),
    ]
    assert not any(i["refund_pending"] for i in items)

    _, calls = _refund_mocks(monkeypatch)
    txid, err = await sls.refund_lockup(db_session, swap.id, first)
    assert (txid, err) == ("ff" * 32, None)
    assert calls[0]["lockup_tx_hex"] == "02" + first

    # The first refund waits in the mempool; a lagging backend still lists
    # the first output. That one shows its pending refund; the second is
    # refundable.
    chain.txs[txid] = False
    items = (await sls.list_funded_lockups(db_session, max_age_s=0))["items"]
    by_tx = {i["lockup_txid"]: i for i in items}
    assert by_tx[first]["refund_pending"] is True and by_tx[first]["refund_txid"] == txid
    assert by_tx[second]["refund_pending"] is False
    again, err = await sls.refund_lockup(db_session, swap.id, first)
    assert again is None and "already waiting to confirm" in err

    _, calls = _refund_mocks(monkeypatch, coop=("dd" * 32, "hex", None))
    txid2, err = await sls.refund_lockup(db_session, swap.id, second)
    assert (txid2, err) == ("dd" * 32, None)
    assert calls[0]["lockup_tx_hex"] == "02" + second

    # An output already spent is said so.
    chain.utxos = {"bcrt1pfunded": [{"txid": second, "vout": 1, "value_sats": 250}]}
    again, err = await sls.refund_lockup(db_session, swap.id, first)
    assert again is None and "already spent" in err


@pytest.mark.asyncio
async def test_route_and_script_pass_the_lockup_txid(db_session, chain, monkeypatch):
    from app.dashboard.api import swap_lockup_refund

    swap = await _funded_row(db_session, chain)
    _, calls = _refund_mocks(monkeypatch)
    request = MagicMock()
    request.client.host = "127.0.0.1"
    body = await swap_lockup_refund(request, swap.id, db=db_session, lockup_txid="aa" * 32)
    assert body["status"] == "refunded"
    assert calls[0]["lockup_tx_hex"] == "02" + "aa" * 32
    script = _script()
    assert script.main(["x", "refund", str(swap.id), "nothex"]) == 2


def test_startup_check_does_not_hold_up_startup() -> None:
    """R7: the check at startup (up to 30 s on a slow chain backend) runs as
    a background task; lifespan does not await it."""
    src = (_REPO / "app/main.py").read_text(encoding="utf-8")
    start = src.index("async def _startup_lockup_check()")
    body = src[start : src.index("asyncio.create_task(_startup_lockup_check()", start)]
    assert "_run_check_submarine_lockups()" in body
    # The only await of the check is inside the background coroutine.
    assert src.count("_run_check_submarine_lockups()") == 1


_BANNER_HARNESS = r"""
const fs = require('fs');
const vm = require('vm');
let initCb = null, factory = null;
const ctx = {
  document: { addEventListener: (ev, cb) => { if (ev === 'alpine:init') initCb = cb; } },
  Alpine: { data: (name, f) => { if (name === 'dashboard') factory = f; } },
  window: {}, console, setTimeout: () => 0, clearTimeout: () => {},
  Date, Math, Number, Boolean, Set, Map, Object, Promise, JSON, Array, String, Error,
};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), ctx);
initCb();
const d = factory();
d.initIcons = () => {};
d.$nextTick = (fn) => fn();
d.mempoolTxUrl = (txid) => 'https://m/tx/' + txid;
(async () => {
  const out = {};
  const posted = [];
  d.api = async (method, path) => {
    if (method === 'GET') {
      return {
        items: [
          { swap_id: 's', lockup_txid: 'a'.repeat(64), amount_sats: 1, timeout_block_height: 900000,
            refund_pending: true, refund_txid: 'f'.repeat(64) },
          { swap_id: 's', lockup_txid: 'b'.repeat(64), amount_sats: 250, timeout_block_height: null,
            refund_pending: false, refund_txid: null },
        ],
        error: 'could not check the lockup of sub-2: timeout',
      };
    }
    posted.push(path);
    return { refund_txid: 'e'.repeat(64) };
  };
  await d.fetchSwapLockups();
  const [pendingItem, other] = d.swapLockups;
  out.errorText = d.swapLockupsErrorText;
  out.text1 = d.swapLockupText(pendingItem);
  out.text250 = d.swapLockupText(other);
  out.keysDiffer = d.swapLockupKey(pendingItem) !== d.swapLockupKey(other);
  out.pendingCanRefund = d.swapLockupCanRefund(pendingItem);
  out.pendingShown = d.swapLockupIsRefunded(pendingItem);
  out.pendingUrl = d.swapLockupRefundTxUrl(pendingItem);
  out.otherCanRefund = d.swapLockupCanRefund(other);
  await d.refundSwapLockup(other);
  out.posted = posted;
  out.otherAfter = d.swapLockupCanRefund(other);
  console.log(JSON.stringify(out));
})();
"""


@pytest.mark.skipif(__import__("shutil").which("node") is None, reason="node is not installed")
def test_banner_shows_error_pending_refund_and_plural(tmp_path) -> None:
    """R12: the check's error is shown; after a reload a recorded refund
    still waiting shows as pending (no button); "1 sat is" / "N sats are";
    each lockup output is its own banner and refund."""
    import json
    import subprocess

    harness = tmp_path / "banner.js"
    harness.write_text(_BANNER_HARNESS)
    js = _REPO / "app/dashboard/static/dashboard.js"
    proc = subprocess.run(["node", str(harness), str(js)], capture_output=True, text=True, check=True, timeout=60)
    out = json.loads(proc.stdout.strip().splitlines()[-1])
    assert "sub-2: timeout" in out["errorText"]
    assert out["text1"] == "1 sat is in a swap lockup, refundable from block 900,000."
    assert out["text250"] == "250 sats are in a swap lockup."
    assert out["keysDiffer"] is True
    assert out["pendingCanRefund"] is False and out["pendingShown"] is True
    assert out["pendingUrl"] == "https://m/tx/" + "f" * 64
    assert out["otherCanRefund"] is True
    assert out["posted"] == ["/swap-lockups/s/refund?lockup_txid=" + "b" * 64]
    assert out["otherAfter"] is False


# ── a vanished, expired invoice; a 0.4.x refund record (0.5.0 review) ──

_NOT_FOUND = "LND error (404): unable to locate invoice"


@pytest.mark.asyncio
async def test_script_path_refund_when_lnd_no_longer_has_the_expired_invoice(db_session, chain, monkeypatch):
    """LND never deletes a settled invoice, so an invoice it does not know
    whose expiry has passed was never paid: the script-path refund runs
    (it was refused forever before)."""
    swap = await _funded_row(db_session, chain, timeout=850_000)
    boltz, calls = _refund_mocks(monkeypatch, coop=(None, None, "provider gone"), invoice_err=_NOT_FOUND)
    boltz._tip_height_for_check = AsyncMock(return_value=850_001)

    txid, err = await sls.refund_lockup(db_session, swap.id)

    assert (txid, err) == ("ee" * 32, None)
    assert [c["mode"] for c in calls] == ["cooperative", "unilateral"]


@pytest.mark.asyncio
async def test_script_path_refused_when_the_missing_invoice_has_not_expired(db_session, chain, monkeypatch):
    from app.core.bolt11 import expiry_unix_from_bolt11

    swap = await _funded_row(db_session, chain, timeout=850_000)
    boltz, calls = _refund_mocks(monkeypatch, coop=(None, None, "provider gone"), invoice_err=_NOT_FOUND)
    boltz._tip_height_for_check = AsyncMock(return_value=850_001)
    monkeypatch.setattr(sls, "_now", lambda: float(expiry_unix_from_bolt11(BIND_INVOICE) - 1))

    txid, err = await sls.refund_lockup(db_session, swap.id)

    assert txid is None and "LND could not say" in err
    assert [c["mode"] for c in calls] == ["cooperative"]


@pytest.mark.asyncio
@pytest.mark.parametrize("err", ["Connection failed: refused", "LND error (500): internal", "LND error (403): denied"])
async def test_any_other_invoice_lookup_error_stays_unknown(monkeypatch, err) -> None:
    """Only LND's "no such invoice" on an expired invoice counts as unpaid;
    every other error fails closed, even for an expired invoice."""
    lnd = SimpleNamespace(lookup_invoice=AsyncMock(return_value=(None, err)))
    monkeypatch.setattr("app.services.lnd_service.lnd_service", lnd)
    state, reason = await sls.our_invoice_paid_state(BIND_INVOICE)
    assert state == "unknown" and err in (reason or "")


def test_bolt11_expiry_is_the_timestamp_plus_the_expiry_field() -> None:
    from app.core.bolt11 import expiry_unix_from_bolt11

    sig, checksum = "q" * 104, "q" * 6
    # BOLT11's own example timestamp ("pvjluez", 1496314658) with x=60.
    assert expiry_unix_from_bolt11("lnbc1pvjluez" + "xqzpu" + sig + checksum) == 1496314658 + 60
    assert expiry_unix_from_bolt11("lnbc1pvjluez" + sig + checksum) == 1496314658 + 3600
    assert expiry_unix_from_bolt11("not an invoice") is None


@pytest.mark.asyncio
async def test_a_0_4_refund_record_only_covers_the_swaps_own_lockup(db_session, chain, monkeypatch):
    """A refund recorded by 0.4.x has no ``lockup_txid``: it refunded the
    swap's own lockup. It must not block refunding a second deposit."""
    swap = await _funded_row(db_session, chain)
    own, second = "aa" * 32, "bb" * 32
    swap.lockup_txid = own
    swap.status_history = [{"status": "refunded", "refund_txid": "99" * 32, "kind": "submarine"}]
    await db_session.commit()
    chain.utxos = {
        "bcrt1pfunded": [
            {"txid": own, "vout": 0, "value_sats": 1000},
            {"txid": second, "vout": 0, "value_sats": 250},
        ]
    }
    chain.txs["99" * 32] = False  # the old refund waits in the mempool
    items = {i["lockup_txid"]: i for i in (await sls.list_funded_lockups(db_session, max_age_s=0))["items"]}
    assert items[own]["refund_pending"] is True
    assert items[second]["refund_pending"] is False

    _, calls = _refund_mocks(monkeypatch)
    again, err = await sls.refund_lockup(db_session, swap.id, own)
    assert again is None and "already waiting to confirm" in err
    txid, err = await sls.refund_lockup(db_session, swap.id, second)
    assert (txid, err) == ("ff" * 32, None)
    assert calls[0]["lockup_tx_hex"] == "02" + second


@pytest.mark.asyncio
async def test_a_0_4_refund_record_on_a_row_without_its_lockup_txid_covers_every_output(db_session, chain, monkeypatch):
    swap = await _funded_row(db_session, chain)
    swap.lockup_txid = None
    swap.status_history = [{"status": "refunded", "refund_txid": "99" * 32, "kind": "submarine"}]
    await db_session.commit()
    chain.utxos = {"bcrt1pfunded": [{"txid": "bb" * 32, "vout": 0, "value_sats": 250}]}
    chain.txs["99" * 32] = True
    _, calls = _refund_mocks(monkeypatch)
    txid, err = await sls.refund_lockup(db_session, swap.id, "bb" * 32)
    assert txid is None and "already refunded" in err
    assert calls == []


@pytest.mark.asyncio
async def test_lockup_check_lookups_never_fall_back_to_public_http(db_session, chain, monkeypatch):
    """Lockup addresses are the wallet's own funds: the check asks Electrum
    only, never the possibly-public HTTP explorer as a fallback."""
    from app.services.mempool_fee_service import _NO_PUBLIC_FALLBACK

    seen: list[bool] = []
    original = chain.get_address_utxos

    async def _record(address: str):
        seen.append(_NO_PUBLIC_FALLBACK.get())
        return await original(address)

    monkeypatch.setattr(chain, "get_address_utxos", _record)
    db_session.add(_submarine("bcrt1pfunded", boltz_id="sub-funded"))
    await db_session.commit()
    await sls.run_check(db_session)
    assert seen == [True]
    assert _NO_PUBLIC_FALLBACK.get() is False


def test_lockup_refund_entry_points_are_private():
    from app.services.boltz_service import BoltzSwapService

    for fn in (sls.find_funded_lockups, sls.refund_lockup, BoltzSwapService.refund_submarine_with_hex):
        assert hasattr(fn, "__wrapped__"), fn.__name__


@pytest.mark.asyncio
async def test_dashboard_list_is_bounded_and_a_slow_scan_still_lands(db_session, chain, monkeypatch):
    import asyncio as _asyncio

    db_session.add(_submarine("bcrt1pfunded", boltz_id="sub-funded"))
    await db_session.commit()
    chain.utxos = {"bcrt1pfunded": [{"txid": "aa" * 32, "vout": 0, "value_sats": 101_000}]}
    assert len((await sls.list_funded_lockups(db_session))["items"]) == 1

    original = chain.get_address_utxos
    gate = _asyncio.Event()

    async def _slow(address: str):
        await gate.wait()
        return await original(address)

    monkeypatch.setattr(chain, "get_address_utxos", _slow)
    monkeypatch.setattr(sls, "LIST_REFRESH_WAIT_S", 0.1)
    chain.utxos = {}
    # Stale and slow: the last result is served within the bound...
    result = await _asyncio.wait_for(sls.list_funded_lockups(db_session, max_age_s=0), timeout=2)
    assert [i["boltz_swap_id"] for i in result["items"]] == ["sub-funded"]
    # ...and the scan was not cancelled: once it finishes it lands.
    gate.set()
    await _asyncio.wait_for(sls._refresh_task, timeout=2)  # type: ignore[arg-type]
    assert (await sls.list_funded_lockups(db_session))["items"] == []


@pytest.mark.asyncio
async def test_dashboard_list_with_nothing_cached_says_slow(db_session, chain, monkeypatch):
    import asyncio as _asyncio

    db_session.add(_submarine("bcrt1pfunded", boltz_id="sub-funded"))
    await db_session.commit()
    gate = _asyncio.Event()

    async def _slow(address: str):
        await gate.wait()
        return [], None

    monkeypatch.setattr(chain, "get_address_utxos", _slow)
    monkeypatch.setattr(sls, "LIST_REFRESH_WAIT_S", 0.1)
    result = await _asyncio.wait_for(sls.list_funded_lockups(db_session), timeout=2)
    assert result["items"] == [] and "slow" in result["error"]
    gate.set()
    await _asyncio.wait_for(sls._refresh_task, timeout=2)  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_dashboard_scan_lookups_stay_private(db_session, chain, monkeypatch):
    from app.services.mempool_fee_service import _NO_PUBLIC_FALLBACK

    seen: list[bool] = []
    original = chain.get_address_utxos

    async def _record(address: str):
        seen.append(_NO_PUBLIC_FALLBACK.get())
        return await original(address)

    monkeypatch.setattr(chain, "get_address_utxos", _record)
    db_session.add(_submarine("bcrt1pfunded", boltz_id="sub-funded"))
    await db_session.commit()
    await sls.list_funded_lockups(db_session)
    assert seen == [True]


@pytest.mark.asyncio
async def test_dashboard_refreshes_are_shared(db_session, chain):
    import asyncio as _asyncio

    db_session.add(_submarine("bcrt1pfunded", boltz_id="sub-funded"))
    await db_session.commit()
    await _asyncio.gather(*(sls.list_funded_lockups(db_session, max_age_s=0) for _ in range(3)))
    assert chain.asked.count("bcrt1pfunded") == 1


@pytest.mark.asyncio
async def test_concurrent_requests_share_one_scan_even_while_loading_rows(db_session, chain, monkeypatch):
    import asyncio as _asyncio

    db_session.add(_submarine("bcrt1pfunded", boltz_id="sub-funded"))
    await db_session.commit()
    original = sls._submarine_rows

    async def _slow_rows(db):
        await _asyncio.sleep(0.05)  # both requests are past the first check
        return await original(db)

    monkeypatch.setattr(sls, "_submarine_rows", _slow_rows)
    started: list[object] = []
    real_start = sls._start_refresh

    def _count(rows):
        task = real_start(rows)
        started.append(task)
        return task

    monkeypatch.setattr(sls, "_start_refresh", _count)
    await _asyncio.gather(sls.list_funded_lockups(db_session), sls.list_funded_lockups(db_session))
    assert len(started) == 1

# SPDX-License-Identifier: MIT
"""Find submarine swap lockups that still hold funds, and refund them.

A submarine swap (``boltz_swaps.managed_by = 'submarine'``) is one where the
wallet locked on-chain funds at the swap provider's lockup address. The only
feature that created them (the pool deposit) is gone, but its rows stay and
keep everything a refund needs: the encrypted refund key, the swap tree, the
timeout and the lockup address.

The check asks the wallet's own chain backend whether each row's lockup
address still has an unspent output. A row whose lockup is spent (claimed by
the provider, or already refunded) drops out by itself; there is no separate
table. An address seen empty is not asked about again by the same process
for six hours: a spent lockup stays spent, and asking every ten minutes would
only tell the chain backend about these addresses again. After six hours it
is asked again, so one wrong "empty" answer cannot hide funds until a
restart.

Each unspent output at a lockup address is its own item, refunded on its
own: a refund spends one lockup transaction, so a second deposit to the same
address is listed (and refunded) separately, with its own amount.

The refund goes to a fresh wallet address: cooperative if the provider
answers, by the script path once the swap's timeout block is reached
otherwise. ``refund_submarine_with_hex`` broadcasts through the provider and
the wallet's LND.

Two guards: the row is locked (``SELECT ... FOR UPDATE``) for the whole
refund, and a refund of a lockup output is refused while an earlier refund
of that output has its txid recorded and that transaction is still known to
the chain (confirmed or waiting); only one that has dropped out (conflicted
or evicted) allows another try. And the
script path is refused when the swap's Lightning invoice is settled or
accepted in LND: the provider paid us, so the lockup is the provider's.

The refund is signed without broadcasting, recorded on the row (refund
address, txid and transaction) and committed, and only then broadcast. A
crash between the broadcast and the final commit therefore leaves the
transaction on the row: the next try re-sends that same transaction rather
than making a different second refund, and a new one (if that cannot be
sent) goes to the same address.
"""

from __future__ import annotations

import asyncio
import functools
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional, ParamSpec, TypeVar
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.boltz_swap import BoltzSwap, SwapStatus

_P = ParamSpec("_P")
_R = TypeVar("_R")

logger = logging.getLogger(__name__)

MANAGED_BY_SUBMARINE = "submarine"

# How often the check runs (Celery beat) and how old the dashboard's
# in-process copy may get before a request refreshes it.
CHECK_INTERVAL_S = 600.0

REFUND_ADDRESS_PURPOSE = "swap lockup refund"

# An address seen empty is asked about again after this long.
EMPTY_RECHECK_S = 6 * 3600.0

# ``status_history`` event of a refund signed and recorded, not yet known
# to be broadcast.
REFUND_PREPARED_EVENT = "refund_prepared"


@dataclass(frozen=True)
class FundedLockup:
    """One unspent output at a submarine swap's lockup address."""

    swap_id: UUID
    boltz_swap_id: str
    lockup_address: str
    amount_sats: int
    timeout_block_height: Optional[int]
    created_at: Optional[datetime]
    lockup_txid: str = ""
    lockup_vout: Optional[int] = None
    # A refund of this output recorded on the row and still known to the
    # chain (waiting to confirm): the dashboard shows it instead of the
    # refund button.
    pending_refund_txid: Optional[str] = None

    def as_dict(self, tip_height: Optional[int]) -> dict[str, Any]:
        refundable_now = (
            tip_height is not None and self.timeout_block_height is not None and tip_height >= self.timeout_block_height
        )
        return {
            "swap_id": str(self.swap_id),
            "boltz_swap_id": self.boltz_swap_id,
            "lockup_address": self.lockup_address,
            "amount_sats": self.amount_sats,
            "timeout_block_height": self.timeout_block_height,
            "tip_height": tip_height,
            "timeout_reached": refundable_now,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "lockup_txid": self.lockup_txid,
            "lockup_vout": self.lockup_vout,
            "refund_txid": self.pending_refund_txid,
            "refund_pending": self.pending_refund_txid is not None,
        }


# Lockup addresses this process has seen empty, with when (monotonic). See
# the module docstring.
_seen_empty: dict[str, float] = {}
# The last result, for the dashboard: (monotonic time, items, error).
_cache: Optional[tuple[float, list[FundedLockup], Optional[str]]] = None


def _private_lookups(fn: Callable[_P, Awaitable[_R]]) -> Callable[_P, Awaitable[_R]]:
    """Run ``fn`` with Electrum lookups that never fall back to the HTTP
    backend (possibly a public explorer): lockup addresses and txids are
    the wallet's own funds."""

    @functools.wraps(fn)
    async def wrapper(*args: _P.args, **kwargs: _P.kwargs) -> _R:
        from app.services.mempool_fee_service import no_public_fallback

        with no_public_fallback():
            return await fn(*args, **kwargs)

    return wrapper


def _reset_for_tests() -> None:
    global _cache, _refresh_task
    _refresh_task = None
    _seen_empty.clear()
    _cache = None


@_private_lookups
async def find_funded_lockups(db: AsyncSession) -> tuple[list[FundedLockup], Optional[str]]:
    """Submarine swaps whose lockup address still has an unspent output.

    Returns ``(items, error)``. ``error`` names addresses the chain backend
    could not answer for; those are left out of ``items`` this time and
    asked again on the next check.
    """
    return await _scan_lockups(await _submarine_rows(db))


async def _submarine_rows(db: AsyncSession) -> list[BoltzSwap]:
    """The submarine swaps with a lockup address (loaded; the scan below
    uses only their columns, so it can outlive the session)."""
    return list(
        (
            await db.execute(
                select(BoltzSwap)
                .where(
                    BoltzSwap.managed_by == MANAGED_BY_SUBMARINE,
                    BoltzSwap.boltz_lockup_address.is_not(None),
                )
                .order_by(BoltzSwap.created_at)
            )
        )
        .scalars()
        .all()
    )


async def _scan_lockups(rows: list[BoltzSwap]) -> tuple[list[FundedLockup], Optional[str]]:
    global _cache
    from app.services.mempool_fee_service import mempool_fee_service

    items: list[FundedLockup] = []
    failed: list[str] = []
    for swap in rows:
        address = (swap.boltz_lockup_address or "").strip()
        if not address or _recently_seen_empty(address):
            continue
        utxos, err = await mempool_fee_service.get_address_utxos(address)
        if err is not None or utxos is None:
            failed.append(f"{swap.boltz_swap_id}: {err or 'no answer'}")
            continue
        funded = [u for u in utxos if int(u.get("value_sats") or 0) > 0 and u.get("txid")]
        if not funded:
            _seen_empty[address] = time.monotonic()
            continue
        for utxo in funded:
            lockup_txid = str(utxo["txid"])
            items.append(
                FundedLockup(
                    swap_id=swap.id,
                    boltz_swap_id=swap.boltz_swap_id,
                    lockup_address=address,
                    amount_sats=int(utxo.get("value_sats") or 0),
                    timeout_block_height=swap.timeout_block_height,
                    created_at=swap.created_at,
                    lockup_txid=lockup_txid,
                    lockup_vout=utxo.get("vout") if isinstance(utxo.get("vout"), int) else None,
                    pending_refund_txid=await _pending_refund_txid(swap, lockup_txid),
                )
            )
    error = ("could not check the lockup of " + "; ".join(failed)) if failed else None
    _cache = (time.monotonic(), items, error)
    return items, error


async def _pending_refund_txid(swap: BoltzSwap, lockup_txid: str) -> Optional[str]:
    """The recorded refund of this lockup output while the chain still
    knows it (or cannot be asked), else ``None``."""
    from app.services.mempool_fee_service import mempool_fee_service

    txid = _recorded_refund_txid(swap, lockup_txid)
    if not txid:
        return None
    info, err = await mempool_fee_service.get_transaction_confirmations(txid)
    if err is not None or info is None:
        text = (err or "").lower()
        return None if ("not found" in text or "no such" in text) else txid
    return txid


def _recently_seen_empty(address: str) -> bool:
    seen_at = _seen_empty.get(address)
    if seen_at is None:
        return False
    if time.monotonic() - seen_at >= EMPTY_RECHECK_S:
        del _seen_empty[address]
        return False
    return True


async def _tip_height() -> Optional[int]:
    from app.services.boltz_service import boltz_service

    return await boltz_service._tip_height_for_check()


async def run_check(db: AsyncSession) -> dict[str, Any]:
    """The startup and periodic check: find funded lockups and log each."""
    items, error = await find_funded_lockups(db)
    tip = await _tip_height() if items else None
    for item in items:
        logger.warning(
            "Funds in a swap lockup: swap %s holds %d sats at %s, refundable from block %s "
            "(dashboard banner, or scripts/recover_submarine_swap.py refund %s)",
            item.boltz_swap_id,
            item.amount_sats,
            item.lockup_address,
            item.timeout_block_height,
            item.swap_id,
        )
    if error:
        logger.warning("Swap lockup check: %s", error)
    return {"items": [i.as_dict(tip) for i in items], "error": error}


# One scan at a time for the dashboard, run as a task so a request that stops
# waiting (after ``LIST_REFRESH_WAIT_S``; the browser gives up on a read at
# 15 s) does not cancel it: it still lands in the cache.
_refresh_task: Optional[asyncio.Task[tuple[list[FundedLockup], Optional[str]]]] = None
LIST_REFRESH_WAIT_S = 10.0


def _scan_running(task: Optional[asyncio.Task[Any]]) -> bool:
    return task is not None and not task.done() and task.get_loop() is asyncio.get_running_loop()


def _start_refresh(rows: list[BoltzSwap]) -> asyncio.Task[tuple[list[FundedLockup], Optional[str]]]:
    from app.services.mempool_fee_service import no_public_fallback

    # The task copies the current context: start it inside the private
    # lookup context so its lookups never fall back to public HTTP.
    with no_public_fallback():
        task = asyncio.get_running_loop().create_task(_scan_lockups(rows), name="swap-lockup-scan")
    task.add_done_callback(_log_scan_failure)
    return task


def _log_scan_failure(task: asyncio.Task[Any]) -> None:
    if not task.cancelled() and task.exception() is not None:
        logger.warning("Swap lockup check failed: %s", task.exception())


async def list_funded_lockups(db: AsyncSession, *, max_age_s: float = CHECK_INTERVAL_S) -> dict[str, Any]:
    """The last result, refreshed when older than ``max_age_s``.

    Requests arriving together share one scan. A request waits for it at
    most ``LIST_REFRESH_WAIT_S`` and then gets the last result (or none,
    with a note); the scan carries on and fills the cache."""
    global _refresh_task
    asked_at = time.monotonic()
    cached = _cache
    if cached is not None and asked_at - cached[0] <= max_age_s:
        _, items, error = cached
    else:
        task = _refresh_task
        if not _scan_running(task):
            rows = await _submarine_rows(db)
            # Another request may have started (or even finished) a scan
            # while we loaded rows.
            task = _refresh_task
            if not _scan_running(task):
                fresh = _cache
                task = None if fresh is not None and fresh[0] >= asked_at else _start_refresh(rows)
                if task is not None:
                    _refresh_task = task
        if task is not None:
            await asyncio.wait({task}, timeout=LIST_REFRESH_WAIT_S)
        fresh = _cache
        if fresh is not None and fresh[0] >= asked_at:
            _, items, error = fresh  # this request's scan, or one that finished meanwhile
        elif cached is not None:
            _, items, error = cached
        else:
            items, error = [], "The swap lockup check is slow to answer; it will try again."
    tip = await _tip_height() if items else None
    return {"items": [i.as_dict(tip) for i in items], "error": error}


@_private_lookups
async def refund_lockup(
    db: AsyncSession, swap_id: UUID, lockup_txid: Optional[str] = None
) -> tuple[Optional[str], Optional[str]]:
    """Refund one output at a submarine swap's lockup address to a fresh
    wallet address.

    ``lockup_txid`` names the lockup transaction whose output is refunded
    (each listed item carries it). Without it: the only unspent output, or,
    when there are several, the one closest to the swap's amount (the one
    the swap made). Returns ``(txid, error)``. Tries the cooperative refund first; when the
    provider does not co-sign and the timeout block is reached, the script
    path. Marks the row ``refunded`` with the txid in its history. ``error``
    is plain text for the user; upstream detail goes to the log only.
    """
    from app.services.boltz_service import boltz_service
    from app.services.lnd_service import lnd_service
    from app.services.mempool_fee_service import mempool_fee_service

    # Lock the row for the whole refund, so two requests (two tabs, the
    # dashboard and the script) cannot both refund it.
    swap = (
        await db.execute(
            select(BoltzSwap).where(BoltzSwap.id == swap_id).with_for_update().execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if swap is None or swap.managed_by != MANAGED_BY_SUBMARINE:
        return None, "no submarine swap with this id"
    address = (swap.boltz_lockup_address or "").strip()
    if not address:
        return None, "the swap has no lockup address"
    utxos, err = await mempool_fee_service.get_address_utxos(address)
    if err is not None or utxos is None:
        logger.warning("Swap lockup refund %s: chain backend: %s", swap.boltz_swap_id, err)
        return None, "the chain backend did not answer; try again shortly"
    funded = [u for u in utxos if int(u.get("value_sats") or 0) > 0 and u.get("txid")]
    if not funded:
        _seen_empty[address] = time.monotonic()
        _drop_from_cache(swap_id)
        return None, "the lockup is already spent; nothing to refund"
    if lockup_txid:
        lockup_txid = lockup_txid.strip().lower()
        matching = [u for u in funded if str(u["txid"]).lower() == lockup_txid]
        if not matching:
            _drop_from_cache(swap_id, lockup_txid)
            return None, "this lockup output is already spent; nothing to refund"
        target = matching[0]
    else:
        expected = int(swap.onchain_amount_sats or 0)
        target = min(funded, key=lambda u: abs(int(u.get("value_sats") or 0) - expected))
    target_txid = str(target["txid"])
    pending_problem = await _earlier_refund_problem(swap, target_txid)
    if pending_problem is not None:
        return None, pending_problem

    # A refund recorded but not seen on chain (a crash after the broadcast,
    # or a broadcast that failed): send that same transaction again.
    prepared = _prepared_refund(swap, target_txid)
    if prepared is not None and prepared.get("refund_tx_hex"):
        ok, send_err = await boltz_service.broadcast_submarine_refund(swap, str(prepared["refund_tx_hex"]))
        if ok:
            return await _mark_refunded(
                db,
                swap,
                txid=str(prepared["refund_txid"]),
                mode=str(prepared.get("refund_mode") or ""),
                refund_address=str(prepared.get("refund_address") or ""),
                lockup_txid=target_txid,
            )
        logger.warning(
            "Swap lockup refund %s: re-sending the recorded refund %s failed (%s); making a new one",
            swap.boltz_swap_id,
            prepared.get("refund_txid"),
            send_err,
        )

    # The refund address: the one already recorded for this lockup, else a
    # fresh wallet address.
    refund_address = str(prepared.get("refund_address") or "") if prepared is not None else ""
    if not refund_address:
        addr_data, addr_err = await lnd_service.new_address("p2tr")
        refund_address = addr_data["address"] if addr_err is None and addr_data else ""
        if not refund_address:
            logger.warning("Swap lockup refund %s: new address: %s", swap.boltz_swap_id, addr_err)
            return None, "LND did not give a wallet address for the refund; try again shortly"

    # The lockup transaction whose output is refunded, from our own chain
    # backend (a second deposit is not the one the provider knows).
    lockup_tx_hex, hex_err = await mempool_fee_service.get_transaction_hex(target_txid)
    if hex_err is not None or not lockup_tx_hex:
        logger.warning("Swap lockup refund %s: lockup tx %s: %s", swap.boltz_swap_id, target_txid, hex_err)
        return None, "the chain backend did not answer; try again shortly"

    # Sign without broadcasting; it is recorded on the row first.
    txid, tx_hex, coop_err = await boltz_service.refund_submarine_with_hex(
        swap, mode="cooperative", refund_address=refund_address, broadcast=False, lockup_tx_hex=lockup_tx_hex
    )
    mode = "cooperative"
    if txid is None:
        tip = await _tip_height()
        if swap.timeout_block_height is not None and tip is not None and tip >= swap.timeout_block_height:
            paid_problem = await _provider_paid_problem(swap)
            if paid_problem is not None:
                logger.warning(
                    "Swap lockup refund %s: script path refused: %s (cooperative: %s)",
                    swap.boltz_swap_id,
                    paid_problem,
                    coop_err,
                )
                return None, paid_problem
            txid, tx_hex, uni_err = await boltz_service.refund_submarine_with_hex(
                swap,
                mode="unilateral",
                refund_address=refund_address,
                current_block_height=tip,
                broadcast=False,
                lockup_tx_hex=lockup_tx_hex,
            )
            mode = "unilateral"
            if txid is None:
                logger.warning(
                    "Swap lockup refund %s: cooperative: %s; script path: %s", swap.boltz_swap_id, coop_err, uni_err
                )
                return None, "both the cooperative and the script-path refund failed; see the server log"
        else:
            logger.warning("Swap lockup refund %s: cooperative: %s", swap.boltz_swap_id, coop_err)
            when = (
                f"from block {swap.timeout_block_height}"
                if swap.timeout_block_height is not None
                else "once the chain tip is known"
            )
            return None, (
                f"the swap provider did not co-sign the refund; without it the refund is possible {when}"
                + (f" (the chain is at {tip})" if tip is not None else "")
            )
    if not tx_hex:
        logger.warning("Swap lockup refund %s: the %s refund returned no transaction", swap.boltz_swap_id, mode)
        return None, "the refund was signed but no transaction came back to broadcast; see the server log"

    # Record the refund before it goes out, and commit (this releases the
    # row lock; a request that gets in now finds the record and re-sends
    # this same transaction).
    history = list(swap.status_history or [])
    history.append(
        {
            "status": swap.status.value if swap.status is not None else None,
            "event": REFUND_PREPARED_EVENT,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "kind": "submarine",
            "refund_txid": txid,
            "refund_tx_hex": tx_hex,
            "refund_mode": mode,
            "refund_address": refund_address,
            "lockup_txid": target_txid,
        }
    )
    swap.status_history = history
    await db.commit()

    # Lock the row again for the broadcast and the final record.
    swap = (
        await db.execute(
            select(BoltzSwap).where(BoltzSwap.id == swap_id).with_for_update().execution_options(populate_existing=True)
        )
    ).scalar_one()
    if swap.status == SwapStatus.REFUNDED and _recorded_refund_txid(swap, target_txid) == txid:
        # Another request re-sent and recorded this same refund meanwhile.
        await db.commit()
        return txid, None
    ok, send_err = await boltz_service.broadcast_submarine_refund(swap, tx_hex)
    if not ok:
        await db.commit()
        logger.warning("Swap lockup refund %s: broadcast of %s failed: %s", swap.boltz_swap_id, txid, send_err)
        return None, "the refund is signed and recorded but could not be broadcast; try again shortly to re-send it"
    return await _mark_refunded(db, swap, txid=txid, mode=mode, refund_address=refund_address, lockup_txid=target_txid)


async def _mark_refunded(
    db: AsyncSession, swap: BoltzSwap, *, txid: str, mode: str, refund_address: str, lockup_txid: str
) -> tuple[Optional[str], Optional[str]]:
    """Record a broadcast refund on the (locked) row and commit."""
    history = list(swap.status_history or [])
    history.append(
        {
            "status": SwapStatus.REFUNDED.value,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "kind": "submarine",
            "refund_txid": txid,
            "refund_mode": mode,
            "refund_address": refund_address,
            "lockup_txid": lockup_txid,
        }
    )
    swap.status_history = history
    swap.status = SwapStatus.REFUNDED
    swap.error_message = None
    # Record the txid (and release the row lock) before anything else can
    # commit on this session.
    await db.commit()
    _drop_from_cache(swap.id, lockup_txid)
    if refund_address:
        try:
            from app.services import utxo_service

            await utxo_service.record_address_purpose(db, refund_address, REFUND_ADDRESS_PURPOSE)
        except Exception as exc:  # noqa: BLE001 - a missing label must not hide the refund
            logger.warning("Could not label the refund address %s: %s", refund_address, exc)
    logger.info("Swap lockup refunded (%s): swap %s txid %s", mode, swap.boltz_swap_id, txid)
    return txid, None


def _refund_entries(swap: BoltzSwap, lockup_txid: Optional[str]) -> list[dict[str, Any]]:
    """The row's refund records for the output of ``lockup_txid`` (all of
    them when ``None``).

    A record without ``lockup_txid`` (made by 0.4.x) refunded the swap's own
    lockup, the one the provider knew: it counts for the swap's
    ``lockup_txid`` only, so it does not block refunding a second deposit
    to the same address. When the row has no ``lockup_txid`` either, which
    output it spent is not known, and it counts for every output.
    """
    own = (swap.lockup_txid or "").strip().lower()
    out = []
    for entry in swap.status_history or []:
        if not isinstance(entry, dict) or not entry.get("refund_txid"):
            continue
        recorded = str(entry.get("lockup_txid") or "").strip().lower() or own
        if lockup_txid is None or not recorded or recorded == lockup_txid.lower():
            out.append(entry)
    return out


def _prepared_refund(swap: BoltzSwap, lockup_txid: Optional[str] = None) -> Optional[dict[str, Any]]:
    """The record (see :data:`REFUND_PREPARED_EVENT`: address, txid and
    signed transaction) of the latest refund of ``lockup_txid``'s output on
    the row, or ``None``."""
    entries = _refund_entries(swap, lockup_txid)
    if not entries:
        return None
    latest_txid = entries[-1]["refund_txid"]
    for entry in reversed(entries):
        if entry.get("event") == REFUND_PREPARED_EVENT and entry.get("refund_txid") == latest_txid:
            prepared: dict[str, Any] = entry
            return prepared
    return None


def _recorded_refund_txid(swap: BoltzSwap, lockup_txid: Optional[str] = None) -> Optional[str]:
    """The txid of the latest refund of ``lockup_txid``'s output recorded on
    the row, if any."""
    entries = _refund_entries(swap, lockup_txid)
    return str(entries[-1]["refund_txid"]) if entries else None


async def _earlier_refund_problem(swap: BoltzSwap, lockup_txid: Optional[str] = None) -> Optional[str]:
    """Why a refund must not run because of one already made, or ``None``.

    A recorded refund txid that the chain backend knows (confirmed, or
    waiting in the mempool) blocks a new refund. One it does not know any
    more (conflicted or evicted) does not. When the backend cannot be asked,
    the refund is refused rather than risk a second one.
    """
    from app.services.mempool_fee_service import mempool_fee_service

    txid = _recorded_refund_txid(swap, lockup_txid)
    if not txid:
        return None
    info, err = await mempool_fee_service.get_transaction_confirmations(txid)
    if err is not None or info is None:
        text = (err or "").lower()
        if "not found" in text or "no such" in text:
            logger.warning(
                "Swap lockup refund %s: the earlier refund %s is no longer known to the chain; allowing a new one",
                swap.boltz_swap_id,
                txid,
            )
            return None
        logger.warning("Swap lockup refund %s: could not check earlier refund %s: %s", swap.boltz_swap_id, txid, err)
        return f"a refund ({txid}) was already made and could not be checked on chain; try again shortly"
    if info.get("confirmed"):
        return f"this lockup was already refunded ({txid}, confirmed)"
    return f"a refund ({txid}) is already waiting to confirm; it is not sent twice"


# LND's answers for a payment hash it holds no invoice for
# (``invoices.ErrInvoiceNotFound`` and ``ErrNoInvoicesCreated``).
_LND_INVOICE_NOT_FOUND = ("unable to locate invoice", "there are no existing invoices")
_INVOICE_UNREADABLE = "the swap's Lightning invoice cannot be read"


def _now() -> float:
    return time.time()


async def our_invoice_paid_state(invoice: str) -> tuple[str, Optional[str]]:
    """Whether the counterparty paid our own swap invoice, from our LND.

    Returns ``("paid", None)`` when LND shows it settled or accepted (a held
    payment), ``("unpaid", None)`` when it shows it open or cancelled, and
    ``("unknown", reason)`` when LND cannot say (the caller then fails
    closed).

    LND never deletes a settled invoice (only cancelled ones, and
    ``gc-canceled-invoices-on-startup`` does that by itself once they
    expire), so an invoice LND does not know whose BOLT11 expiry has passed
    was never paid: it is ``"unpaid"``. Any other lookup error, and "not
    found" before the expiry, stays ``"unknown"``.
    """
    from app.core.bolt11 import expiry_unix_from_bolt11, payment_hash_from_bolt11
    from app.services.lnd_service import lnd_service

    invoice = (invoice or "").strip()
    payment_hash = payment_hash_from_bolt11(invoice) if invoice else None
    if not payment_hash:
        return "unknown", _INVOICE_UNREADABLE
    info, err = await lnd_service.lookup_invoice(payment_hash)
    if err is not None or info is None:
        text = (err or "").lower()
        if any(marker in text for marker in _LND_INVOICE_NOT_FOUND):
            expires_at = expiry_unix_from_bolt11(invoice)
            if expires_at is not None and _now() > expires_at:
                return "unpaid", None
            return "unknown", f"LND does not know the invoice and it has not expired yet: {err}"
        return "unknown", f"invoice lookup: {err or 'no answer'}"
    state = str(info.get("state") or "").upper()
    if info.get("settled") or state in ("SETTLED", "ACCEPTED"):
        return "paid", None
    return "unpaid", None


async def _provider_paid_problem(swap: BoltzSwap) -> Optional[str]:
    """Why a script-path refund must not run, or ``None``.

    The provider claims the lockup by paying our invoice. If LND shows the
    swap's invoice settled (or accepted, a held payment), the provider has
    paid and the lockup is the provider's: refunding it by the script path
    would take funds we were paid for. Fails closed when LND cannot say
    (see :func:`our_invoice_paid_state` for an invoice LND no longer has).
    """
    state, reason = await our_invoice_paid_state(swap.boltz_invoice or "")
    if state == "paid":
        return (
            "the swap provider paid this swap's Lightning invoice, so the funds in the lockup are the "
            "provider's and are not refunded"
        )
    if state == "unknown":
        logger.warning("Swap lockup refund %s: %s", swap.boltz_swap_id, reason)
        if reason == _INVOICE_UNREADABLE:
            return "the swap's Lightning invoice cannot be read, so whether the provider paid it cannot be checked"
        return "LND could not say whether the swap's Lightning invoice was paid; try again shortly"
    return None


def _drop_from_cache(swap_id: UUID, lockup_txid: Optional[str] = None) -> None:
    """Drop the swap's items (only the output of ``lockup_txid`` when
    given) from the dashboard's copy."""
    global _cache
    if _cache is not None:
        at, items, error = _cache
        _cache = (
            at,
            [
                i
                for i in items
                if not (i.swap_id == swap_id and (lockup_txid is None or i.lockup_txid.lower() == lockup_txid.lower()))
            ],
            error,
        )

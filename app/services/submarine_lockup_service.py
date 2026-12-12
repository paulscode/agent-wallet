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
table. An address seen empty is not asked about again by the same process: a
spent lockup stays spent, and asking repeatedly would only tell the chain
backend about these addresses again.

The refund goes to a fresh wallet address: cooperative if the provider
answers, by the script path once the swap's timeout block is reached
otherwise. ``refund_submarine_with_hex`` broadcasts through the provider and
the wallet's LND.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.boltz_swap import BoltzSwap, SwapStatus

logger = logging.getLogger(__name__)

MANAGED_BY_SUBMARINE = "submarine"

# How often the check runs (Celery beat) and how old the dashboard's
# in-process copy may get before a request refreshes it.
CHECK_INTERVAL_S = 600.0

REFUND_ADDRESS_PURPOSE = "swap lockup refund"


@dataclass(frozen=True)
class FundedLockup:
    swap_id: UUID
    boltz_swap_id: str
    lockup_address: str
    amount_sats: int
    timeout_block_height: Optional[int]
    created_at: Optional[datetime]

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
        }


# Lockup addresses this process has seen empty. See the module docstring.
_seen_empty: set[str] = set()
# The last result, for the dashboard: (monotonic time, items, error).
_cache: Optional[tuple[float, list[FundedLockup], Optional[str]]] = None


def _reset_for_tests() -> None:
    global _cache
    _seen_empty.clear()
    _cache = None


async def find_funded_lockups(db: AsyncSession) -> tuple[list[FundedLockup], Optional[str]]:
    """Submarine swaps whose lockup address still has an unspent output.

    Returns ``(items, error)``. ``error`` names addresses the chain backend
    could not answer for; those are left out of ``items`` this time and
    asked again on the next check.
    """
    global _cache
    from app.services.mempool_fee_service import mempool_fee_service

    rows = (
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
    items: list[FundedLockup] = []
    failed: list[str] = []
    for swap in rows:
        address = (swap.boltz_lockup_address or "").strip()
        if not address or address in _seen_empty:
            continue
        utxos, err = await mempool_fee_service.get_address_utxos(address)
        if err is not None or utxos is None:
            failed.append(f"{swap.boltz_swap_id}: {err or 'no answer'}")
            continue
        total = sum(int(u.get("value_sats") or 0) for u in utxos)
        if total <= 0:
            _seen_empty.add(address)
            continue
        items.append(
            FundedLockup(
                swap_id=swap.id,
                boltz_swap_id=swap.boltz_swap_id,
                lockup_address=address,
                amount_sats=total,
                timeout_block_height=swap.timeout_block_height,
                created_at=swap.created_at,
            )
        )
    error = ("could not check the lockup of " + "; ".join(failed)) if failed else None
    _cache = (time.monotonic(), items, error)
    return items, error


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


async def list_funded_lockups(db: AsyncSession, *, max_age_s: float = CHECK_INTERVAL_S) -> dict[str, Any]:
    """The last result, refreshed when older than ``max_age_s``."""
    cached = _cache
    if cached is None or time.monotonic() - cached[0] > max_age_s:
        items, error = await find_funded_lockups(db)
    else:
        _, items, error = cached
    tip = await _tip_height() if items else None
    return {"items": [i.as_dict(tip) for i in items], "error": error}


async def refund_lockup(db: AsyncSession, swap_id: UUID) -> tuple[Optional[str], Optional[str]]:
    """Refund one submarine swap's lockup to a fresh wallet address.

    Returns ``(txid, error)``. Tries the cooperative refund first; when the
    provider does not co-sign and the timeout block is reached, the script
    path. Marks the row ``refunded`` with the txid in its history. ``error``
    is plain text for the user; upstream detail goes to the log only.
    """
    from app.services.boltz_service import boltz_service
    from app.services.lnd_service import lnd_service
    from app.services.mempool_fee_service import mempool_fee_service

    swap = await db.get(BoltzSwap, swap_id)
    if swap is None or swap.managed_by != MANAGED_BY_SUBMARINE:
        return None, "no submarine swap with this id"
    address = (swap.boltz_lockup_address or "").strip()
    if not address:
        return None, "the swap has no lockup address"
    utxos, err = await mempool_fee_service.get_address_utxos(address)
    if err is not None or utxos is None:
        logger.warning("Swap lockup refund %s: chain backend: %s", swap.boltz_swap_id, err)
        return None, "the chain backend did not answer; try again shortly"
    if not any(int(u.get("value_sats") or 0) > 0 for u in utxos):
        _seen_empty.add(address)
        _drop_from_cache(swap_id)
        return None, "the lockup is already spent; nothing to refund"

    addr_data, addr_err = await lnd_service.new_address("p2tr")
    refund_address = addr_data["address"] if addr_err is None and addr_data else None
    if not refund_address:
        logger.warning("Swap lockup refund %s: new address: %s", swap.boltz_swap_id, addr_err)
        return None, "LND did not give a wallet address for the refund; try again shortly"

    txid, _hex, coop_err = await boltz_service.refund_submarine_with_hex(
        swap, mode="cooperative", refund_address=refund_address
    )
    mode = "cooperative"
    if txid is None:
        tip = await _tip_height()
        if swap.timeout_block_height is not None and tip is not None and tip >= swap.timeout_block_height:
            txid, _hex, uni_err = await boltz_service.refund_submarine_with_hex(
                swap,
                mode="unilateral",
                refund_address=refund_address,
                current_block_height=tip,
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

    try:
        from app.services import utxo_service

        await utxo_service.record_address_purpose(db, refund_address, REFUND_ADDRESS_PURPOSE)
    except Exception as exc:  # noqa: BLE001 - a missing label must not hide the refund
        logger.warning("Could not label the refund address %s: %s", refund_address, exc)
    history = list(swap.status_history or [])
    history.append(
        {
            "status": SwapStatus.REFUNDED.value,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "kind": "submarine",
            "refund_txid": txid,
            "refund_mode": mode,
            "refund_address": refund_address,
        }
    )
    swap.status_history = history
    swap.status = SwapStatus.REFUNDED
    swap.error_message = None
    await db.commit()
    _drop_from_cache(swap_id)
    logger.info("Swap lockup refunded (%s): swap %s txid %s", mode, swap.boltz_swap_id, txid)
    return txid, None


def _drop_from_cache(swap_id: UUID) -> None:
    global _cache
    if _cache is not None:
        at, items, error = _cache
        _cache = (at, [i for i in items if i.swap_id != swap_id], error)

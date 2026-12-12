# SPDX-License-Identifier: MIT
"""List and refund submarine swap lockups that still hold funds.

Usage (inside the api container, with venv active):

    python scripts/recover_submarine_swap.py list
    python scripts/recover_submarine_swap.py refund <swap-id> [<lockup-txid>]

``list`` shows each submarine swap (``boltz_swaps.managed_by =
'submarine'``) whose lockup address still has an unspent output, asking
the wallet's own chain backend, with the block from which the wallet can
refund it on its own. It changes nothing. Exits 0 when nothing is locked,
1 when something is, 2 when the chain backend could not be asked about
every swap.

Each unspent output at a lockup address is listed on its own, with its
lockup transaction. ``refund`` refunds one of them (the output of
``<lockup-txid>``, else the swap's own) to a new address in this wallet: the
cooperative refund if the swap provider co-signs, otherwise the script-path
refund once the timeout block is reached. The transaction goes out through
the provider and through LND. The dashboard's "Funds in a swap lockup"
banner does the same. It refuses while an earlier refund of the same output
is waiting or confirmed, and refuses the script path when LND shows the
swap's invoice paid (the lockup is then the provider's).
"""

from __future__ import annotations

import asyncio
import re
import sys
from typing import Any
from uuid import UUID


def _format(item: dict[str, Any]) -> str:
    timeout = item.get("timeout_block_height")
    when = f"refundable from block {timeout}" if timeout is not None else "timeout block unknown"
    if item.get("timeout_reached"):
        when += " (reached)"
    if item.get("refund_pending"):
        when += f"; refund {item.get('refund_txid')} waiting to confirm"
    return (
        f"{item['swap_id']}  {item['amount_sats']} sats  {when}\n"
        f"    provider swap {item['boltz_swap_id']}, lockup {item['lockup_address']}"
        f" (tx {item.get('lockup_txid')})"
    )


async def _list() -> int:
    from app.core.database import get_session_maker
    from app.services.submarine_lockup_service import list_funded_lockups

    async with get_session_maker()() as db:
        result = await list_funded_lockups(db, max_age_s=0)
    items = result["items"]
    if not items:
        print("No submarine swap lockup holds funds.")
    for item in items:
        print(_format(item))
    if result["error"]:
        print(f"WARNING: {result['error']}", file=sys.stderr)
        return 2
    return 1 if items else 0


async def _refund(swap_id: UUID, lockup_txid: str | None = None) -> int:
    from app.core.database import get_session_maker
    from app.services.submarine_lockup_service import refund_lockup

    async with get_session_maker()() as db:
        txid, err = await refund_lockup(db, swap_id, lockup_txid)
    if txid is None:
        print(f"FAILED: {err}", file=sys.stderr)
        return 1
    print(f"OK refund_txid={txid}")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[1] == "list":
        return asyncio.run(_list())
    if len(argv) in (3, 4) and argv[1] == "refund":
        try:
            swap_id = UUID(argv[2])
        except ValueError as exc:
            print(f"invalid swap id: {exc}", file=sys.stderr)
            return 2
        lockup_txid = argv[3] if len(argv) == 4 else None
        if lockup_txid is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", lockup_txid):
            print("invalid lockup txid", file=sys.stderr)
            return 2
        return asyncio.run(_refund(swap_id, lockup_txid))
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))

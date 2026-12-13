# SPDX-License-Identifier: MIT
"""Retire an httpx client without cutting off the requests still using it.

The web process renews its long-lived HTTP clients every
``HTTP_CLIENT_RECYCLE_SECONDS``. Closing a client in place also closes its
active connections (httpcore's pool ``aclose`` does not wait for them), which
would cut off a payment stream or a swap request mid-flight. Instead the
service drops its reference, so new requests build a fresh client, and the
old one is closed here once a grace period longer than any request it can
carry has passed.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging

import httpx

logger = logging.getLogger(__name__)

# Longer than the longest request a recycled client carries (payment streams
# run up to their timeout plus 30 s; LND's default is 60 s).
RETIRE_GRACE_S = 600.0

# Strong references: a task only weakly referenced by the loop can be
# collected before it runs.
_retiring: set[asyncio.Task[None]] = set()


def retire_client(client: httpx.AsyncClient | None, *, grace_s: float = RETIRE_GRACE_S) -> None:
    """Close ``client`` after ``grace_s`` on the running loop (now, if no
    loop is running)."""
    if client is None or client.is_closed:
        return
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return  # no loop: nothing in flight on it, and nothing to close it with

    async def _close_later() -> None:
        try:
            await asyncio.sleep(grace_s)
        finally:
            with contextlib.suppress(Exception):
                await client.aclose()

    task = loop.create_task(_close_later(), name="http-client-retire")
    _retiring.add(task)
    task.add_done_callback(_retiring.discard)

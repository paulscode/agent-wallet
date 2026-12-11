# SPDX-License-Identifier: MIT
"""``LNDService.publish_transaction``: the wallet's own broadcast path for
Boltz claims and refunds (walletrpc ``PublishTransaction``)."""

from __future__ import annotations

import base64
from unittest.mock import AsyncMock, patch

import pytest

from app.services.lnd_service import LNDService

_TX = "0200000001" + "00" * 40


@pytest.mark.asyncio
async def test_posts_base64_tx_to_wallet_tx() -> None:
    svc = LNDService()
    with patch.object(svc, "_request", new_callable=AsyncMock, return_value=({}, None)) as req:
        ok, err = await svc.publish_transaction(_TX)
    assert (ok, err) == (True, None)
    method, path = req.await_args.args
    assert (method, path) == ("POST", "/v2/wallet/tx")
    assert req.await_args.kwargs["json"] == {"tx_hex": base64.b64encode(bytes.fromhex(_TX)).decode()}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "reply",
    [
        ({"publish_error": "transaction already exists"}, None),
        (None, "LND 500: txn-already-in-mempool"),
    ],
)
async def test_already_known_counts_as_published(reply) -> None:
    """It was usually broadcast through Boltz first."""
    svc = LNDService()
    with patch.object(svc, "_request", new_callable=AsyncMock, return_value=reply):
        assert await svc.publish_transaction(_TX) == (True, None)


@pytest.mark.asyncio
async def test_real_errors_are_reported() -> None:
    svc = LNDService()
    with patch.object(
        svc,
        "_request",
        new_callable=AsyncMock,
        return_value=({"publish_error": "bad-txns-inputs-missingorspent"}, None),
    ):
        ok, err = await svc.publish_transaction(_TX)
    assert ok is False and "missingorspent" in err
    assert await svc.publish_transaction("zz") == (False, "tx hex is not valid hex")

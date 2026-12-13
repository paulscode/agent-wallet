# SPDX-License-Identifier: MIT
"""The periodic HTTP client recycle must not stop Electrum.

Found on a live node: the web process's 30-minute client recycle called
``mempool_fee_service.close()``, which also closed the Electrum client for
good. From then on every Electrum lookup in the web process waited out the
reconnect window (about 20 s with the retry) before falling back to HTTP, so
the swap progress poll ran past the browser's 15 s read timeout.
"""

from __future__ import annotations

import asyncio
import time

import pytest

from app.services.chain.electrum import (
    _ELECTRUM_BREAKER,
    ElectrumChainBackend,
    ElectrumClient,
    ElectrumDisconnectedError,
)
from app.services.mempool_fee_service import ENRICHMENT_TIMEOUT_S, MempoolFeeService
from tests.unit._fake_electrum import FakeElectrumServer


@pytest.fixture(autouse=True)
def _closed_breaker():
    _ELECTRUM_BREAKER.state = "closed"
    _ELECTRUM_BREAKER.consecutive_failures = 0
    yield
    _ELECTRUM_BREAKER.state = "closed"
    _ELECTRUM_BREAKER.consecutive_failures = 0


def _service_on(server: FakeElectrumServer, monkeypatch) -> tuple[MempoolFeeService, ElectrumClient]:
    monkeypatch.setattr("app.services.mempool_fee_service.settings.lnd_electrum_url", server.url)
    monkeypatch.setattr("app.services.mempool_fee_service.settings.chain_backend", "auto")
    svc = MempoolFeeService()
    client = ElectrumClient(server.url, connect_timeout_s=2.0, request_timeout_s=2.0)
    svc._electrum = ElectrumChainBackend(client=client, network="bitcoin")
    return svc, client


@pytest.mark.asyncio
async def test_recycle_keeps_electrum_connected(monkeypatch):
    async with FakeElectrumServer() as server:
        server.set_response("blockchain.transaction.get", {"txid": "ab" * 32, "confirmations": 2})
        svc, client = _service_on(server, monkeypatch)
        await client.start(wait_for_connect=True)
        try:
            await svc.recycle_http_client()
            assert client.is_connected
            started = time.monotonic()
            data, error = await svc._electrum.get_transaction_confirmations("ab" * 32)  # type: ignore[union-attr]
            assert error is None and data is not None
            assert time.monotonic() - started < 1.0
        finally:
            await svc.close()


@pytest.mark.asyncio
async def test_recycle_drops_the_http_client(monkeypatch):
    async with FakeElectrumServer() as server:
        svc, client = _service_on(server, monkeypatch)
        await client.start(wait_for_connect=True)
        try:
            import httpx

            http = httpx.AsyncClient()
            svc._client = http
            await svc.recycle_http_client()
            assert svc._client is None
            # Retired, not cut off: it closes after the grace period.
            assert not http.is_closed
            await http.aclose()
        finally:
            await svc.close()


def test_app_recycle_loop_uses_the_http_only_recycle():
    """The lifespan recycle loop must prefer ``recycle_http_client``."""
    import inspect

    import app.main as main

    src = inspect.getsource(main)
    loop_src = src[src.index("async def _http_client_recycle_loop") :]
    loop_src = loop_src[: loop_src.index("_recycle_task = asyncio.create_task")]
    assert 'getattr(svc, "recycle_http_client", None)' in loop_src
    assert "await svc.close()" not in loop_src


@pytest.mark.asyncio
async def test_closed_client_fails_fast():
    async with FakeElectrumServer() as server:
        client = ElectrumClient(server.url, connect_timeout_s=5.0, request_timeout_s=5.0)
        await client.start(wait_for_connect=True)
        await client.close()
        started = time.monotonic()
        with pytest.raises(ElectrumDisconnectedError):
            await client.request("server.ping", [])
        assert time.monotonic() - started < 0.5


@pytest.mark.asyncio
async def test_optional_confirmations_respects_timeout(monkeypatch):
    monkeypatch.setattr("app.services.mempool_fee_service.settings.lnd_electrum_url", "")
    svc = MempoolFeeService()

    async def _slow(_txid):
        await asyncio.sleep(5)
        return {"confirmations": 1}, None

    monkeypatch.setattr(svc, "get_transaction_confirmations", _slow)
    try:
        started = time.monotonic()
        assert await svc.optional_confirmations("ab" * 32, timeout_s=0.1) is None
        assert time.monotonic() - started < 1.0
    finally:
        await svc.close()


def test_enrichment_bound_fits_the_browser_read_timeout():
    """Two bounded lookups run together, so one bound must sit well below
    the dashboard's 15 s read timeout."""
    assert ENRICHMENT_TIMEOUT_S <= 7.5


@pytest.mark.asyncio
async def test_swap_detail_lookups_run_concurrently_and_bounded(monkeypatch):
    """The dashboard swap detail asks for both counts at once, each bounded."""
    from app.dashboard import api as dash_api

    calls: list[tuple[str, float | None]] = []

    async def _confs(txid, *, timeout_s=None):
        calls.append((txid, timeout_s))
        await asyncio.sleep(0.2)
        return {"confirmations": 1, "block_height": 10}

    monkeypatch.setattr(dash_api.mempool_fee_service, "optional_confirmations", _confs)
    started = time.monotonic()
    a, b = await asyncio.gather(dash_api._optional_confs("aa" * 32), dash_api._optional_confs("bb" * 32))
    assert a and b
    assert time.monotonic() - started < 0.35
    assert all(t == ENRICHMENT_TIMEOUT_S for _, t in calls)
    assert await dash_api._optional_confs(None) is None


@pytest.mark.asyncio
async def test_retired_client_closes_after_the_grace_period():
    import httpx

    from app.core.http_recycle import retire_client

    http = httpx.AsyncClient()
    retire_client(http, grace_s=0.05)
    assert not http.is_closed
    await asyncio.sleep(0.2)
    assert http.is_closed


@pytest.mark.asyncio
@pytest.mark.parametrize("which", ["lnd", "boltz"])
async def test_lnd_and_swap_recycle_swap_in_a_fresh_client(which, monkeypatch):
    import httpx

    from app.core import http_recycle
    from app.services.boltz_service import BoltzSwapService
    from app.services.lnd_service import LNDService

    retired: list[object] = []
    monkeypatch.setattr(http_recycle, "retire_client", lambda c, **_: retired.append(c))
    svc = LNDService() if which == "lnd" else BoltzSwapService()
    old = httpx.AsyncClient()
    svc._client = old
    svc._client_loop = asyncio.get_running_loop()
    await svc.recycle_http_client()
    assert svc._client is None and retired == [old] and not old.is_closed
    await old.aclose()


def test_swap_client_is_rebuilt_on_a_new_event_loop():
    """Celery runs each task on a fresh loop: the swap service's client
    from the previous loop must not be reused."""
    from app.services.boltz_service import BoltzSwapService

    svc = BoltzSwapService()
    first = asyncio.run(svc._get_client())
    second = asyncio.run(svc._get_client())
    assert first is not second


@pytest.mark.asyncio
async def test_lnd_stream_client_is_separate_from_the_recycled_one(monkeypatch):
    """BOLT 12 subscriptions stream on a client of their own: the periodic
    recycle retires the shared client, never theirs."""
    from app.core import http_recycle
    from app.services.lnd_service import LNDService

    retired: list[object] = []
    monkeypatch.setattr(http_recycle, "retire_client", lambda c, **_: retired.append(c))
    svc = LNDService()
    shared = await svc._get_client()
    async with svc.stream_client() as stream:
        assert stream is not shared
        await svc.recycle_http_client()
        assert retired == [shared]
        assert not stream.is_closed
    assert stream.is_closed
    await shared.aclose()


def test_subscribers_stream_on_their_own_client():
    import inspect

    from app.services.bolt12 import htlc_event_subscriber, settlement_subscriber

    for mod in (htlc_event_subscriber, settlement_subscriber):
        src = inspect.getsource(mod._stream_once)
        assert "lnd_service.stream_client()" in src
        assert "_get_client" not in inspect.getsource(mod)

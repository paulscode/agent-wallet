# SPDX-License-Identifier: MIT
"""HS descriptor pre-warm tests.

Pins:
  - The candidate URL list dedupes by (host, port) and skips
    clearnet entries (only .onion URLs trigger descriptor fetch).
  - The total-budget timeout is respected — slow probes don't
    extend startup beyond the cap.
  - Failures are non-fatal — a single broken onion doesn't poison
    the whole batch.
"""

from __future__ import annotations

import asyncio
from unittest.mock import patch

import pytest

from app.services.tor_prewarm import (
    _collect_known_onions,
    prewarm_known_onions,
)


@pytest.fixture(autouse=True)
def _tor_proxy_configured(monkeypatch):
    """Prewarming only runs with a Tor proxy configured; set one, rather than
    depend on a developer's .env. Tests of the no-proxy case override it."""
    from app.core.config import settings

    monkeypatch.setattr(settings, "lnd_tor_proxy", "socks5://127.0.0.1:9050")


# ── URL collection ────────────────────────────────────────────────


def _override(monkeypatch, entries):
    import json

    from app.core.config import settings

    monkeypatch.setattr(
        settings,
        "swap_providers_override",
        json.dumps(
            [
                {"operator_id": oid, "onion": onion, "public_key_hex": "", "enabled_for_new_swaps": enabled}
                for oid, onion, enabled in entries
            ]
        ),
    )


_ONION_A = "http://w2mqd2fcbgiop7oyxoes2ozmdnvgon22oipj7vzh2rquepf7cxauauad.onion/v2"
_ONION_B = "http://middlwayksj5gak7pgaag32kcslzkjrpois57qtquiydpaqpy5fhzhqd.onion/v2"
_ONION_OFF = "http://boltzzzbnus4m7mta3cxmflnps4fp7dueu2tgurstbvrbt6xswzcocyd.onion/api/v2"


def test_collects_onion_urls_only(monkeypatch) -> None:
    """A mix of clearnet + onion URLs must surface ONLY the .onions
    — clearnet endpoints don't need pre-warm (no HS descriptor)."""
    monkeypatch.setattr("app.core.config.settings.lnd_rest_url", "https://lnd.local:8080")
    _override(monkeypatch, [("a", _ONION_A, True)])
    onions = _collect_known_onions()
    assert onions == [_ONION_A]


def test_collects_enabled_providers_only(monkeypatch) -> None:
    """The enabled swap providers' onions are prewarmed; a provider kept
    only for old swaps (disabled) is not."""
    monkeypatch.setattr("app.core.config.settings.lnd_rest_url", "https://lnd.local:8080")
    _override(monkeypatch, [("a", _ONION_A, True), ("b", _ONION_B, True), ("off", _ONION_OFF, False)])
    assert _collect_known_onions() == [_ONION_A, _ONION_B]


def test_collects_dedupes_by_host_port(monkeypatch) -> None:
    """Two entries pointing at the same .onion:port must deduplicate."""
    monkeypatch.setattr("app.core.config.settings.lnd_rest_url", _ONION_A)
    _override(monkeypatch, [("a", _ONION_A, True)])
    assert _collect_known_onions() == [_ONION_A]


def test_collects_default_registry_onions(monkeypatch) -> None:
    """With the shipped registry: SATS Routing and Middle Way."""
    monkeypatch.setattr("app.core.config.settings.lnd_rest_url", "")
    onions = _collect_known_onions()
    assert onions == [_ONION_A, _ONION_B]


# ── Prewarm execution ─────────────────────────────────────────────


@pytest.mark.asyncio
async def test_returns_empty_when_no_onions_configured(monkeypatch) -> None:
    """No candidates → empty result dict, no network calls."""
    with patch(
        "app.services.tor_prewarm._collect_known_onions",
        return_value=[],
    ):
        result = await prewarm_known_onions()
    assert result == {}


@pytest.mark.asyncio
async def test_partial_failure_is_non_fatal() -> None:
    """One URL succeeds, one fails — the whole batch still returns
    with per-URL outcomes."""
    urls = [
        "http://aaa.onion/",
        "http://bbb.onion/",
    ]

    async def fake_prewarm(url):
        # First URL OK, second URL fail.
        if "aaa" in url:
            return (url, True, None)
        return (url, False, "connect timeout")

    with (
        patch(
            "app.services.tor_prewarm._collect_known_onions",
            return_value=urls,
        ),
        patch(
            "app.services.tor_prewarm._prewarm_one",
            side_effect=fake_prewarm,
        ),
    ):
        result = await prewarm_known_onions()

    assert result["http://aaa.onion/"] is True
    assert result["http://bbb.onion/"] is False


@pytest.mark.asyncio
async def test_overall_budget_caps_runtime() -> None:
    """A probe that hangs past the budget must NOT block startup.
    Anything that didn't finish within budget is reported as
    ``False`` (best-effort)."""
    urls = ["http://aaa.onion/"]

    async def slow_prewarm(_url):
        # Sleep way past the budget.
        await asyncio.sleep(60)
        return ("http://aaa.onion/", True, None)

    # Patch the budget to a tiny window so the test is fast.
    with (
        patch(
            "app.services.tor_prewarm._collect_known_onions",
            return_value=urls,
        ),
        patch(
            "app.services.tor_prewarm._PREWARM_BUDGET_S",
            0.2,
        ),
        patch(
            "app.services.tor_prewarm._prewarm_one",
            slow_prewarm,
        ),
    ):
        result = await prewarm_known_onions()

    # The slow probe got cancelled → reported False.
    assert result["http://aaa.onion/"] is False

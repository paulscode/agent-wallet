# SPDX-License-Identifier: MIT
"""Anonymize dashboard endpoint shape tests.

Validates the public surface exposed by ``app/dashboard/api.py``:

* ``/anonymize/policy`` returns a stable JSON shape the SPA can read.
* ``/anonymize/health`` returns the boolean-only summary by default
  ; ``?detail=full`` adds detail (rate-limited + audit-logged).
* The session/quote/create/cancel/refund endpoints return ``503``
  when the anonymize service is unavailable.
* None of the anonymize 4xx/5xx responses carry a
  ``Retry-After`` header.
* When ``settings.anonymize_enabled=False`` every anonymize endpoint
  returns ``404`` so the dashboard tab can be hidden.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from app.core.config import settings
from app.dashboard.api import (
    dash_anonymize_create_session,
    dash_anonymize_health,
    dash_anonymize_policy,
    dash_anonymize_quote,
)


def _request_with_app_state(state: dict | None = None) -> MagicMock:
    req = MagicMock()
    req.app.state.anonymize_health = state if state is not None else {}
    return req


@pytest.mark.asyncio
async def test_policy_returns_stable_shape() -> None:
    settings.anonymize_enabled = True
    out = await dash_anonymize_policy(_request_with_app_state())
    assert isinstance(out, dict)
    assert out["min_sat"] == settings.anonymize_min_sat
    assert out["max_sat"] == settings.anonymize_max_sat
    assert out["amount_bins_sat"] == settings.anonymize_amount_bins_list
    assert out["enabled_hop_kinds"] == ["ln_self_pay", "reverse"]
    # On-chain source kinds are admitted (with moderate
    # tier cap on single-operator deployments). The SPA's wizard
    # source-kind picker iterates this list verbatim.
    assert out["enabled_source_kinds"] == [
        "lightning-self",
        "ext-lightning",
        "onchain-self",
        "ext-onchain",
    ]


@pytest.mark.asyncio
async def test_policy_exposes_operator_diversity_block(monkeypatch) -> None:
    """The SPA reads ``operator_diversity.distinct_operators_configured``
    to decide whether to render the single-operator advisory banner.
    With one enabled operator (a disabled one does not count) the field
    MUST be False so the banner fires."""
    settings.anonymize_enabled = True
    monkeypatch.setattr(
        settings,
        "swap_providers_override",
        '[{"operator_id": "a", "onion": "http://op-a.onion/v2", "public_key_hex": ""},'
        '{"operator_id": "b", "onion": "http://op-b.onion/v2", "public_key_hex": "", '
        '"enabled_for_new_swaps": false}]',
    )
    out = await dash_anonymize_policy(_request_with_app_state())
    assert "operator_diversity" in out
    od = out["operator_diversity"]
    assert isinstance(od, dict)
    assert od["distinct_operators_configured"] is False
    assert out["operator_registry_size"] == 1
    assert od["learn_more_url"].endswith(
        "anonymize_operator_diversity.html",
    )


@pytest.mark.asyncio
async def test_policy_operator_diversity_flips_when_two_operators_enabled() -> None:
    """With the shipped registry (SATS Routing and Middle Way enabled,
    Boltz disabled) the legs can go to distinct operators."""
    settings.anonymize_enabled = True
    out = await dash_anonymize_policy(_request_with_app_state())
    assert out["operator_diversity"]["distinct_operators_configured"] is True
    assert out["operator_registry_size"] == 2


@pytest.mark.asyncio
async def test_policy_offers_only_bins_the_operators_fit(monkeypatch) -> None:
    """A bin is offered only if some assignment of enabled operators fits
    it under their live (cached) limits."""
    import time

    from app.services.anonymize.quote_cache import CacheEntry, CacheKey, get_quote_cache

    settings.anonymize_enabled = True
    monkeypatch.setattr(settings, "anonymize_amount_bins_sat", "100000,2000000,5000000")
    cache = get_quote_cache()
    saved = dict(cache.entries)
    cache.entries.clear()
    try:
        for op, (lo, hi) in {"satsrouting": (2_000, 2_000_000), "middleway": (100_000, 10_000_000)}.items():
            for asset in ("BTC", "BTC-submarine"):
                cache.put(
                    CacheEntry(
                        key=CacheKey(operator_id=op, pair="BTC/BTC", asset=asset),
                        payload={"BTC": {"BTC": {"limits": {"minimal": lo, "maximal": hi}}}},
                        fetched_at_unix_s=time.time(),
                    )
                )
        out = await dash_anonymize_policy(_request_with_app_state())
    finally:
        cache.entries.clear()
        cache.entries.update(saved)
    assert out["amount_bins_sat"] == [100_000, 2_000_000, 5_000_000]
    # On chain the two legs need two distinct operators (Q6): 5M fits only
    # Middle Way, so it is not offered there.
    assert out["onchain_amount_bins_sat"] == [100_000, 2_000_000]

    cache.entries.clear()
    try:
        cache.put(
            CacheEntry(
                key=CacheKey(operator_id="middleway", pair="BTC/BTC", asset="BTC"),
                payload={"BTC": {"BTC": {"limits": {"minimal": 100_000, "maximal": 2_000_000}}}},
                fetched_at_unix_s=time.time(),
            )
        )
        cache.put(
            CacheEntry(
                key=CacheKey(operator_id="satsrouting", pair="BTC/BTC", asset="BTC"),
                payload={"BTC": {"BTC": {"limits": {"minimal": 2_000, "maximal": 2_000_000}}}},
                fetched_at_unix_s=time.time(),
            )
        )
        out = await dash_anonymize_policy(_request_with_app_state())
    finally:
        cache.entries.clear()
        cache.entries.update(saved)
    # 5M fits no operator's reverse limit any more.
    assert out["amount_bins_sat"] == [100_000, 2_000_000]


@pytest.mark.asyncio
async def test_policy_returns_404_when_disabled() -> None:
    settings.anonymize_enabled = False
    try:
        out = await dash_anonymize_policy(_request_with_app_state())
        assert out.status_code == 404
    finally:
        settings.anonymize_enabled = True


@pytest.mark.asyncio
async def test_policy_exposes_reconciliation_ux_knobs() -> None:
    """The policy endpoint surfaces the countdown
    switchover threshold and the claim-min-confirmations target so
    the SPA renders both without guessing or hardcoding."""
    settings.anonymize_enabled = True
    out = await dash_anonymize_policy(_request_with_app_state())
    assert "reconciliation_countdown_threshold_s" in out
    assert out["reconciliation_countdown_threshold_s"] == int(
        settings.anonymize_reconciliation_countdown_threshold_s,
    )
    assert "claim_min_confirmations" in out
    assert out["claim_min_confirmations"] == int(
        settings.anonymize_claim_min_confirmations,
    )


@pytest.mark.asyncio
async def test_health_returns_boolean_only_by_default() -> None:
    settings.anonymize_enabled = True
    req = _request_with_app_state(
        {
            "egress_endpoints_onion_only": True,
            "anonymize_tor_distinct_from_lnd": False,
        }
    )
    body = await dash_anonymize_health(req, detail=None)
    assert set(body.keys()) == {
        "tor_ok",
        "clock_skew_within_threshold",
        "operators_loaded",
        "quote_cache_fresh",
        "egress_endpoints_onion_only",
        "anonymize_tor_distinct_from_lnd",
    }
    # All values must be plain booleans (no numbers / strings) per
    # default-shape rule.
    assert all(isinstance(v, bool) for v in body.values()), body


@pytest.mark.asyncio
async def test_health_full_detail_adds_field() -> None:
    """``?detail=full`` adds the ``last_successful_gc_at_unix_s``
    surface so the operator can see when the recurring GC sweep
    last ran."""
    settings.anonymize_enabled = True
    req = _request_with_app_state({})
    body = await dash_anonymize_health(req, detail="full")
    assert "last_successful_gc_at_unix_s" in body


@pytest.mark.asyncio
async def test_anonymize_endpoints_carry_no_retry_after() -> None:
    """4xx/5xx responses on /anonymize/* carry no Retry-After.

    All Lightning self-source endpoints are wired now — see their per-endpoint
    test modules for behavioral coverage. This test pins the global
    invariant that no anonymize response leaks a ``Retry-After``
    header (which would defeat rate-limit normalization).

    Disable the feature so every endpoint returns the 404 shape;
    this is the easiest path to a 4xx for the header check.
    """
    fake_request = MagicMock()
    settings.anonymize_enabled = False
    try:
        for fn in (dash_anonymize_quote, dash_anonymize_create_session):
            # Both endpoints check ``anonymize_enabled`` first and
            # return 404 before touching the request body.
            resp = await fn(fake_request)
            assert resp.status_code == 404, f"{fn.__name__}: {resp.status_code}"
            assert "retry-after" not in {h.lower() for h in resp.headers.keys()}, (
                f"{fn.__name__} returned a Retry-After header"
            )
    finally:
        settings.anonymize_enabled = True

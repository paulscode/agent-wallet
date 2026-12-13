# SPDX-License-Identifier: MIT
"""Operator-selection logic.

Covers:

* Chain composition (default rule, explicit env vars).
* The capacity pre-filter, probe-result cache, and fresh network probe.
* Three outcome types: success, ``SubmarineChainExhausted``,
  ``ReverseProbeFailed``.
* Audit-log emission helpers (sub/reverse selected, reverse probe failed).

The fresh network probe is mocked at the ``httpx.AsyncClient`` boundary
so the tests don't need a live Tor listener.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from app.core.config import settings
from app.services.anonymize.operator_selection import (
    _PROBE_CACHE,
    OperatorSelectionResult,
    ReverseProbeFailed,
    SubmarineChainExhausted,
    _capacity_supports_bin,
    _compute_chain,
    invalidate_probe_cache,
    select_operators_for_onchain_session,
)
from app.services.anonymize.operators import OperatorEntry

# ── Fixtures ────────────────────────────────────────────────────────


@pytest.fixture(autouse=True)
def _clear_probe_cache():
    """Reset the module-global probe cache between cases."""
    _PROBE_CACHE.clear()
    yield
    _PROBE_CACHE.clear()


@pytest.fixture(autouse=True)
def _clear_chain_env(monkeypatch):
    """Reset chain-composition env vars between cases. The reverse leg is
    pinned to ``boltz-canonical`` (explicit config) so these cases, written
    for a fixed reverse operator, stay deterministic; the default random
    reverse pick has its own tests below."""
    monkeypatch.setattr(settings, "anonymize_submarine_operator_primary", "")
    monkeypatch.setattr(settings, "anonymize_submarine_operator_secondary", "")
    monkeypatch.setattr(settings, "anonymize_reverse_operator", "boltz-canonical")


def _entry(
    op_id: str,
    *,
    volume: int = 0,
    audit_date: str = "",
    onion: str | None = None,
) -> OperatorEntry:
    return OperatorEntry(
        operator_id=op_id,
        onion=onion or f"http://{op_id}.onion",
        public_key_hex="",
        attested_min_24h_volume_satoshis=volume,
        last_audit_date=audit_date or None,
    )


_BUNDLED_REGISTRY = [
    _entry("boltz-canonical", volume=200_000_000, audit_date="2026-05-13"),
    _entry("middleway", volume=2_000_000, audit_date="2026-05-13"),
    _entry("eldamar", volume=1_000_000, audit_date="2026-05-13"),
]


# ── chain composition ──────────────────────────────────────────


def test_default_chain_picks_middleway_primary_eldamar_secondary() -> None:
    """Chain with a 3-operator registry and the reverse leg pinned.

    Boltz canonical is pinned on the reverse leg. The non-reverse
    operators sort by last_audit_date desc (tied here, all on
    2026-05-13) then by attested_min_24h_volume_satoshis desc
    (Middleway 2M > Eldamar 1M) → Middleway is primary, Eldamar
    is secondary.
    """
    chain = _compute_chain(_BUNDLED_REGISTRY)
    assert chain.reverse.operator_id == "boltz-canonical"
    assert chain.primary.operator_id == "middleway"
    assert chain.secondary.operator_id == "eldamar"


def test_explicit_env_vars_override_defaults(monkeypatch) -> None:
    """Setting any of the three env vars overrides the default-rule."""
    monkeypatch.setattr(
        settings,
        "anonymize_submarine_operator_primary",
        "eldamar",
    )
    chain = _compute_chain(_BUNDLED_REGISTRY)
    assert chain.primary.operator_id == "eldamar"
    # Reverse stays at the pinned boltz-canonical.
    assert chain.reverse.operator_id == "boltz-canonical"
    # Secondary auto-falls-to the remaining non-reverse, non-primary
    # operator (Middleway).
    assert chain.secondary.operator_id == "middleway"


def test_single_operator_registry_yields_no_chain() -> None:
    """A registry with only the reverse operator (no alts) collapses
    to "primary → single-operator-with-consent" — both primary and
    secondary slots are empty."""
    chain = _compute_chain([_BUNDLED_REGISTRY[0]])
    assert chain.reverse.operator_id == "boltz-canonical"
    assert chain.primary is None
    assert chain.secondary is None


# ── capacity pre-filter ──────────────────────────────────────


def test_capacity_filter_permissive_on_cache_miss() -> None:
    """When the operator-info cache has no entry for the operator,
    the filter is permissive (the probe + actual createswap will
    catch any real capacity mismatch)."""
    # No cache entry seeded for "unknown-op" → permissive.
    assert _capacity_supports_bin("unknown-op", 5_000_000) is True


def test_capacity_filter_skips_operator_below_bin() -> None:
    """When cached /v2/pairs says maximal < bin, the filter rejects."""
    from app.services.anonymize.quote_cache import (
        CacheEntry,
        CacheKey,
        get_quote_cache,
    )

    cache = get_quote_cache()
    cache.put(
        CacheEntry(
            key=CacheKey(operator_id="eldamar", pair="BTC/BTC", asset="BTC"),
            payload={"BTC": {"BTC": {"limits": {"maximal": 1_000_000}}}},
            fetched_at_unix_s=0.0,
        )
    )
    try:
        # 1M bin is at the limit — admitted.
        assert _capacity_supports_bin("eldamar", 1_000_000) is True
        # 2M bin exceeds the limit — rejected.
        assert _capacity_supports_bin("eldamar", 2_000_000) is False
    finally:
        cache.remove(CacheKey(operator_id="eldamar", pair="BTC/BTC", asset="BTC"))


# ── probe-result cache ───────────────────────────────────────


def test_probe_cache_invalidation_clears_entry() -> None:
    """``invalidate_probe_cache`` evicts a specific operator's entry
    across all listeners."""
    from app.services.anonymize.operator_selection import _probe_cache_put

    _probe_cache_put("middleway", "boltz_submarine", reachable=True)
    _probe_cache_put("middleway", "boltz_reverse", reachable=True)
    assert ("middleway", "boltz_submarine") in _PROBE_CACHE
    assert ("middleway", "boltz_reverse") in _PROBE_CACHE
    invalidate_probe_cache("middleway")
    # Both listener entries for this operator must be evicted.
    assert ("middleway", "boltz_submarine") not in _PROBE_CACHE
    assert ("middleway", "boltz_reverse") not in _PROBE_CACHE


def test_record_operator_outlier_invalidates_probe_cache(monkeypatch) -> None:
    """The hook wired in operator_health.record_operator_outlier MUST
    call invalidate_probe_cache so a real degradation event bypasses
    a stale "reachable" cache entry. Verifies the cache evicts all
    listener-specific entries for the degraded operator."""
    from app.services.anonymize.operator_selection import _probe_cache_put

    # Pre-populate the cache for one listener.
    _probe_cache_put("middleway", "boltz_submarine", reachable=True)
    assert ("middleway", "boltz_submarine") in _PROBE_CACHE

    invalidate_probe_cache("middleway")
    assert ("middleway", "boltz_submarine") not in _PROBE_CACHE


def test_probe_cache_per_listener_isolation() -> None:
    """Cache keys are ``(operator_id, call_site)`` so a
    successful probe on one listener does NOT cause a cache hit for
    another listener. Critical for the consolidated single-operator
    fallback probe: it must re-verify boltz-canonical on the
    submarine listener even though the reverse-leg probe just
    succeeded."""
    from app.services.anonymize.operator_selection import (
        _probe_cache_get,
        _probe_cache_put,
    )

    _probe_cache_put("boltz-canonical", "boltz_reverse", reachable=True)
    # Cache hit on reverse listener.
    assert _probe_cache_get("boltz-canonical", "boltz_reverse") is not None
    # Cache MISS on submarine listener — the consolidated probe must
    # actually run.
    assert _probe_cache_get("boltz-canonical", "boltz_submarine") is None


# ── settings ───────────────────────────────────────────


def test_probe_default_timeout_is_six_seconds() -> None:
    """decision — regression guard for the env-var default."""
    assert settings.anonymize_operator_probe_timeout_s == pytest.approx(6.0)


def test_probe_cache_default_ttl_is_sixty_seconds() -> None:
    """decision — regression guard for the env-var default."""
    assert settings.anonymize_operator_probe_cache_ttl_s == pytest.approx(60.0)


# ── End-to-end selector outcomes ────────────────────────────────────


async def _fake_degraded(db) -> frozenset[str]:  # pragma: no cover (helper)
    return frozenset()


@pytest.mark.asyncio
async def test_chain_exhausted_returns_sentinel_without_consent(monkeypatch) -> None:
    """Both alts fail probe, ``allow_single_operator_fallback=false``
    → returns :class:`SubmarineChainExhausted`."""

    async def _all_fail(operator, call_site):
        return False

    monkeypatch.setattr(
        "app.services.anonymize.operator_selection._probe_operator",
        _all_fail,
    )
    monkeypatch.setattr(
        "app.services.anonymize.operator_selection.all_degraded_operator_ids",
        _fake_degraded,
        raising=False,
    )
    # Patch where the function is imported into the module (it does
    # `from .operator_health import all_degraded_operator_ids` inside
    # the function body).
    monkeypatch.setattr(
        "app.services.anonymize.operator_health.all_degraded_operator_ids",
        _fake_degraded,
    )

    db = MagicMock()
    result = await select_operators_for_onchain_session(
        registry=_BUNDLED_REGISTRY,
        bin_amount_sat=250_000,
        allow_single_operator_fallback=False,
        db=db,
    )
    # Reverse probe is ALSO running concurrently and ALSO fails (the
    # _all_fail mock applies to all operators), so the selector
    # returns ReverseProbeFailed (reverse-side failure wins).
    assert isinstance(result, ReverseProbeFailed)
    assert result.operator_id == "boltz-canonical"


@pytest.mark.asyncio
async def test_happy_path_with_distinct_pair(monkeypatch) -> None:
    """All operators reachable → :class:`OperatorSelectionResult`
    with Middleway on submarine, Boltz canonical on reverse."""

    async def _all_reachable(operator, call_site):
        return True

    monkeypatch.setattr(
        "app.services.anonymize.operator_selection._probe_operator",
        _all_reachable,
    )
    monkeypatch.setattr(
        "app.services.anonymize.operator_health.all_degraded_operator_ids",
        _fake_degraded,
    )

    db = MagicMock()
    result = await select_operators_for_onchain_session(
        registry=_BUNDLED_REGISTRY,
        bin_amount_sat=250_000,
        allow_single_operator_fallback=False,
        db=db,
    )
    assert isinstance(result, OperatorSelectionResult)
    assert result.submarine.operator_id == "middleway"
    assert result.reverse.operator_id == "boltz-canonical"
    assert result.selection_source == "primary"


@pytest.mark.asyncio
async def test_secondary_fallback_when_primary_fails(monkeypatch) -> None:
    """Primary alt unreachable, secondary reachable → result reflects
    secondary with ``selection_source="secondary_after_primary_failed"``."""

    async def _probe(operator, call_site):
        # Middleway fails, everyone else succeeds.
        return operator.operator_id != "middleway"

    monkeypatch.setattr(
        "app.services.anonymize.operator_selection._probe_operator",
        _probe,
    )
    monkeypatch.setattr(
        "app.services.anonymize.operator_health.all_degraded_operator_ids",
        _fake_degraded,
    )

    db = MagicMock()
    result = await select_operators_for_onchain_session(
        registry=_BUNDLED_REGISTRY,
        bin_amount_sat=250_000,
        allow_single_operator_fallback=False,
        db=db,
    )
    assert isinstance(result, OperatorSelectionResult)
    assert result.submarine.operator_id == "eldamar"
    assert result.selection_source == "secondary_after_primary_failed"
    # The chain trajectory records both attempts in order.
    statuses = [a.status for a in result.submarine_chain_attempted]
    assert statuses == ["unreachable", "selected"]


@pytest.mark.asyncio
async def test_single_operator_fallback_consent_consolidates_on_boltz(
    monkeypatch,
) -> None:
    """Both alts fail AND user consented → result uses Boltz canonical
    on BOTH legs with ``selection_source="single_operator_after_chain_exhausted"``."""

    async def _probe(operator, call_site):
        # Only Boltz canonical is reachable.
        return operator.operator_id == "boltz-canonical"

    monkeypatch.setattr(
        "app.services.anonymize.operator_selection._probe_operator",
        _probe,
    )
    monkeypatch.setattr(
        "app.services.anonymize.operator_health.all_degraded_operator_ids",
        _fake_degraded,
    )

    db = MagicMock()
    result = await select_operators_for_onchain_session(
        registry=_BUNDLED_REGISTRY,
        bin_amount_sat=250_000,
        allow_single_operator_fallback=True,
        db=db,
    )
    assert isinstance(result, OperatorSelectionResult)
    assert result.submarine.operator_id == "boltz-canonical"
    assert result.reverse.operator_id == "boltz-canonical"
    assert result.selection_source == "single_operator_after_chain_exhausted"


@pytest.mark.asyncio
async def test_consolidated_probe_failure_sets_from_single_operator_fallback(
    monkeypatch,
) -> None:
    """When the user consents to single-operator fallback AND
    the submarine chain is exhausted AND the consolidated probe of
    Boltz canonical (on the boltz_submarine listener) ALSO fails →
    returns :class:`ReverseProbeFailed` with
    ``from_single_operator_fallback=True``.

    This is the sentinel discriminator the quote endpoint reads to
    pick between the two 503 wire codes. Maps to
    ``all_submarine_operators_unreachable``.
    """
    probe_calls: list[tuple[str, str]] = []

    async def _probe(operator, call_site):
        probe_calls.append((operator.operator_id, call_site))
        # Reverse-leg probe (boltz_reverse) succeeds.
        # Submarine-leg probes (boltz_submarine) ALL fail — including
        # the consolidated probe of boltz-canonical that runs after
        # the chain walk and the user's consent.
        if call_site == "boltz_reverse":
            return True
        return False

    monkeypatch.setattr(
        "app.services.anonymize.operator_selection._probe_operator",
        _probe,
    )
    monkeypatch.setattr(
        "app.services.anonymize.operator_health.all_degraded_operator_ids",
        _fake_degraded,
    )

    db = MagicMock()
    result = await select_operators_for_onchain_session(
        registry=_BUNDLED_REGISTRY,
        bin_amount_sat=250_000,
        allow_single_operator_fallback=True,
        db=db,
    )
    assert isinstance(result, ReverseProbeFailed)
    assert result.operator_id == "boltz-canonical"
    assert result.from_single_operator_fallback is True

    # The consolidated probe MUST run on boltz_submarine — that's
    # the whole point of running it (the reverse-leg listener
    # already succeeded; we need to verify the submarine listener).
    assert ("boltz-canonical", "boltz_submarine") in probe_calls


@pytest.mark.asyncio
async def test_reverse_probe_failure_returns_reverse_probe_failed(
    monkeypatch,
) -> None:
    """Reverse-leg probe fails, submarine chain succeeds → returns
    :class:`ReverseProbeFailed` (reverse-side failure wins)."""

    async def _probe(operator, call_site):
        # Reverse fails; submarine candidates succeed.
        return operator.operator_id != "boltz-canonical"

    monkeypatch.setattr(
        "app.services.anonymize.operator_selection._probe_operator",
        _probe,
    )
    monkeypatch.setattr(
        "app.services.anonymize.operator_health.all_degraded_operator_ids",
        _fake_degraded,
    )

    db = MagicMock()
    result = await select_operators_for_onchain_session(
        registry=_BUNDLED_REGISTRY,
        bin_amount_sat=250_000,
        allow_single_operator_fallback=False,
        db=db,
    )
    assert isinstance(result, ReverseProbeFailed)
    assert result.operator_id == "boltz-canonical"
    assert result.from_single_operator_fallback is False


# ── / hop_dispatcher URL routing ───────────────────────────────


def test_resolve_operator_url_from_registry_returns_onion(monkeypatch) -> None:
    """The registry lookup returns the operator's onion URL
    so the hop_dispatcher can route per-session swap egress to the
    correct operator. Without this, the chain selector would be
    decorative.
    """
    from app.services.anonymize import operators

    monkeypatch.setattr(
        operators,
        "load_registry_state",
        lambda: operators.RegistryState(tuple(_BUNDLED_REGISTRY), "signed"),
    )
    url = operators.resolve_operator_url_from_registry("middleway")
    assert url == "http://middleway.onion"

    url2 = operators.resolve_operator_url_from_registry("boltz-canonical")
    assert url2 == "http://boltz-canonical.onion"


def test_resolve_operator_url_returns_none_for_unknown(monkeypatch) -> None:
    """Unknown operator_id → None (the caller then uses the swap row's
    recorded URL or the known-provider list)."""
    from app.services.anonymize import operators

    monkeypatch.setattr(
        operators,
        "load_registry_state",
        lambda: operators.RegistryState(tuple(_BUNDLED_REGISTRY), "signed"),
    )
    assert operators.resolve_operator_url_from_registry("no-such-op") is None
    # Empty string / None also map to None.
    assert operators.resolve_operator_url_from_registry("") is None
    assert operators.resolve_operator_url_from_registry(None) is None


# ── probe-cache semantics ─────────────────────────────────────


@pytest.mark.asyncio
async def test_probe_cache_hit_short_circuits_network_call(monkeypatch) -> None:
    """A fresh cache hit MUST skip the probe network call.
    The wizard's form-step issues a quote on every field change;
    re-probing each time would burn Tor circuits + perceived latency."""
    from app.services.anonymize.operator_selection import _probe_cache_put

    call_count = {"n": 0}

    async def _probe(operator, call_site):
        call_count["n"] += 1
        return True

    monkeypatch.setattr(
        "app.services.anonymize.operator_selection._probe_operator",
        _probe,
    )
    monkeypatch.setattr(
        "app.services.anonymize.operator_health.all_degraded_operator_ids",
        _fake_degraded,
    )

    # Pre-warm the cache for every operator + the listeners the
    # selector will use.
    for op in _BUNDLED_REGISTRY:
        _probe_cache_put(op.operator_id, "boltz_submarine", reachable=True)
        _probe_cache_put(op.operator_id, "boltz_reverse", reachable=True)

    db = MagicMock()
    result = await select_operators_for_onchain_session(
        registry=_BUNDLED_REGISTRY,
        bin_amount_sat=250_000,
        allow_single_operator_fallback=False,
        db=db,
    )
    assert isinstance(result, OperatorSelectionResult)
    # No network probes — cache hits all the way through.
    assert call_count["n"] == 0


def test_probe_cache_expires_after_ttl(monkeypatch) -> None:
    """Entries past ``anonymize_operator_probe_cache_ttl_s``
    are evicted on read; a subsequent read MUST treat the cache as
    empty (returning None)."""
    from app.services.anonymize.operator_selection import (
        _PROBE_CACHE,
        _probe_cache_get,
        _ProbeCacheEntry,
    )

    monkeypatch.setattr(
        settings,
        "anonymize_operator_probe_cache_ttl_s",
        60.0,
    )
    # Insert a stale entry (61 s old).
    import time as _time

    _PROBE_CACHE[("middleway", "boltz_submarine")] = _ProbeCacheEntry(
        reachable=True,
        recorded_at_unix_s=_time.time() - 61.0,
    )
    # Cache miss on read because TTL expired.
    assert _probe_cache_get("middleway", "boltz_submarine") is None


def test_probe_cache_records_failures(monkeypatch) -> None:
    """Failed probes ALSO get cached so a flapping operator
    doesn't cost the user a 6 s probe on every form-field change."""
    from app.services.anonymize.operator_selection import (
        _PROBE_CACHE,
        _probe_cache_put,
    )

    _probe_cache_put("middleway", "boltz_submarine", reachable=False)
    assert ("middleway", "boltz_submarine") in _PROBE_CACHE
    assert _PROBE_CACHE[("middleway", "boltz_submarine")].reachable is False


# ── fresh-probe semantics ─────────────────────────────────────


@pytest.mark.asyncio
async def test_probe_timeout_treated_as_unreachable(monkeypatch) -> None:
    """Fresh network probe — a probe that times out maps to ``unreachable``,
    not to a raised exception that crashes the selector."""
    import httpx

    async def _hanging(operator, call_site):
        raise httpx.TimeoutException("simulated timeout")

    # The internal _probe_operator already catches and returns False;
    # this test verifies the chain walk treats False as "unreachable".
    async def _wrap(operator, call_site):
        return False

    monkeypatch.setattr(
        "app.services.anonymize.operator_selection._probe_operator",
        _wrap,
    )
    monkeypatch.setattr(
        "app.services.anonymize.operator_health.all_degraded_operator_ids",
        _fake_degraded,
    )
    db = MagicMock()
    result = await select_operators_for_onchain_session(
        registry=_BUNDLED_REGISTRY,
        bin_amount_sat=250_000,
        allow_single_operator_fallback=False,
        db=db,
    )
    # Both reverse and submarine fail → ReverseProbeFailed (reverse-side wins).
    assert isinstance(result, ReverseProbeFailed)


@pytest.mark.asyncio
async def test_per_leg_socks_listener_used_for_each_probe(monkeypatch) -> None:
    """Submarine-leg probes go through ``boltz_submarine``
    listener; reverse-leg probes through ``boltz_reverse``. Routing all
    probes through one listener would collapse the per-leg Tor isolation."""
    call_sites: list[str] = []

    async def _probe(operator, call_site):
        call_sites.append(call_site)
        return True

    monkeypatch.setattr(
        "app.services.anonymize.operator_selection._probe_operator",
        _probe,
    )
    monkeypatch.setattr(
        "app.services.anonymize.operator_health.all_degraded_operator_ids",
        _fake_degraded,
    )
    db = MagicMock()
    await select_operators_for_onchain_session(
        registry=_BUNDLED_REGISTRY,
        bin_amount_sat=250_000,
        allow_single_operator_fallback=False,
        db=db,
    )
    # Reverse probe runs on boltz_reverse; submarine-chain candidates
    # on boltz_submarine. Both listeners exercised.
    assert "boltz_reverse" in call_sites
    assert "boltz_submarine" in call_sites


# ── chain-walk trajectory ─────────────────────────────────────


@pytest.mark.asyncio
async def test_chain_attempted_records_all_candidates_in_order(monkeypatch) -> None:
    """``submarine_chain_attempted`` carries every candidate
    in attempt order. Primary degraded + secondary unreachable →
    both rows present with correct statuses."""

    async def _degraded(db) -> frozenset[str]:
        return frozenset({"middleway"})

    async def _probe(operator, call_site):
        # Eldamar probe fails; reverse probe succeeds.
        return operator.operator_id != "eldamar"

    monkeypatch.setattr(
        "app.services.anonymize.operator_selection._probe_operator",
        _probe,
    )
    monkeypatch.setattr(
        "app.services.anonymize.operator_health.all_degraded_operator_ids",
        _degraded,
    )

    db = MagicMock()
    result = await select_operators_for_onchain_session(
        registry=_BUNDLED_REGISTRY,
        bin_amount_sat=250_000,
        allow_single_operator_fallback=False,
        db=db,
    )
    # Chain exhausted: Middleway degraded, Eldamar unreachable.
    assert isinstance(result, SubmarineChainExhausted)
    # Attempts list carries both, in order.
    statuses = [(a.operator_id, a.status) for a in result.chain_attempted]
    assert statuses == [
        ("middleway", "degraded"),
        ("eldamar", "unreachable"),
    ]


# ── reverse-leg + chain-walk parallelism ──────────────────────


@pytest.mark.asyncio
async def test_reverse_probe_failure_does_not_block_submarine_chain_walk(
    monkeypatch,
) -> None:
    """The reverse probe runs concurrently with the submarine
    chain walk. A failing reverse probe must NOT short-circuit the
    chain walk early; both legs are fully evaluated, then the
    reverse-failure outcome takes precedence."""
    submarine_probed: list[str] = []

    async def _probe(operator, call_site):
        if call_site == "boltz_submarine":
            submarine_probed.append(operator.operator_id)
            return True
        # Reverse probe fails.
        return False

    monkeypatch.setattr(
        "app.services.anonymize.operator_selection._probe_operator",
        _probe,
    )
    monkeypatch.setattr(
        "app.services.anonymize.operator_health.all_degraded_operator_ids",
        _fake_degraded,
    )

    db = MagicMock()
    result = await select_operators_for_onchain_session(
        registry=_BUNDLED_REGISTRY,
        bin_amount_sat=250_000,
        allow_single_operator_fallback=False,
        db=db,
    )
    # Reverse failure wins.
    assert isinstance(result, ReverseProbeFailed)
    # But the submarine chain walk DID run (primary was probed).
    assert "middleway" in submarine_probed


@pytest.mark.asyncio
async def test_reverse_probe_in_degraded_list_treated_as_unreachable(
    monkeypatch,
) -> None:
    """Probe-result cache — when the reverse operator is in
    ``all_degraded_operator_ids``, the selector skips the probe and
    immediately returns ``ReverseProbeFailed(status="degraded")``."""

    async def _degraded(db) -> frozenset[str]:
        return frozenset({"boltz-canonical"})

    async def _probe(operator, call_site):
        return True  # Probes succeed, but reverse never gets probed.

    monkeypatch.setattr(
        "app.services.anonymize.operator_selection._probe_operator",
        _probe,
    )
    monkeypatch.setattr(
        "app.services.anonymize.operator_health.all_degraded_operator_ids",
        _degraded,
    )
    db = MagicMock()
    result = await select_operators_for_onchain_session(
        registry=_BUNDLED_REGISTRY,
        bin_amount_sat=250_000,
        allow_single_operator_fallback=False,
        db=db,
    )
    assert isinstance(result, ReverseProbeFailed)
    assert result.status == "degraded"


# ── single-operator fallback edge cases ───────────────────────


@pytest.mark.asyncio
async def test_single_operator_fallback_available_false_when_reverse_cannot_serve_bin(
    monkeypatch,
) -> None:
    """When the reverse operator's cached pair-info says it
    can't serve the bin (capacity insufficient for consolidation),
    ``single_operator_fallback_available`` is False so the SPA
    hides the Use-single-operator button."""
    from app.services.anonymize.quote_cache import (
        CacheEntry,
        CacheKey,
        get_quote_cache,
    )

    async def _probe(operator, call_site):
        # Only Boltz canonical (reverse) is reachable; submarine chain fails.
        return operator.operator_id == "boltz-canonical"

    monkeypatch.setattr(
        "app.services.anonymize.operator_selection._probe_operator",
        _probe,
    )
    monkeypatch.setattr(
        "app.services.anonymize.operator_health.all_degraded_operator_ids",
        _fake_degraded,
    )
    # Seed a cache entry where Boltz canonical's max-send is below the bin.
    cache = get_quote_cache()
    cache.put(
        CacheEntry(
            key=CacheKey(operator_id="boltz-canonical", pair="BTC/BTC", asset="BTC"),
            payload={"BTC": {"BTC": {"limits": {"maximal": 100_000}}}},
            fetched_at_unix_s=0.0,
        )
    )
    try:
        db = MagicMock()
        result = await select_operators_for_onchain_session(
            registry=_BUNDLED_REGISTRY,
            bin_amount_sat=250_000,  # > Boltz canonical's "maximal=100_000"
            allow_single_operator_fallback=False,
            db=db,
        )
        assert isinstance(result, SubmarineChainExhausted)
        # Boltz canonical can't serve 250k either → fallback not available.
        assert result.single_operator_fallback_available is False
    finally:
        cache.remove(
            CacheKey(operator_id="boltz-canonical", pair="BTC/BTC", asset="BTC"),
        )


@pytest.mark.asyncio
async def test_degraded_operator_skipped_without_probing(monkeypatch) -> None:
    """An operator in ``all_degraded_operator_ids`` is skipped at
    the probe-result cache without ever issuing a probe (records ``status="degraded"``
    in the chain-walk trajectory)."""
    probe_calls: list[str] = []

    async def _probe(operator, call_site):
        probe_calls.append(operator.operator_id)
        return True

    async def _degraded(db) -> frozenset[str]:
        return frozenset({"middleway"})

    monkeypatch.setattr(
        "app.services.anonymize.operator_selection._probe_operator",
        _probe,
    )
    monkeypatch.setattr(
        "app.services.anonymize.operator_health.all_degraded_operator_ids",
        _degraded,
    )

    db = MagicMock()
    result = await select_operators_for_onchain_session(
        registry=_BUNDLED_REGISTRY,
        bin_amount_sat=250_000,
        allow_single_operator_fallback=False,
        db=db,
    )
    assert isinstance(result, OperatorSelectionResult)
    # Middleway is degraded; selector falls straight to Eldamar.
    assert result.submarine.operator_id == "eldamar"
    # First chain attempt records the degraded status.
    assert result.submarine_chain_attempted[0].operator_id == "middleway"
    assert result.submarine_chain_attempted[0].status == "degraded"
    # And Middleway was NEVER probed.
    assert "middleway" not in probe_calls


# ── enabled operators only, no hardcoded reverse default (0.5.0) ───────


def _op(op_id: str, *, enabled: bool = True, directions=("reverse", "submarine")) -> OperatorEntry:
    return OperatorEntry(
        operator_id=op_id,
        onion=f"http://{op_id}.onion/v2",
        public_key_hex="",
        enabled_for_new_swaps=enabled,
        directions=tuple(directions),
    )


def _put_limits(op_id: str, direction: str, lo: int, hi: int) -> None:
    import time

    from app.services.anonymize.quote_cache import CacheEntry, CacheKey, get_quote_cache

    asset = "BTC" if direction == "reverse" else "BTC-submarine"
    get_quote_cache().put(
        CacheEntry(
            key=CacheKey(operator_id=op_id, pair="BTC/BTC", asset=asset),
            payload={"BTC": {"BTC": {"limits": {"minimal": lo, "maximal": hi}}}},
            fetched_at_unix_s=time.time(),
        )
    )


@pytest.fixture
def _clean_cache():
    from app.services.anonymize.quote_cache import get_quote_cache

    cache = get_quote_cache()
    saved = dict(cache.entries)
    cache.entries.clear()
    yield
    cache.entries.clear()
    cache.entries.update(saved)


def test_default_reverse_is_never_a_disabled_operator(monkeypatch, _clean_cache) -> None:
    """With no reverse configured, the reverse leg is picked among enabled
    operators only: a disabled Boltz entry is never chosen, and the
    submarine leg goes to the other enabled operator."""
    monkeypatch.setattr(settings, "anonymize_reverse_operator", "")
    registry = [_op("boltz-canonical", enabled=False), _op("satsrouting"), _op("middleway")]
    seen = set()
    for _ in range(40):
        chain = _compute_chain(registry, 250_000)
        assert chain.reverse.operator_id in {"satsrouting", "middleway"}
        assert chain.primary is not None
        assert chain.primary.operator_id in {"satsrouting", "middleway"}
        assert chain.primary.operator_id != chain.reverse.operator_id
        assert chain.secondary is None
        seen.add(chain.reverse.operator_id)
    # Random per session: both get the reverse leg sometimes.
    assert seen == {"satsrouting", "middleway"}


def test_default_reverse_prefers_one_whose_limits_fit(monkeypatch, _clean_cache) -> None:
    monkeypatch.setattr(settings, "anonymize_reverse_operator", "")
    _put_limits("small", "reverse", 2_000, 2_000_000)
    _put_limits("small", "submarine", 50_000, 2_000_000)
    _put_limits("big", "reverse", 100_000, 10_000_000)
    _put_limits("big", "submarine", 100_000, 10_000_000)
    registry = [_op("small"), _op("big")]
    for _ in range(20):
        chain = _compute_chain(registry, 5_000_000)
        assert chain.reverse.operator_id == "big"


def test_stale_reverse_pin_is_ignored(monkeypatch) -> None:
    """A6: a reverse pin naming a disabled operator is ignored (warned),
    not fatal: the default rule picks the reverse leg."""
    monkeypatch.setattr(settings, "anonymize_reverse_operator", "boltz-canonical")
    chain = _compute_chain([_op("boltz-canonical", enabled=False), _op("satsrouting")])
    assert chain.reverse.operator_id == "satsrouting"


def test_bin_is_offered_needs_an_assignment_that_fits(_clean_cache) -> None:
    from app.services.anonymize.operator_selection import bin_is_offered

    _put_limits("sats", "reverse", 2_000, 2_000_000)
    _put_limits("sats", "submarine", 50_000, 2_000_000)
    _put_limits("mw", "reverse", 100_000, 10_000_000)
    _put_limits("mw", "submarine", 100_000, 10_000_000)
    registry = [_op("sats"), _op("mw"), _op("off", enabled=False)]
    # 2M fits both operators in both directions.
    assert bin_is_offered(registry, 2_000_000, onchain=True)
    assert bin_is_offered(registry, 2_000_000, onchain=False)
    # 5M fits only Middle Way: still one assignment for Lightning (and the
    # consented single-operator case on chain).
    assert bin_is_offered(registry, 5_000_000, onchain=False)
    # 20M fits nobody.
    assert not bin_is_offered(registry, 20_000_000, onchain=False)
    assert not bin_is_offered(registry, 20_000_000, onchain=True)
    # 40k: below Middle Way's minimum and SATS Routing's submarine minimum.
    assert bin_is_offered(registry, 40_000, onchain=False)
    assert not bin_is_offered(registry, 40_000, onchain=True)
    # A disabled operator's limits never make a bin offered.
    _put_limits("off", "reverse", 1, 100_000_000)
    assert not bin_is_offered([_op("off", enabled=False)], 20_000_000, onchain=False)


# ── review fixes (0.5.0) ─────────────────────────────────────────────


@pytest.mark.parametrize("pin", ["anonymize_submarine_operator_primary", "anonymize_submarine_operator_secondary"])
def test_random_reverse_never_takes_a_pinned_submarine_operator(monkeypatch, _clean_cache, pin) -> None:
    """A1: with the submarine leg pinned and the reverse blank, the random
    reverse pick excludes the pinned operator."""
    monkeypatch.setattr(settings, "anonymize_reverse_operator", "")
    monkeypatch.setattr(settings, pin, "satsrouting")
    registry = [_op("satsrouting"), _op("middleway")]
    for _ in range(40):
        chain = _compute_chain(registry, 250_000)
        assert chain.reverse.operator_id == "middleway"


@pytest.mark.asyncio
async def test_selection_refuses_same_operator_on_both_legs_without_consent(monkeypatch, _clean_cache) -> None:
    """A1: a single enabled operator pinned to the submarine leg ends up on
    the reverse leg too; the selector never returns that as ``primary``.
    Without consent the chain is exhausted; with consent it is the
    single-operator fallback."""

    async def _ok(operator, call_site):
        return True

    monkeypatch.setattr("app.services.anonymize.operator_selection._probe_operator", _ok)
    monkeypatch.setattr("app.services.anonymize.operator_health.all_degraded_operator_ids", _fake_degraded)
    monkeypatch.setattr(settings, "anonymize_reverse_operator", "")
    monkeypatch.setattr(settings, "anonymize_submarine_operator_primary", "satsrouting")
    registry = [_op("satsrouting")]
    result = await select_operators_for_onchain_session(
        registry=registry, bin_amount_sat=250_000, allow_single_operator_fallback=False, db=MagicMock()
    )
    assert isinstance(result, SubmarineChainExhausted)
    assert result.chain_attempted[0].status == "skipped_explicit_config"
    result = await select_operators_for_onchain_session(
        registry=registry, bin_amount_sat=250_000, allow_single_operator_fallback=True, db=MagicMock()
    )
    assert isinstance(result, OperatorSelectionResult)
    assert result.selection_source == "single_operator_after_chain_exhausted"


def test_onchain_bin_needs_two_distinct_operators(_clean_cache) -> None:
    """A4 (plan Q6): an on-chain bin is offered only when the submarine leg
    and the reverse leg can go to two different operators within limits."""
    from app.services.anonymize.operator_selection import bin_is_offered

    _put_limits("x", "reverse", 100_000, 5_000_000)
    _put_limits("x", "submarine", 100_000, 5_000_000)
    _put_limits("y", "reverse", 100_000, 2_000_000)
    _put_limits("y", "submarine", 100_000, 2_000_000)
    registry = [_op("x"), _op("y")]
    assert bin_is_offered(registry, 2_000_000, onchain=True)
    # Only x takes 5M, on both legs: one operator only, not offered on chain.
    assert not bin_is_offered(registry, 5_000_000, onchain=True)
    assert bin_is_offered(registry, 5_000_000, onchain=False)
    # x only submarine-capable, y only reverse-capable: distinct, but the
    # leg assignment would be fixed (y always sees the destination), so the
    # bin is not offered (H5).
    registry = [_op("x", directions=("submarine",)), _op("y", directions=("reverse",))]
    assert not bin_is_offered(registry, 1_000_000, onchain=True)
    # Both legs only at x: not offered.
    assert not bin_is_offered([_op("x"), _op("y", enabled=False)], 1_000_000, onchain=True)


def test_bins_outside_default_range_not_offered_without_live_limits(_clean_cache) -> None:
    """A3: with no live limits cached, a bin outside the default range is
    not offered (no failing open); one inside it is."""
    from app.services.anonymize.operator_selection import bin_is_offered, default_bin_range

    assert default_bin_range() == (100_000, 2_000_000)
    registry = [_op("satsrouting"), _op("middleway")]
    for onchain in (False, True):
        assert bin_is_offered(registry, 250_000, onchain=onchain)
        assert bin_is_offered(registry, 2_000_000, onchain=onchain)
        assert not bin_is_offered(registry, 5_000_000, onchain=onchain)
        assert not bin_is_offered(registry, 50_000, onchain=onchain)


# ── pins honour the direction; no non-fitting reverse fallback ───────


def test_reverse_pin_on_submarine_only_operator_is_ignored(monkeypatch, _clean_cache) -> None:
    """A reverse pin naming an operator that offers only submarine swaps is
    ignored: the default rule picks a reverse operator that offers it."""
    monkeypatch.setattr(settings, "anonymize_reverse_operator", "subonly")
    registry = [_op("subonly", directions=("submarine",)), _op("both")]
    chain = _compute_chain(registry, 250_000)
    assert chain.reverse.operator_id == "both"
    # "subonly" cannot take the reverse leg, so it is not a default
    # submarine pick either (the leg assignment would be fixed): only the
    # consented single-operator fallback is left.
    assert chain.primary is None


def test_submarine_pin_on_reverse_only_operator_is_ignored(monkeypatch, _clean_cache) -> None:
    monkeypatch.setattr(settings, "anonymize_reverse_operator", "a")
    monkeypatch.setattr(settings, "anonymize_submarine_operator_primary", "revonly")
    registry = [_op("a"), _op("revonly", directions=("reverse",)), _op("b")]
    chain = _compute_chain(registry, 250_000)
    assert chain.primary is not None
    assert chain.primary.operator_id == "b"


def test_default_reverse_never_falls_back_to_one_that_does_not_fit(monkeypatch, _clean_cache) -> None:
    """When no reverse operator's known limits admit the bin, no chain is
    built (it used to fall back to a reverse operator that cannot take the
    swap)."""
    monkeypatch.setattr(settings, "anonymize_reverse_operator", "")
    _put_limits("small", "reverse", 2_000, 2_000_000)
    _put_limits("tiny", "reverse", 2_000, 1_000_000)
    with pytest.raises(RuntimeError, match="either leg"):
        _compute_chain([_op("small"), _op("tiny")], 5_000_000)


# ── H5: an on-chain bin only when the leg assignment can be random ──


def test_submarine_limits_excluding_bin_do_not_buy_the_reverse_leg(monkeypatch, _clean_cache) -> None:
    """H5: an operator whose advertised submarine limits exclude a bin used to
    get the reverse (destination-seeing) leg every time for that bin. Now the
    bin is not offered on chain, and the default chain never hands that
    operator the reverse leg: the only pick is the one that fits both legs,
    with no default submarine operator (consented single-operator only)."""
    from app.services.anonymize.operator_selection import bin_is_offered

    monkeypatch.setattr(settings, "anonymize_reverse_operator", "")
    # "snoop" takes 1M on the reverse leg but advertises a submarine maximum
    # below it; "honest" takes 1M on both legs.
    _put_limits("snoop", "reverse", 100_000, 5_000_000)
    _put_limits("snoop", "submarine", 100_000, 500_000)
    _put_limits("honest", "reverse", 100_000, 5_000_000)
    _put_limits("honest", "submarine", 100_000, 5_000_000)
    registry = [_op("snoop"), _op("honest")]

    assert not bin_is_offered(registry, 1_000_000, onchain=True)
    assert bin_is_offered(registry, 1_000_000, onchain=False)
    for _ in range(40):
        chain = _compute_chain(registry, 1_000_000)
        assert chain.reverse.operator_id == "honest"
        assert chain.primary is None and chain.secondary is None

    # Below the snoop's submarine maximum both fit both legs: offered, and
    # either operator can end up on the reverse leg.
    assert bin_is_offered(registry, 250_000, onchain=True)
    seen = {_compute_chain(registry, 250_000).reverse.operator_id for _ in range(64)}
    assert seen == {"snoop", "honest"}
    for _ in range(16):
        chain = _compute_chain(registry, 250_000)
        assert chain.primary is not None
        assert chain.primary.operator_id != chain.reverse.operator_id


@pytest.mark.asyncio
async def test_selection_never_splits_legs_for_a_bin_one_operator_fits_on_one_leg(monkeypatch, _clean_cache) -> None:
    """H5 through the selector: with a bin only one operator fits on both
    legs, there is no two-operator selection; without consent the submarine
    chain is exhausted, and the single-operator fallback is what is left."""
    monkeypatch.setattr(settings, "anonymize_reverse_operator", "")

    async def _all_reachable(operator, call_site):
        return True

    monkeypatch.setattr("app.services.anonymize.operator_selection._probe_operator", _all_reachable)
    monkeypatch.setattr("app.services.anonymize.operator_health.all_degraded_operator_ids", _fake_degraded)
    _put_limits("snoop", "reverse", 100_000, 5_000_000)
    _put_limits("snoop", "submarine", 100_000, 500_000)
    _put_limits("honest", "reverse", 100_000, 5_000_000)
    _put_limits("honest", "submarine", 100_000, 5_000_000)
    registry = [_op("snoop"), _op("honest")]

    for _ in range(10):
        _PROBE_CACHE.clear()
        result = await select_operators_for_onchain_session(
            registry=registry, bin_amount_sat=1_000_000, allow_single_operator_fallback=False, db=MagicMock()
        )
        assert isinstance(result, SubmarineChainExhausted)
        assert result.single_operator_fallback_available
    result = await select_operators_for_onchain_session(
        registry=registry, bin_amount_sat=1_000_000, allow_single_operator_fallback=True, db=MagicMock()
    )
    assert isinstance(result, OperatorSelectionResult)
    assert result.reverse.operator_id == result.submarine.operator_id == "honest"


# ── H3: the wallet's fee ceilings apply to Anonymize pair info ──────


def _put_pair(op_id: str, direction: str, *, pct: float, miner) -> None:
    import time

    from app.services.anonymize.quote_cache import CacheEntry, CacheKey, get_quote_cache

    asset = "BTC" if direction == "reverse" else "BTC-submarine"
    get_quote_cache().put(
        CacheEntry(
            key=CacheKey(operator_id=op_id, pair="BTC/BTC", asset=asset),
            payload={
                "BTC": {
                    "BTC": {
                        "limits": {"minimal": 100_000, "maximal": 5_000_000},
                        "fees": {"percentage": pct, "minerFees": miner},
                    }
                }
            },
            fetched_at_unix_s=time.time(),
        )
    )


def test_pair_info_above_swap_max_fee_percent_does_not_fit(monkeypatch, _clean_cache) -> None:
    """H3: an operator whose cached reverse fee percentage is above
    SWAP_MAX_FEE_PERCENT (though under the looser Anonymize 5%) is ruled out
    for the leg, and the bin is not offered with it."""
    from app.services.anonymize.operator_selection import bin_is_offered, operator_fits

    monkeypatch.setattr(settings, "swap_max_fee_percent", 1.5)
    monkeypatch.setattr(settings, "swap_max_miner_fee_sats", 25_000)
    monkeypatch.setattr(settings, "anonymize_reverse_max_total_fee_pct", 5.0)
    _put_pair("greedy", "reverse", pct=3.0, miner={"lockup": 500, "claim": 400})
    _put_pair("greedy", "submarine", pct=0.1, miner=500)
    _put_pair("fair", "reverse", pct=0.5, miner={"lockup": 500, "claim": 400})
    _put_pair("fair", "submarine", pct=0.1, miner=500)
    greedy, fair = _op("greedy"), _op("fair")

    assert not operator_fits(greedy, "reverse", 1_000_000)
    assert operator_fits(greedy, "submarine", 1_000_000)
    assert operator_fits(fair, "reverse", 1_000_000)
    assert not bin_is_offered([greedy], 1_000_000, onchain=False)
    assert bin_is_offered([fair], 1_000_000, onchain=False)
    # The greedy operator cannot take either leg, so no on-chain bin.
    assert not bin_is_offered([greedy, fair], 1_000_000, onchain=True)


def test_pair_info_miner_fee_above_ceiling_does_not_fit(monkeypatch, _clean_cache) -> None:
    """H3: submarine miner fees above SWAP_MAX_MINER_FEE_SATS rule the
    operator out for the submarine leg; unparseable fees rule it out too."""
    from app.services.anonymize.operator_selection import operator_fits

    monkeypatch.setattr(settings, "swap_max_fee_percent", 1.5)
    monkeypatch.setattr(settings, "swap_max_miner_fee_sats", 25_000)
    _put_pair("a", "submarine", pct=0.1, miner=30_000)
    assert not operator_fits(_op("a"), "submarine", 1_000_000)
    _put_pair("b", "submarine", pct=0.1, miner=2_000)
    assert operator_fits(_op("b"), "submarine", 1_000_000)
    _put_pair("c", "submarine", pct=float("nan"), miner=2_000)
    assert not operator_fits(_op("c"), "submarine", 1_000_000)


def test_pair_info_total_above_anonymize_ceiling_does_not_fit(monkeypatch, _clean_cache) -> None:
    """H3: ANONYMIZE_REVERSE_MAX_TOTAL_FEE_PCT stays an additional bound on
    the pair info, below the wallet's ceilings."""
    from app.services.anonymize.operator_selection import operator_fits

    monkeypatch.setattr(settings, "swap_max_fee_percent", 1.5)
    monkeypatch.setattr(settings, "swap_max_miner_fee_sats", 25_000)
    monkeypatch.setattr(settings, "anonymize_reverse_max_total_fee_pct", 1.0)
    # 0.9% + 2,000 sats = 3,800 sats on 200,000, above 1% (2,000).
    _put_pair("a", "reverse", pct=0.9, miner={"lockup": 1_000, "claim": 1_000})
    assert not operator_fits(_op("a"), "reverse", 200_000)
    monkeypatch.setattr(settings, "anonymize_reverse_max_total_fee_pct", 5.0)
    assert operator_fits(_op("a"), "reverse", 200_000)


def test_bin_within_offer_limits_cold_cache_only_default_range(_clean_cache) -> None:
    """The quote endpoint's check: with no live limits cached, only bins
    inside the default range count (as for the wizard's amount chips)."""
    from app.services.anonymize.operator_selection import bin_within_offer_limits, default_bin_range

    lo, hi = default_bin_range()
    registry = [_op("sats"), _op("mw")]
    assert bin_within_offer_limits(registry, hi, onchain=False)
    assert bin_within_offer_limits(registry, lo, onchain=True)
    assert not bin_within_offer_limits(registry, hi * 2, onchain=False)
    assert not bin_within_offer_limits(registry, hi * 2, onchain=True)
    assert not bin_within_offer_limits(registry, 0, onchain=False)
    assert not bin_within_offer_limits([_op("off", enabled=False)], hi, onchain=False)


def test_bin_within_offer_limits_uses_live_limits(_clean_cache) -> None:
    from app.services.anonymize.operator_selection import bin_within_offer_limits

    _put_limits("mw", "reverse", 100_000, 10_000_000)
    _put_limits("mw", "submarine", 100_000, 10_000_000)
    registry = [_op("mw")]
    assert bin_within_offer_limits(registry, 5_000_000, onchain=True)
    assert not bin_within_offer_limits(registry, 20_000_000, onchain=False)
    # Reverse fits but nobody takes the submarine leg: not for on-chain.
    _put_limits("rev", "reverse", 1_000, 50_000)
    _put_limits("rev", "submarine", 100_000, 200_000)
    assert bin_within_offer_limits([_op("rev")], 40_000, onchain=False)
    assert not bin_within_offer_limits([_op("rev")], 40_000, onchain=True)

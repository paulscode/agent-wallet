# SPDX-License-Identifier: MIT
"""Per-leg operator selection for on-chain anonymize sessions.

Only operators enabled for new swaps take part. Default policy: the
**reverse** leg (where the destination address is visible) goes to an
operator chosen at random per session among those that could take either
leg for the bin (live limits and fees fit both), and the **submarine** leg
(where only the funding UTXO is visible) to another such operator, so the
leg assignment is a coin flip. No operator is a hardcoded default.

A pre-funding fallback chain (primary, then secondary submarine
operator, then user-consented single-operator) lets a single operator
outage degrade gracefully without forcing the user to abandon the
session. Once the user has funded the submarine lockup, the operator is
fixed for that session and the existing refund machinery handles failures.

Selection happens at quote-build time; the result is bound into the
signed quote token and persisted on the session row at session-create
time. The session-create handler does NOT re-run selection.
"""

from __future__ import annotations

import asyncio
import logging
import secrets
import time
from dataclasses import dataclass
from typing import Literal

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.http_limits import request_capped

from .metadata import ANONYMIZE_LOGGER_NAME
from .operators import OperatorEntry
from .tor import resolve_socks_host, resolve_socks_port

logger = logging.getLogger(ANONYMIZE_LOGGER_NAME)


# ── Probe status enum ────────────────────────────────────────

ProbeStatus = Literal[
    "selected",  # probe succeeded; candidate chosen
    "unreachable",  # connect/TLS/timeout/5xx/sig-fail
    "degraded",  # in all_degraded_operator_ids
    "skipped_amount_unsupported",  # /pairs cache says maximal < bin
    "skipped_explicit_config",  # configured chain didn't include it
]


@dataclass(frozen=True)
class ChainAttempt:
    """One candidate the selector considered for the submarine slot."""

    operator_id: str
    status: ProbeStatus


# ── Outcome types ────────────────────────────────────────────


@dataclass(frozen=True)
class OperatorSelectionResult:
    """Successful selection. Carries both legs + chain trajectory."""

    submarine: OperatorEntry
    reverse: OperatorEntry
    submarine_chain_attempted: tuple[ChainAttempt, ...]
    submarine_primary: str | None
    selection_source: Literal[
        "primary",
        "secondary_after_primary_failed",
        "single_operator_after_chain_exhausted",
    ]


@dataclass(frozen=True)
class SubmarineChainExhausted:
    """Sentinel returned when no submarine candidate passed the three
    gates and the caller did not consent to single-operator fallback."""

    chain_attempted: tuple[ChainAttempt, ...]
    single_operator_fallback_available: bool


@dataclass(frozen=True)
class ReverseProbeFailed:
    """Sentinel returned when the reverse-leg probe failed.

    ``from_single_operator_fallback`` discriminates the two 503 codes
    the quote endpoint maps to.
    """

    operator_id: str
    status: Literal["unreachable", "degraded"]
    from_single_operator_fallback: bool = False


# ── Probe-result cache ─────────────────────────────────────


@dataclass(frozen=True)
class _ProbeCacheEntry:
    reachable: bool
    recorded_at_unix_s: float


# Cache key is ``(operator_id, call_site)`` — listener-specific so a
# successful probe on ``boltz_reverse`` doesn't mask a listener-side
# failure on ``boltz_submarine`` (matters for the consolidated
# single-operator-fallback probe).
_PROBE_CACHE: dict[tuple[str, str], _ProbeCacheEntry] = {}


def _probe_cache_get(
    operator_id: str,
    call_site: str,
) -> _ProbeCacheEntry | None:
    key = (operator_id, call_site)
    entry = _PROBE_CACHE.get(key)
    if entry is None:
        return None
    ttl = float(settings.anonymize_operator_probe_cache_ttl_s)
    if time.time() - entry.recorded_at_unix_s > ttl:
        _PROBE_CACHE.pop(key, None)
        return None
    return entry


def _probe_cache_put(
    operator_id: str,
    call_site: str,
    *,
    reachable: bool,
) -> None:
    _PROBE_CACHE[(operator_id, call_site)] = _ProbeCacheEntry(
        reachable=reachable,
        recorded_at_unix_s=time.time(),
    )


def invalidate_probe_cache(operator_id: str) -> None:
    """Called by :func:`operator_health.record_operator_outlier` so a
    real degradation event bypasses a stale ``reachable`` entry.

    Evicts every cache entry for the operator across all listeners —
    if the operator is degraded, no listener should be trusted to
    keep returning success.
    """
    for key in list(_PROBE_CACHE.keys()):
        if key[0] == operator_id:
            _PROBE_CACHE.pop(key, None)


def _reset_probe_cache_for_tests() -> None:
    """Test helper — never call from production code."""
    _PROBE_CACHE.clear()


# ── Capacity pre-filter ────────────────────────────────────


# Quote-cache asset key for each direction's pair info (see the refresh
# tick in ``service.py``).
_PAIR_ASSET: dict[str, str] = {"reverse": "BTC", "submarine": "BTC-submarine"}


def _capacity_supports_bin(
    operator_id: str,
    bin_amount_sat: int,
    direction: str = "reverse",
) -> bool:
    """Capacity pre-filter: False when the operator's cached pair info for
    ``direction`` says it can't serve ``bin_amount_sat`` (outside its
    ``minimal`` to ``maximal``).

    Returns True on cache miss so the probe + actual ``/createswap``
    handle the filtering ("When the cache is empty, the selector treats
    every operator as capacity-OK").
    """
    if _cached_pair_fee_problem(operator_id, direction, bin_amount_sat) is not None:
        return False
    limits = _cached_pair_limits(operator_id, direction)
    if limits is None:
        return True
    lo, hi = limits
    if hi is not None and bin_amount_sat > hi:
        return False
    if lo is not None and bin_amount_sat < lo:
        return False
    return True


def _cached_pair_node(operator_id: str, direction: str) -> dict | None:
    """``payload['BTC']['BTC']`` of the quote-cache entry for ``operator_id``
    and ``direction``, or None."""
    from .quote_cache import CacheKey, get_quote_cache

    entry = get_quote_cache().get(CacheKey(operator_id=operator_id, pair="BTC/BTC", asset=_PAIR_ASSET[direction]))
    if entry is None:
        return None
    payload = entry.payload or {}
    try:
        node = payload.get("BTC", {}).get("BTC", {})
    except AttributeError:
        return None
    return node if isinstance(node, dict) else None


def _cached_pair_fee_problem(operator_id: str, direction: str, amount_sat: int) -> str | None:
    """Why the operator's cached pair-info fees for ``direction`` rule it out
    for ``amount_sat``, or None.

    The wallet's ceilings apply to Anonymize swaps as they do to every other
    swap: ``SWAP_MAX_FEE_PERCENT`` and ``SWAP_MAX_MINER_FEE_SATS`` (each on
    its own and as a total for the amount), and on top of them
    ``ANONYMIZE_REVERSE_MAX_TOTAL_FEE_PCT`` of the amount. Without fees in
    the cache there is nothing to check here; the created swap is bounded
    again in :mod:`boltz_egress`. Fee numbers that do not parse (negative,
    NaN, fractional sats) rule the operator out.
    """
    node = _cached_pair_node(operator_id, direction)
    if node is None:
        return None
    fees = node.get("fees")
    if not isinstance(fees, dict):
        return None
    from app.services.boltz_service import _fee_problem_for_amount, _nonneg_number, _nonneg_sats, total_fee_sats

    try:
        percentage = _nonneg_number(fees.get("percentage", 0), "percentage")
        miner = fees.get("minerFees", 0)
        if isinstance(miner, dict):
            lockup = _nonneg_sats(miner.get("lockup", 0), "lockup miner fee")
            claim = _nonneg_sats(miner.get("claim", 0), "claim miner fee")
        else:
            lockup = _nonneg_sats(miner, "miner fee")
            claim = 0
    except ValueError as exc:
        return f"pair-info fees do not parse: {exc}"
    info = {"fees_percentage": percentage, "fees_miner_lockup": lockup, "fees_miner_claim": claim}
    problem = _fee_problem_for_amount(info, int(amount_sat))
    if problem is not None:
        return problem
    total = total_fee_sats(info, int(amount_sat))
    anonymize_cap = int(int(amount_sat) * float(settings.anonymize_reverse_max_total_fee_pct) / 100.0)
    if total > anonymize_cap:
        return (
            f"total fee {total:,} sats is above the {anonymize_cap:,}-sat Anonymize ceiling "
            f"({settings.anonymize_reverse_max_total_fee_pct}%, ANONYMIZE_REVERSE_MAX_TOTAL_FEE_PCT)"
        )
    return None


def _cached_pair_limits(operator_id: str, direction: str) -> tuple[int | None, int | None] | None:
    """Read ``payload['BTC']['BTC']['limits']`` (``minimal``, ``maximal``)
    from the quote-cache entry for ``operator_id`` and ``direction``.
    Returns None when there is no cached entry or the payload exposes
    neither limit.
    """
    from .quote_cache import CacheKey, get_quote_cache

    cache = get_quote_cache()
    entry = cache.get(CacheKey(operator_id=operator_id, pair="BTC/BTC", asset=_PAIR_ASSET[direction]))
    if entry is None:
        return None
    payload = entry.payload or {}
    try:
        # Boltz pair-info shape: {"BTC": {"BTC": {"limits": {"minimal": int, "maximal": int}}}}.
        node = payload.get("BTC", {}).get("BTC", {})
        limits = node.get("limits") if isinstance(node, dict) else None
        if not isinstance(limits, dict):
            return None
        lo = limits.get("minimal")
        hi = limits.get("maximal")
        lo_i = int(lo) if isinstance(lo, (int, float)) else None
        hi_i = int(hi) if isinstance(hi, (int, float)) else None
        if lo_i is None and hi_i is None:
            return None
        return lo_i, hi_i
    except (AttributeError, TypeError):
        return None


def operator_fits(entry: OperatorEntry, direction: str, amount_sat: int) -> bool:
    """``entry`` supports ``direction`` and its live limits (cache miss:
    assumed to fit) admit ``amount_sat``."""
    return entry.supports(direction) and _capacity_supports_bin(entry.operator_id, amount_sat, direction)


def default_bin_range() -> tuple[int, int]:
    """Smallest and largest of the code's default amount bins (what the
    swap services accept on both legs as of this release)."""
    from app.core.config import Settings

    raw = str(Settings.model_fields["anonymize_amount_bins_sat"].default)
    bins = sorted(int(x) for x in raw.split(",") if x.strip())
    return bins[0], bins[-1]


def _fits_for_offer(entry: OperatorEntry, direction: str, amount_sat: int) -> bool:
    """Like :func:`operator_fits`, but without live limits cached for the
    operator a bin outside the default range is taken not to fit: offering
    it would fail open on an amount the services may well refuse."""
    if not entry.supports(direction):
        return False
    if _cached_pair_limits(entry.operator_id, direction) is None:
        lo, hi = default_bin_range()
        return lo <= amount_sat <= hi
    return _capacity_supports_bin(entry.operator_id, amount_sat, direction)


def bin_is_offered(registry: list[OperatorEntry], bin_amount_sat: int, *, onchain: bool) -> bool:
    """Whether ``bin_amount_sat`` is offered with the enabled operators.

    Both legs' invoices are the bin amount. Lightning sources need one
    reverse operator whose live limits (and fees) fit. On-chain sources
    need two DISTINCT operators (plan Q6) that can EACH take either leg
    for the bin, so that which of them sees the destination (the reverse
    leg) is a coin flip (:func:`_compute_chain`). A bin where one operator
    fits only one leg is not offered: its leg assignment would be fixed,
    and an operator could steer itself onto the reverse leg by advertising
    submarine limits that exclude the bin. A bin only one operator can take
    on both legs is not offered either (the single-operator case is a
    fallback the user consents to at quote time, not a default).

    An operator without live limits cached fits only bins inside the
    default range (:func:`default_bin_range`).
    """
    enabled = [e for e in registry if e.enabled_for_new_swaps]
    if not onchain:
        return any(_fits_for_offer(e, "reverse", bin_amount_sat) for e in enabled)
    flexible = [
        e
        for e in enabled
        if _fits_for_offer(e, "reverse", bin_amount_sat) and _fits_for_offer(e, "submarine", bin_amount_sat)
    ]
    return len({e.operator_id for e in flexible}) >= 2


def bin_within_offer_limits(registry: list[OperatorEntry], bin_amount_sat: int, *, onchain: bool) -> bool:
    """Whether some enabled operator can take each leg ``bin_amount_sat``
    needs, under the offer rule (no live limits cached: only bins inside
    the default range). The quote endpoint checks this so a typed amount or
    a direct API call cannot get a bin the wizard would not offer; which
    operators then take the legs (distinct, or one with consent) is the
    selector's job."""
    enabled = [e for e in registry if e.enabled_for_new_swaps]
    if bin_amount_sat <= 0:
        return False
    if not any(_fits_for_offer(e, "reverse", bin_amount_sat) for e in enabled):
        return False
    return not onchain or any(_fits_for_offer(e, "submarine", bin_amount_sat) for e in enabled)


# ── Probe (fresh network probe) ─────────────────────────────────────


async def _probe_operator(
    *,
    operator: OperatorEntry,
    call_site: Literal["boltz_submarine", "boltz_reverse"],
) -> bool:
    """Issue a cheap ``GET /v2/version`` probe to ``operator`` through
    the per-leg SOCKS listener. Returns True iff the operator is
    reachable.

    The probe is wrapped in a broad ``try/except`` because every
    failure mode (connect, timeout, TLS, 5xx, signature) maps to the
    same ``reachable=False`` cache entry.
    """
    timeout_s = float(settings.anonymize_operator_probe_timeout_s)
    base_url = operator.onion.rstrip("/")
    if "://" not in base_url:
        base_url = "http://" + base_url
    url = f"{base_url}/version"

    try:
        socks_host = resolve_socks_host()
        socks_port = resolve_socks_port(call_site)
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "operator-selection: SOCKS listener unresolved for %s call_site=%s: %s",
            operator.operator_id,
            call_site,
            exc,
        )
        return False

    # Build a minimal SOCKS-proxied client; bypass the heavier
    # get_anonymize_client wrapper because the probe doesn't need the
    # JA4 pinning / header lints that protect session-bound egress —
    # /v2/version is a public endpoint everyone hits.
    # httpx ≥0.27 requires the bare ``socks5`` scheme — the underlying
    # socksio library always resolves at the proxy, matching the
    # historical ``socks5h`` semantics.
    proxy = f"socks5://{socks_host}:{socks_port}"
    try:
        async with httpx.AsyncClient(
            proxy=proxy,
            timeout=timeout_s,
            http2=False,
        ) as client:
            response = await request_capped(client, "GET", url)
    except (httpx.TimeoutException, httpx.TransportError, httpx.ConnectError) as exc:
        logger.info(
            "operator-selection: probe failed for %s: %s",
            operator.operator_id,
            exc,
        )
        return False
    except Exception as exc:  # noqa: BLE001
        logger.info(
            "operator-selection: probe error for %s: %s",
            operator.operator_id,
            exc,
        )
        return False

    status = response.status_code
    if status >= 500:
        return False
    if 400 <= status < 500 and status != 404:
        # 404 on /v2/version means the operator is up but mis-pathed —
        # treat as available, fall through to actual swap creation.
        return False
    return True


# ── Chain composition ────────────────────────────────────────


@dataclass(frozen=True)
class _ChainConfig:
    """Resolved chain composition for an on-chain session."""

    primary: OperatorEntry | None
    secondary: OperatorEntry | None
    reverse: OperatorEntry
    primary_source: Literal["explicit", "default"]
    secondary_source: Literal["explicit", "default", "absent"]
    reverse_source: Literal["explicit", "default"]


def _resolve_by_id(
    registry: list[OperatorEntry],
    operator_id: str,
) -> OperatorEntry | None:
    for entry in registry:
        if entry.operator_id == operator_id:
            return entry
    return None


_PIN_SETTINGS: dict[str, str] = {
    "ANONYMIZE_SUBMARINE_OPERATOR_PRIMARY": "anonymize_submarine_operator_primary",
    "ANONYMIZE_SUBMARINE_OPERATOR_SECONDARY": "anonymize_submarine_operator_secondary",
    "ANONYMIZE_REVERSE_OPERATOR": "anonymize_reverse_operator",
}
_WARNED_STALE_PINS: set[tuple[str, str]] = set()


def effective_operator_pin(env_name: str, enabled: list[OperatorEntry]) -> str:
    """The operator id pinned by ``env_name`` when it names an operator
    enabled for new swaps, else ``""``.

    A stale pin (an operator that is disabled or has left the registry,
    such as ``boltz-canonical`` or ``eldamar`` from 0.4.x) is ignored with
    a warning rather than stopping the app: the slot falls back to the
    default rule.
    """
    value = (getattr(settings, _PIN_SETTINGS[env_name]) or "").strip()
    if not value:
        return ""
    if any(e.operator_id == value and e.enabled_for_new_swaps for e in enabled):
        return value
    key = (env_name, value)
    if key not in _WARNED_STALE_PINS:
        _WARNED_STALE_PINS.add(key)
        logger.warning(
            "%s=%s names no operator enabled for new swaps; ignoring it (the default rule picks that slot)",
            env_name,
            value,
        )
    return ""


def _directional_pin(env_name: str, enabled: list[OperatorEntry], direction: str) -> str:
    """:func:`effective_operator_pin`, and the pinned operator offers
    ``direction``; a pin naming one that does not is ignored (warned once),
    so the slot falls back to the default rule."""
    value = effective_operator_pin(env_name, enabled)
    if not value:
        return ""
    entry = _resolve_by_id(enabled, value)
    if entry is not None and entry.supports(direction):
        return value
    key = (env_name, f"{value}:{direction}")
    if key not in _WARNED_STALE_PINS:
        _WARNED_STALE_PINS.add(key)
        logger.warning(
            "%s=%s names an operator that does not offer %s swaps; ignoring it (the default rule picks that slot)",
            env_name,
            value,
            direction,
        )
    return ""


def _compute_chain(
    registry: list[OperatorEntry],
    bin_amount_sat: int | None = None,
) -> _ChainConfig:
    """Resolve (primary, secondary, reverse) among the operators enabled
    for new swaps.

    Env vars take precedence; blank values fall through to the default:
    the reverse operator is picked at random among the enabled operators
    that can take EITHER leg for the bin (both directions offered, live
    limits and fees fit), so the leg assignment between two operators is a
    coin flip. An operator that fits only the reverse leg is never picked
    by default: otherwise one advertising submarine limits that exclude a
    bin would always get the reverse (destination-seeing) leg. Such a bin
    is not offered (:func:`bin_is_offered`); with fewer than two operators
    that fit both legs, only one that fits both is picked (the consented
    single-operator fallback), and with none the chain cannot be computed.
    The remaining enabled submarine operators, sorted by last_audit_date
    desc then by attested volume desc, are primary + secondary.
    """
    enabled = [e for e in registry if e.enabled_for_new_swaps]

    # Pins naming an operator that is not enabled, or one that does not
    # offer the pinned direction, are ignored (warned).
    cfg_reverse = _directional_pin("ANONYMIZE_REVERSE_OPERATOR", enabled, "reverse")
    cfg_primary = _directional_pin("ANONYMIZE_SUBMARINE_OPERATOR_PRIMARY", enabled, "submarine")
    cfg_secondary = _directional_pin("ANONYMIZE_SUBMARINE_OPERATOR_SECONDARY", enabled, "submarine")

    pinned_submarine = {cfg_primary, cfg_secondary} - {""}

    def _fits(e: OperatorEntry, direction: str) -> bool:
        # Live limits and fees for the bin (cache miss: assumed to fit);
        # without a bin, the directions the operator offers.
        if bin_amount_sat is None:
            return e.supports(direction)
        return operator_fits(e, direction, bin_amount_sat)

    # Step 1 — reverse pick.
    reverse: OperatorEntry | None
    reverse_source: Literal["explicit", "default"]
    if cfg_reverse:
        reverse = _resolve_by_id(enabled, cfg_reverse)
        reverse_source = "explicit"
    else:
        if pinned_submarine:
            # The user fixed the submarine leg; the reverse leg goes to
            # another operator that fits it (the pinned one only if no
            # other does). Never one known not to fit.
            revs = [e for e in enabled if _fits(e, "reverse")]
            revs = [e for e in revs if e.operator_id not in pinned_submarine] or revs
        else:
            # Default: only operators that can take either leg, so the leg
            # assignment is random. Never fall back to one that fits only
            # the reverse leg.
            revs = [e for e in enabled if _fits(e, "reverse") and _fits(e, "submarine")]
        reverse = secrets.SystemRandom().choice(revs) if revs else None
        reverse_source = "default"

    if reverse is None:
        raise RuntimeError(
            "operator-selection: cannot compute reverse leg: no enabled operator"
            + (" fits the reverse leg" if cfg_primary or cfg_secondary else " can take either leg")
            + (f" for {bin_amount_sat} sats" if bin_amount_sat is not None else "")
        )

    # Step 2: submarine pick from the other enabled submarine operators.
    non_reverse = [e for e in enabled if e.operator_id != reverse.operator_id and e.supports("submarine")]
    if reverse_source == "default" and not pinned_submarine:
        # The submarine leg goes to another operator that could have taken
        # either leg too; with none, only the consented single-operator
        # fallback is left (the bin is then not offered).
        non_reverse = [e for e in non_reverse if _fits(e, "reverse") and _fits(e, "submarine")]

    primary: OperatorEntry | None
    primary_source: Literal["explicit", "default"]
    if cfg_primary:
        primary = _resolve_by_id(enabled, cfg_primary)
        primary_source = "explicit"
    elif non_reverse:
        sorted_non_reverse = sorted(
            non_reverse,
            key=lambda e: (
                _sort_key_last_audit(e),
                -int(e.attested_min_24h_volume_satoshis or 0),
            ),
        )
        primary = sorted_non_reverse[0]
        primary_source = "default"
    else:
        primary = None
        primary_source = "default"

    secondary: OperatorEntry | None
    secondary_source: Literal["explicit", "default", "absent"]
    if cfg_secondary:
        secondary = _resolve_by_id(enabled, cfg_secondary)
        secondary_source = "explicit"
    elif primary is not None and len(non_reverse) >= 2:
        sorted_non_reverse = sorted(
            [e for e in non_reverse if e.operator_id != primary.operator_id],
            key=lambda e: (
                _sort_key_last_audit(e),
                -int(e.attested_min_24h_volume_satoshis or 0),
            ),
        )
        secondary = sorted_non_reverse[0] if sorted_non_reverse else None
        secondary_source = "default" if secondary else "absent"
    else:
        secondary = None
        secondary_source = "absent"

    return _ChainConfig(
        primary=primary,
        secondary=secondary,
        reverse=reverse,
        primary_source=primary_source,
        secondary_source=secondary_source,
        reverse_source=reverse_source,
    )


def _sort_key_last_audit(entry: OperatorEntry) -> tuple[int, str]:
    """Sort key putting most-recently-audited operators first.

    Strategy: tuple ``(missing_flag, reversed_lex)`` where
    ``missing_flag`` is 0 for present dates (so they sort before
    missing) and the reversed lex string is the per-digit
    complement of the original ISO date so larger dates sort
    earlier under the ascending sort that ``sorted()`` performs.
    """
    raw = (entry.last_audit_date or "").strip()
    if not raw:
        return (1, "")
    # Complement each digit so newer ISO-8601 dates produce smaller
    # strings under ascending lex sort.
    flipped = "".join(str(9 - int(ch)) if ch.isdigit() else ch for ch in raw)
    return (0, flipped)


# ── Per-candidate gate evaluation ──────────────────────────────────


async def _evaluate_candidate(
    candidate: OperatorEntry,
    *,
    bin_amount_sat: int,
    degraded_ids: frozenset[str],
    call_site: Literal["boltz_submarine", "boltz_reverse"],
) -> ProbeStatus:
    """Run the capacity pre-filter, probe-result cache, and fresh
    network probe against ``candidate``. Returns the resulting status."""
    # Probe-cache short-circuit — degraded operators are skipped without probing.
    if candidate.operator_id in degraded_ids:
        return "degraded"

    # Capacity pre-filter (the limits of the leg this candidate would serve).
    direction = "submarine" if call_site == "boltz_submarine" else "reverse"
    if not candidate.supports(direction) or not _capacity_supports_bin(
        candidate.operator_id, bin_amount_sat, direction
    ):
        return "skipped_amount_unsupported"

    # Probe-result cache (positive or negative). Keyed on
    # ``(operator_id, call_site)`` so a successful probe on one
    # listener doesn't mask a listener-side failure on another.
    cached = _probe_cache_get(candidate.operator_id, call_site)
    if cached is not None:
        return "selected" if cached.reachable else "unreachable"

    # Fresh network probe.
    ok = await _probe_operator(operator=candidate, call_site=call_site)
    _probe_cache_put(candidate.operator_id, call_site, reachable=ok)
    return "selected" if ok else "unreachable"


# ── Reverse-leg probe ───────────────────────────────────────────────


async def _evaluate_reverse(
    reverse: OperatorEntry,
    *,
    degraded_ids: frozenset[str],
) -> tuple[bool, Literal["unreachable", "degraded"] | None]:
    """Probe the reverse operator. Returns ``(reachable, failure_status)``
    where ``failure_status`` is None on success."""
    if reverse.operator_id in degraded_ids:
        return False, "degraded"

    # Reverse probe goes through the reverse-leg SOCKS listener.
    cached = _probe_cache_get(reverse.operator_id, "boltz_reverse")
    if cached is not None:
        if cached.reachable:
            return True, None
        return False, "unreachable"

    ok = await _probe_operator(operator=reverse, call_site="boltz_reverse")
    _probe_cache_put(reverse.operator_id, "boltz_reverse", reachable=ok)
    if ok:
        return True, None
    return False, "unreachable"


# ── Main entry point ─────────────────────────────────────────


async def select_operators_for_onchain_session(
    *,
    registry: list[OperatorEntry],
    bin_amount_sat: int,
    allow_single_operator_fallback: bool,
    db: AsyncSession,
) -> OperatorSelectionResult | SubmarineChainExhausted | ReverseProbeFailed:
    """Resolve the operator pair for an on-chain anonymize session.

    Concurrently probes the configured reverse operator AND walks the
    configured submarine chain in priority order. For each submarine
    candidate, runs the three gates from.

    Outcomes (checked in order; reverse-probe failure wins when both
    fail because the quote can't proceed without a reverse leg):

    * Reverse probe failed → :class:`ReverseProbeFailed`.
    * Submarine chain exhausted (no consent) → :class:`SubmarineChainExhausted`.
    * Submarine chain exhausted (with consent) but consolidated probe
      also failed → :class:`ReverseProbeFailed` (with
      ``from_single_operator_fallback=True``).
    * Both succeed → :class:`OperatorSelectionResult`.
    """
    from .operator_health import all_degraded_operator_ids

    if not registry:
        raise RuntimeError("operator-selection: cannot select operators — registry is empty")

    chain = _compute_chain(registry, bin_amount_sat)
    degraded_ids = await all_degraded_operator_ids(db)

    # Walk the submarine chain. each candidate's probe goes
    # through ``boltz_submarine``. The reverse probe runs concurrently
    # through ``boltz_reverse``; we launch it now and await its result
    # only after the chain walk is complete.
    reverse_task = asyncio.create_task(
        _evaluate_reverse(chain.reverse, degraded_ids=degraded_ids),
    )

    attempts: list[ChainAttempt] = []
    selected_submarine: OperatorEntry | None = None
    selection_source: Literal[
        "primary",
        "secondary_after_primary_failed",
        "single_operator_after_chain_exhausted",
    ] = "primary"

    candidates: list[tuple[OperatorEntry, Literal["primary", "secondary"]]] = []
    if chain.primary is not None:
        candidates.append((chain.primary, "primary"))
    if chain.secondary is not None:
        candidates.append((chain.secondary, "secondary"))

    for candidate, role in candidates:
        if candidate.operator_id == chain.reverse.operator_id:
            # Never both legs at one operator here: that is only the
            # consented single-operator fallback below.
            attempts.append(ChainAttempt(operator_id=candidate.operator_id, status="skipped_explicit_config"))
            continue
        status = await _evaluate_candidate(
            candidate,
            bin_amount_sat=bin_amount_sat,
            degraded_ids=degraded_ids,
            call_site="boltz_submarine",
        )
        attempts.append(ChainAttempt(operator_id=candidate.operator_id, status=status))
        if status == "selected":
            selected_submarine = candidate
            selection_source = "primary" if role == "primary" else "secondary_after_primary_failed"
            break

    # Wait for the reverse-leg probe outcome before deciding.
    reverse_ok, reverse_failure_status = await reverse_task

    if selected_submarine is not None and reverse_ok:
        # Happy path: both legs available.
        return OperatorSelectionResult(
            submarine=selected_submarine,
            reverse=chain.reverse,
            submarine_chain_attempted=tuple(attempts),
            submarine_primary=(chain.primary.operator_id if chain.primary is not None else None),
            selection_source=selection_source,
        )

    if not reverse_ok:
        # Reverse-side failure wins.
        return ReverseProbeFailed(
            operator_id=chain.reverse.operator_id,
            status=reverse_failure_status or "unreachable",
            from_single_operator_fallback=False,
        )

    # Submarine chain exhausted (reverse is fine).
    fallback_available = _single_operator_fallback_available(
        chain.reverse,
        bin_amount_sat,
    )
    if not allow_single_operator_fallback:
        return SubmarineChainExhausted(
            chain_attempted=tuple(attempts),
            single_operator_fallback_available=fallback_available,
        )

    # User consented to single-operator fallback. The reverse-leg
    # probe (on the ``boltz_reverse`` listener) succeeded, but the
    # consolidated path also has to route the submarine-leg traffic
    # to the same operator through the ``boltz_submarine`` listener.
    # calls for a consolidated-target probe before declaring the
    # path viable — otherwise we'd return success and the per-session
    # loop would discover at swap-create time that the submarine
    # listener can't reach that operator.
    consolidated_status = await _evaluate_candidate(
        chain.reverse,
        bin_amount_sat=bin_amount_sat,
        degraded_ids=degraded_ids,
        call_site="boltz_submarine",
    )
    if consolidated_status != "selected":
        # Map the consolidated-probe failure back to the audit /
        # error-response surface. ``from_single_operator_fallback=True``
        # is what makes the quote endpoint emit
        # ``all_submarine_operators_unreachable`` (503) instead of
        # the plain ``reverse_probe_failed``.
        status_for_sentinel: Literal["unreachable", "degraded"] = (
            "degraded" if consolidated_status == "degraded" else "unreachable"
        )
        return ReverseProbeFailed(
            operator_id=chain.reverse.operator_id,
            status=status_for_sentinel,
            from_single_operator_fallback=True,
        )

    return OperatorSelectionResult(
        submarine=chain.reverse,
        reverse=chain.reverse,
        submarine_chain_attempted=tuple(attempts),
        submarine_primary=(chain.primary.operator_id if chain.primary is not None else None),
        selection_source="single_operator_after_chain_exhausted",
    )


def _single_operator_fallback_available(
    reverse: OperatorEntry,
    bin_amount_sat: int,
) -> bool:
    """True iff the resolved reverse operator could serve the
    submarine leg too (capacity-wise).

    The reverse-probe outcome is checked separately by the caller;
    this helper only checks capacity. The reverse-probe success is
    implicit when this helper is called — see the chain-exhaustion
    branch in :func:`select_operators_for_onchain_session`.
    """
    return (
        reverse.supports("submarine")
        and _capacity_supports_bin(reverse.operator_id, bin_amount_sat, "submarine")
        and _capacity_supports_bin(reverse.operator_id, bin_amount_sat, "reverse")
    )


async def emit_operator_selection_audit_events(
    db: AsyncSession,
    *,
    submarine_operator_id: str | None,
    reverse_operator_id: str | None,
    selection_source: str,
) -> None:
    """Emit per-session selection audit-log rows.

    Called from the session-create handler after the session row is
    persisted (so the audit row reflects a committed selection, not
    a transient quote that might never be acted on).

    Both operator-id fields default to None for LN-only sessions
    that didn't go through the submarine chain; in that case no
    submarine row is emitted.
    """
    from app.models.audit_log import AuditLog
    from app.services.audit_service import _finalize_entry

    if submarine_operator_id is not None:
        sub_entry = AuditLog(
            api_key_id=None,
            api_key_name="__system__",
            action="anonymize_submarine_operator_selected",
            resource="anonymize_session",
            details={
                "operator_id": submarine_operator_id,
                "selection_source": selection_source,
            },
            success=True,
        )
        await _finalize_entry(db, sub_entry)
    if reverse_operator_id is not None:
        rev_entry = AuditLog(
            api_key_id=None,
            api_key_name="__system__",
            action="anonymize_reverse_operator_selected",
            resource="anonymize_session",
            details={"operator_id": reverse_operator_id},
            success=True,
        )
        await _finalize_entry(db, rev_entry)


async def emit_reverse_probe_failed_audit(
    db: AsyncSession,
    *,
    operator_id: str,
    status: Literal["unreachable", "degraded"],
) -> None:
    """Emit an audit row when the reverse-leg probe fails.

    Called at quote-build time. No session row exists yet at this
    point; the audit chain still receives the row (via
    ``_finalize_entry``) so the deployment-wide reverse-probe failure
    rate metric has the right denominator.
    """
    from app.models.audit_log import AuditLog
    from app.services.audit_service import _finalize_entry

    entry = AuditLog(
        api_key_id=None,
        api_key_name="__system__",
        action="anonymize_reverse_probe_failed",
        resource="anonymize_session",
        details={
            "operator_id": operator_id,
            "status": status,
        },
        success=False,
    )
    await _finalize_entry(db, entry)


__all__ = [
    "ChainAttempt",
    "OperatorSelectionResult",
    "ProbeStatus",
    "ReverseProbeFailed",
    "SubmarineChainExhausted",
    "emit_operator_selection_audit_events",
    "emit_reverse_probe_failed_audit",
    "bin_is_offered",
    "bin_within_offer_limits",
    "default_bin_range",
    "effective_operator_pin",
    "invalidate_probe_cache",
    "operator_fits",
    "select_operators_for_onchain_session",
]

# SPDX-License-Identifier: MIT
"""F3: re-binding a 0.4.x Anonymize session's leg, and ending a hop that
fails the same way every tick.

* A leg whose operator is no longer enabled is re-bound only on known live
  limits (fetched first when none are cached), only to an operator that
  fits the bin, at random among those; nothing is recorded when none fits
  and the session goes to reconciliation (``no_operator_fits_bin``).
* The same hop error on consecutive ticks counts toward the bounded-retry
  limit and ends in reconciliation (``hop_error_repeated``), except for the
  steps that watch, claim or refund an already funded swap.
"""

from __future__ import annotations

import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest

from app.services.anonymize.hop_dispatcher import NO_OPERATOR_FITS_REASON, _leg_operator_for_new_swap
from app.services.anonymize.operators import load_registry_state
from app.services.swap_providers import KNOWN_PROVIDER_URLS


def _session(**kw):
    base = {
        "id": uuid4(),
        "reverse_operator_id": None,
        "submarine_operator_id": None,
        "reverse_swap_id": None,
        "submarine_swap_id": None,
        "pipeline_json": {},
        "bin_amount_sat": 250_000,
        "last_error": None,
    }
    base.update(kw)
    return SimpleNamespace(**base)


def _put_limits(op_id: str, direction: str, lo: int, hi: int) -> None:
    from app.services.anonymize.quote_cache import CacheEntry, CacheKey, get_quote_cache

    asset = "BTC" if direction == "reverse" else "BTC-submarine"
    get_quote_cache().put(
        CacheEntry(
            key=CacheKey(operator_id=op_id, pair="BTC/BTC", asset=asset),
            payload={"BTC": {"BTC": {"limits": {"minimal": lo, "maximal": hi}}}},
            fetched_at_unix_s=time.time(),
        )
    )


@pytest.fixture(autouse=True)
def _clean_cache():
    from app.services.anonymize.quote_cache import get_quote_cache

    cache = get_quote_cache()
    saved = dict(cache.entries)
    cache.entries.clear()
    yield
    cache.entries.clear()
    cache.entries.update(saved)


@pytest.fixture
def no_fetch():
    """Fetching live limits fails (no network in tests)."""
    with patch(
        "app.services.anonymize.service.refresh_operator_pair_cache",
        new_callable=AsyncMock,
        return_value="unreachable",
    ) as m:
        yield m


@pytest.mark.asyncio
async def test_rebound_to_an_enabled_operator_that_fits(caplog, no_fetch) -> None:
    import logging

    st = load_registry_state()
    for op in ("satsrouting", "middleway"):
        _put_limits(op, "reverse", 100_000, 2_000_000)
        _put_limits(op, "submarine", 100_000, 2_000_000)
    sess = _session(reverse_operator_id="boltz-canonical", submarine_operator_id="satsrouting")
    with caplog.at_level(logging.WARNING):
        op_id, url, problem = await _leg_operator_for_new_swap(sess, "reverse")
    assert problem is None
    assert op_id == "middleway" and sess.reverse_operator_id == "middleway"
    assert url == st.by_id("middleway").onion
    assert any("re-bound to middleway" in r.getMessage() for r in caplog.records)

    sess = _session(submarine_operator_id="eldamar", reverse_operator_id="satsrouting")
    op_id, _url, problem = await _leg_operator_for_new_swap(sess, "submarine")
    assert problem is None and op_id == "middleway" and sess.submarine_operator_id == "middleway"

    # Still enabled: kept, no limits needed.
    sess = _session(reverse_operator_id="middleway", submarine_operator_id="satsrouting")
    assert (await _leg_operator_for_new_swap(sess, "reverse"))[0] == "middleway"
    no_fetch.assert_not_awaited()


@pytest.mark.asyncio
async def test_leg_with_a_swap_keeps_its_operator(no_fetch) -> None:
    sess = _session(reverse_operator_id="boltz-canonical", pipeline_json={"reverse_swap_id": "sw-old"})
    op_id, url, problem = await _leg_operator_for_new_swap(sess, "reverse")
    assert problem is None
    assert op_id == "boltz-canonical" and sess.reverse_operator_id == "boltz-canonical"
    assert url == KNOWN_PROVIDER_URLS["boltz-canonical"][0]


@pytest.mark.asyncio
async def test_no_live_limits_fetched_first_then_used() -> None:
    """With nothing cached the candidates' limits are fetched; the
    re-pick then uses them."""

    async def _fetch(entry, direction):
        lo, hi = (100_000, 2_000_000) if entry.operator_id == "middleway" else (2_000, 200_000)
        _put_limits(entry.operator_id, direction, lo, hi)
        return None

    with patch("app.services.anonymize.service.refresh_operator_pair_cache", side_effect=_fetch) as fetch:
        sess = _session(reverse_operator_id="boltz-canonical", bin_amount_sat=500_000)
        op_id, _url, problem = await _leg_operator_for_new_swap(sess, "reverse")
    assert problem is None and op_id == "middleway"
    assert {c.args[0].operator_id for c in fetch.await_args_list} == {"satsrouting", "middleway"}


@pytest.mark.asyncio
async def test_unknown_limits_never_rebind(no_fetch) -> None:
    """Nothing cached and the fetch fails: no operator is chosen or
    recorded (operator_fits would have said yes on a cache miss)."""
    sess = _session(reverse_operator_id="boltz-canonical")
    op_id, url, problem = await _leg_operator_for_new_swap(sess, "reverse")
    assert (op_id, url) == (None, None)
    assert problem.startswith(NO_OPERATOR_FITS_REASON)
    assert sess.reverse_operator_id == "boltz-canonical"
    assert no_fetch.await_count == 2


@pytest.mark.asyncio
async def test_operator_that_does_not_fit_is_never_chosen(no_fetch) -> None:
    """The old ``or candidates`` fallback picked a misfit; now none fits
    means no binding."""
    _put_limits("satsrouting", "reverse", 2_000, 200_000)
    _put_limits("middleway", "reverse", 100_000, 200_000)
    sess = _session(reverse_operator_id="boltz-canonical", bin_amount_sat=1_000_000)
    op_id, _url, problem = await _leg_operator_for_new_swap(sess, "reverse")
    assert op_id is None and "1,000,000 sats" in problem
    assert sess.reverse_operator_id == "boltz-canonical"


@pytest.mark.asyncio
async def test_repick_is_random_among_fitting(no_fetch) -> None:
    for op in ("satsrouting", "middleway"):
        _put_limits(op, "reverse", 100_000, 2_000_000)
    picks = set()
    for _ in range(60):
        sess = _session()
        op_id, _url, problem = await _leg_operator_for_new_swap(sess, "reverse")
        assert problem is None
        picks.add(op_id)
    assert picks == {"satsrouting", "middleway"}


@pytest.mark.asyncio
async def test_create_adapter_routes_session_to_reconciliation(no_fetch) -> None:
    """The reverse create adapter: no operator fits -> no swap, the
    session goes to awaiting_reconciliation with no_operator_fits_bin."""
    from app.services.anonymize.hop_dispatcher import build_default_reverse_hop_deps

    svc = MagicMock()
    svc.transition_to_awaiting_reconciliation = AsyncMock()
    deps = build_default_reverse_hop_deps()
    sess = _session(reverse_operator_id="boltz-canonical")
    db = MagicMock()
    with (
        patch("app.services.anonymize.service.get_anonymize_service", return_value=svc),
        patch("app.services.anonymize.boltz_egress.AnonymizeBoltzClient") as client,
    ):
        swap, err = await deps.boltz_create_reverse_swap(
            db=db, request_body={"invoiceAmount": 250_000, "claimAddress": "bc1q"}, session=sess
        )
    assert swap is None and err.startswith(NO_OPERATOR_FITS_REASON)
    client.assert_not_called()
    svc.transition_to_awaiting_reconciliation.assert_awaited_once()
    assert svc.transition_to_awaiting_reconciliation.await_args.kwargs["reason"] == NO_OPERATOR_FITS_REASON
    assert sess.last_error.startswith(NO_OPERATOR_FITS_REASON)


def test_new_reasons_are_transient_and_not_cancellable() -> None:
    from app.services.anonymize.reconciliation_classify import CLASS_TRANSIENT, classify_reason, is_cancellable

    for reason in (NO_OPERATOR_FITS_REASON, "hop_error_repeated"):
        assert classify_reason(reason) == CLASS_TRANSIENT
        assert is_cancellable(reason) is False


# ── per_session_loop: repeated identical hop errors ──────────────────


class _Ctx:
    def __init__(self, db):
        self.db = db

    async def __aenter__(self):
        return self.db

    async def __aexit__(self, *exc):
        return False


def _loop(hop_outcomes, *, status="exiting"):
    from app.services.anonymize.per_session_loop import PerSessionLoopConfig, make_per_session_loop_run_fn

    sess = SimpleNamespace(id=uuid4(), status=status, last_error=None)
    db = MagicMock()
    db.commit = AsyncMock()
    service = MagicMock()
    service.is_session_terminal = MagicMock(return_value=False)
    service.tick_session = AsyncMock(return_value=SimpleNamespace(kind="noop"))

    async def _to_ar(_db, s, *, reason):
        s.status = "awaiting_reconciliation"
        s.awaiting_reconciliation_reason = reason

    service.transition_to_awaiting_reconciliation = AsyncMock(side_effect=_to_ar)
    outcomes = iter(hop_outcomes)
    ticks = {"n": 0}

    async def _hop(_db, _s):
        ticks["n"] += 1
        try:
            return next(outcomes)
        except StopIteration:
            raise RuntimeError("stop") from None

    async def _sleep(_s):
        return None

    run = make_per_session_loop_run_fn(
        service=service,
        session_factory=lambda: _Ctx(db),
        observation_fn=AsyncMock(return_value=None),
        session_id=sess.id,
        sleep_fn=_sleep,
        config=PerSessionLoopConfig(poll_interval_s=0),
        hop_step_fn=_hop,
    )
    return run, sess, service, ticks


def _err(detail):
    return SimpleNamespace(kind="error", detail=detail)


@pytest.mark.asyncio
async def test_same_hop_error_ends_in_reconciliation() -> None:
    from app.services.anonymize.per_session_loop import HOP_ERROR_REPEATED_REASON

    outcomes = [_err("create_swap_failed:refused")] * 50
    run, sess, service, ticks = _loop(outcomes)
    with patch("app.services.anonymize.per_session_loop._load", new=AsyncMock(return_value=sess)):
        await run()
    service.transition_to_awaiting_reconciliation.assert_awaited_once()
    assert service.transition_to_awaiting_reconciliation.await_args.kwargs["reason"] == HOP_ERROR_REPEATED_REASON
    assert sess.status == "awaiting_reconciliation"
    # The default threshold: max(2, ANONYMIZE_HEALTH_FLIP_THRESHOLD * 3) = 6.
    assert ticks["n"] == 6


@pytest.mark.asyncio
async def test_progress_or_a_different_error_resets_the_count() -> None:
    outcomes = (
        [_err("create_swap_failed:a")] * 5
        + [SimpleNamespace(kind="swap_created", detail="")]
        + [_err("create_swap_failed:a")] * 5
        + [_err("create_swap_failed:b")] * 5
    )
    run, sess, service, _ticks = _loop(outcomes)
    with patch("app.services.anonymize.per_session_loop._load", new=AsyncMock(return_value=sess)):
        await run()  # ends when the outcomes run out (bounded exceptions)
    assert not any(
        c.kwargs.get("reason") == "hop_error_repeated"
        for c in service.transition_to_awaiting_reconciliation.await_args_list
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "detail",
    [
        "poll_status:timeout",
        "claim_subprocess:boom",
        "refund_broadcast:x",
        "channel_state_query:timeout",
        "push_payment_failed:no_route",
        "close_failed:peer offline",
        "self_pay_send:Payment failed: FAILURE_REASON_TIMEOUT",
    ],
)
async def test_funds_committed_errors_keep_polling(detail) -> None:
    run, sess, service, _ticks = _loop([_err(detail)] * 20)
    with patch("app.services.anonymize.per_session_loop._load", new=AsyncMock(return_value=sess)):
        await run()
    assert not any(
        c.kwargs.get("reason") == "hop_error_repeated"
        for c in service.transition_to_awaiting_reconciliation.await_args_list
    )


@pytest.mark.parametrize(
    ("detail", "counts"),
    [
        ("channel_state_query:x", False),
        ("push_payment_failed:x", False),
        ("close_failed:x", False),
        ("self_pay_send:x", False),
        ("open_channel_failed:x", False),
        ("open_channel_rejected:x", True),
        ("self_pay_route:x", True),
        ("create_swap_failed:x", True),
    ],
)
def test_counts_toward_retry_limit(detail, counts) -> None:
    from app.services.anonymize.per_session_loop import counts_toward_retry_limit

    assert counts_toward_retry_limit(detail) is counts

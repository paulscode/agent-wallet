# SPDX-License-Identifier: MIT
"""Recovery classifier for stuck swaps (any swap service).

Pure functional layer that maps a ``BoltzSwap`` row (plus optional
chain context) into a structured recovery hint. The serialiser and
dashboard banner consume the hint to decide what copy to render and
which operator actions to expose.

The classifier is deliberately read-only — no DB, no chain RPC, no
side effects. Callers gather the inputs (chain tip heights, current
wall time, optional electrs reachability) and pass them in. This
keeps the rules unit-testable and lets the dashboard, cold-storage
API, and anonymize policy endpoint all share one source of truth.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from app.models.boltz_swap import BoltzSwap, SwapStatus
from app.services.boltz_service import _MIN_BLOCKS_FIRST_REVEAL as MIN_BLOCKS_FIRST_REVEAL
from app.services.boltz_service import PROVIDER_KEPT_PAYMENT_MARK, BoltzSwapService

# ─── Thresholds ───────────────────────────────────────────────────────

#: Treat the swap as ``timeout_imminent`` when the Boltz lockup is
#: within this many blocks of expiry. Picked to give the operator
#: roughly 1 hour of wall time on mainnet (10-minute blocks) to
#: intervene with a cooperative or unilateral claim.
TIMEOUT_IMMINENT_BLOCKS: int = 6

#: Treat the swap as ``timeout_warning`` (informational) when the
#: lockup is within this many blocks — still safe, but the dashboard
#: shows a soft amber state so the operator notices early.
TIMEOUT_WARNING_BLOCKS: int = 30

#: ``CREATED`` for longer than this without advancing is suspicious.
#: Usually means the create-swap call succeeded but the background
#: task never picked up — restart-after-crash territory.
STUCK_IN_CREATED_SECONDS: int = 5 * 60

#: ``PAYING_INVOICE`` for longer than this means LND is wedged or the
#: route search has been exhausted. The recovery surface should expose
#: cooperative-claim once the swap moves to ``CLAIMING``, but in the
#: interim we want the operator to at least see the warning.
STUCK_IN_PAYING_INVOICE_SECONDS: int = 30 * 60

#: ``INVOICE_PAID`` for longer than this without the lockup being
#: detected means either Boltz is sitting on the funds or the chain
#: backend isn't seeing the mempool. Either way, alert the operator.
STUCK_IN_INVOICE_PAID_SECONDS: int = 20 * 60

#: Grace window after a failed cooperative-claim attempt during which
#: the classifier soft-pedals the failure (returns INFO "Retrying claim
#: shortly" rather than WARNING "Claim attempt failed; retry available")
#: while the auto-retry pipeline gets a chance to land the next attempt.
#:
#: The auto-retry happens on whichever of these fires first: the Boltz
#: status-poll task (30 s), the periodic ``recover_boltz_swaps`` sweep
#: (5 min), or an external block notification when Boltz confirms the
#: lockup transaction. The CHAIN event is usually the trigger — a
#: cooperative claim can only succeed once the lockup tx has the right
#: confirmations on Boltz's side. So in practice the window between
#: "first attempt failed (chain not ready)" and "next attempt succeeds"
#: is bounded by the NEXT BLOCK on mainnet — ~10 min average, sometimes
#: 30+ min during mempool congestion. Picking 20 minutes covers this
#: cleanly. Genuinely-stuck swaps (worker crashed, persistent claim
#: failure) still escalate to the WARNING + retry banner, just after
#: the natural quiet period — and the timeout-aware variants (CRITICAL
#: / WARNING based on ``blocks_until_timeout``) take over well before
#: the lockup actually expires, so the operator never misses a true
#: urgency.
CLAIM_RETRY_GRACE_SECONDS: int = 20 * 60


# ─── Action identifiers ───────────────────────────────────────────────
# Strings the dashboard / API consumers match on. Keep stable — they
# are the contract between the classifier and the cold-storage
# endpoints exposed in this same patch.

ACTION_COOPERATIVE_CLAIM = "cooperative_claim"
ACTION_UNILATERAL_CLAIM = "unilateral_claim"
ACTION_RETRY_PAYMENT = "retry_payment"
ACTION_BUMP_FEE = "bump_fee"

# When a claim/lockup tx has been sitting in the mempool for at
# least this many seconds with no confirmation, the classifier
# recommends a manual fee bump (CPFP for wallet-broadcast reverse
# claims; RBF for wallet-broadcast submarine lockups). 4 hours.
FEE_BUMP_STALL_SECONDS = 4 * 60 * 60

# ─── States ───────────────────────────────────────────────────────────
# Short, machine-readable state identifiers. Banner copy is keyed off
# these in the dashboard. Kept in sync with the classifier's return
# values below.

STATE_CLEAN = "clean"
STATE_IN_PROGRESS = "in_progress"
STATE_STUCK_CREATED = "stuck_in_created"
STATE_STUCK_PAYING_INVOICE = "stuck_in_paying_invoice"
STATE_TRANSIENT_PAYMENT_ERROR = "transient_payment_error"
STATE_STUCK_INVOICE_PAID = "stuck_in_invoice_paid"
STATE_AWAITING_LOCKUP_CONFIRMATION = "awaiting_lockup_confirmation"
STATE_AWAITING_CLAIM = "awaiting_claim"
STATE_CLAIM_RETRY_IN_PROGRESS = "claim_retry_in_progress"
STATE_CLAIM_RETRY_AVAILABLE = "claim_retry_available"
STATE_TIMEOUT_WARNING = "timeout_warning"
STATE_TIMEOUT_IMMINENT = "timeout_imminent"
STATE_TIMEOUT_PASSED = "timeout_passed"
STATE_CLAIMING_WITHOUT_PROVIDER = "claiming_without_provider"
STATE_PROVIDER_KEPT_PAYMENT = "provider_kept_payment"
STATE_AWAITING_CONFIRMATIONS = "awaiting_confirmations"
STATE_COMPLETED = "completed"
STATE_FAILED = "failed"
STATE_REFUNDED = "refunded"
STATE_CANCELLED = "cancelled"

# Terminal classifier states \u2014 used to gate the cross-cutting
# submarine-lockup fee-bump augmentation off when the swap is no
# longer actionable.
_TERMINAL_STATES = frozenset(
    {
        STATE_COMPLETED,
        STATE_FAILED,
        STATE_REFUNDED,
        STATE_CANCELLED,
        STATE_PROVIDER_KEPT_PAYMENT,
    }
)


SEVERITY_OK = "ok"
SEVERITY_INFO = "info"
SEVERITY_WARNING = "warning"
SEVERITY_CRITICAL = "critical"


# ─── Result type ──────────────────────────────────────────────────────


@dataclass(frozen=True)
class RecoveryHint:
    """Structured advice for a single Boltz swap.

    ``state`` is the stable machine-readable identifier. ``severity``
    drives the dashboard banner colour. ``headline`` is a short
    user-facing label; ``detail`` is a one-sentence explanation.
    ``actions`` lists action IDs (see ``ACTION_*`` constants) the
    operator can take from the UI. ``metadata`` carries hint-specific
    context (e.g. ``blocks_until_timeout``).
    """

    state: str
    severity: str
    headline: str
    detail: str
    actions: tuple[str, ...] = field(default_factory=tuple)
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "state": self.state,
            "severity": self.severity,
            "headline": self.headline,
            "detail": self.detail,
            "actions": list(self.actions),
            "metadata": dict(self.metadata),
        }


# ─── Helpers ──────────────────────────────────────────────────────────


_TRANSIENT_ERROR_PREFIX = "Payment attempt encountered a transient"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _seconds_since(ts: Optional[datetime], now: datetime) -> Optional[float]:
    if ts is None:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return (now - ts).total_seconds()


# ─── Classifier ───────────────────────────────────────────────────────


def classify_recovery_state(
    swap: BoltzSwap,
    *,
    btc_tip_height: Optional[int] = None,
    claim_confirmations: Optional[int] = None,
    mempool_age_seconds: Optional[int] = None,
    lockup_mempool_age_seconds: Optional[int] = None,
    lockup_confirmations: Optional[int] = None,
    now: Optional[datetime] = None,
) -> RecoveryHint:
    """Map a ``BoltzSwap`` to a structured recovery hint.

    All optional inputs degrade gracefully:

    * ``btc_tip_height`` — when ``None``, the timeout-distance rows
      are skipped and the result falls through to status-based copy.
    * ``claim_confirmations`` — when ``None``, ``CLAIMED`` swaps
      report ``awaiting_confirmations`` without a count.
    * ``mempool_age_seconds`` — wallet-broadcast claim age. When
      ``>= FEE_BUMP_STALL_SECONDS`` and zero confirmations have
      landed yet, the ``CLAIMED`` row is augmented with a
      ``fee_bump_recommended`` metadata flag + ``ACTION_BUMP_FEE``
      action so the dashboard can offer a CPFP button.
    * ``lockup_mempool_age_seconds`` — wallet-broadcast lockup age
      (submarine direction only). When ``>= FEE_BUMP_STALL_SECONDS``
      and zero lockup confirmations have landed, the returned hint
      is augmented with the same fee-bump metadata + action so the
      dashboard can offer an RBF button against the lockup outpoint.
    * ``now`` — defaults to UTC wall clock. Tests inject a fixed
      value for determinism.
    """
    if now is None:
        now = _utc_now()

    hint = _classify_status(
        swap,
        btc_tip_height=btc_tip_height,
        claim_confirmations=claim_confirmations,
        mempool_age_seconds=mempool_age_seconds,
        now=now,
    )
    # Cross-cutting submarine-lockup fee-bump augmentation.
    # Only fires when the wallet has a lockup_txid stamped
    # (submarine direction), the lockup is still unconfirmed,
    # and the mempool age has crossed the stall threshold.
    if (
        getattr(swap, "lockup_txid", None)
        and lockup_mempool_age_seconds is not None
        and lockup_mempool_age_seconds >= FEE_BUMP_STALL_SECONDS
        and (lockup_confirmations or 0) == 0
        and hint.state not in _TERMINAL_STATES
        and not hint.metadata.get("fee_bump_recommended")
    ):
        new_meta = dict(hint.metadata)
        new_meta["fee_bump_recommended"] = True
        new_meta["lockup_mempool_age_seconds"] = int(lockup_mempool_age_seconds)
        new_meta["lockup_txid"] = swap.lockup_txid
        new_actions = tuple(hint.actions) + ((ACTION_BUMP_FEE,) if ACTION_BUMP_FEE not in hint.actions else ())
        hint = RecoveryHint(
            state=hint.state,
            severity=hint.severity,
            headline=hint.headline,
            detail=hint.detail,
            actions=new_actions,
            metadata=new_meta,
        )
    return hint


def _classify_status(
    swap: BoltzSwap,
    *,
    btc_tip_height: Optional[int],
    claim_confirmations: Optional[int],
    mempool_age_seconds: Optional[int],
    now: datetime,
) -> RecoveryHint:
    """Inner classifier — status-driven hint without lockup fee-bump.

    Factored out so the public ``classify_recovery_state`` can
    cleanly post-process the result with the submarine lockup
    fee-bump augmentation. Kept private; callers must use the
    public entry point.
    """
    status = swap.status
    error_message = swap.error_message or ""
    timeout_height = swap.timeout_block_height
    blocks_until_timeout: Optional[int] = None
    if btc_tip_height is not None and timeout_height is not None:
        blocks_until_timeout = timeout_height - btc_tip_height

    # ─── Terminal states ─────────────────────────────────────────
    if status == SwapStatus.COMPLETED:
        if not swap.claim_txid:
            # Only rows from before 0.5.0: a provider's "settled" no longer
            # completes a swap without our claim on chain.
            return RecoveryHint(
                state=STATE_COMPLETED,
                severity=SEVERITY_INFO,
                headline="Swap complete (reported by the swap service)",
                detail=(
                    "The swap service reported this swap settled, but no claim transaction of this "
                    "wallet is on record. Check that the funds reached the destination address."
                ),
            )
        return RecoveryHint(
            state=STATE_COMPLETED,
            severity=SEVERITY_OK,
            headline="Swap complete",
            detail="Claim transaction confirmed; funds delivered to the destination address.",
        )

    if status == SwapStatus.FAILED:
        if error_message.startswith(PROVIDER_KEPT_PAYMENT_MARK):
            return RecoveryHint(
                state=STATE_PROVIDER_KEPT_PAYMENT,
                severity=SEVERITY_CRITICAL,
                headline="The swap service kept your payment",
                detail=error_message,
                metadata={
                    "error_message": error_message,
                    "lockup_txid": swap.lockup_txid,
                    "provider_id": swap.provider_id,
                },
            )
        if error_message == "Max retries exceeded":
            # Before 0.4.20 a swap whose Boltz stopped answering was marked
            # failed after ~14 h of polling, even when we had paid and Boltz
            # had locked funds. The fallback claim endpoint checks that our
            # payment is held or settled before it claims.
            return RecoveryHint(
                state=STATE_FAILED,
                severity=SEVERITY_WARNING,
                headline="The swap service stopped answering",
                detail=(
                    "This swap was marked failed because its swap service stopped answering. "
                    "If your Lightning payment went through and the service locked the funds "
                    "on chain, the fallback claim can take them without the service. It checks "
                    "your payment first and does nothing if the service was never paid."
                ),
                actions=(ACTION_UNILATERAL_CLAIM,),
                metadata={"error_message": error_message},
            )
        return RecoveryHint(
            state=STATE_FAILED,
            severity=SEVERITY_WARNING,
            headline="Swap failed",
            detail=error_message or "The swap failed before completion. No funds were sent.",
            metadata={"error_message": error_message} if error_message else {},
        )

    if status == SwapStatus.REFUNDED:
        # The swap is REFUNDED only once our LND shows our payment failed
        # (or never made); its message says which.
        return RecoveryHint(
            state=STATE_REFUNDED,
            severity=SEVERITY_INFO,
            headline="Swap did not complete; payment returned",
            detail=error_message
            or (
                "The swap service took its on-chain lockup back, so this swap did not complete. "
                "Your Lightning payment was not taken."
            ),
        )

    if status == SwapStatus.CANCELLED:
        return RecoveryHint(
            state=STATE_CANCELLED,
            severity=SEVERITY_INFO,
            headline="Swap cancelled",
            detail="The swap was cancelled before any funds moved.",
        )

    # ─── Claim phase ─────────────────────────────────────────────
    if status == SwapStatus.CLAIMED:
        fee_bump_recommended = (
            mempool_age_seconds is not None
            and mempool_age_seconds >= FEE_BUMP_STALL_SECONDS
            and (claim_confirmations or 0) == 0
        )
        bump_meta: dict[str, object] = {}
        bump_actions: tuple[str, ...] = ()
        if fee_bump_recommended:
            # ``fee_bump_recommended`` is only True when
            # ``mempool_age_seconds is not None`` (see above).
            assert mempool_age_seconds is not None
            bump_meta["fee_bump_recommended"] = True
            bump_meta["mempool_age_seconds"] = int(mempool_age_seconds)
            bump_actions = (ACTION_BUMP_FEE,)
        if claim_confirmations is None:
            meta: dict[str, object] = {"claim_txid": swap.claim_txid} if swap.claim_txid else {}
            meta.update(bump_meta)
            return RecoveryHint(
                state=STATE_AWAITING_CONFIRMATIONS,
                severity=SEVERITY_INFO,
                headline="Awaiting confirmations",
                detail="Claim transaction broadcast; waiting for it to confirm on-chain.",
                actions=bump_actions,
                metadata=meta,
            )
        meta = {
            "claim_txid": swap.claim_txid,
            "claim_confirmations": claim_confirmations,
        }
        meta.update(bump_meta)
        return RecoveryHint(
            state=STATE_AWAITING_CONFIRMATIONS,
            severity=SEVERITY_INFO,
            headline=f"Awaiting confirmations ({claim_confirmations})",
            detail=(
                f"Claim transaction has {claim_confirmations} confirmation{'s' if claim_confirmations != 1 else ''}."
            ),
            actions=bump_actions,
            metadata=meta,
        )

    if status == SwapStatus.CLAIMING and not swap.claim_txid and BoltzSwapService._preimage_maybe_revealed(swap):
        # The provider was sent our preimage (in the cooperative claim
        # request) and did not co-sign: the wallet claims without it, by
        # the script path, on every tick while the lockup is unspent.
        meta_w: dict[str, object] = {"recovery_count": swap.recovery_count or 0}
        if blocks_until_timeout is not None:
            meta_w["blocks_until_timeout"] = blocks_until_timeout
            meta_w["timeout_block_height"] = timeout_height
            meta_w["current_block_height"] = btc_tip_height
        return RecoveryHint(
            state=STATE_CLAIMING_WITHOUT_PROVIDER,
            severity=SEVERITY_CRITICAL
            if blocks_until_timeout is not None and blocks_until_timeout <= TIMEOUT_IMMINENT_BLOCKS
            else SEVERITY_WARNING,
            headline="Claiming without the swap service",
            detail=(
                "The swap service was asked to co-sign the claim and did not give this wallet its "
                "claim. That request showed it the preimage, so it could take your Lightning payment. "
                "The wallet now claims the lockup without the service (script path) and keeps "
                "trying while the lockup is unspent. You can also start that claim yourself."
                + (f" Last attempt: {error_message}" if error_message else "")
            ),
            actions=(ACTION_UNILATERAL_CLAIM,),
            metadata=meta_w,
        )

    if status == SwapStatus.CLAIMING:
        # Timeout-aware variants come first — they are the most
        # urgent and override the generic "claim retry available"
        # copy.
        if blocks_until_timeout is not None:
            # Reached only while the preimage was never sent (the state
            # above covers a swap that may have shown it): a first claim in
            # the last blocks, or past the timeout, could lose to the
            # service's refund after showing it the preimage, so neither the
            # wallet nor these hints offer one there.
            timeout_meta: dict[str, object] = {
                "blocks_until_timeout": blocks_until_timeout,
                "timeout_block_height": timeout_height,
                "current_block_height": btc_tip_height,
                "recovery_count": swap.recovery_count or 0,
            }
            if blocks_until_timeout <= 0:
                return RecoveryHint(
                    state=STATE_TIMEOUT_PASSED,
                    severity=SEVERITY_WARNING,
                    headline="Lockup timeout passed",
                    detail=(
                        "The lockup timeout has been reached and this wallet never sent the "
                        "preimage, so it does not claim: the swap service can take its lockup "
                        "back, and your Lightning payment then comes back. If LND shows the "
                        "payment succeeded, the wallet claims the lockup by itself."
                    ),
                    metadata=timeout_meta,
                )
            if blocks_until_timeout < MIN_BLOCKS_FIRST_REVEAL:
                return RecoveryHint(
                    state=STATE_TIMEOUT_IMMINENT,
                    severity=SEVERITY_WARNING,
                    headline=f"Timeout imminent ({blocks_until_timeout} blocks)",
                    detail=(
                        f"Fewer than {MIN_BLOCKS_FIRST_REVEAL} blocks are left and this wallet "
                        "never sent the preimage, so it does not claim: a claim this late could "
                        "lose to the swap service's refund after showing it the preimage. Your "
                        "Lightning payment comes back instead."
                    ),
                    metadata=timeout_meta,
                )
            if blocks_until_timeout <= TIMEOUT_IMMINENT_BLOCKS:
                return RecoveryHint(
                    state=STATE_TIMEOUT_IMMINENT,
                    severity=SEVERITY_CRITICAL,
                    headline=f"Timeout imminent ({blocks_until_timeout} blocks)",
                    detail=(
                        "The lockup expires very soon. This close to the timeout the "
                        "wallet does not ask the swap service to co-sign: it claims "
                        "without the service (script path), which you can also start "
                        f"now. With fewer than {MIN_BLOCKS_FIRST_REVEAL} blocks left it "
                        "makes no first claim, and your payment comes back."
                    ),
                    actions=(ACTION_UNILATERAL_CLAIM,),
                    metadata=timeout_meta,
                )
            if blocks_until_timeout <= TIMEOUT_WARNING_BLOCKS:
                return RecoveryHint(
                    state=STATE_TIMEOUT_WARNING,
                    severity=SEVERITY_WARNING,
                    headline=f"Claim window narrowing ({blocks_until_timeout} blocks)",
                    detail=(
                        "The lockup timeout is approaching but the cooperative claim "
                        "should still succeed. Retry now if the swap has been "
                        "stuck for a while. If the swap service will not co-sign, the "
                        "unilateral claim works without it until the timeout."
                    ),
                    actions=(ACTION_COOPERATIVE_CLAIM, ACTION_UNILATERAL_CLAIM),
                    metadata={
                        "blocks_until_timeout": blocks_until_timeout,
                        "timeout_block_height": timeout_height,
                        "current_block_height": btc_tip_height,
                        "recovery_count": swap.recovery_count or 0,
                    },
                )

        # Generic claim-phase rows.
        if (swap.recovery_count or 0) > 0 or error_message:
            # Soft-pedal the warning if the most recent attempt is fresh.
            # The auto-retry pipeline (periodic Boltz poll → advance_swap)
            # typically lands the next attempt within seconds-to-a-minute;
            # during that window the user would otherwise see a scary
            # "Claim attempt failed" banner overlaid on a healthy
            # "Confirming the on-chain transaction" progress label. Keep
            # the same retry button available — just downgrade the copy
            # and severity so the user doesn't think the swap is stuck.
            recent_failure_age = _seconds_since(
                swap.recovery_attempted_at,
                now,
            )
            if recent_failure_age is not None and recent_failure_age < CLAIM_RETRY_GRACE_SECONDS:
                return RecoveryHint(
                    state=STATE_CLAIM_RETRY_IN_PROGRESS,
                    severity=SEVERITY_INFO,
                    headline="Retrying claim shortly",
                    detail=(
                        "A claim attempt didn't land on the first try. "
                        "The system is about to retry automatically — "
                        "this usually clears within a minute."
                    ),
                    actions=(ACTION_COOPERATIVE_CLAIM,),
                    metadata={
                        "recovery_count": swap.recovery_count or 0,
                        "seconds_since_last_attempt": int(recent_failure_age),
                        "grace_seconds": CLAIM_RETRY_GRACE_SECONDS,
                    },
                )
            return RecoveryHint(
                state=STATE_CLAIM_RETRY_AVAILABLE,
                severity=SEVERITY_WARNING,
                headline="Claim attempt failed; retry available",
                detail=(error_message or "A previous cooperative-claim attempt did not succeed. Retry is safe."),
                actions=(ACTION_COOPERATIVE_CLAIM,),
                metadata={
                    "recovery_count": swap.recovery_count or 0,
                    "error_message": error_message,
                    "seconds_since_last_attempt": (int(recent_failure_age) if recent_failure_age is not None else None),
                },
            )
        return RecoveryHint(
            state=STATE_AWAITING_CLAIM,
            severity=SEVERITY_INFO,
            headline="Claiming on-chain",
            detail="The lockup transaction was detected. Constructing the claim transaction.",
        )

    if status == SwapStatus.INVOICE_PAID:
        age = _seconds_since(swap.updated_at, now)
        if age is not None and age > STUCK_IN_INVOICE_PAID_SECONDS:
            return RecoveryHint(
                state=STATE_STUCK_INVOICE_PAID,
                severity=SEVERITY_WARNING,
                headline="Lockup not yet seen",
                detail=(
                    "Lightning paid the swap service but it has not reported its on-chain "
                    "lockup yet. This is usually transient. If the service has stopped "
                    "answering, the fallback claim looks for the lockup on chain and claims "
                    "it without the service."
                ),
                actions=(ACTION_UNILATERAL_CLAIM,),
                metadata={"seconds_since_update": int(age)},
            )
        return RecoveryHint(
            state=STATE_AWAITING_LOCKUP_CONFIRMATION,
            severity=SEVERITY_INFO,
            headline="Awaiting lockup",
            detail="Lightning side paid; waiting for the swap service to publish the lockup transaction.",
        )

    if status == SwapStatus.PAYING_INVOICE:
        if error_message.startswith(_TRANSIENT_ERROR_PREFIX):
            return RecoveryHint(
                state=STATE_TRANSIENT_PAYMENT_ERROR,
                severity=SEVERITY_INFO,
                headline="Payment retrying",
                detail=error_message,
                metadata={"error_message": error_message},
            )
        age = _seconds_since(swap.updated_at, now)
        if age is not None and age > STUCK_IN_PAYING_INVOICE_SECONDS:
            return RecoveryHint(
                state=STATE_STUCK_PAYING_INVOICE,
                severity=SEVERITY_WARNING,
                headline="Lightning payment stuck",
                detail=(
                    "Lightning has been searching for a route for an extended period. "
                    "Check LND health and routing connectivity."
                ),
                metadata={"seconds_since_update": int(age)},
            )
        return RecoveryHint(
            state=STATE_IN_PROGRESS,
            severity=SEVERITY_OK,
            headline="Paying Lightning invoice",
            detail="LND is paying the swap service's hold invoice.",
        )

    if status == SwapStatus.CREATED:
        age = _seconds_since(swap.created_at, now)
        if age is not None and age > STUCK_IN_CREATED_SECONDS:
            return RecoveryHint(
                state=STATE_STUCK_CREATED,
                severity=SEVERITY_WARNING,
                headline="Swap not progressing",
                detail=(
                    "The swap was created but the background worker has not picked "
                    "it up. A restart-after-crash usually clears this; check Celery "
                    "worker logs."
                ),
                metadata={"seconds_since_creation": int(age)},
            )
        return RecoveryHint(
            state=STATE_IN_PROGRESS,
            severity=SEVERITY_OK,
            headline="Initialising swap",
            detail="Swap created; preparing to pay the Lightning invoice.",
        )

    # Defensive default. Should be unreachable given the SwapStatus
    # enum is exhausted above, but ``status`` is plain string-backed
    # so a future addition would fall through silently otherwise.
    return RecoveryHint(
        state=STATE_IN_PROGRESS,
        severity=SEVERITY_INFO,
        headline=f"Status: {status.value if hasattr(status, 'value') else status}",
        detail="No specific recovery guidance is available for this status.",
    )


# ─── Aggregation + session-level rules ────────────────────────────────


# Severity ordering for "worst-state" aggregation across swap legs.
_SEVERITY_RANK = {
    SEVERITY_OK: 0,
    SEVERITY_INFO: 1,
    SEVERITY_WARNING: 2,
    SEVERITY_CRITICAL: 3,
}


def aggregate_recovery_hints(
    hints: list[RecoveryHint],
) -> Optional[RecoveryHint]:
    """Return the worst-severity hint from a list of per-swap hints.

    The Anonymize tab banner surfaces one row per session, but a
    session can have up to two ``BoltzSwap`` legs (submarine and
    reverse). The dashboard renders the most urgent of
    the leg-level hints. Ties prefer the first hint passed in
    (caller's ordering wins) so reverse-leg hints take precedence
    over submarine-leg hints when both are at the same severity —
    matches the user's mental model of "preimage already revealed
    is more urgent than waiting for the lockup".

    Returns ``None`` if the input list is empty so callers can
    suppress the ``recovery`` field entirely on sessions with no
    swap rows yet.
    """
    if not hints:
        return None
    worst = hints[0]
    worst_rank = _SEVERITY_RANK.get(worst.severity, 0)
    for h in hints[1:]:
        rank = _SEVERITY_RANK.get(h.severity, 0)
        if rank > worst_rank:
            worst = h
            worst_rank = rank
        elif rank == worst_rank and h.actions and not worst.actions:
            # At equal severity, an actionable hint (one that surfaces a
            # recovery button) wins over an informational one — so a
            # fund-recovery lever is never hidden behind an equally-severe
            # status note. Among equally-actionable ties the first still
            # wins (reverse-leg precedence).
            worst = h
    return worst

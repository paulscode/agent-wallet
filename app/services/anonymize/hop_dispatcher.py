# SPDX-License-Identifier: MIT
"""Per-source-kind hop dispatcher.

Mirrors :mod:`observation_router` but for side-effecting hop steps.
The orchestrator calls a single ``hop_step_fn(db, session)`` per
tick; this module produces a callable bound to the production
adapters so the create endpoint + startup reconciliation can spawn
per-session tasks with one wire.

The Lightning self-source path wires:

* ``ext-lightning`` / ``lightning-self`` → reverse-swap hop body
  via :func:`hops.reverse.execute_reverse_hop_step`.

The submarine + priv_channel dispatchers extend this for the
on-chain self-source path.
"""

from __future__ import annotations

import logging
from typing import Any, Awaitable, Callable

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.anonymize_session import AnonymizeSession

from .hops.bolt12_pay import (
    Bolt12PayHopDeps,
    execute_bolt12_pay_hop_step,
)
from .hops.ln_self_pay import (
    LnSelfPayHopDeps,
    execute_ln_self_pay_hop_step,
)
from .hops.priv_channel import (
    PrivChannelHopDeps,
)
from .hops.reverse import ReverseHopDeps, execute_reverse_hop_step
from .hops.submarine import SubmarineHopDeps, execute_submarine_hop_step

logger = logging.getLogger(__name__)

HopStepFn = Callable[[AsyncSession, AnonymizeSession], Awaitable[Any]]


def _session_operator_id(session: AnonymizeSession, leg: str) -> str | None:
    """The operator id the session's quote bound to ``leg`` (``reverse`` or
    ``submarine``): the column, else the same key in ``pipeline_json``."""
    op_id = getattr(session, f"{leg}_operator_id", None)
    if not op_id:
        pj = session.pipeline_json or {}
        if isinstance(pj, dict):
            op_id = pj.get(f"{leg}_operator_id")
    return op_id or None


def _operator_onion(operator_id: str | None) -> str | None:
    """``operator_id``'s onion from the registry, else from the list of
    providers that have been in a registry (an operator that left it)."""
    from app.services.swap_providers import KNOWN_PROVIDER_URLS

    from .operators import resolve_operator_url_from_registry

    url = resolve_operator_url_from_registry(operator_id)
    if url:
        return url
    known = KNOWN_PROVIDER_URLS.get(operator_id or "")
    return known[0] if known is not None else None


def _decoy_outpoint(txid: str, tx_hex: str, decoy_address: str) -> str | None:
    """``txid:vout`` of the decoy output, found by its script: LND places
    the change output at a random position, so the decoy's index is not
    fixed. ``None`` when it cannot be told."""
    if not txid or not tx_hex:
        return None
    try:
        from app.core.config import settings
        from app.services.boltz_lockup_verify import tx_outputs
        from app.services.chain.electrum_protocol import address_to_script_pubkey

        script = address_to_script_pubkey(decoy_address, settings.bitcoin_network).hex()
        matches = [i for i, (_value, spk) in enumerate(tx_outputs(tx_hex)) if spk == script]
    except Exception:  # noqa: BLE001
        return None
    return f"{txid}:{matches[0]}" if len(matches) == 1 else None


def _raw_tx_hex_from_send_outputs(result: Any) -> str:
    """The hex of the tx in a WalletKit ``SendOutputs`` answer (``raw_tx``,
    base64 over REST), or ``""``."""
    import base64
    import binascii

    raw = result.get("raw_tx") if isinstance(result, dict) else None
    if not raw or not isinstance(raw, str):
        return ""
    try:
        return base64.b64decode(raw, validate=True).hex()
    except (binascii.Error, ValueError):
        return ""


async def funding_tx_hex_by_txid(txid: str | None) -> tuple[str | None, str | None]:
    """The raw hex of the session's own funding tx ``txid``: from LND's
    wallet first (local, nothing leaves the node), else through the
    anonymize chain client (never the wallet's general backend). Either
    answer must hash to ``txid``. ``(None, error)`` when neither has it.

    The submarine refund needs the lockup tx's hex. LND's send calls
    return only the txid, so before 0.5.0 the hop stored an empty hex and
    no refund of an Anonymize lockup could ever be built.
    """
    from .txpolicy import compute_txid_from_hex

    want = (txid or "").strip().lower()
    if not want:
        return None, "no funding txid recorded"
    errors: list[str] = []
    try:
        from app.services.lnd_service import lnd_service

        raw, err = await lnd_service.get_onchain_transaction_hex(want)
    except Exception as exc:  # noqa: BLE001
        raw, err = None, str(exc)
    if raw:
        try:
            if compute_txid_from_hex(raw) == want:
                return raw, None
            err = "LND returned a different transaction"
        except Exception as exc:  # noqa: BLE001
            err = f"LND returned unparseable hex: {exc}"
    errors.append(f"LND: {err}")
    try:
        from .chain_egress import get_anonymize_tx_hex

        raw, err = await get_anonymize_tx_hex(want)
    except Exception as exc:  # noqa: BLE001
        raw, err = None, str(exc)
    if raw:
        return raw, None
    errors.append(f"anonymize chain client: {err}")
    return None, "; ".join(errors)


def _leg_swap_recorded(session: AnonymizeSession, leg: str) -> bool:
    """Whether the session already has a swap for ``leg`` (its row keeps
    the URL it was made with)."""
    if getattr(session, f"{leg}_swap_id", None):
        return True
    pj = session.pipeline_json or {}
    return isinstance(pj, dict) and bool(pj.get(f"{leg}_swap_id"))


# Reconciliation reason (and the marker in the hop error) when no enabled
# operator for a leg fits the session's bin under live limits.
NO_OPERATOR_FITS_REASON = "no_operator_fits_bin"


def _fits_live_limits(entry: Any, leg: str, amount: int) -> bool:
    """``entry`` supports ``leg`` and its cached live limits are known and
    admit ``amount``. Unlike :func:`operator_selection.operator_fits`, no
    cached limits means no fit."""
    from .operator_selection import _cached_pair_limits, _capacity_supports_bin

    if not entry.supports(leg):
        return False
    if _cached_pair_limits(entry.operator_id, leg) is None:
        return False
    return _capacity_supports_bin(entry.operator_id, amount, leg)


async def _leg_operator_for_new_swap(session: AnonymizeSession, leg: str) -> tuple[str | None, str | None, str | None]:
    """``(operator_id, base_url, problem)`` for a session's new ``leg``
    swap: the operator its quote bound, when that operator is still enabled
    for new swaps in that direction.

    Sessions created under 0.4.x may be bound to an operator that is now
    disabled or gone (``boltz-canonical`` on the reverse leg, ``eldamar``
    on the submarine leg), and sessions from before operators were recorded
    are bound to none. When no swap exists yet for the leg, such a session
    is re-bound to an enabled operator for that direction whose live limits
    are known and fit the bin (fetched first for candidates with none
    cached), never the operator of its other leg, picked at random among
    those that fit; the new binding is recorded on the session and logged.
    When none fits, nothing is recorded and ``problem`` (starting with
    :data:`NO_OPERATOR_FITS_REASON`) says why. A leg whose swap exists
    keeps its operator (calls on it use the row's URL).
    """
    import secrets

    from .operator_selection import _cached_pair_limits
    from .operators import load_registry_state

    op_id = _session_operator_id(session, leg)
    if op_id and _leg_swap_recorded(session, leg):
        return op_id, _operator_onion(op_id), None
    enabled = load_registry_state().enabled(leg)
    for entry in enabled:
        if op_id and entry.operator_id == op_id:
            return op_id, entry.onion or None, None

    other_leg = "submarine" if leg == "reverse" else "reverse"
    other_id = _session_operator_id(session, other_leg)
    candidates = [e for e in enabled if e.operator_id != other_id and e.supports(leg)]
    amount = int(getattr(session, "bin_amount_sat", 0) or 0)

    # Re-pick only on live limits: ask the candidates that have none cached.
    if amount > 0:
        from .service import refresh_operator_pair_cache

        for entry in candidates:
            if _cached_pair_limits(entry.operator_id, leg) is None:
                err = await refresh_operator_pair_cache(entry, leg)
                if err is not None:
                    logger.warning(
                        "anonymize: session %s: live %s limits of %s unavailable: %s",
                        getattr(session, "id", None),
                        leg,
                        entry.operator_id,
                        err,
                    )
    fitting = [e for e in candidates if amount > 0 and _fits_live_limits(e, leg, amount)]
    if not fitting:
        problem = (
            f"{NO_OPERATOR_FITS_REASON}: no enabled {leg} swap operator with known live limits fits "
            f"{amount:,} sats (bound to {op_id or 'no operator'}; candidates: "
            f"{', '.join(e.operator_id for e in candidates) or 'none'})"
        )
        logger.error("anonymize: session %s: %s", getattr(session, "id", None), problem)
        return None, None, problem
    chosen = secrets.choice(fitting)
    setattr(session, f"{leg}_operator_id", chosen.operator_id)
    logger.warning(
        "anonymize: session %s %s leg was bound to %s, which is not enabled for new swaps; re-bound to %s",
        getattr(session, "id", None),
        leg,
        op_id or "no operator",
        chosen.operator_id,
    )
    return chosen.operator_id, chosen.onion or None, None


async def _no_operator_fits(db: AsyncSession, session: AnonymizeSession, problem: str) -> None:
    """Move a session whose leg no operator fits to reconciliation, with
    the reason, instead of retrying the hop forever."""
    from .service import get_anonymize_service

    session.last_error = problem
    await get_anonymize_service().transition_to_awaiting_reconciliation(
        db,
        session,
        reason=NO_OPERATOR_FITS_REASON,
    )


async def _swap_row_base_url(boltz_swap_id: str | None) -> str | None:
    """The URL recorded on the swap's row (migration 055), else the onion of
    the provider the row names. Every call on an existing swap goes there,
    whatever operator the session or the registry says now."""
    if not boltz_swap_id:
        return None
    from sqlalchemy import select

    from app.core.database import get_session_maker
    from app.models.boltz_swap import BoltzSwap

    try:
        async with get_session_maker()() as db:
            row = (
                await db.execute(
                    select(BoltzSwap.provider_base_url, BoltzSwap.provider_id).where(
                        BoltzSwap.boltz_swap_id == boltz_swap_id
                    )
                )
            ).first()
    except Exception as exc:  # noqa: BLE001
        logger.warning("anonymize: swap row lookup for %s failed: %s", boltz_swap_id, exc)
        return None
    if row is None:
        return None
    return row[0] or _operator_onion(row[1])


async def _existing_swap_base_url(boltz_swap_id: str | None, operator_id: str | None) -> str | None:
    """The swap row's URL, else the operator's onion. A swap with neither
    (no row, no operator: a session from before operators were recorded)
    was made with Boltz, as migration 055's backfill assumes."""
    from app.services.swap_providers import LEGACY_PROVIDER_ID

    return await _swap_row_base_url(boltz_swap_id) or _operator_onion(operator_id or LEGACY_PROVIDER_ID)


def build_default_reverse_hop_deps() -> ReverseHopDeps:
    """Bind the production adapters for the reverse-hop body.

    Each adapter wraps the corresponding wallet service call with
    the anonymize-stack hardening (pinned request shape, Tor
    isolation, dedicated chain client). The production wiring
    delegates to the existing wallet primitives; the pinned
    shape is enforced at the builder level so the wallet's call
    site is constrained by the anonymize-stack request body.
    """

    # The anonymize
    # stack issues Boltz egress through its own pinned-shape /
    # stream-isolated HTTP wrapper, NOT the wallet's general
    # ``boltz_service`` client. The wrapper enforces per-call SOCKS
    # auth (fresh Tor circuit), the pinned ClientHello + header set,
    # request-body padding, and the circuit-rebuild bandwidth budget.
    from .boltz_egress import AnonymizeBoltzClient

    async def _create_reverse_swap(
        *,
        db: AsyncSession,
        request_body: dict[str, Any],
        session: AnonymizeSession,
    ) -> tuple[Any, Any]:
        from app.dashboard import DASHBOARD_KEY_ID

        op_id, base_url, problem = await _leg_operator_for_new_swap(session, "reverse")
        if problem is not None:
            await _no_operator_fits(db, session, problem)
            return None, problem
        if not base_url:
            return None, "no swap operator URL for the reverse leg"
        # Construct a per-session client so the base URL
        # tracks the chain selector's bound operator.
        anonymize_boltz = AnonymizeBoltzClient(base_url=base_url)
        # Pass the bound reverse operator ID into the
        # anonymize client so it can verify the response signature
        # against the operator's pinned `public_key_hex`, and so the swap
        # row records its provider.
        return await anonymize_boltz.create_reverse_swap(
            db=db,
            api_key_id=DASHBOARD_KEY_ID,
            invoice_amount_sats=int(request_body["invoiceAmount"]),
            destination_address=request_body["claimAddress"],
            operator_id=op_id,
        )

    async def _get_swap_status(
        boltz_swap_id: str,
        *,
        operator_id: str | None = None,
    ) -> tuple[Any, Any, Any]:
        # Status polling must hit the SAME operator the swap was created
        # with: the URL recorded on its row.
        base_url = await _existing_swap_base_url(boltz_swap_id, operator_id)
        if not base_url:
            return None, None, f"no swap operator URL for swap {boltz_swap_id}"
        client = AnonymizeBoltzClient(base_url=base_url)
        return await client.get_swap_status(
            boltz_swap_id,
            operator_id=operator_id,
        )

    async def _send_payment(
        *,
        payment_request: str,
        max_parts: int,
    ) -> tuple[Any, Any]:
        from app.services.lnd_service import lnd_service

        # MPP K from the frozen pipeline. The wallet's
        # ``send_payment_v2`` honours ``max_parts`` per LND v0.18.
        result, error = await lnd_service.send_payment_v2(
            payment_request=payment_request,
            max_parts=max_parts,
            timeout_seconds=60,
        )
        return result, error

    async def _run_claim_subprocess(
        *,
        swap_id: str,
        lockup_tx: Any,
        session: AnonymizeSession | None = None,
        fee_rate_sat_vb: float | None = None,
    ) -> tuple[Any, Any]:
        # The LN-source reverse leg signs through
        # ``boltz_service.cooperative_claim_with_hex`` on Anonymize's own
        # channel: the session's reverse operator (the swap lives there; the
        # wallet's Boltz may be a different operator), a fresh Tor circuit
        # on the reverse listener, the operator's checked claim fee rate,
        # and ``broadcast=False``. The script asks the operator for its
        # partial signature and hands back the signed claim; the hop runs
        # its checks and jitter and then broadcasts. The claim output check
        # against the swap's destination still runs.
        from sqlalchemy import select

        from app.core.database import get_session_maker
        from app.models.boltz_swap import BoltzSwap
        from app.services.boltz_service import boltz_service

        from .http import isolated_socks_proxy_url

        async with get_session_maker()() as db:
            swap = (await db.execute(select(BoltzSwap).where(BoltzSwap.boltz_swap_id == swap_id))).scalar_one_or_none()
            if swap is None:
                return None, f"swap row missing for id={swap_id}"
            lockup_hex = lockup_tx if isinstance(lockup_tx, str) else (lockup_tx or {}).get("hex", "")
            # Signing reveals our preimage to the operator, which lets it
            # settle our payment. Before that, the coins must really be in
            # the lockup and there must be time to claim them; otherwise do
            # not sign, and the payment fails back at the swap's timeout.
            lockup_problem = await _lockup_ready_for_claim(swap, lockup_hex)
            if lockup_problem is not None:
                return None, f"lockup_check:{lockup_problem}"
            # The claim goes to the operator the swap lives at: its row.
            boltz_url = (
                swap.provider_base_url
                or _operator_onion(swap.provider_id)
                or (_operator_onion(_session_operator_id(session, "reverse")) if session is not None else None)
            )
            if not boltz_url:
                return None, f"no swap operator URL for swap {swap_id}"
            _txid, tx_hex, error = await boltz_service.cooperative_claim_with_hex(
                swap=swap,
                lockup_tx_hex=lockup_hex,
                # Never relay an anonymized claim from the user's own LND:
                # that links the node to the output. The hop broadcasts.
                publish_via_lnd=False,
                broadcast=False,
                boltz_url=boltz_url,
                socks_proxy=isolated_socks_proxy_url("boltz_reverse"),
                fee_rate_sat_vb=fee_rate_sat_vb,
            )
        # The reverse hop expects the claim tx hex, not the txid: it runs
        # the envelope and output checks on it, persists it as
        # claim_tx_hex and derives claim_txid from it.
        if error:
            return None, error
        if not tx_hex:
            return None, "claim script returned no tx hex"
        return tx_hex, None

    async def _boltz_broadcast(tx_hex: str, *, session: AnonymizeSession) -> tuple[Any, Any]:
        pj = session.pipeline_json or {}
        reverse_swap_id = pj.get("reverse_swap_id") if isinstance(pj, dict) else None
        base_url = await _existing_swap_base_url(reverse_swap_id, _session_operator_id(session, "reverse"))
        if not base_url:
            return None, "no swap operator URL for the broadcast"
        client = AnonymizeBoltzClient(base_url=base_url)
        return await client.broadcast_transaction(tx_hex)

    async def _chain_broadcast(tx_hex: str) -> tuple[Any, Any]:
        # Self-broadcast fallback through the
        # dedicated anonymize chain client. The general-wallet
        # ``mempool_fee_service`` shares one connection across
        # callers; routing the claim hex through it would let the
        # chain-backend operator correlate the broadcast with the
        # wallet's general activity.
        from .chain_egress import anonymize_broadcast_tx

        txid, error = await anonymize_broadcast_tx(tx_hex)
        if error is not None:
            return None, error
        return txid, None

    async def _get_chain_tip() -> tuple[Any, Any]:
        from .chain_egress import get_anonymize_tip_height

        return await get_anonymize_tip_height()

    return ReverseHopDeps(
        boltz_create_reverse_swap=_create_reverse_swap,
        boltz_get_swap_status=_get_swap_status,
        lnd_send_payment=_send_payment,
        run_claim_subprocess=_run_claim_subprocess,
        chain_broadcast_tx=_chain_broadcast,
        boltz_broadcast_tx=_boltz_broadcast,
        get_chain_tip=_get_chain_tip,
    )


async def _lockup_ready_for_claim(swap: Any, lockup_hex: str) -> str | None:
    """Why the reverse lockup is not safe to claim yet, or ``None``.

    Checked through Anonymize's own chain client, by txid only (never by
    address): the lockup pays the swap's lockup address at least the
    on-chain amount agreed at creation; the chain backend knows the tx
    (an operator's made-up lockup is not) and has it in a block (an
    unconfirmed lockup could be replaced after we hand over the preimage);
    and at least
    ``ANONYMIZE_CLAIM_MIN_BLOCKS_LEFT`` blocks remain before the timeout.
    Every failure means "do not sign now".
    """
    from app.core.config import settings as _settings
    from app.services.boltz_lockup_verify import check_lockup_pays

    from .chain_egress import get_anonymize_tip_height, get_anonymize_tx_confirmations
    from .txpolicy import compute_txid_from_hex

    if not lockup_hex:
        return "no lockup transaction"
    if not swap.boltz_lockup_address:
        return "swap has no lockup address"
    problem = check_lockup_pays(
        lockup_hex,
        lockup_address=swap.boltz_lockup_address,
        min_amount_sats=max(1, int(swap.onchain_amount_sats or 0)),
        network=_settings.bitcoin_network,
    )
    if problem is not None:
        return problem
    try:
        txid = compute_txid_from_hex(lockup_hex)
    except Exception as exc:  # noqa: BLE001
        return f"lockup txid: {exc}"
    data, err = await get_anonymize_tx_confirmations(txid)
    if err is not None or data is None:
        return f"chain backend cannot confirm the lockup: {err}"
    if data.get("seen") is not True:
        return "chain backend does not know the lockup transaction"
    # Not before a confirmation: an operator holding our preimage could
    # settle our payment and then replace (RBF) its unconfirmed lockup.
    if data.get("confirmed") is not True:
        return "lockup not confirmed yet"
    if swap.timeout_block_height is None:
        return "swap has no timeout height"
    tip, tip_err = await get_anonymize_tip_height()
    if tip_err is not None or tip is None:
        return f"chain tip unknown: {tip_err}"
    left = int(swap.timeout_block_height) - int(tip)
    if left < int(_settings.anonymize_claim_min_blocks_left):
        return f"only {left} blocks left before the timeout"
    return None


async def _commit_and_relock(session: AnonymizeSession) -> None:
    """Commit what is recorded on ``session`` (in its own database session)
    and take the row lock again, as the submarine refund step does before
    broadcasting. A session object outside a database session is left as
    is; its caller commits it."""
    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import async_object_session

    db = async_object_session(session)
    if db is None:
        return
    await db.commit()
    await db.execute(
        select(AnonymizeSession)
        .where(AnonymizeSession.id == session.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )


def build_default_submarine_hop_deps() -> SubmarineHopDeps:
    """Bind the production adapters for the submarine hop body.

    Mirrors :func:`build_default_reverse_hop_deps`. Every external
    side-effect goes through the anonymize HTTP wrapper + the
    dedicated chain client; the funding-tx builder + refund
    subprocess hooks land alongside :mod:`coin_control` and the
    ``submarine_refund.js`` script.
    """
    from .boltz_egress import AnonymizeBoltzClient

    async def _create_submarine_swap(
        *,
        db: AsyncSession,
        invoice: str,
        session: AnonymizeSession,
    ) -> tuple[Any, Any]:
        from app.dashboard import DASHBOARD_KEY_ID

        op_id, base_url, problem = await _leg_operator_for_new_swap(session, "submarine")
        if problem is not None:
            await _no_operator_fits(db, session, problem)
            return None, problem
        if not base_url:
            return None, "no swap operator URL for the submarine leg"
        # Per-session client so the base URL tracks the
        # chain selector's bound submarine operator (re-bound when a
        # 0.4.x session's operator is no longer enabled).
        anonymize_boltz = AnonymizeBoltzClient(base_url=base_url)
        return await anonymize_boltz.create_submarine_swap(
            db=db,
            api_key_id=DASHBOARD_KEY_ID,
            invoice=invoice,
            anonymize_session_id=session.id,
            operator_id=op_id,
        )

    async def _get_swap_status(
        boltz_swap_id: str,
        *,
        operator_id: str | None = None,
    ) -> tuple[Any, Any, Any]:
        # Status polling must hit the SAME operator the swap
        # was created with: the URL recorded on its row.
        base_url = await _existing_swap_base_url(boltz_swap_id, operator_id)
        if not base_url:
            return None, None, f"no swap operator URL for swap {boltz_swap_id}"
        client = AnonymizeBoltzClient(base_url=base_url)
        return await client.get_swap_status(
            boltz_swap_id,
            operator_id=operator_id,
        )

    async def _lnd_add_invoice(
        *,
        amount_sat: int,
        memo: str | None,
    ) -> tuple[Any, Any]:
        from app.services.lnd_service import lnd_service

        # The wallet's ``create_invoice`` returns a tuple of
        # ``(result, error)`` where ``result.payment_request`` is the
        # BOLT11 the submarine swap will pay out to.
        try:
            result, err = await lnd_service.create_invoice(
                amount_sats=int(amount_sat),
                memo=memo or "",
                expiry=3600,
            )
        except Exception as exc:  # noqa: BLE001
            return None, str(exc)
        if err is not None or result is None:
            return None, err or "create_invoice returned no result"
        return result, None

    async def _build_and_broadcast_funding_tx(
        *,
        lockup_address: str,
        amount_sat: int,
        session: AnonymizeSession,
    ) -> tuple[Any, Any]:
        # funding — send to the Boltz lockup address.
        #
        # Pin the spent UTXO to the closest exact-bin match
        # via :func:`select_exact_bin_funding` so the on-chain funding
        # tx is single-input + has no change output (the binning's
        # anonymity set is preserved). When no exact-bin UTXO exists,
        # the adapter falls back to LND's default coin selection
        # (which leaves change) — the over-pad consolidation
        # flow is the user-opt-in path the wizard surfaces.
        #
        # Jitter the feerate against the live economy
        # estimate so the on-chain fingerprint doesn't reveal a
        # rigid wallet-default sat/vB.
        from app.services.lnd_service import lnd_service

        from .chain_egress import get_anonymize_economy_feerate
        from .coin_control import (
            WalletUtxo,
            is_do_not_spend_label,
            is_utxo_refused_as_anonymize_source,
            select_exact_bin_funding,
        )
        from .txpolicy import feerate_jitter

        sat_per_vbyte: int | None = None
        economy, _fee_err = await get_anonymize_economy_feerate()
        if economy is not None and economy > 0:
            jittered = feerate_jitter(float(economy), minrelay_sat_per_vb=1.0)
            sat_per_vbyte = max(1, int(round(jittered)))

        # Fetch the wallet's UTXO catalog + pick the exact-
        # bin candidate. UTXOs labelled with the do-not-spend
        # prefixes are filtered out so the refund-lockdown
        # holds.
        outpoints: list | None = None
        try:
            utxos_raw, _ = await lnd_service.list_unspent(min_confs=1)
        except Exception:  # noqa: BLE001
            utxos_raw = None
        if utxos_raw:
            # Pull UTXO labels in one query so the do-not-spend filter
            # doesn't N+1 the DB.
            from sqlalchemy import select as _select

            from app.core.database import get_session_maker
            from app.models.utxo_label import UtxoLabel

            label_by_outpoint: dict[str, str] = {}
            try:
                async with get_session_maker()() as label_db:
                    rows = (
                        await label_db.execute(
                            _select(
                                UtxoLabel.txid,
                                UtxoLabel.vout,
                                UtxoLabel.label,
                            )
                        )
                    ).all()
                    for txid, vout, label in rows:
                        label_by_outpoint[f"{txid}:{int(vout)}"] = label or ""
            except Exception:  # noqa: BLE001
                label_by_outpoint = {}

            # Refuse pre-existing exact-bin UTXOs that
            # confirmed on/after the feature-enabled day.
            # ``feature_enabled_at_day`` comes from the singleton
            # settings_store; absence ⇒ predicate returns
            # ``(False, hint)`` and we admit the UTXO.
            from datetime import datetime as _dt
            from datetime import timedelta as _td
            from datetime import timezone as _tz

            from app.core.database import get_session_maker as _gsm

            from .settings_store import get_feature_enabled_at_day

            feature_day = None
            try:
                async with _gsm()() as _sd:
                    feature_day = await get_feature_enabled_at_day(_sd)
            except Exception:  # noqa: BLE001
                feature_day = None

            candidates: list[WalletUtxo] = []
            for u in utxos_raw:
                op = u.get("outpoint", {}) or {}
                tx = (op.get("txid_str") or "").lower()
                vi = int(op.get("output_index", 0))
                if not tx:
                    continue
                key = f"{tx}:{vi}"
                lbl = label_by_outpoint.get(key, "")
                if is_do_not_spend_label(lbl):
                    continue
                w = WalletUtxo(
                    outpoint=key,
                    value_sat=int(u.get("amount_sat", 0)),
                    confirmations=int(u.get("confirmations", 0)),
                    label=lbl,
                )
                # refusal — coarse ``confirmed_at`` derived
                # from ``confirmations × 10min``. Sufficient for the
                # day-granularity check.
                confirmed_at = _dt.now(_tz.utc) - _td(minutes=10 * int(w.confirmations))
                refused, _reason = is_utxo_refused_as_anonymize_source(
                    w,
                    confirmed_at=confirmed_at,
                    feature_enabled_at_day=feature_day,
                )
                if refused:
                    continue
                candidates.append(w)
            # Max fee estimate: 400 sat (conservative single-input
            # P2TR send tx). The tolerance covers the wiggle.
            sel = select_exact_bin_funding(
                candidates,
                bin_amount_sat=int(amount_sat),
                max_estimated_fee_sat=400,
            )
            if sel.chosen_outpoints:
                outpoints = []
                for s in sel.chosen_outpoints:
                    txid_part, vout_part = s.split(":", 1)
                    outpoints.append(
                        {
                            "txid_str": txid_part,
                            "output_index": int(vout_part),
                        }
                    )

        # When no exact-bin UTXO exists, we route through
        # the consolidation flow: a single tx that pays the Boltz
        # lockup AND emits a decoy output to a wallet-
        # controlled BIP-86 address. The overpad change LND
        # produces is later labelled `auto:anonymize-overpad`. When
        # an exact-bin UTXO is available (single-input + no-change
        # funding), we skip the decoy and use the direct path.
        needs_consolidation = outpoints is None
        if needs_consolidation:
            try:
                decoy_addr_result, _ = await lnd_service.new_address(
                    address_type="p2tr",
                )
            except Exception:  # noqa: BLE001
                decoy_addr_result = None
            decoy_address = (
                (decoy_addr_result or {}).get("address", "")
                if isinstance(decoy_addr_result, dict)
                else (getattr(decoy_addr_result, "address", "") or "")
            )
            if decoy_address:
                from .coin_control import build_decoy_consolidation_outputs
                from .decoy_seed import record_decoy_output

                plan = build_decoy_consolidation_outputs(
                    bin_amount_sat=int(amount_sat),
                    max_estimated_fee_sat=400,
                    decoy_address=decoy_address,
                    decoy_derivation_index=0,
                )
                outputs = [
                    {"address": str(lockup_address), "amount": int(amount_sat)},
                    {"address": decoy_address, "amount": int(plan.decoy_value_sat)},
                ]
                try:
                    result, err = await lnd_service.send_outputs(
                        outputs=outputs,
                        sat_per_vbyte=sat_per_vbyte,
                        label=(f"anonymize-submarine-consolidation-{getattr(session, 'id', '')}"),
                    )
                except Exception as exc:  # noqa: BLE001
                    return None, str(exc)
                if err is not None or result is None:
                    return None, err or "send_outputs returned no result"
                # WalletKit SendOutputs answers with the signed tx itself
                # (``raw_tx``, base64), not a txid.
                outputs_hex = _raw_tx_hex_from_send_outputs(result)
                txid = str(result.get("txid") or "")
                if not txid and outputs_hex:
                    from .txpolicy import compute_txid_from_hex

                    try:
                        txid = compute_txid_from_hex(outputs_hex)
                    except Exception:  # noqa: BLE001
                        outputs_hex = ""
                # The signed tx: LND's answer, else fetched by txid (also
                # what locates the decoy output below).
                funding_hex = outputs_hex or await _funding_hex_or_empty(txid)
                # Persist the decoy row + emit the audit event.
                try:
                    from app.core.database import get_session_maker as _gsm

                    async with _gsm()() as _dsess:
                        await record_decoy_output(
                            _dsess,
                            session_id=session.id,
                            derivation_index=int(plan.decoy_derivation_index),
                            address=str(plan.decoy_address),
                            value_sat=int(plan.decoy_value_sat),
                            outpoint=_decoy_outpoint(txid, funding_hex, decoy_address),
                        )
                        await _dsess.commit()
                except Exception:  # noqa: BLE001
                    # Decoy-row write is best-effort; the funding tx
                    # has landed and the session can proceed.
                    pass
                return {
                    "tx_hex": funding_hex,
                    "txid": txid,
                    "sat_per_vbyte": sat_per_vbyte,
                    "decoy_address": decoy_address,
                    "decoy_value_sat": int(plan.decoy_value_sat),
                }, None

        try:
            coins_result, err = await lnd_service.send_coins(
                address=str(lockup_address),
                amount_sats=int(amount_sat),
                sat_per_vbyte=sat_per_vbyte,
                outpoints=outpoints,
                label=f"anonymize-submarine-{getattr(session, 'id', '')}",
            )
        except Exception as exc:  # noqa: BLE001
            return None, str(exc)
        if err is not None or coins_result is None:
            return None, err or "send_coins returned no result"
        coins_txid = coins_result.get("txid", "")
        return {
            "tx_hex": await _funding_hex_or_empty(coins_txid),
            "txid": coins_txid,
            "sat_per_vbyte": sat_per_vbyte,
            "pinned_outpoints": outpoints,
        }, None

    async def _funding_hex_or_empty(txid: str) -> str:
        # The funding tx is already out; a missing hex here is fetched
        # again by the refund adapter from the recorded txid.
        hex_, err = await funding_tx_hex_by_txid(txid)
        if hex_:
            return hex_
        logger.warning("anonymize submarine funding %s: raw hex not available yet: %s", txid, err)
        return ""

    async def _run_refund_subprocess(
        *,
        swap_id: str,
        session: AnonymizeSession,
    ) -> tuple[Any, Any]:
        # Builds the refund through ``boltz_service.refund_submarine_with_hex``
        # on Anonymize's own channel: the session's operator, a fresh Tor
        # circuit on the submarine listener, the lockup tx the hop itself
        # broadcast, and ``broadcast=False`` (the hop broadcasts through its
        # chain client). Nothing goes to the wallet's Boltz or LND. The
        # cooperative refund needs the operator; once the swap has timed out
        # the script-path refund needs nobody, so it is the fallback.
        #
        # This adapter never worked before 0.4.20: it sent the script no
        # lockup tx, network, operator URL or Boltz claim key, so the script
        # exited at once and a timed-out submarine hop was never refunded.
        from sqlalchemy import select

        from app.core.database import get_session_maker
        from app.models.boltz_swap import BoltzSwap
        from app.services.boltz_service import boltz_service

        from .chain_egress import get_anonymize_economy_feerate, get_anonymize_tip_height
        from .http import isolated_socks_proxy_url

        async with get_session_maker()() as db:
            swap = (await db.execute(select(BoltzSwap).where(BoltzSwap.boltz_swap_id == swap_id))).scalar_one_or_none()
        if swap is None:
            return None, f"submarine swap row missing for id={swap_id}"
        pj = session.pipeline_json or {}
        lockup_tx_hex = pj.get("submarine_funding_tx_hex") if isinstance(pj, dict) else None
        funding_txid = pj.get("submarine_funding_txid") if isinstance(pj, dict) else None
        if not lockup_tx_hex and funding_txid:
            # Sessions funded by 0.4.20 / 0.4.21 (and any whose hex was not
            # available at funding time) recorded only the txid.
            lockup_tx_hex, hex_err = await funding_tx_hex_by_txid(str(funding_txid))
            if not lockup_tx_hex:
                return None, f"submarine refund: the funding (lockup) tx {funding_txid} is not available: {hex_err}"
            pj_store = dict(pj)
            pj_store["submarine_funding_tx_hex"] = lockup_tx_hex
            session.pipeline_json = pj_store
        if not lockup_tx_hex:
            return None, "submarine refund: the funding (lockup) tx was not recorded"

        # The refund address: the one recorded by an earlier attempt, else a
        # fresh wallet-controlled BIP-86 (p2tr) address, recorded (and
        # committed) before anything is signed. A retry after a failed or
        # interrupted attempt then pays the same address instead of taking
        # a new one each time.
        refund_address = str((session.pipeline_json or {}).get("submarine_refund_address") or "")
        if not refund_address:
            from app.services.lnd_service import lnd_service

            try:
                addr_result, addr_err = await lnd_service.new_address(address_type="p2tr")
            except Exception as exc:  # noqa: BLE001
                return None, f"submarine refund: could not derive change address: {exc}"
            if isinstance(addr_result, dict):
                refund_address = str(addr_result.get("address") or "")
            elif addr_result is not None:
                refund_address = str(getattr(addr_result, "address", "") or "")
            if addr_err or not refund_address:
                return None, f"submarine refund: could not derive change address: {addr_err or 'no address'}"
            session.pipeline_json = {**(session.pipeline_json or {}), "submarine_refund_address": refund_address}
            await _commit_and_relock(session)

        fee_rate, _fee_err = await get_anonymize_economy_feerate()
        common: dict[str, Any] = {
            "refund_address": refund_address,
            "lockup_tx_hex": lockup_tx_hex,
            "fee_rate_sat_vb": fee_rate,
            "broadcast": False,
            # The operator the swap lives at (its row). The script-path
            # refund below works even if that operator is gone.
            "boltz_url": swap.provider_base_url
            or _operator_onion(swap.provider_id)
            or _operator_onion(_session_operator_id(session, "submarine"))
            or "",
        }
        _txid, tx_hex, coop_err = await boltz_service.refund_submarine_with_hex(
            swap,
            mode="cooperative",
            socks_proxy=isolated_socks_proxy_url("boltz_submarine"),
            **common,
        )
        if tx_hex and not coop_err:
            return tx_hex, None

        tip, tip_err = await get_anonymize_tip_height()
        if tip_err is not None or tip is None:
            return None, f"submarine refund: cooperative refund failed ({coop_err}); chain tip unknown ({tip_err})"
        _txid, tx_hex, uni_err = await boltz_service.refund_submarine_with_hex(
            swap,
            mode="unilateral",
            current_block_height=int(tip),
            socks_proxy=isolated_socks_proxy_url("boltz_submarine"),
            **common,
        )
        if tx_hex and not uni_err:
            return tx_hex, None
        return None, f"submarine refund: cooperative refund failed ({coop_err}); unilateral: {uni_err}"

    async def _chain_broadcast(tx_hex: str) -> tuple[Any, Any]:
        from .chain_egress import anonymize_broadcast_tx

        txid, error = await anonymize_broadcast_tx(tx_hex)
        if error is not None:
            return None, error
        return txid, None

    async def _get_chain_tip() -> tuple[Any, Any]:
        from .chain_egress import get_anonymize_tip_height

        return await get_anonymize_tip_height()

    async def _check_inbound_sufficient(receive_sats: int) -> str | None:
        # Local-only inbound capacity check (no third-party egress);
        # honours ``anonymize_inbound_preflight_enabled`` and is
        # best-effort (returns no refusal on any LND error). Reuses the
        # same helper the create-time gate uses so both points apply an
        # identical rule.
        from .inbound_preflight import inbound_preflight

        refusal, _warning = await inbound_preflight(receive_sats=receive_sats)
        return refusal

    return SubmarineHopDeps(
        boltz_create_submarine_swap=_create_submarine_swap,
        boltz_get_swap_status=_get_swap_status,
        lnd_add_invoice=_lnd_add_invoice,
        build_and_broadcast_funding_tx=_build_and_broadcast_funding_tx,
        run_refund_subprocess=_run_refund_subprocess,
        chain_broadcast_tx=_chain_broadcast,
        check_inbound_sufficient=_check_inbound_sufficient,
        get_chain_tip=_get_chain_tip,
    )


def build_default_priv_channel_hop_deps() -> PrivChannelHopDeps:
    """Bind the production adapters for the priv_channel hop.

    Each adapter wraps an LND-RPC call. This ships the basic
    open/active/push/close-cooperative wires; the auto peer
    selection runs against a pre-fetched LND ``describe_graph``
    snapshot supplied by the caller.
    """
    from app.services.lnd_service import lnd_service

    async def _select_auto_peer(
        *,
        session: AnonymizeSession,
        **_kwargs: Any,
    ) -> tuple[Any, Any]:
        # Fetch LND's describe_graph snapshot, filter through
        # the auto-blocklist + cooldown set, weighted-
        # random pick over top-K. The blocklist + cooldown set come
        # from the wallet's recent-payments + sticky-peer history.
        from app.core.config import settings as _settings

        from .peer_selection import (
            candidates_from_lnd_graph,
            select_auto_peer,
        )

        # Snapshot the gossip graph (excluding unannounced/private
        # channels — anonymize-stack peers must be publicly-known).
        try:
            graph, gerr = await lnd_service.describe_graph(
                include_unannounced=False,
            )
        except Exception as exc:  # noqa: BLE001
            return None, f"describe_graph failed: {exc}"
        if gerr is not None or not isinstance(graph, dict):
            return None, gerr or "describe_graph returned no result"

        # Our own pubkey — exclude so we don't open to ourselves.
        try:
            our_info, _ = await lnd_service.get_info()
        except Exception:  # noqa: BLE001
            our_info = None
        our_info_dict: dict[str, Any] = dict(our_info) if our_info else {}
        our_pubkey: str | None = our_info_dict.get("identity_pubkey") or our_info_dict.get("pubkey") or None

        candidates = candidates_from_lnd_graph(
            nodes=list(graph.get("nodes", [])),
            channels=list(graph.get("edges", [])),
            our_node_pubkey=our_pubkey,
        )

        blocklist = frozenset(
            _settings.anonymize_peer_blocklist_list,
        )
        # cooldown set — sessions that recently used a peer
        # contribute to a "recent" set. The full cooldown ledger
        # lives alongside `auto_peer_chosen` event aggregation; for
        # now, derive from current channel peers so the next pick
        # doesn't duplicate one we already have a channel with.
        try:
            channels, _ = await lnd_service.get_channels()
        except Exception:  # noqa: BLE001
            channels = None
        recent_pubkeys = frozenset(
            (ch.get("remote_pubkey") or "") for ch in (channels or []) if (ch.get("remote_pubkey") or "")
        )

        chosen = select_auto_peer(
            candidates,
            blocklist=blocklist,
            recent_pubkeys=recent_pubkeys,
            min_outbound_capacity_sat=int(
                _settings.anonymize_min_sat or 0,
            ),
            top_k=int(
                _settings.anonymize_auto_peer_top_k or 24,
            ),
        )
        if chosen is None:
            return None, "no eligible auto-peer"

        # Record the audit event so the audit chain has the
        # chosen-peer evidence (the chosen pubkey is blinded by the
        # redactor before egress).
        # The caller commits the row.
        return chosen, None

    async def _open_private_channel(
        *,
        peer_pubkey: str,
        local_funding_amount_sat: int,
    ) -> tuple[Any, Any]:
        # Jitter the channel-open feerate so the funding
        # tx's fingerprint doesn't reveal a rigid sat/vB.
        from .chain_egress import get_anonymize_economy_feerate
        from .txpolicy import feerate_jitter

        sat_per_vbyte: int | None = None
        economy, _ = await get_anonymize_economy_feerate()
        if economy is not None and economy > 0:
            jittered = feerate_jitter(float(economy), minrelay_sat_per_vb=1.0)
            sat_per_vbyte = max(1, int(round(jittered)))

        try:
            result, err = await lnd_service.open_channel(
                node_pubkey_hex=str(peer_pubkey),
                local_funding_amount=int(local_funding_amount_sat),
                sat_per_vbyte=sat_per_vbyte,
                private=True,
            )
        except Exception as exc:  # noqa: BLE001
            return None, str(exc)
        if err is not None or not result:
            return None, err or "open_channel returned no result"
        # Encode the channel point as the orchestrator's canonical
        # ``txid:vout`` form.
        cp = f"{result.get('funding_txid')}:{int(result.get('output_index', 0))}"
        return cp, None

    async def _channel_is_active(*, channel_point: str) -> tuple[Any, Any]:
        try:
            channels, err = await lnd_service.get_channels()
        except Exception as exc:  # noqa: BLE001
            return None, str(exc)
        if err is not None or channels is None:
            return None, err or "get_channels returned no result"
        for ch in channels:
            cp = ch.get("channel_point") if isinstance(ch, dict) else None
            if cp and str(cp) == str(channel_point):
                return bool(ch.get("active", False)), None
        return False, None

    async def _send_payment_through_channel(
        *,
        channel_point: str,
        amount_sat: int,
        session: AnonymizeSession,
    ) -> tuple[Any, Any]:
        # The per-session loop synthesizes a route hint that
        # constrains the HTLC's first hop to ``channel_point``. The
        # actual route-hint construction lands alongside the
        # describe_graph fetcher; this stub fails closed so the
        # per-session loop's bounded-retry routes to reconciliation.
        return None, "priv_channel push route-hint wiring not yet completed"

    async def _close_channel_cooperative(*, channel_point: str) -> tuple[Any, Any]:
        # ``channel_point`` is ``txid:vout``; LND wants them split.
        try:
            txid, vout = str(channel_point).split(":", 1)
        except ValueError:
            return None, f"malformed channel_point: {channel_point!r}"
        try:
            result, err = await lnd_service.close_channel(
                funding_txid=txid,
                output_index=int(vout),
                force=False,  # — cooperative only.
            )
        except Exception as exc:  # noqa: BLE001
            return None, str(exc)
        if err is not None:
            return None, err
        return result, None

    return PrivChannelHopDeps(
        select_auto_peer=_select_auto_peer,
        lnd_open_private_channel=_open_private_channel,
        lnd_channel_is_active=_channel_is_active,
        lnd_send_payment_through_channel=_send_payment_through_channel,
        lnd_close_channel_cooperative=_close_channel_cooperative,
    )


def build_default_bolt12_pay_hop_deps() -> Bolt12PayHopDeps:
    """Bind the production adapter for the BOLT 12-exit hop body.

    The single adapter wraps the wallet's BOLT 12 outbound-payment
    machinery — the same flow the public ``/bolt12/pay`` endpoint
    drives. We invoke the inner :func:`app.api.bolt12._perform_pay_offer`
    helper directly, with a synthesised :class:`PayOfferRequest`,
    rather than hitting the FastAPI handler shell so the adapter can
    return a ``(result, error)`` tuple instead of raising
    :class:`HTTPException`.

    The adapter persists the standard BOLT 12 invoice + invreq rows
    (so the operator's dashboard reflects the BOLT 12 payment) AND
    surfaces the outcome to the anonymize hop body, which records
    the same outcome into ``pipeline_json["bolt12_pay_outcome"]``.

    Error handling: any exception from the inner helper (gateway
    unreachable, malformed reply, signature mismatch, settlement
    failure) is translated to an ``error`` string the hop body
    records as a session-level FAILED transition. The helper itself
    is responsible for keeping the per-invoice DB rows consistent
    (success → ``PAID`` / failure → ``FAILED`` with ``error_message``
    populated); the hop body's outcome record is a separate audit
    surface on the anonymize session row.
    """
    from app.api.bolt12 import PayOfferRequest, _perform_pay_offer
    from app.core.database import get_session_maker
    from app.models.api_key import APIKey

    async def _pay_bolt12_offer(
        *,
        offer: str,
        amount_msat: int,
        session: AnonymizeSession,
    ) -> tuple[Any, Any]:
        # Anonymize sessions don't have a user-facing API key — the
        # BOLT 12 row persistence uses the wallet's dashboard API key.
        from sqlalchemy import select

        from app.dashboard import DASHBOARD_KEY_ID

        async with get_session_maker()() as inner_db:
            key_row = (await inner_db.execute(select(APIKey).where(APIKey.id == DASHBOARD_KEY_ID))).scalar_one_or_none()
            if key_row is None:
                return None, "dashboard API key row missing"

            req = PayOfferRequest(
                offer=offer,
                amount_msat=int(amount_msat),
                quantity=None,
                payer_note=None,
            )
            try:
                result = await _perform_pay_offer(
                    req,
                    api_key=key_row,
                    db=inner_db,
                    ip=None,
                )
            except Exception as exc:  # noqa: BLE001 — translate to (result, error)
                return None, f"pay_offer failed: {exc}"

        # ``_perform_pay_offer`` returns the response dict. Translate
        # the public response shape into the hop body's expected shape.
        status_value = str(result.get("status") or "").upper()
        if status_value == "paid".upper():
            status = "paid"
        elif status_value == "failed".upper():
            status = "failed"
        else:
            status = "in_flight"
        return {
            "status": status,
            "payment_hash_hex": result.get("payment_hash_hex") or "",
            # ``_perform_pay_offer`` doesn't surface the preimage in
            # the public response shape (privacy: the preimage is
            # stored Fernet-wrapped on the invoice row). The
            # anonymize audit chain reads it from the invoice row
            # via the existing reconciliation sweep when needed.
            "preimage_hex": None,
            "error": None,
        }, None

    return Bolt12PayHopDeps(pay_bolt12_offer=_pay_bolt12_offer)


def build_default_ln_self_pay_hop_deps() -> LnSelfPayHopDeps:
    """Bind the production adapters for the LN self-pay source hop.

    The adapters wrap the wallet's ``LNDService`` (mint invoice, send
    the circular self-payment, look up settlement) plus a routing
    resolver that snapshots the wallet's channels and picks the
    self-pay posture (pinned vs MPP-split) from config.
    """
    from app.services.lnd_service import lnd_service

    async def _lnd_add_invoice(*, amount_sat: int, memo: str | None) -> tuple[Any, Any]:
        try:
            result, err = await lnd_service.create_invoice(
                amount_sats=int(amount_sat),
                memo=memo or "",
                expiry=3600,
            )
        except Exception as exc:  # noqa: BLE001
            return None, str(exc)
        if err is not None or result is None:
            return None, err or "create_invoice returned no result"
        return result, None

    async def _lnd_send_self_payment(
        *,
        payment_request: str,
        outgoing_chan_id: str | None = None,
        max_parts: int | None = None,
        ignored_pairs: list[tuple[str, str]] | None = None,
    ) -> tuple[Any, Any]:
        from app.core.config import settings as _settings

        fee_limit = int(_settings.anonymize_self_pay_fee_limit_sats)
        # Mutual exclusion: pin one channel OR MPP-split, never both in
        # a single call — LND drops the pin when max_parts > 1. The two
        # postures route through separate call sites.
        if outgoing_chan_id:
            return await lnd_service.send_payment_v2(
                payment_request=payment_request,
                outgoing_chan_id=outgoing_chan_id,
                allow_self_payment=True,
                fee_limit_sats=fee_limit,
                timeout_seconds=60,
            )
        return await lnd_service.send_payment_v2(
            payment_request=payment_request,
            max_parts=max_parts,
            ignored_pairs=ignored_pairs,
            allow_self_payment=True,
            fee_limit_sats=fee_limit,
            timeout_seconds=60,
        )

    async def _lnd_lookup_invoice(payment_hash_hex: str) -> tuple[Any, Any]:
        try:
            return await lnd_service.lookup_invoice(payment_hash_hex)
        except Exception as exc:  # noqa: BLE001
            return None, str(exc)

    async def _resolve_self_pay_route(*, session: AnonymizeSession, **_kwargs: Any) -> tuple[Any, Any]:
        from app.core.config import settings as _settings

        from .self_pay_routing import resolve_self_pay_route

        try:
            channels, cerr = await lnd_service.get_channels()
        except Exception as exc:  # noqa: BLE001
            return None, f"get_channels failed: {exc}"
        if cerr is not None or channels is None:
            return None, cerr or "get_channels returned no result"

        try:
            our_info, _ = await lnd_service.get_info()
        except Exception:  # noqa: BLE001
            our_info = None
        our_info_dict: dict[str, Any] = dict(our_info) if our_info else {}
        our_pubkey = our_info_dict.get("identity_pubkey") or our_info_dict.get("pubkey") or ""

        # The avoid set is the operator peer blocklist (e.g. exchange
        # hubs): excluded as pinned source channels and as first-hop
        # edges in split mode.
        avoid = set(_settings.anonymize_peer_blocklist_list)

        return resolve_self_pay_route(
            channels=[dict(ch) for ch in channels],
            our_pubkey=str(our_pubkey),
            avoid_pubkeys=avoid,
            bin_amount_sat=int(session.bin_amount_sat or 0),
            mode_policy=_settings.anonymize_self_pay_mode,
            split_min_channels=int(_settings.anonymize_self_pay_split_min_channels),
            mpp_max_parts=int(_settings.anonymize_reverse_mpp_chunks_range_max),
        )

    return LnSelfPayHopDeps(
        lnd_add_invoice=_lnd_add_invoice,
        lnd_send_self_payment=_lnd_send_self_payment,
        lnd_lookup_invoice=_lnd_lookup_invoice,
        resolve_self_pay_route=_resolve_self_pay_route,
    )


def default_hop_step_fn() -> HopStepFn:
    """Return a hop-step fn bound to the production adapters.

    The fn dispatches by status + source kind:
    * LN-self source (``funding`` / ``ln_holding``) → self-pay hop
      body, which fires the circular self-payment.
    * On-chain source (``sourcing`` / ``funding`` / ``ln_holding``)
      → submarine hop body.
    * Everything else → reverse hop body.
    """
    reverse_deps = build_default_reverse_hop_deps()
    submarine_deps = build_default_submarine_hop_deps()
    bolt12_pay_deps = build_default_bolt12_pay_hop_deps()
    ln_self_pay_deps = build_default_ln_self_pay_hop_deps()

    async def _fn(db: AsyncSession, session: AnonymizeSession) -> Any:
        source_kind = (session.source_kind or "").lower()
        is_onchain = source_kind in {"onchain-self", "ext-onchain"}
        is_ln_self = source_kind == "lightning-self"
        status = (session.status or "").lower()
        pj = session.pipeline_json or {}
        exit_kind = ((pj.get("exit") or {}).get("kind") or "reverse").lower()

        # BOLT 12 exit. Only fires once the session has
        # reached EXITING; pre-exit hops (sourcing / funding /
        # ln_holding / hopping) still route through the standard
        # hop bodies. Today bolt12_pay exits are LN-source only (the
        # quote builder + ``validate_pipeline`` enforce that), so
        # we never see them on an on-chain source row.
        if exit_kind == "bolt12_pay" and status == "exiting":
            return await execute_bolt12_pay_hop_step(
                db,
                session,
                bolt12_pay_deps,
            )
        # LN-self sources fire the circular self-payment during FUNDING
        # and settle into LN_HOLDING; the rest of the pipeline
        # (DELAYING / EXITING / CONFIRMING) routes through the reverse
        # hop body for the exit.
        if is_ln_self and status in {"funding", "ln_holding"}:
            return await execute_ln_self_pay_hop_step(db, session, ln_self_pay_deps)
        # On-chain sources route through submarine until LN_HOLDING
        # observes settlement; the rest of the pipeline (HOPPING /
        # EXITING / CONFIRMING) routes through the reverse hop body.
        if is_onchain and status in {"sourcing", "funding", "ln_holding"}:
            return await execute_submarine_hop_step(db, session, submarine_deps)
        return await execute_reverse_hop_step(db, session, reverse_deps)

    return _fn


__all__ = [
    "HopStepFn",
    "build_default_bolt12_pay_hop_deps",
    "build_default_ln_self_pay_hop_deps",
    "build_default_priv_channel_hop_deps",
    "build_default_reverse_hop_deps",
    "build_default_submarine_hop_deps",
    "default_hop_step_fn",
]

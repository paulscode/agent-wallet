# SPDX-License-Identifier: MIT
"""
Swap service client: reverse swap orchestration (Lightning to on-chain).

Talks the Boltz backend's API v2, which every swap provider in the
registry runs (``app/services/swap_providers.py``). New swaps go to the
enabled providers in order, skipping one that does not answer or whose
limits do not fit the amount; every later call on a swap goes to the
provider and URL recorded on its row. Traffic goes through Tor by default.

Key improvements over earlier implementations:
- All crypto material encrypted at rest (Fernet)
- Comprehensive exception handling for Node.js subprocess calls
- Tiered retry with max_retries=200 (~16hrs cap)
- Tor fallback catches ProxyError/ReadTimeout/ConnectError
- Status history tracks every state transition
- Recovery on startup for interrupted swaps
"""

import asyncio
import hashlib
import hmac
import json
import logging
import math
import os
import secrets
import shutil
import subprocess
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, ParamSpec, TypeVar
from urllib.parse import quote
from uuid import UUID

import httpx
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.encryption import decrypt_field, encrypt_field
from app.core.http_limits import request_capped
from app.core.net_guard import BlockedHostError, is_onion_host, pin_request_args
from app.core.resilience import (
    BreakerOpenError,
    CircuitBreaker,
    with_retry,
)
from app.core.utils import force_remote_dns_socks
from app.models.boltz_swap import BoltzSwap, SwapStatus
from app.services.boltz_lockup_verify import (
    LOCKUP_LOOKALIKE,
    verify_reverse_lockup_address,
)
from app.services.health import register_health
from app.services.swap_providers import (
    ProviderEndpoint,
    endpoint_for_swap,
    new_swap_endpoints,
    providers_for_new_swaps,
    wallet_uses_tor,
    why_no_providers,
)

logger = logging.getLogger(__name__)

# Fallbacks only, for a provider whose pair info leaves out a field. The
# limits and fees in use come from each provider's live pair info.
FALLBACK_MIN_AMOUNT_SATS = 25_000
FALLBACK_MAX_AMOUNT_SATS = 25_000_000
FALLBACK_FEE_PERCENTAGE = 0.5
FALLBACK_MINER_FEE_LOCKUP_SATS = 462
FALLBACK_MINER_FEE_CLAIM_SATS = 333
# Fee cap for the wallet's own claims and refunds, and the size it assumes:
# a script-path spend of the lockup to one output is about 165 vB, a key-path
# one about 111 vB. Kept below the claim output check's 25,000-sat allowance.
WALLET_SWAP_TX_MAX_FEE_SATS = 20_000

# ``boltz_swaps.managed_by`` for a reverse swap whose invoice someone else
# pays (the external-Lightning deposits of the removed pool deposit feature;
# nothing writes it any more, but old rows must stay drivable). The wallet's
# processor and startup recovery must never pay it from our LND;
# ``advance_swap`` and the manual claim retries still drive and claim it. Any other ``managed_by``
# value means another feature drives the swap entirely.
MANAGED_BY_EXTERNAL_PAYER = "external_payer"
# ``_payment_came_back`` status for a held payment from another wallet.
_EXTERNAL_HELD = "EXTERNAL_HELD"


# Prefix of a ``_reverse_lockup_problem`` result meaning the chain could not
# be asked (as opposed to answering that the lockup is wrong or missing).
_LOCKUP_UNCHECKED = "cannot check the lockup on chain yet"

# ``_pair_infos``: how long one provider may take to give its pair info, and
# how long a provider that did not answer is then left out before it is
# asked again.
_PAIR_INFO_TIMEOUT_S = 10.0
_PAIR_INFO_FAILURE_TTL_S = 60.0

# Prefix of a ``_reverse_lockup_problem`` result meaning the lockup is there
# in full but not yet in a block: the cooperative claim waits for it, without
# an error, since a provider holding our preimage could replace (RBF) an
# unconfirmed lockup after settling our payment.
_LOCKUP_UNCONFIRMED = "waiting for the lockup to confirm"

# Prefix of a ``_reverse_lockup_problem`` result for a lockup transaction
# with more than one output to the lockup address. The claim script spends
# the first; the amount check could pass on another, so a claim would show
# the preimage for the smaller one while the rest went back to the provider
# at the timeout. Refused, with an alert.
_LOCKUP_AMBIGUOUS = "the lockup transaction pays the lockup address more than once"


# In ``_create_reverse_swap_at``'s refusal of a created swap that costs more
# than the fee shown; ``public_swap_error`` keys on it.
_FEE_ABOVE_SHOWN_MARK = "sats shown; refusing"
PUBLIC_FEE_CHANGED = "The swap fee changed since it was shown. Check the fee again."
PUBLIC_TIP_UNKNOWN = "Could not check the chain tip. Try again."


def public_swap_error(error: Optional[str]) -> Optional[str]:
    """The part of a swap-creation error that is safe and useful to show a
    user as is (our own limit and availability messages), else ``None``.

    Limit errors carry the limit (Q19). Availability errors are cut before
    the per-provider detail, which can hold upstream text."""
    if not error:
        return None
    if error.startswith("Amount "):
        return error
    if error.startswith("No swap service"):
        head = error.split(" (", 1)[0].rstrip(".")
        return head + "."
    # The created swap costs more than the fee the user was shown (at every
    # provider tried): the quote is out of date.
    if _FEE_ABOVE_SHOWN_MARK in error:
        return PUBLIC_FEE_CHANGED
    # The swap timeout could not be checked against the chain tip.
    if "timeout_unchecked_tip_unknown" in error:
        return PUBLIC_TIP_UNKNOWN
    return None


class _BadNumberError(ValueError):
    """A number from a provider that is not a finite, non-negative number."""


def _nonneg_number(value: Any, what: str) -> float:
    """``value`` as a finite, non-negative float. Booleans, strings, NaN,
    infinities and negative numbers raise :class:`_BadNumberError`."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise _BadNumberError(f"{what} is not a number ({value!r})")
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise _BadNumberError(f"{what} is not a finite, non-negative number ({value!r})")
    return number


def _nonneg_sats(value: Any, what: str) -> int:
    """``value`` as a non-negative whole number of sats (see
    :func:`_nonneg_number`); a fraction is refused."""
    number = _nonneg_number(value, what)
    if not number.is_integer():
        raise _BadNumberError(f"{what} is not a whole number of sats ({value!r})")
    return int(number)


def _fee_percent(pair_info: dict) -> float:
    return float(pair_info["fees_percentage"])


def _miner_fees(pair_info: dict) -> int:
    return int(pair_info["fees_miner_lockup"]) + int(pair_info["fees_miner_claim"])


def percentage_fee_sats(pair_info: dict, amount_sats: int) -> int:
    """The provider's percentage fee for ``amount_sats``, rounded up."""
    return math.ceil(int(amount_sats) * _fee_percent(pair_info) / 100.0)


def total_fee_sats(pair_info: dict, amount_sats: int) -> int:
    """The provider's whole fee for ``amount_sats``: its percentage fee
    plus its lockup and claim miner fees. The number the dashboard shows
    and sends back as ``max_total_fee_sats``."""
    return percentage_fee_sats(pair_info, amount_sats) + _miner_fees(pair_info)


def provider_fee_sats(pair_info: dict, amount_sats: int) -> int:
    """What the provider itself keeps from a reverse swap of
    ``amount_sats``: its percentage fee plus its lockup miner fee. An honest
    swap's invoice less its ``onchainAmount`` is this. The declared
    ``fees_miner_claim`` is not part of it: the claim is our transaction,
    paid by us from the lockup (see :func:`claim_fee_estimate_sats`)."""
    return percentage_fee_sats(pair_info, amount_sats) + int(pair_info["fees_miner_lockup"])


# Size of our claim of a reverse swap lockup (one Taproot key-path input,
# one output), for the claim fee shown with a quote. The rate is the one the
# claim script is given (``_wallet_fee_rate``), else the script's 2 sat/vB.
CLAIM_TX_VBYTES_ESTIMATE = 111
_CLAIM_FALLBACK_SAT_PER_VB = 2.0


def claim_fee_estimate_sats(fee_rate_sat_vb: Optional[float]) -> int:
    """Our own claim transaction's miner fee at ``fee_rate_sat_vb``."""
    rate = float(fee_rate_sat_vb) if fee_rate_sat_vb and fee_rate_sat_vb > 0 else _CLAIM_FALLBACK_SAT_PER_VB
    return math.ceil(CLAIM_TX_VBYTES_ESTIMATE * rate)


def fee_cap_sats(amount_sats: int) -> int:
    """The most any new swap of ``amount_sats`` may cost:
    ``SWAP_MAX_FEE_PERCENT`` of the amount plus ``SWAP_MAX_MINER_FEE_SATS``."""
    return math.ceil(int(amount_sats) * float(settings.swap_max_fee_percent) / 100.0) + int(
        settings.swap_max_miner_fee_sats
    )


def _fee_ceiling_problem(pair_info: dict) -> Optional[str]:
    """Why a provider's declared fees rule it out for any amount, or
    ``None``: a percentage above ``SWAP_MAX_FEE_PERCENT``, or miner fees
    above ``SWAP_MAX_MINER_FEE_SATS``."""
    pct = _fee_percent(pair_info)
    if pct > float(settings.swap_max_fee_percent):
        return f"fee {pct}% is above the {settings.swap_max_fee_percent}% ceiling (SWAP_MAX_FEE_PERCENT)"
    miner = _miner_fees(pair_info)
    if miner > int(settings.swap_max_miner_fee_sats):
        return (
            f"miner fees of {miner:,} sats are above the {int(settings.swap_max_miner_fee_sats):,}-sat "
            "ceiling (SWAP_MAX_MINER_FEE_SATS)"
        )
    return None


def _fee_problem_for_amount(pair_info: dict, amount_sats: int) -> Optional[str]:
    """:func:`_fee_ceiling_problem`, plus the total fee for ``amount_sats``
    against :func:`fee_cap_sats`."""
    problem = _fee_ceiling_problem(pair_info)
    if problem is not None:
        return problem
    total = total_fee_sats(pair_info, amount_sats)
    cap = fee_cap_sats(amount_sats)
    if total > cap:
        return f"total fee {total:,} sats is above the {cap:,}-sat fee ceiling for this amount"
    return None


def _driven_elsewhere(swap: "BoltzSwap") -> bool:
    return bool(swap.managed_by) and swap.managed_by != MANAGED_BY_EXTERNAL_PAYER


WALLET_SWAP_TX_MAX_VBYTES = 170

# Retry + circuit breaker, one per provider, so one provider going down
# does not stop calls to the others. Swaps are not on the synchronous
# critical path for everyday wallet operations, so the breaker is a little
# more permissive: we tolerate a couple more failures before opening because
# the Tor path is genuinely flaky. ``boltz`` stays as the aggregate health
# entry for ``/ready`` and the status page, fed only by the providers
# enabled for new swaps; each provider also gets ``swap:<id>``.
_SWAP_HEALTH = register_health("boltz")
_PROVIDER_BREAKERS: dict[str, CircuitBreaker] = {}


def _breaker_for(provider_id: str) -> CircuitBreaker:
    breaker = _PROVIDER_BREAKERS.get(provider_id)
    if breaker is None:
        breaker = CircuitBreaker(
            name=f"swap:{provider_id}",
            failure_threshold=8,
            open_duration_s=60.0,
        )
        _PROVIDER_BREAKERS[provider_id] = breaker
        register_health(f"swap:{provider_id}", breaker=breaker)
    return breaker


def _health_for(provider_id: str, enabled: bool = True) -> Any:
    # A provider not used for new swaps shows as disabled, not unhealthy.
    return register_health(f"swap:{provider_id}", enabled=enabled, breaker=_breaker_for(provider_id))


def _counts_for_aggregate_health(provider_id: str) -> bool:
    """Whether ``provider_id`` is one the wallet uses for new swaps. Only
    those feed the aggregate ``boltz`` health entry: status polls for old
    swaps at a provider that has been disabled (Boltz) must not mark the
    swap service unhealthy."""
    try:
        return any(e.operator_id == provider_id for e in providers_for_new_swaps("reverse"))
    except Exception:  # noqa: BLE001
        return False


def _record_success(provider_id: str) -> None:
    in_use = _counts_for_aggregate_health(provider_id)
    if in_use:
        _SWAP_HEALTH.record_success()
    _health_for(provider_id, in_use).record_success()


def _record_failure(provider_id: str, error: str) -> None:
    in_use = _counts_for_aggregate_health(provider_id)
    if in_use:
        _SWAP_HEALTH.record_failure(f"{provider_id}: {error}")
    _health_for(provider_id, in_use).record_failure(error)


_BOLTZ_RETRYABLE_EXC: tuple[type[BaseException], ...] = (
    httpx.ConnectError,
    httpx.ConnectTimeout,
    httpx.ReadTimeout,
    httpx.ProxyError,
    httpx.RemoteProtocolError,
    httpx.PoolTimeout,
)


class _BoltzRetryable5xxError(Exception):
    """Internal sentinel — a 5xx response we want the retry loop to see."""

    def __init__(self, status_code: int, body: str) -> None:
        super().__init__(f"Boltz {status_code}: {body}")
        self.status_code = status_code
        self.body = body


CLAIM_SCRIPT_DIR = Path(__file__).parent.parent.parent / "scripts"
CLAIM_SCRIPT_PATH = CLAIM_SCRIPT_DIR / "boltz_claim.js"
REFUND_SCRIPT_PATH = CLAIM_SCRIPT_DIR / "submarine_refund.js"

# Absolute path to the Node.js binary, resolved once at import. Invoking it
# by absolute path (rather than letting the child resolve ``node`` against an
# inherited ``PATH``) removes the PATH-hijack vector where a ``node`` shim in
# an earlier, writable ``PATH`` entry would be executed instead. Falls back to
# the bare name only if resolution fails (mis-provisioned host), which then
# surfaces as a clear subprocess error rather than running an unexpected binary.
_NODE_BIN = shutil.which("node") or "node"
_NODE_BIN_DIR = str(Path(_NODE_BIN).parent) if os.path.sep in _NODE_BIN else "/usr/local/bin"

# Minimal environment for Node.js subprocesses — avoids leaking
# SECRET_KEY, DATABASE_URL, and other sensitive env vars. ``PATH`` is pinned
# to the resolved node directory plus the standard system bins rather than the
# operator's full inherited ``PATH``, so a binary planted earlier in that
# ``PATH`` cannot be picked up by the child or anything it spawns.
_SUBPROCESS_ENV = {
    "PATH": f"{_NODE_BIN_DIR}:/usr/local/bin:/usr/bin:/bin",
    "HOME": os.environ.get("HOME", "/tmp"),
    "NODE_PATH": str(CLAIM_SCRIPT_DIR / "node_modules"),
}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _extract_claim_pubkey_from_swap_tree(
    swap_tree_json: Optional[dict],
) -> Optional[str]:
    """Extract Boltz's claim x-only pubkey from a persisted submarine
    swap tree.

    Boltz's submarine taproot claim leaf has the fixed shape:
        OP_HASH160 <20 bytes preimage-hash> OP_EQUALVERIFY
        <32 bytes x-only claim pubkey> OP_CHECKSIG
    which serializes as 57 bytes: ``a914<20>88 20<32> ac``. The
    x-only pubkey sits at offset 24 (1 opcode + 1 push-len + 20
    hash + 1 opcode + 1 push-len). Returns the 32-byte x-only pubkey
    as a 64-char hex string. The y-parity isn't recoverable from the
    script, so the refund script tries both ``02``-prefix and
    ``03``-prefix candidates when consuming this value. Returns
    ``None`` if the script doesn't match the expected template.
    """
    if not isinstance(swap_tree_json, dict):
        return None
    claim_leaf = swap_tree_json.get("claimLeaf")
    if not isinstance(claim_leaf, dict):
        return None
    output_hex = claim_leaf.get("output")
    if not isinstance(output_hex, str):
        return None
    try:
        script = bytes.fromhex(output_hex)
    except ValueError:
        return None
    # OP_HASH160(0xa9) <20-byte push 0x14> OP_EQUALVERIFY(0x88)
    # <32-byte push 0x20> <pubkey 32> OP_CHECKSIG(0xac) = 57 bytes
    if (
        len(script) != 57
        or script[0] != 0xA9
        or script[1] != 0x14
        or script[22] != 0x88
        or script[23] != 0x20
        or script[56] != 0xAC
    ):
        return None
    return script[24:56].hex()


def _tx_pays_address(verified_tx: dict, expected_address: str) -> bool:
    """Return True iff any vout in ``verified_tx`` pays ``expected_address``.

    ``verified_tx`` is the verbose Electrum/mempool transaction dict
    (shape produced by :class:`ElectrumChainBackend.get_transaction`).
    Used as a defence-in-depth sanity check that the lockup TX Boltz
    points us at actually pays the address Boltz committed to during
    swap creation.
    """
    expected = (expected_address or "").strip()
    if not expected:
        return False
    for v in verified_tx.get("vout") or []:
        if not isinstance(v, dict):
            continue
        # The Electrum / mempool backends key the decoded output address
        # as ``scriptpubkey_address``; accept a bare ``address`` too for
        # any other shape.
        addr = v.get("scriptpubkey_address") or v.get("address")
        if isinstance(addr, str) and addr == expected:
            return True
    return False


def _tx_inputs_and_output_scripts(tx_hex: str) -> tuple[set[tuple[str, int]], list[str]]:
    """``(outpoints the transaction spends as (txid, vout), its output
    scripts as hex in order)``, lowercase. Empty for a transaction that
    does not parse."""
    from app.services.anonymize.txpolicy import _read_varint

    try:
        raw = bytes.fromhex(tx_hex)
        offset = 4
        if raw[offset] == 0x00 and raw[offset + 1] == 0x01:
            offset += 2
        n_inputs, size = _read_varint(raw, offset)
        offset += size
        inputs: set[tuple[str, int]] = set()
        for _ in range(n_inputs):
            if len(raw) < offset + 36:
                return set(), []
            inputs.add(
                (raw[offset : offset + 32][::-1].hex(), int.from_bytes(raw[offset + 32 : offset + 36], "little"))
            )
            offset += 36
            script_len, size = _read_varint(raw, offset)
            offset += size + script_len + 4
        n_outputs, size = _read_varint(raw, offset)
        offset += size
        scripts: list[str] = []
        for _ in range(n_outputs):
            offset += 8
            script_len, size = _read_varint(raw, offset)
            offset += size
            if len(raw) < offset + script_len:
                return set(), []
            scripts.append(raw[offset : offset + script_len].hex())
            offset += script_len
        return inputs, scripts
    except (ValueError, IndexError):
        return set(), []


_P = ParamSpec("_P")
_R = TypeVar("_R")


def _output_value(tx_hex: Optional[str], vout: Optional[int]) -> Optional[int]:
    """Value in sats of output ``vout`` of ``tx_hex``, or ``None``."""
    if not tx_hex or vout is None:
        return None
    try:
        from app.services.boltz_lockup_verify import tx_outputs

        return int(tx_outputs(tx_hex)[vout][0])
    except Exception:  # noqa: BLE001
        return None


# A claim pays the lockup value less its miner fee; the fee is far below this.
_CLAIM_FEE_BAND_SATS = 25_000


def _is_claim_shaped(
    tx_hex: str,
    dest_spk: str,
    outpoint: tuple[str, int],
    lockup_value: Optional[int],
    swap: BoltzSwap,
) -> bool:
    """Whether ``tx_hex`` has the shape of our claim of ``outpoint``: that
    outpoint as its single input, a single output to ``dest_spk`` worth
    the lockup value (else the agreed on-chain amount) less at most
    ``_CLAIM_FEE_BAND_SATS``."""
    from app.services.anonymize.cooperative_claim import (
        ClaimTxValidationError,
        validate_cooperative_claim_tx,
    )

    value = lockup_value or int(swap.onchain_amount_sats or 0)
    band = (max(1, value - _CLAIM_FEE_BAND_SATS), value) if value > 0 else (1, 21_000_000 * 100_000_000)
    try:
        validate_cooperative_claim_tx(
            tx_hex=tx_hex,
            expected_output_script_hex=dest_spk,
            expected_output_band_sat=band,
            expected_input_outpoint=outpoint,
        )
    except ClaimTxValidationError:
        return False
    return True


def _record_missing_lockup_txid(swap: BoltzSwap, lockup_hex: Optional[str]) -> None:
    """Record the lockup's txid from the hex about to be claimed, when the
    swap has none: ``_claimed_tick`` rechecks (and re-makes a vanished)
    claim only for a swap with a recorded lockup."""
    if swap.lockup_txid or not lockup_hex:
        return
    from app.services.anonymize.txpolicy import compute_txid_from_hex

    try:
        swap.lockup_txid = compute_txid_from_hex(lockup_hex)
    except Exception:  # noqa: BLE001 — the claim checks parsed it already
        pass


def _private_chain_lookups(fn: Callable[_P, Awaitable[_R]]) -> Callable[_P, Awaitable[_R]]:
    """Run a claim-safety entry point with Electrum-only address and
    transaction lookups (see ``mempool_fee_service.no_public_fallback``)."""
    import functools

    @functools.wraps(fn)
    async def wrapper(*args: _P.args, **kwargs: _P.kwargs) -> _R:
        from app.services.mempool_fee_service import no_public_fallback

        with no_public_fallback():
            return await fn(*args, **kwargs)

    return wrapper


def _lockup_selection(
    tx_hex: str, address: str
) -> tuple[Optional[tuple[int, int]], list[tuple[int, int]], Optional[str]]:
    """``(selected (vout, value), all outputs paying address, problem)`` for
    a lockup transaction. The claim and refund scripts are given the
    selected output (the only one, or the largest) and spend exactly it;
    ``problem`` flags a look-alike output (see
    :func:`app.services.boltz_lockup_verify.lockup_outputs`)."""
    from app.services.boltz_lockup_verify import lockup_outputs, select_lockup_output

    matches, problem = lockup_outputs(tx_hex, lockup_address=address, network=settings.bitcoin_network)
    return select_lockup_output(matches), matches, problem


# Fewest blocks before the timeout at which the wallet still makes a first
# claim (one that shows the preimage for the first time). Closer than this,
# the claim might not confirm before the provider can refund, and a refund
# that wins while our claim sits in the mempool would leave the provider
# with both the preimage and the lockup; the payment fails back instead.
_MIN_BLOCKS_FIRST_REVEAL = 3

# ``status_history`` event recorded just before a cooperative claim request
# goes to the provider. That request carries our preimage, so from then on
# the provider may hold it: the wallet no longer asks it to co-sign and
# claims by the script path while the lockup is unspent.
_COOPERATIVE_CLAIM_SENT = "cooperative_claim_sent"

# ``status_history`` event when a broadcast claim of ours is no longer in a
# block or the mempool while the lockup is confirmed and unspent: the claim
# is cleared and made again by the script path (the preimage is public).
_CLAIM_VANISHED = "claim_vanished"

# Confirmations a claim of ours needs before the swap counts as complete on
# the chain's word, and how long after its broadcast a claim the chain
# backend does not show yet is still given to appear.
_CLAIM_COMPLETE_CONFS = 3
_CLAIM_VANISH_GRACE_S = 30 * 60

# Alert for a swap whose lockup outcome the wallet cannot determine.
SWAP_NEEDS_REVIEW_MARK = "This swap needs review:"

# ``error_message`` of a reverse swap whose provider settled our payment and
# whose lockup was then spent by something that is not our claim (its
# refund, typically). The recovery panel keys on the prefix.
PROVIDER_KEPT_PAYMENT_MARK = "The swap service took your Lightning payment"


def _last_json_event(stdout_text: str) -> Optional[dict]:
    """The last JSON object line a claim/refund script printed, if any.

    The scripts print one event line, but parsing the last JSON line (not
    the whole of stdout) keeps a stray extra line from turning a broadcast
    claim into a reported failure.
    """
    for line in reversed(stdout_text.strip().splitlines()):
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            return parsed
    return None


def _generate_preimage() -> tuple[str, str]:
    """Generate a 32-byte random preimage and its SHA-256 hash."""
    preimage = secrets.token_bytes(32)
    preimage_hash = hashlib.sha256(preimage).digest()
    return preimage.hex(), preimage_hash.hex()


def _generate_keypair() -> tuple[str, str]:
    """Generate an ephemeral secp256k1 keypair for claim signing.

    Uses Node.js boltz-core for correct EC math.
    Private key is passed via stdin (never appears in process listing).
    """
    private_key = secrets.token_bytes(32)

    try:
        result = subprocess.run(
            [
                _NODE_BIN,
                "-e",
                """
                const { ECPairFactory } = require('ecpair');
                const ecc = require('tiny-secp256k1');
                const ECPair = ECPairFactory(ecc);
                let data = '';
                process.stdin.on('data', c => data += c);
                process.stdin.on('end', () => {
                    const kp = ECPair.fromPrivateKey(Buffer.from(data.trim(), 'hex'));
                    console.log(JSON.stringify({
                        privateKey: kp.privateKey.toString('hex'),
                        publicKey: kp.publicKey.toString('hex')
                    }));
                });
                """,
            ],
            input=private_key.hex(),
            capture_output=True,
            text=True,
            timeout=10,
            cwd=str(CLAIM_SCRIPT_DIR),
            env=_SUBPROCESS_ENV,
        )
        if result.returncode == 0:
            data = json.loads(result.stdout.strip())
            return data["privateKey"], data["publicKey"]
        else:
            logger.error("Keypair generation failed (non-zero exit)")
            raise RuntimeError("EC keypair generation failed (non-zero exit)")
    except subprocess.TimeoutExpired:
        raise RuntimeError("EC keypair generation timed out (10s). Node.js may be hanging or overloaded.")
    except (json.JSONDecodeError, KeyError) as e:
        raise RuntimeError(f"EC keypair generation returned invalid data: {e}")
    except FileNotFoundError:
        raise RuntimeError(
            "Node.js not found. Required for swap claim signing. Install Node.js or ensure it is in the Docker image."
        )


class BoltzSwapService:
    """Reverse swaps (Lightning to on-chain) through the swap providers."""

    def __init__(self) -> None:
        self._client: Optional[httpx.AsyncClient] = None
        self._client_loop: Optional[asyncio.AbstractEventLoop] = None
        # Per-provider two-slot pair-info cache. ``fresh`` is the cache-hit
        # slot subject to TTL; ``stale`` is updated on every successful
        # refill and never expires, so when a provider is briefly
        # unreachable we can keep serving its last-known limits/fees with a
        # ``stale=true`` flag rather than failing every withdrawal.
        self._pair_info_fresh: dict[str, tuple[dict, datetime]] = {}
        self._pair_info_stale: dict[str, dict] = {}
        # Per-provider failure in ``_pair_infos`` (why, when): a provider
        # that did not answer is not asked again for
        # ``_PAIR_INFO_FAILURE_TTL_S``, so a dead onion does not stall every
        # quote, create and plan.
        self._pair_info_failed: dict[str, tuple[str, datetime]] = {}
        # Per-provider Tor circuit-skip backoff. If Tor connection attempts
        # to a provider have been failing we exponentially extend the window
        # in which we skip the Tor attempt entirely and go straight to
        # clearnet (when fallback is enabled). Reset on the next successful
        # Tor request.
        self._tor_backoff_until: dict[str, float] = {}
        self._tor_backoff_seconds: dict[str, float] = {}

    @property
    def _proxy(self) -> Optional[str]:
        if wallet_uses_tor():
            return force_remote_dns_socks(settings.lnd_tor_proxy)
        return None

    def _endpoint(self, swap: BoltzSwap) -> Optional[ProviderEndpoint]:
        return endpoint_for_swap(swap)

    async def _get_client(self) -> httpx.AsyncClient:
        try:
            loop: Optional[asyncio.AbstractEventLoop] = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        # Rebuilt per event loop: Celery runs each task on a fresh loop, and a
        # pooled connection from a closed loop fails the next request with
        # "Event loop is closed". The stale client is dropped without
        # ``aclose()`` (its loop is gone). As in ``LNDService``, a client
        # with no recorded loop (injected, e.g. by tests) is left alone.
        if loop is not None and self._client_loop is not None and self._client_loop is not loop:
            self._client = None
        if self._client is None or self._client.is_closed:
            self._client_loop = loop
            self._client = httpx.AsyncClient(
                proxy=self._proxy,
                timeout=httpx.Timeout(30.0, connect=15.0),
                verify=True,
                headers={"Content-Type": "application/json"},
                # Never chase a redirect off the configured endpoint — a
                # 30x must not bounce a swap request (which carries the
                # destination address/amount) to an arbitrary host.
                follow_redirects=False,
            )
        return self._client

    async def close(self) -> None:
        if self._client and not self._client.is_closed:
            await self._client.aclose()
            self._client = None

    async def recycle_http_client(self) -> None:
        """Start using a fresh client; the old one closes after a grace
        period so swap requests still on it finish."""
        from app.core.http_recycle import retire_client

        old, self._client, self._client_loop = self._client, None, None
        retire_client(old)

    async def _request(
        self,
        method: str,
        path: str,
        json_data: Optional[dict] = None,
        *,
        endpoint: ProviderEndpoint,
        allow_clearnet_fallback: bool = True,
    ) -> tuple[Optional[dict], Optional[str]]:
        """Make a request to one provider's API.

        Wraps the call in retry + that provider's circuit breaker. Falls
        back to the provider's clearnet URL if Tor is unavailable and
        fallback is enabled. Catches ConnectError, ProxyError, and
        ReadTimeout for Tor resilience.

        Mutating calls (POST) get *one* attempt — re-issuing them
        could create duplicate swaps. The breaker still fast-fails
        them when open. GET calls are retried via :func:`with_retry`.

        ``allow_clearnet_fallback`` is set ``False`` for swap-creation
        calls, whose request body carries the withdrawal address and
        amount. Routing those over clearnet on a Tor failure would
        correlate the wallet's public IP with the on-chain destination —
        the exact deanonymization the Tor routing exists to prevent — so
        such a call surfaces the Tor error instead of degrading to
        clearnet.
        """
        idempotent = method.upper() == "GET"
        pid = endpoint.provider_id
        name = endpoint.display_name or pid
        breaker = _breaker_for(pid)
        url = f"{endpoint.base_url}{path}"
        tor = wallet_uses_tor()
        can_fall_back = (
            tor
            and settings.boltz_fallback_clearnet
            and allow_clearnet_fallback
            and bool(endpoint.clearnet_url)
            and endpoint.clearnet_url != endpoint.base_url
        )

        # If a recent Tor failure put this provider in a backoff window,
        # skip the Tor attempt entirely and go straight to clearnet (when
        # fallback is enabled). Avoids wasting one request timeout per call
        # while Tor is wedged.
        import time as _time

        if can_fall_back and self._tor_backoff_until.get(pid, 0.0) > _time.monotonic():
            return await self._request_clearnet(method, path, json_data, endpoint=endpoint)

        async def _attempt() -> dict:
            client = await self._get_client()
            response = await request_capped(client, method, url, json=json_data)
            if 500 <= response.status_code < 600:
                raise _BoltzRetryable5xxError(response.status_code, response.text)
            response.raise_for_status()
            return response.json()  # type: ignore[no-any-return]

        try:
            if idempotent:
                data = await with_retry(
                    _attempt,
                    retryable=_BOLTZ_RETRYABLE_EXC + (_BoltzRetryable5xxError,),
                    breaker=breaker,
                    op_name=f"swap {pid} {method} {path}",
                )
            else:
                held = await breaker.before_call()
                try:
                    data = await _attempt()
                except asyncio.CancelledError:
                    breaker.end_probe(held)
                    raise
                except BaseException as e:
                    breaker.record_failure(f"{type(e).__name__}: {e}")
                    raise
                else:
                    breaker.record_success()
            _record_success(pid)
            # Successful Tor request — clear any backoff.
            if tor:
                self._tor_backoff_until.pop(pid, None)
                self._tor_backoff_seconds.pop(pid, None)
            return data, None
        except BreakerOpenError as e:
            logger.warning("Swap service %s breaker is open: %s", pid, e)
            _record_failure(pid, str(e))
            return None, f"{name} temporarily unavailable (circuit breaker open)"
        except _BoltzRetryable5xxError as e:
            _record_failure(pid, f"5xx: {e.status_code}")
            return None, f"{name} API error {e.status_code}: {e.body}"
        except (httpx.ConnectError, httpx.ProxyError, httpx.ReadTimeout) as e:
            _record_failure(pid, f"{type(e).__name__}: {e}")
            if can_fall_back:
                # Extend the Tor backoff window exponentially
                # (1s → 2s → 4s → … capped at 5 min). Reset to 0 on
                # the next Tor success.
                next_backoff = min(300.0, max(1.0, self._tor_backoff_seconds.get(pid, 0.0) * 2.0))
                self._tor_backoff_seconds[pid] = next_backoff
                self._tor_backoff_until[pid] = _time.monotonic() + next_backoff
                logger.warning(
                    "Tor connection to swap service %s failed, trying clearnet (next Tor attempt skipped for %.1fs): %s",
                    pid,
                    next_backoff,
                    e,
                )
                try:
                    from app.services.alert_service import send_alert

                    asyncio.ensure_future(
                        send_alert(
                            "tor_fallback",
                            f"Tor connection to swap service {name} failed, falling back to clearnet: {e}",
                        )
                    )
                except Exception:
                    pass
                # Clearnet fallback inserts a small inter-attempt delay
                # so we don't fire it immediately at the same instant
                # the Tor attempt failed.
                await asyncio.sleep(0.5)
                return await self._request_clearnet(method, path, json_data, endpoint=endpoint)
            error_type = type(e).__name__
            return None, f"Connection to {name} failed ({error_type}): {e}"
        except httpx.HTTPStatusError as e:
            body = e.response.text
            try:
                error_body = e.response.json()
                body = error_body.get("error", body)
            except Exception:
                pass
            _record_failure(pid, f"{e.response.status_code}: {body[:120]}")
            return None, f"{name} API error {e.response.status_code}: {body}"
        except Exception as e:
            _record_failure(pid, f"{type(e).__name__}: {e}")
            return None, f"{name} request failed: {e}"

    async def _request_clearnet(
        self,
        method: str,
        path: str,
        json_data: Optional[dict] = None,
        *,
        endpoint: ProviderEndpoint,
    ) -> tuple[Optional[dict], Optional[str]]:
        """Fallback clearnet request (no Tor proxy) to the provider's
        clearnet URL.

        The destination IP is resolved once and pinned, with the original
        ``Host`` and the real SNI preserved, so the address that passes the
        egress check is the address the socket connects to (a host whose DNS
        answer changes between resolution and connect cannot redirect the
        request at internal infrastructure).
        """
        name = endpoint.display_name or endpoint.provider_id
        if not endpoint.clearnet_url:
            return None, f"{name} has no clearnet address"
        url = f"{endpoint.clearnet_url}{path}"
        request_url = url
        headers: dict[str, str] = {}
        extensions: dict[str, str] = {}
        host = httpx.URL(url).host
        if not is_onion_host(host or ""):
            try:
                request_url, headers, extensions = pin_request_args(url)
            except BlockedHostError as exc:
                return None, f"refusing to connect to {name}'s clearnet host: {exc}"
            except ValueError:
                request_url = url
        try:
            async with httpx.AsyncClient(timeout=30.0, verify=True, follow_redirects=False) as client:
                response = await request_capped(
                    client,
                    method,
                    request_url,
                    json=json_data,
                    headers=headers,
                    extensions=extensions,
                )
                response.raise_for_status()
                return response.json(), None
        except httpx.HTTPStatusError as e:
            body = e.response.text
            try:
                body = e.response.json().get("error", body)
            except Exception:
                pass
            return None, f"{name} API error {e.response.status_code}: {body}"
        except Exception as e:
            return None, f"{name} clearnet request failed: {e}"

    async def _swap_request(
        self,
        swap: BoltzSwap,
        method: str,
        path: str,
        json_data: Optional[dict] = None,
    ) -> tuple[Optional[dict], Optional[str]]:
        """A call on an existing swap, to the provider recorded on its row."""
        endpoint = self._endpoint(swap)
        if endpoint is None:
            return None, f"no address known for swap service {swap.provider_id!r}"
        return await self._request(method, path, json_data, endpoint=endpoint)

    # ─── Public API ───────────────────────────────────────────────────

    async def get_reverse_pair_info(
        self, endpoint: Optional[ProviderEndpoint] = None
    ) -> tuple[Optional[dict], Optional[str]]:
        """BTC/BTC reverse swap fees and limits.

        With ``endpoint``: that provider's pair info, cached for 60 s in the
        fresh slot. On a fetch failure we fall back to the never-expiring
        stale slot (last successful response) and decorate the result with
        ``stale=True`` so callers can flag it to the user. If neither slot
        is filled we propagate the error.

        Without ``endpoint``: a summary over the providers enabled for new
        swaps (see :meth:`get_swap_limits`), shaped like one provider's
        answer: the fees of the first provider that answers, ``min`` / ``max``
        across all that answer, and a ``providers`` list.
        """
        if endpoint is None:
            return await self._aggregate_reverse_pair_info()
        pid = endpoint.provider_id
        now = _utc_now()
        fresh = self._pair_info_fresh.get(pid)
        if fresh is not None and (now - fresh[1]).total_seconds() < 60:
            return fresh[0], None

        data, error = await self._request("GET", "/swap/reverse", endpoint=endpoint)
        if error:
            stale = self._pair_info_stale.get(pid)
            if stale is not None:
                logger.warning(
                    "Swap service %s pair-info fetch failed (%s); serving its stale cache",
                    pid,
                    error,
                )
                return {**stale, "stale": True}, None
            return None, error
        assert data is not None

        try:
            btc_pair = data.get("BTC", {}).get("BTC", {})
            if not btc_pair:
                return None, f"BTC/BTC reverse pair not found in {endpoint.display_name}'s response"
            limits = btc_pair.get("limits", {}) or {}
            fees = btc_pair.get("fees", {}) or {}
            miner = fees.get("minerFees", {}) or {}
            # Every number must be finite and non-negative (F1): a NaN
            # percentage compares False against any ceiling, and an
            # infinite one overflows int(); either would slip a provider
            # past the fee checks.
            min_amt = _nonneg_sats(limits.get("minimal", FALLBACK_MIN_AMOUNT_SATS), "minimal")
            max_amt = _nonneg_sats(limits.get("maximal", FALLBACK_MAX_AMOUNT_SATS), "maximal")
            if min_amt > max_amt:
                raise _BadNumberError(f"minimal {min_amt} is above maximal {max_amt}")
            info = {
                "min": min_amt,
                "max": max_amt,
                "fees_percentage": _nonneg_number(fees.get("percentage", FALLBACK_FEE_PERCENTAGE), "percentage"),
                "fees_miner_lockup": _nonneg_sats(
                    miner.get("lockup", FALLBACK_MINER_FEE_LOCKUP_SATS), "lockup miner fee"
                ),
                "fees_miner_claim": _nonneg_sats(miner.get("claim", FALLBACK_MINER_FEE_CLAIM_SATS), "claim miner fee"),
                "hash": btc_pair.get("hash", ""),
                "provider_id": pid,
                "provider_name": endpoint.display_name,
            }
            self._pair_info_fresh[pid] = (info, now)
            self._pair_info_stale[pid] = info
            return info, None
        except Exception as e:
            return None, f"Failed to parse pair info from {endpoint.display_name}: {e}"

    async def _pair_infos(self) -> tuple[list[tuple[ProviderEndpoint, Optional[dict], str]], Optional[str]]:
        """``(endpoint, pair_info or None, why not)`` for each provider
        enabled for new reverse swaps, in registry order. ``pair_info`` is
        ``None`` when the provider does not answer now (a stale cached
        answer does not count) or its fees are above the ceilings
        (:func:`_fee_ceiling_problem`); the third item then says why. The
        error says why there are no providers at all."""
        endpoints = new_swap_endpoints("reverse")
        if not endpoints:
            return [], why_no_providers("reverse")

        async def _one(ep: ProviderEndpoint) -> tuple[Optional[dict], Optional[str]]:
            # Each provider gets ``_PAIR_INFO_TIMEOUT_S``: one dead onion
            # (retried for up to a minute inside ``_request``) must not
            # hold up the answer from the others. A failure is remembered
            # for ``_PAIR_INFO_FAILURE_TTL_S``.
            failed = self._pair_info_failed.get(ep.provider_id)
            if failed is not None and (_utc_now() - failed[1]).total_seconds() < _PAIR_INFO_FAILURE_TTL_S:
                return None, failed[0]
            try:
                info, err = await asyncio.wait_for(self.get_reverse_pair_info(ep), timeout=_PAIR_INFO_TIMEOUT_S)
            except asyncio.TimeoutError:
                info, err = None, f"no answer within {_PAIR_INFO_TIMEOUT_S:g} s"
            except Exception as exc:  # noqa: BLE001
                info, err = None, str(exc)
            if err or not info:
                err = err or "no answer"
            elif info.get("stale"):
                info, err = None, "only a stale answer"
            if err:
                self._pair_info_failed[ep.provider_id] = (err, _utc_now())
                return None, err
            self._pair_info_failed.pop(ep.provider_id, None)
            return info, None

        results = await asyncio.gather(*(_one(ep) for ep in endpoints))
        out: list[tuple[ProviderEndpoint, Optional[dict], str]] = []
        for ep, (info, err) in zip(endpoints, results):
            if err or not info:
                out.append((ep, None, f"not answering ({err})"))
                continue
            problem = _fee_ceiling_problem(info)
            if problem is not None:
                out.append((ep, None, "fee_ceiling:" + problem))
                continue
            out.append((ep, info, ""))
        return out, None

    async def _answering_providers(self) -> tuple[list[tuple[ProviderEndpoint, dict]], Optional[str]]:
        """``(endpoint, pair_info)`` for each provider enabled for new
        reverse swaps that answers now and whose fees are within the
        ceilings, in registry order. The error says why the list is
        empty."""
        infos, err = await self._pair_infos()
        if err is not None:
            return [], err
        out = [(ep, info) for ep, info, _why in infos if info is not None]
        if out:
            return out, None
        errors = [f"{ep.display_name}: {why.removeprefix('fee_ceiling:')}" for ep, _i, why in infos]
        if infos and all(why.startswith("fee_ceiling:") for _ep, _i, why in infos):
            return [], (
                "No swap service is available within the fee ceilings of "
                f"{settings.swap_max_fee_percent}% and {int(settings.swap_max_miner_fee_sats):,} sats of "
                "miner fees (" + "; ".join(errors) + ")"
            )
        return [], "No swap service is answering right now (" + "; ".join(errors) + ")"

    async def _aggregate_reverse_pair_info(self) -> tuple[Optional[dict], Optional[str]]:
        answering, err = await self._answering_providers()
        if not answering:
            return None, err
        first = answering[0][1]
        return {
            **first,
            "min": min(int(i["min"]) for _ep, i in answering),
            "max": max(int(i["max"]) for _ep, i in answering),
            "providers": [
                {
                    "provider_id": ep.provider_id,
                    "provider_name": ep.display_name,
                    "min": int(i["min"]),
                    "max": int(i["max"]),
                    "fees_percentage": i["fees_percentage"],
                    "miner_fee_sats": _miner_fees(i),
                }
                for ep, i in answering
            ],
        }, None

    async def get_swap_limits(self) -> tuple[Optional[tuple[int, int]], Optional[str]]:
        """``(smallest minimum, largest maximum)`` among the enabled
        providers that answer now, or ``(None, reason)``."""
        answering, err = await self._answering_providers()
        if not answering:
            return None, err
        return (
            min(int(i["min"]) for _ep, i in answering),
            max(int(i["max"]) for _ep, i in answering),
        ), None

    async def any_provider_answering(self) -> bool:
        """Whether some provider enabled for new swaps answers now."""
        try:
            answering, _err = await self._answering_providers()
        except Exception:  # noqa: BLE001
            return False
        return bool(answering)

    async def _providers_for_amount(
        self,
        amount_sats: int,
        max_total_fee_sats: Optional[int] = None,
        max_provider_fee_sats: Optional[int] = None,
    ) -> tuple[list[tuple[ProviderEndpoint, dict]], Optional[str]]:
        """The providers that may take a reverse swap of ``amount_sats``,
        in registry order: enabled, answering now, live limits fitting the
        amount, fees within the ceilings (:func:`_fee_problem_for_amount`)
        and, when ``max_provider_fee_sats`` is given (the fee shown,
        ``max_total_fee_sats``, less our own claim fee shown with it), a
        provider fee (:func:`provider_fee_sats`) for the amount no higher
        than it. The first one is *the* provider for the
        amount (the quote); the rest are the failover. Empty with a
        user-facing reason (the limits, the fee shown, the ceilings) when
        none qualifies."""
        infos, err = await self._pair_infos()
        if err is not None:
            return [], err
        out: list[tuple[ProviderEndpoint, dict]] = []
        reasons: list[str] = []
        limits_seen: list[tuple[str, int, int]] = []
        fee_refusals = 0
        above_shown = 0
        for ep, info, why in infos:
            if info is None:
                reasons.append(f"{ep.display_name}: {why.removeprefix('fee_ceiling:')}")
                if why.startswith("fee_ceiling:"):
                    fee_refusals += 1
                continue
            lo, hi = int(info["min"]), int(info["max"])
            limits_seen.append((ep.display_name, lo, hi))
            if amount_sats < lo or amount_sats > hi:
                reasons.append(f"{ep.display_name}: amount outside {lo:,} to {hi:,} sats")
                continue
            problem = _fee_problem_for_amount(info, amount_sats)
            if problem is not None:
                reasons.append(f"{ep.display_name}: {problem}")
                fee_refusals += 1
                continue
            charge = provider_fee_sats(info, amount_sats)
            if max_provider_fee_sats is not None and charge > int(max_provider_fee_sats):
                reasons.append(
                    f"{ep.display_name}: swap service fee {charge:,} sats is above the "
                    f"{int(max_provider_fee_sats):,} shown"
                )
                above_shown += 1
                continue
            out.append((ep, info))
        if out:
            return out, None

        detail = "; ".join(reasons)
        if limits_seen and not any(lo <= amount_sats <= hi for _n, lo, hi in limits_seen):
            largest = max(hi for _n, _lo, hi in limits_seen)
            smallest = min(lo for _n, lo, _hi in limits_seen)
            if amount_sats > largest:
                return [], (
                    f"Amount {amount_sats:,} sats is above the largest swap the swap services "
                    f"accept right now ({largest:,} sats)."
                )
            if amount_sats < smallest:
                return [], (
                    f"Amount {amount_sats:,} sats is below the smallest swap the swap services "
                    f"accept right now ({smallest:,} sats)."
                )
            ranges = "; ".join(f"{n}: {lo:,} to {hi:,} sats" for n, lo, hi in limits_seen)
            return [], (
                f"Amount {amount_sats:,} sats: no swap service accepts this amount right now. "
                f"Accepted ranges: {ranges}."
            )
        if above_shown:
            return [], (
                f"No swap service can take this swap within the fee shown of {int(max_total_fee_sats or 0):,} "
                f"sats right now; check the fee again ({detail})"
            )
        if fee_refusals:
            return [], (
                f"No swap service is available within the fee ceilings of {settings.swap_max_fee_percent}% "
                f"and {int(settings.swap_max_miner_fee_sats):,} sats of miner fees "
                f"(SWAP_MAX_FEE_PERCENT, SWAP_MAX_MINER_FEE_SATS; {detail})"
            )
        return [], "No swap service is answering right now (" + detail + ")"

    async def quote_reverse_swap(self, amount_sats: int) -> tuple[Optional[dict], Optional[str]]:
        """The provider that would take a reverse swap of ``amount_sats``
        now and its fees: its pair info plus ``amount_sats``,
        ``percentage_fee_sats``, ``miner_fee_sats`` (the provider's lockup
        miner fee), ``provider_fee_sats`` (the two: what the provider
        keeps), ``claim_fee_estimate_sats`` (our own claim transaction, at
        the rate the claim will use; not the provider's declared claim fee)
        and ``total_fee_sats`` (provider fee plus our claim: the number a
        client shows and sends back as ``max_total_fee_sats``, with
        ``claim_fee_estimate_sats``). ``(None, reason)`` when none
        qualifies."""
        candidates, err = await self._providers_for_amount(int(amount_sats))
        if not candidates:
            return None, err
        ep, info = candidates[0]
        provider_fee = provider_fee_sats(info, amount_sats)
        claim_fee = await self._claim_fee_estimate()
        return {
            **info,
            "provider_id": ep.provider_id,
            "provider_name": ep.display_name,
            "amount_sats": int(amount_sats),
            "percentage_fee_sats": percentage_fee_sats(info, amount_sats),
            "miner_fee_sats": int(info["fees_miner_lockup"]),
            "provider_fee_sats": provider_fee,
            "claim_fee_estimate_sats": claim_fee,
            "total_fee_sats": provider_fee + claim_fee,
        }, None

    async def _claim_fee_estimate(self) -> int:
        """Our claim transaction's fee now (:func:`claim_fee_estimate_sats`
        at the rate a claim would be given)."""
        return claim_fee_estimate_sats(await self._wallet_fee_rate())

    async def _max_provider_fee(
        self, max_total_fee_sats: Optional[int], claim_fee_estimate_sats: Optional[int]
    ) -> Optional[int]:
        """The most the provider may keep (invoice less on-chain amount)
        when the fee shown was ``max_total_fee_sats``: that total less the
        claim fee shown with it, which is ours to pay from the lockup, not
        the provider's to deduct. A caller that did not send the claim fee
        shown (an API client, an automated bound) gets our current
        estimate taken off. ``None`` without a fee shown."""
        if max_total_fee_sats is None:
            return None
        if claim_fee_estimate_sats is None:
            claim_fee_estimate_sats = await self._claim_fee_estimate()
        return max(0, int(max_total_fee_sats) - max(0, int(claim_fee_estimate_sats)))

    async def create_reverse_swap(
        self,
        db: AsyncSession,
        api_key_id: UUID,
        invoice_amount_sats: int,
        destination_address: str,
        outgoing_chan_id: Optional[str] = None,
        managed_by: Optional[str] = None,
        max_total_fee_sats: Optional[int] = None,
        claim_fee_estimate_sats: Optional[int] = None,
    ) -> tuple[Optional[BoltzSwap], Optional[str]]:
        """Create a reverse swap at the provider for the amount, failing
        over to the next qualifying one.

        The providers tried are :meth:`_providers_for_amount`'s, in
        registry order: enabled, answering, live limits fitting the amount,
        fees within ``SWAP_MAX_FEE_PERCENT`` / ``SWAP_MAX_MINER_FEE_SATS``.
        A provider whose create fails (including a response that fails our
        checks) is skipped for the next. The row records the provider used.

        ``max_total_fee_sats`` is the total fee the user was shown (the
        dashboard sends it) and ``claim_fee_estimate_sats`` the part of it
        that is our own claim transaction (when not sent, our current
        estimate): a provider whose own fee for the amount is above the
        total less the claim fee is skipped, and a created swap whose
        invoice less on-chain amount is above it is refused before paying. Automated callers pass
        none and rely on the fee ceilings, which every created swap must
        also meet.

        ``managed_by=MANAGED_BY_EXTERNAL_PAYER`` when someone other than our
        LND pays the invoice, so the processor never pays it.
        """
        max_provider_fee = await self._max_provider_fee(max_total_fee_sats, claim_fee_estimate_sats)
        candidates, err = await self._providers_for_amount(
            int(invoice_amount_sats), max_total_fee_sats, max_provider_fee
        )
        if not candidates:
            return None, err

        attempts: list[str] = []
        for endpoint, pair_info in candidates:
            swap, create_err = await self._create_reverse_swap_at(
                db,
                endpoint,
                pair_info,
                api_key_id=api_key_id,
                invoice_amount_sats=invoice_amount_sats,
                destination_address=destination_address,
                outgoing_chan_id=outgoing_chan_id,
                managed_by=managed_by,
                max_total_fee_sats=max_total_fee_sats,
                max_provider_fee_sats=max_provider_fee,
            )
            if swap is not None:
                return swap, None
            logger.warning("Reverse swap at %s failed, trying the next provider: %s", endpoint.provider_id, create_err)
            attempts.append(f"{endpoint.display_name}: {create_err}")
        return None, "Swap creation failed at every swap service (" + "; ".join(attempts) + ")"

    async def _create_reverse_swap_at(
        self,
        db: AsyncSession,
        endpoint: ProviderEndpoint,
        pair_info: dict,
        *,
        api_key_id: UUID,
        invoice_amount_sats: int,
        destination_address: str,
        outgoing_chan_id: Optional[str],
        managed_by: Optional[str],
        max_total_fee_sats: Optional[int] = None,
        max_provider_fee_sats: Optional[int] = None,
    ) -> tuple[Optional[BoltzSwap], Optional[str]]:
        """Create the swap at one provider.

        1. Generates preimage + claim keypair
        2. Calls the provider's /swap/reverse
        3. Checks the response (invoice hash and amount, on-chain amount,
           lockup address and timeout)
        4. Persists complete swap state (encrypted crypto material) with
           the provider recorded
        """
        name = endpoint.display_name
        try:
            preimage_hex, preimage_hash_hex = _generate_preimage()
            claim_private_key_hex, claim_public_key_hex = _generate_keypair()
        except RuntimeError as e:
            return None, str(e)

        swap_request = {
            "from": "BTC",
            "to": "BTC",
            "preimageHash": preimage_hash_hex,
            "claimPublicKey": claim_public_key_hex,
            "invoiceAmount": invoice_amount_sats,
            "claimAddress": destination_address,
        }
        # NOTE: ``pairHash`` is intentionally omitted. The provider treats
        # ``pairHash`` as an opt-in freshness assertion; if the echoed hash
        # doesn't match its current reverse-pair config the request is
        # rejected with "invalid pair hash". The pair info is cached for 60s
        # on our side and providers rotate their fee/limit config frequently,
        # so any cache-vs-live (or even fetch-vs-create) drift turned a
        # legitimate withdrawal into a hard failure with no
        # recovery. Omitting ``pairHash`` makes the provider price the swap at
        # current rates. Safety is unaffected: the returned hold-invoice is
        # still bound to OUR preimage hash and amount below before we pay it.

        data, error = await self._request(
            "POST",
            "/swap/reverse",
            swap_request,
            endpoint=endpoint,
            allow_clearnet_fallback=False,
        )
        if error:
            return None, f"swap creation failed: {error}"
        assert data is not None

        # Bind the returned hold-invoice to OUR preimage hash before paying
        # it. A reverse swap is only trustless when the invoice we pay
        # commits to sha256(preimage) we generated; otherwise a malicious
        # provider returns an invoice whose payment hash it already knows the
        # preimage for, settles the HTLC to take our LN funds, and never
        # reveals the preimage we need to claim the on-chain lockup.
        from app.core.bolt11 import (
            payment_hash_from_bolt11,
            principal_sats_from_bolt11,
        )

        returned_invoice = data.get("invoice")
        invoice_payment_hash = payment_hash_from_bolt11(returned_invoice) if isinstance(returned_invoice, str) else None
        if invoice_payment_hash is None or not hmac.compare_digest(invoice_payment_hash, preimage_hash_hex.lower()):
            return None, f"{name} reverse invoice payment_hash does not commit to our preimage hash"

        # Bind the invoice principal to the amount we asked to send. The
        # operator picks the hold-invoice amount, so without this an
        # inflated principal would have LND pay more than the swap pays
        # back on-chain. The fairness band below keys off our requested
        # amount, not the invoice, so it does not catch principal
        # inflation.
        invoice_principal = principal_sats_from_bolt11(returned_invoice) if isinstance(returned_invoice, str) else None
        if invoice_principal is None or invoice_principal != int(invoice_amount_sats):
            return None, (
                f"{name} reverse invoice principal {invoice_principal} does not match "
                f"requested amount {int(invoice_amount_sats)}; refusing"
            )

        # What the swap really costs: the invoice less what the provider
        # locks up on chain. It must be a whole, finite, non-negative number
        # of sats, within the fee ceilings for the amount (SWAP_MAX_FEE_PERCENT
        # of it plus SWAP_MAX_MINER_FEE_SATS) and, when the caller showed the
        # user a fee, within that too. Checked before anything is paid.
        try:
            onchain_amount = _nonneg_sats(data.get("onchainAmount"), "onchainAmount")
        except _BadNumberError as exc:
            return None, f"{name} reverse response has an invalid onchainAmount: {exc}"
        if onchain_amount > invoice_amount_sats:
            return None, f"{name} reverse onchainAmount {onchain_amount} is above the invoice {invoice_amount_sats}"
        charged = int(invoice_amount_sats) - onchain_amount
        cap = fee_cap_sats(invoice_amount_sats)
        if charged > cap:
            return None, (
                f"{name} reverse swap would cost {charged:,} sats (invoice {invoice_amount_sats:,} less "
                f"on-chain {onchain_amount:,}), above the {cap:,}-sat fee ceiling; refusing"
            )
        # The fee shown includes our own claim transaction, which we pay
        # from the lockup on top of what the provider keeps: the provider's
        # part is bounded by the total less that claim fee
        # (``max_provider_fee_sats``), so it cannot deduct the claim too.
        if max_total_fee_sats is not None and max_provider_fee_sats is None:
            max_provider_fee_sats = await self._max_provider_fee(max_total_fee_sats, None)
        if max_provider_fee_sats is not None and charged > int(max_provider_fee_sats):
            return None, (
                f"{name} reverse swap would keep {charged:,} sats (our claim fee not included), above the "
                f"{int(max_provider_fee_sats):,} " + _FEE_ABOVE_SHOWN_MARK
            )

        # Fairness band: the on-chain amount the provider will lock up must
        # be at least (invoice minus the provider's declared percentage and
        # lockup fees), or a malicious operator could quote a fair LN invoice
        # but deliver far less on-chain. Its declared claim fee is not taken
        # off: our claim pays that from the lockup.
        fair_min = invoice_amount_sats - provider_fee_sats(pair_info, invoice_amount_sats)
        slack = max(1000, int(invoice_amount_sats * 0.01))  # tolerate fee-estimate drift
        if onchain_amount < fair_min - slack:
            return None, (
                f"{name} reverse onchainAmount {onchain_amount} below fair minimum "
                f"{fair_min} (invoice {invoice_amount_sats} minus fees); refusing"
            )

        # Reconstruct the lockup taproot from the swap tree + our claim key
        # and confirm the claim leaf commits to OUR claim key and the
        # derived address equals the returned lockupAddress. The
        # preimage-hash binding above already blocks LN-settlement theft;
        # this rejects a lockup whose claim path the operator controls
        # before the hold invoice is paid, mirroring the submarine path.
        reverse_lockup_address = data.get("lockupAddress")
        if not reverse_lockup_address:
            return None, f"{name} reverse response missing lockupAddress"
        ok, reason = verify_reverse_lockup_address(
            swap_tree_json=data.get("swapTree"),
            claim_public_key_hex=claim_public_key_hex,
            refund_public_key_hex=data.get("refundPublicKey"),
            lockup_address=reverse_lockup_address,
            network=settings.bitcoin_network,
            preimage_hash_hex=preimage_hash_hex,
            timeout_block_height=data.get("timeoutBlockHeight"),
            current_block_height=await self._tip_height_for_check(),
        )
        if not ok:
            return None, f"{name} reverse lockup address failed verification: {reason}"

        swap = BoltzSwap(
            boltz_swap_id=data["id"],
            api_key_id=api_key_id,
            provider_id=endpoint.provider_id,
            provider_base_url=endpoint.base_url,
            invoice_amount_sats=invoice_amount_sats,
            onchain_amount_sats=onchain_amount,
            destination_address=destination_address,
            fee_percentage=str(pair_info["fees_percentage"]),
            miner_fee_sats=_miner_fees(pair_info),
            outgoing_chan_id=outgoing_chan_id,
            managed_by=managed_by,
            preimage_hex=encrypt_field(preimage_hex),
            preimage_hash_hex=preimage_hash_hex,
            claim_private_key_hex=encrypt_field(claim_private_key_hex),
            claim_public_key_hex=claim_public_key_hex,
            boltz_invoice=data.get("invoice"),
            boltz_lockup_address=data.get("lockupAddress"),
            boltz_refund_public_key_hex=data.get("refundPublicKey"),
            boltz_swap_tree_json=data.get("swapTree"),
            timeout_block_height=data.get("timeoutBlockHeight"),
            boltz_blinding_key=data.get("blindingKey"),
            status=SwapStatus.CREATED,
            boltz_status="swap.created",
            status_history=[
                {
                    "status": "created",
                    "boltz_status": "swap.created",
                    "timestamp": _utc_now().isoformat(),
                    "provider_id": endpoint.provider_id,
                }
            ],
        )
        db.add(swap)
        await db.commit()
        await db.refresh(swap)

        logger.info(
            "Reverse swap created at %s: %s, amount=%d sats, dest=%s...",
            endpoint.provider_id,
            swap.boltz_swap_id,
            invoice_amount_sats,
            destination_address[:12],
        )
        return swap, None

    async def get_swap_status_from_boltz(self, swap: BoltzSwap) -> tuple[Optional[str], Optional[dict], Optional[str]]:
        """Ask the swap's provider for its current status."""
        data, error = await self._swap_request(swap, "GET", f"/swap/{quote(swap.boltz_swap_id, safe='')}")
        if error:
            return None, None, error
        assert data is not None
        return data.get("status"), data, None

    async def get_lockup_transaction(self, swap: BoltzSwap) -> tuple[Optional[str], Optional[str]]:
        """Fetch the lockup transaction hex from the swap's provider."""
        data, error = await self._swap_request(
            swap,
            "GET",
            f"/swap/reverse/{quote(swap.boltz_swap_id, safe='')}/transaction",
        )
        if error:
            return None, error
        assert data is not None
        return data.get("hex") or data.get("transactionHex"), None

    async def _verify_claim_output(
        self, swap: BoltzSwap, tx_hex: str, expected_outpoint: Optional[tuple[str, int]] = None
    ) -> Optional[str]:
        """Cross-check that a claim tx pays the swap's intended destination.

        ``boltz_claim.js`` builds the claim output from our own
        ``destinationAddress``, so this guards against a subprocess bug
        sending the claim somewhere else: it reconstructs the expected
        ``scriptPubKey`` from ``swap.destination_address`` and confirms the
        tx pays it within a sane value band, spending exactly the lockup
        output we validated (``expected_outpoint``). Returns an error string
        (after raising an alert) on mismatch, or when the expected script
        cannot be derived (a claim we cannot check is not broadcast), or
        ``None`` when the tx checks out.
        """
        try:
            from app.services.chain.electrum_protocol import address_to_script_pubkey

            expected_spk_hex = address_to_script_pubkey(swap.destination_address, settings.bitcoin_network).hex()
        except Exception as exc:  # noqa: BLE001
            logger.error(
                "claim output cross-check impossible for swap %s (could not derive script: %s); refusing",
                swap.boltz_swap_id,
                exc,
            )
            return f"claim output validation failed: the destination address does not parse: {exc}"

        onchain = int(swap.onchain_amount_sats or 0)
        # The output is the lockup value less the claim miner fee. The
        # script match is the theft-relevant property; the band only
        # rejects a grossly-short or inflated delivery, so it is kept loose
        # to avoid failing a correctly-addressed claim over fee variance.
        band = (max(1, onchain - 25_000), onchain * 2) if onchain > 0 else (1, 21_000_000 * 100_000_000)

        from app.services.anonymize.cooperative_claim import (
            ClaimTxValidationError,
            validate_cooperative_claim_tx,
        )

        try:
            validate_cooperative_claim_tx(
                tx_hex=tx_hex,
                expected_output_script_hex=expected_spk_hex,
                expected_output_band_sat=band,
                expected_input_outpoint=expected_outpoint,
            )
        except ClaimTxValidationError as exc:
            logger.error(
                "Claim tx output cross-check FAILED for swap %s: %s",
                swap.boltz_swap_id,
                exc,
            )
            try:
                from app.services.alert_service import send_alert

                await send_alert(
                    "cold_storage_claim_misaddressed",
                    f"Claim tx for swap {swap.boltz_swap_id} failed output cross-check.",
                    details={"swap_id": swap.boltz_swap_id, "reason": str(exc)},
                )
            except Exception:  # noqa: BLE001 — alerting must not mask the result
                logger.debug("claim-misaddressed alert emit failed", exc_info=True)
            return f"claim output validation failed: {exc}"
        return None

    def _verify_refund_output(
        self,
        swap: BoltzSwap,
        tx_hex: str,
        *,
        refund_address: str,
        lockup_outpoint: tuple[str, int],
        lockup_value: int,
        max_fee_sats: int,
    ) -> Optional[str]:
        """Cross-check a refund tx before anyone broadcasts it: one input,
        the lockup output we selected; one output, to ``refund_address``,
        worth the lockup value less a miner fee of at most ``max_fee_sats``
        (the fee rate the script was given, over a generous refund size).
        Returns why not, or ``None``."""
        from app.services.boltz_lockup_verify import tx_outputs
        from app.services.chain.electrum_protocol import address_to_script_pubkey

        try:
            expected_spk = address_to_script_pubkey(refund_address, settings.bitcoin_network).hex()
        except Exception as exc:  # noqa: BLE001
            return f"refund output validation failed: the refund address does not parse: {exc}"
        inputs, _scripts = _tx_inputs_and_output_scripts(tx_hex)
        try:
            outputs = tx_outputs(tx_hex)
        except ValueError as exc:
            return f"refund output validation failed: {exc}"
        want = (str(lockup_outpoint[0]).lower(), int(lockup_outpoint[1]))
        problem: Optional[str] = None
        if inputs != {want}:
            problem = f"the refund spends {sorted(inputs)}, not the lockup output {want[0]}:{want[1]}"
        elif len(outputs) != 1:
            problem = f"the refund has {len(outputs)} outputs, not 1"
        elif outputs[0][1] != expected_spk:
            problem = "the refund does not pay the refund address"
        else:
            value = outputs[0][0]
            low = max(1, int(lockup_value) - int(max_fee_sats))
            if not low <= value < int(lockup_value):
                problem = f"the refund pays {value} sats, outside {low} to {int(lockup_value) - 1} for a {lockup_value}-sat lockup"
        if problem:
            logger.error("Refund tx cross-check FAILED for swap %s: %s", swap.boltz_swap_id, problem)
            return f"refund output validation failed: {problem}"
        return None

    async def _finish_boltz_script(
        self,
        swap: BoltzSwap,
        *,
        label: str,
        returncode: Optional[int],
        stdout_bytes: bytes,
        stderr_bytes: bytes,
        verify_claim: bool,
        publish_via_lnd: bool = True,
        expected_outpoint: Optional[tuple[str, int]] = None,
        verify_refund: Optional[tuple[str, int, int]] = None,
    ) -> tuple[Optional[str], Optional[str], Optional[str]]:
        """Turn a claim/refund script run into ``(txid, tx_hex, error)``.

        The scripts broadcast through Boltz and compute the txid from our own
        transaction. Every signed transaction we get back is also published
        through our own LND, so the wallet does not rely on Boltz alone: a
        Boltz that reports a broadcast it did not make is covered, and when
        Boltz could not take it at all (exit 6, ``broadcast_failed``) LND is
        the broadcast. For claims, the output check against the swap's
        destination runs before we broadcast anything ourselves.

        ``publish_via_lnd=False`` (Anonymize) skips our own node entirely:
        relaying an anonymized claim from the user's LND would link the two,
        and the hop decides how and when to broadcast. When Boltz could not
        take the claim, the signed transaction is still returned, for the hop
        to broadcast itself.
        """
        stdout_text = stdout_bytes.decode("utf-8", errors="replace") if stdout_bytes else ""
        event = _last_json_event(stdout_text)
        failed_at_boltz = returncode == 6 and event is not None and event.get("event") == "broadcast_failed"
        if returncode != 0 and not failed_at_boltz:
            stderr_safe = stderr_bytes[:500].decode("utf-8", errors="replace") if stderr_bytes else ""
            logger.error("%s failed (exit %s)", label, returncode)
            return None, None, f"{label} failed (exit {returncode}): {stderr_safe}"
        if event is None:
            return None, None, f"{label} returned invalid JSON: {stdout_text[:500]}"
        txid = event.get("txid")
        if not txid:
            return None, None, f"{label} returned no txid: {event}"
        tx_hex = event.get("txHex")
        if not tx_hex:
            if failed_at_boltz:
                return (
                    None,
                    None,
                    (
                        f"{label}: the swap service did not broadcast ({event.get('error')}) and the "
                        "script returned no transaction to broadcast ourselves"
                    ),
                )
            logger.warning(
                "%s returned no txHex; output cross-check and own broadcast skipped for swap %s",
                label,
                swap.boltz_swap_id,
            )
            return txid, None, None

        from app.services.anonymize.txpolicy import compute_txid_from_hex

        try:
            computed = compute_txid_from_hex(tx_hex)
        except Exception as exc:  # noqa: BLE001
            return None, None, f"{label} returned an unparseable transaction: {exc}"
        if computed != txid:
            return None, None, f"{label} reported txid {txid} for a transaction whose txid is {computed}"
        if verify_claim:
            verr = await self._verify_claim_output(swap, tx_hex, expected_outpoint)
            if verr:
                return None, None, verr
        if verify_refund is not None:
            # ``(refund_address, lockup_value, max_fee_sats)`` with ``expected_outpoint``.
            if expected_outpoint is None:
                return None, None, "refund output validation failed: no lockup output to check against"
            rerr = self._verify_refund_output(
                swap,
                tx_hex,
                refund_address=verify_refund[0],
                lockup_outpoint=expected_outpoint,
                lockup_value=verify_refund[1],
                max_fee_sats=verify_refund[2],
            )
            if rerr:
                return None, None, rerr

        if not publish_via_lnd:
            if failed_at_boltz:
                # Hand the signed transaction back anyway: the caller (the
                # Anonymize reverse hop) persists it and broadcasts through
                # its own channel, or re-broadcasts it once its grace window
                # passes without the claim on chain. Dropping it would leave
                # a revealed preimage with no claim to track.
                logger.warning(
                    "%s for swap %s: Boltz did not broadcast (%s); returning the signed tx to the caller",
                    label,
                    swap.boltz_swap_id,
                    event.get("error"),
                )
            return txid, tx_hex, None

        from app.services.lnd_service import lnd_service

        published, publish_err = await lnd_service.publish_transaction(tx_hex)
        if failed_at_boltz:
            if not published:
                return (
                    None,
                    None,
                    (
                        f"{label}: the swap service did not broadcast ({event.get('error')}) and LND "
                        f"could not either: {publish_err}"
                    ),
                )
            logger.warning(
                "%s for swap %s: Boltz did not broadcast (%s); broadcast %s through LND",
                label,
                swap.boltz_swap_id,
                event.get("error"),
                txid,
            )
        elif not published:
            logger.warning(
                "%s for swap %s: broadcast through Boltz; LND could not also broadcast %s: %s",
                label,
                swap.boltz_swap_id,
                txid,
                publish_err,
            )
        return txid, tx_hex, None

    async def cooperative_claim(
        self,
        swap: BoltzSwap,
        lockup_tx_hex: str,
    ) -> tuple[Optional[str], Optional[str]]:
        """Cooperative claim; returns ``(txid, error)``.

        See :meth:`cooperative_claim_with_hex`, which also returns the
        broadcast transaction.
        """
        txid, _tx_hex, error = await self.cooperative_claim_with_hex(swap, lockup_tx_hex)
        return txid, error

    async def cooperative_claim_with_hex(
        self,
        swap: BoltzSwap,
        lockup_tx_hex: str,
        *,
        publish_via_lnd: bool = True,
        broadcast: bool = True,
        boltz_url: Optional[str] = None,
        socks_proxy: Optional[str] = None,
        fee_rate_sat_vb: Optional[float] = None,
    ) -> tuple[Optional[str], Optional[str], Optional[str]]:
        """Cooperative Taproot claim; returns ``(txid, tx_hex, error)``.

        Delegates to Node.js boltz-core for Musig2 signing. By default the
        claim goes to the wallet's Boltz (over Tor when configured) and is
        broadcast through Boltz and our LND. Anonymize passes its operator's
        URL, an isolated Tor circuit, its own fee rate and
        ``broadcast=False``: the script then only signs, and the hop
        broadcasts on its own schedule and channel.
        """
        return await self._run_claim_script(
            swap,
            lockup_tx_hex,
            mode="cooperative",
            label="Claim script",
            publish_via_lnd=publish_via_lnd,
            broadcast=broadcast,
            boltz_url=boltz_url,
            socks_proxy=socks_proxy,
            fee_rate_sat_vb=fee_rate_sat_vb,
        )

    async def unilateral_claim(
        self,
        swap: BoltzSwap,
        lockup_tx_hex: str,
        fee_rate_sat_vb: Optional[float] = None,
    ) -> tuple[Optional[str], Optional[str]]:
        """Unilateral script-path claim; returns ``(txid, error)``.

        The fallback for when Boltz will not co-sign: spends the lockup via
        the swap's claim leaf (preimage + claim key). The claim leaf has no
        timelock, so this works before the timeout; after it, Boltz's
        refund competes for the same output.
        """
        txid, _tx_hex, error = await self._run_claim_script(
            swap,
            lockup_tx_hex,
            mode="unilateral",
            label="Unilateral claim script",
            fee_rate_sat_vb=fee_rate_sat_vb,
        )
        return txid, error

    async def _tip_height_for_check(self) -> Optional[int]:
        """Chain tip for the swap timeout check, or None (the check then
        fails closed)."""
        from app.services.mempool_fee_service import mempool_fee_service

        cached = mempool_fee_service.cached_tip_height
        if cached is not None:
            return int(cached)
        try:
            tip, err = await asyncio.wait_for(mempool_fee_service.get_block_tip_height(), timeout=10)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Chain tip for the swap timeout check failed: %s", exc)
            return None
        return int(tip) if tip is not None and err is None else None

    async def _wallet_fee_rate(self, priority: str = "medium") -> Optional[float]:
        """Current fee estimate for a wallet claim or refund, clamped.

        Capped so the transaction's fee stays under
        ``WALLET_SWAP_TX_MAX_FEE_SATS``: the claim script broadcasts before
        the output check, and that check allows the output 25,000 sats
        below the swap amount, so a higher fee would make a good claim
        look misaddressed; and an estimator gone wrong (or hostile) must
        not be able to burn the swap in fees.

        ``None`` when no estimate is available; the scripts then fall back
        to 2 sat/vB, which may confirm slowly but is replaceable (RBF).
        """
        from app.services.chain.backend import clamp_feerate_sat_per_vb
        from app.services.mempool_fee_service import mempool_fee_service

        try:
            # Bounded: a slow estimator must not hold up a claim or refund.
            rate = await asyncio.wait_for(mempool_fee_service.get_fee_for_priority(priority), timeout=10)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Fee estimate for a Boltz claim/refund failed: %s", exc)
            return None
        clamped = clamp_feerate_sat_per_vb(rate) if rate is not None else None
        if clamped is None:
            logger.warning("No fee estimate for a Boltz claim/refund; the script falls back to 2 sat/vB")
            return None
        ceiling = WALLET_SWAP_TX_MAX_FEE_SATS / WALLET_SWAP_TX_MAX_VBYTES
        if clamped > ceiling:
            logger.warning(
                "Fee estimate %s sat/vB for a Boltz claim/refund is above the %.0f sat/vB cap; using the cap",
                clamped,
                ceiling,
            )
            return float(ceiling)
        return float(clamped)

    async def _run_node_script(
        self,
        script_path: Path,
        payload: dict[str, Any],
        *,
        label: str,
        proxied: bool,
    ) -> tuple[Optional[int], bytes, bytes, Optional[str]]:
        """Run a Boltz script with ``payload`` on stdin, without blocking the
        event loop. Returns ``(returncode, stdout, stderr, error)``.

        ``asyncio.create_subprocess_exec`` rather than ``subprocess.run``:
        a blocking run froze every coroutine in the loop for the script's
        lifetime, including open DB sessions, which once wedged the
        SQLAlchemy pool with ``idle in transaction`` connections.
        """
        script_timeout = 120 if proxied else 60
        try:
            proc = await asyncio.create_subprocess_exec(
                _NODE_BIN,
                str(script_path),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=str(CLAIM_SCRIPT_DIR),
                env=_SUBPROCESS_ENV,
            )
        except FileNotFoundError:
            return None, b"", b"", f"Node.js not found for {label.lower()} execution"
        try:
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                proc.communicate(input=json.dumps(payload).encode()),
                timeout=script_timeout,
            )
        except asyncio.TimeoutError:
            # ``communicate`` does not kill the child on its own timeout.
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            try:
                await proc.wait()
            except Exception:  # noqa: BLE001
                pass
            return None, b"", b"", f"{label} timed out ({script_timeout}s)"
        return proc.returncode, stdout_bytes, stderr_bytes, None

    async def _run_claim_script(
        self,
        swap: BoltzSwap,
        lockup_tx_hex: str,
        *,
        mode: str,
        label: str,
        publish_via_lnd: bool = True,
        broadcast: bool = True,
        boltz_url: Optional[str] = None,
        socks_proxy: Optional[str] = None,
        fee_rate_sat_vb: Optional[float] = None,
    ) -> tuple[Optional[str], Optional[str], Optional[str]]:
        if not CLAIM_SCRIPT_PATH.exists():
            return None, None, f"Claim script not found at {CLAIM_SCRIPT_PATH}"
        if boltz_url is not None and not boltz_url.strip():
            # A caller routing through its own operator must name it; an
            # empty URL must not fall back to the wallet's Boltz and circuit.
            return None, None, "no swap operator URL for this claim"
        if boltz_url is None:
            # The wallet's own channel: the provider recorded on the swap.
            endpoint = self._endpoint(swap)
            if endpoint is None:
                return None, None, f"no address known for swap service {swap.provider_id!r}"
            script_url = endpoint.base_url
            if fee_rate_sat_vb is None:
                # Wallet claims use a current estimate. A caller that routes
                # to its own operator (Anonymize) passes its own rate.
                fee_rate_sat_vb = await self._wallet_fee_rate()

        # The script spends exactly the output we validated (the only one
        # paying the lockup address, or the largest), never the first
        # look-alike boltz-core's detectSwap would take.
        if not swap.boltz_lockup_address:
            return None, None, "swap has no lockup address"
        selected, _matches, shape_problem = _lockup_selection(lockup_tx_hex, swap.boltz_lockup_address)
        if selected is None:
            return None, None, shape_problem or "the lockup transaction does not pay the swap's lockup address"
        from app.services.anonymize.txpolicy import compute_txid_from_hex

        claim_input: dict[str, Any] = {
            "mode": mode,
            "boltzUrl": boltz_url if boltz_url is not None else script_url,
            "swapId": swap.boltz_swap_id,
            "preimage": decrypt_field(swap.preimage_hex),  # type: ignore[arg-type]
            "claimPrivateKey": decrypt_field(swap.claim_private_key_hex),  # type: ignore[arg-type]
            "refundPublicKey": swap.boltz_refund_public_key_hex,
            "swapTree": swap.boltz_swap_tree_json,
            "lockupTxHex": lockup_tx_hex,
            "lockupVout": selected[0],
            "lockupValue": selected[1],
            "destinationAddress": swap.destination_address,
            # Return the claim-tx hex on stdout so we can cross-check the
            # output script against our destination.
            "emitTxHexStdout": True,
            # The script parses the destination for this network; without it
            # it assumed mainnet, so a testnet/signet/regtest claim failed.
            "network": settings.bitcoin_network,
            "broadcast": broadcast,
        }
        if fee_rate_sat_vb is not None and fee_rate_sat_vb > 0:
            from app.services.chain.backend import clamp_feerate_sat_per_vb

            clamped = clamp_feerate_sat_per_vb(fee_rate_sat_vb)
            if clamped is not None:
                claim_input["feeRate"] = float(clamped)
        proxy = socks_proxy if boltz_url is not None else self._proxy
        if proxy:
            claim_input["socksProxy"] = proxy

        returncode, stdout_bytes, stderr_bytes, run_err = await self._run_node_script(
            CLAIM_SCRIPT_PATH, claim_input, label=label, proxied=bool(proxy)
        )
        if run_err:
            return None, None, run_err
        return await self._finish_boltz_script(
            swap,
            label=label,
            returncode=returncode,
            stdout_bytes=stdout_bytes,
            stderr_bytes=stderr_bytes,
            verify_claim=True,
            # An unbroadcast claim is the caller's to send; never relay it.
            publish_via_lnd=publish_via_lnd and broadcast,
            expected_outpoint=(compute_txid_from_hex(lockup_tx_hex), selected[0]),
        )

    @_private_chain_lookups
    async def retry_cooperative_claim(
        self,
        db: AsyncSession,
        swap: BoltzSwap,
    ) -> tuple[Optional[str], Optional[str]]:
        """Operator-driven retry of the cooperative claim path.

        Intended for the recovery surface in the dashboard / cold
        storage API: when a swap is stuck in ``CLAIMING`` with no
        ``claim_txid`` (typically because a prior cooperative-claim
        attempt failed transiently), this method re-fetches the
        lockup transaction and re-runs the cooperative claim
        subprocess. On success it persists ``claim_txid``, clears
        ``error_message``, and transitions the swap to ``CLAIMED``.
        On failure it bumps ``recovery_count`` and records the
        error.
        """
        if swap.claim_txid:
            return swap.claim_txid, None
        if _driven_elsewhere(swap):
            return None, f"This swap is managed by {swap.managed_by}; recover it there."
        if swap.status != SwapStatus.CLAIMING:
            return None, (
                f"Swap is in status {swap.status.value}; "
                "cooperative claim retry is only valid while the swap is claiming."
            )

        # Same rules as the automatic claim: no cooperative claim close to
        # the timeout or once the provider may hold the preimage (the
        # script-path claim runs instead), and after a cooperative attempt
        # that did not give us our claim, the script-path claim straight
        # after (``_claim_step``).
        mode, why = await self._claim_mode(swap)
        if mode is None:
            return None, why
        if mode == "unilateral":
            return await self.retry_unilateral_claim(db, swap)
        _swap, err = await self._claim_step(db, swap)
        if swap.claim_txid:
            return swap.claim_txid, None
        if err:
            swap.error_message = err
            await db.commit()
        return None, err or "the claim waits for the lockup to confirm"

    @_private_chain_lookups
    async def retry_unilateral_claim(
        self,
        db: AsyncSession,
        swap: BoltzSwap,
        *,
        btc_tip_height: Optional[int] = None,
    ) -> tuple[Optional[str], Optional[str]]:
        """Operator-driven unilateral (script-path) claim.

        The claim leaf needs only our preimage and claim key; it has no
        timelock. It is safe BEFORE the lockup timeout, while Boltz cannot
        yet take the coins back, and that is when to use it if Boltz will
        not co-sign. From the timeout on, Boltz's refund leaf is valid too,
        so a claim then races Boltz's refund: it is still attempted (it is
        the only way left to recover the funds if Boltz has not refunded
        yet), with a warning. ``btc_tip_height`` is only used for that
        warning. (This used to refuse until the timeout had passed, which
        allowed the claim only in the window where it can lose.)
        """
        if swap.claim_txid:
            return swap.claim_txid, None
        if _driven_elsewhere(swap):
            return None, f"This swap is managed by {swap.managed_by}; recover it there."
        if swap.status not in (SwapStatus.CLAIMING, SwapStatus.INVOICE_PAID):
            if not await self._failed_while_paid(swap):
                return None, (
                    f"Swap is in status {swap.status.value}; "
                    "unilateral claim is only valid for swaps with funds in the lockup."
                )
        if not self._preimage_maybe_revealed(swap):
            # A first reveal in the last blocks (or past the timeout) could
            # lose to the provider's refund after showing it the preimage:
            # refused, unless our payment already succeeded (the preimage
            # is out then).
            tip = btc_tip_height if btc_tip_height is not None else await self._claim_tip_height()
            timeout = swap.timeout_block_height
            left = None if tip is None or timeout is None else int(timeout) - int(tip)
            if left is None or left < _MIN_BLOCKS_FIRST_REVEAL:
                payment, _perr = await self._our_payment_status(swap)
                if payment != "SUCCEEDED":
                    return None, (
                        "Too close to the swap's timeout for a first claim"
                        + (f" ({left} block(s) left)" if left is not None else " (the chain tip is not known)")
                        + ": the preimage was never sent, and a claim now could lose to the swap service's "
                        "refund after showing it the preimage. Your Lightning payment comes back instead."
                    )
        if (
            btc_tip_height is not None
            and swap.timeout_block_height is not None
            and btc_tip_height >= swap.timeout_block_height
        ):
            logger.warning(
                "unilateral claim for swap %s at height %s, at or past its timeout %s: "
                "Boltz's refund path is open too, so this claim races it",
                swap.boltz_swap_id,
                btc_tip_height,
                swap.timeout_block_height,
            )

        # The lockup as our chain backend shows it (refreshed when the
        # recorded one is gone), as the automatic claim uses; the provider
        # (then the chain's closest output) only when the chain gives none.
        lockup_hex: Optional[str] = None
        if swap.boltz_lockup_address:
            state, state_hex, _state_err = await self._lockup_output_state(swap)
            if state == "unspent":
                lockup_hex = state_hex
        if lockup_hex is None:
            lockup_hex, lockup_err = await self._lockup_tx_hex(swap, submarine=False)
            if lockup_err or not lockup_hex:
                return None, lockup_err or "Lockup transaction unavailable"
        # The claim script hands the signed claim (which carries the
        # preimage) to Boltz as well as LND. The lockup must hold the full
        # amount with a confirmation, as for the cooperative claim, unless
        # our LND shows our payment succeeded: the preimage is out then, and
        # whatever is in the lockup is claimed (also when the chain cannot
        # be asked).
        lockup_problem = await self._unilateral_lockup_problem(swap, lockup_hex)
        if lockup_problem:
            return None, lockup_problem

        # Concurrent-claim guard — row lock serializes concurrent attempts.
        existing = (
            await db.execute(select(BoltzSwap.claim_txid).where(BoltzSwap.id == swap.id).with_for_update())
        ).scalar()
        if existing:
            swap.claim_txid = existing
            swap.status = SwapStatus.CLAIMED
            await db.commit()
            return existing, None

        claim_txid, claim_err = await self.unilateral_claim(
            swap, lockup_hex, fee_rate_sat_vb=await self._wallet_fee_rate("high")
        )
        if claim_err:
            swap.recovery_count = (swap.recovery_count or 0) + 1
            swap.recovery_attempted_at = _utc_now()
            if swap.status == SwapStatus.FAILED:
                # Keep the failure reason the recovery panel keys its
                # fallback-claim offer on; this attempt's error goes back
                # to the caller and the log, and the user can try again.
                logger.warning(
                    "unilateral claim for failed swap %s did not go through: %s", swap.boltz_swap_id, claim_err
                )
            else:
                swap.error_message = claim_err
            await db.commit()
            return None, claim_err

        post_existing = (await db.execute(select(BoltzSwap.claim_txid).where(BoltzSwap.id == swap.id))).scalar()
        if post_existing:
            swap.claim_txid = post_existing
        else:
            swap.claim_txid = claim_txid
            # Accepted, so the hex it spends is the lockup.
            _record_missing_lockup_txid(swap, lockup_hex)
        swap.status = SwapStatus.CLAIMED
        swap.error_message = None
        await db.commit()
        return swap.claim_txid, None

    async def _failed_while_paid(self, swap: BoltzSwap) -> bool:
        """True for a swap marked FAILED while our Lightning payment is still
        held or settled.

        Before 0.4.20 a swap whose Boltz stopped answering was marked FAILED
        after ~14 h of polling, which then blocked the fallback claim. Our
        payment being in flight or settled is what makes the lockup ours,
        whatever the recorded failure reason (which a failed fallback attempt
        must not be able to change into a lockout): if the payment failed
        back, Boltz was never paid and the claim must not run.
        """
        if swap.status != SwapStatus.FAILED:
            return False
        from app.core.bolt11 import payment_hash_from_bolt11

        payment_hash = swap.lnd_payment_hash or (
            payment_hash_from_bolt11(swap.boltz_invoice) if swap.boltz_invoice else None
        )
        if not payment_hash:
            return False
        from app.services.lnd_service import lnd_service

        # By hash (TrackPaymentV2): LND's recent-payments list holds only the
        # last 100, and an older held payment must still count.
        lookup, err = await lnd_service.track_payment(payment_hash)
        if err is not None or not lookup:
            return False
        return str(lookup.get("status") or "").upper() in ("IN_FLIGHT", "SUCCEEDED")

    async def _lockup_tx_hex(self, swap: BoltzSwap, *, submarine: bool) -> tuple[Optional[str], Optional[str]]:
        """The swap's lockup transaction: from Boltz, else from the chain.

        The chain lookup finds the unspent output at the swap's lockup
        address through the wallet's chain backend, so the fallback claim
        and refund still work when Boltz is gone. The claim and refund
        scripts locate the swap output by its key, so a wrong transaction
        fails there rather than being spent.
        """
        if submarine:
            hex_, err = await self.get_submarine_lockup_transaction(swap)
        else:
            hex_, err = await self.get_lockup_transaction(swap)
        if hex_ and not err:
            return hex_, None
        chain_hex, chain_err = await self._lockup_tx_hex_from_chain(swap)
        if chain_hex:
            logger.warning(
                "Lockup tx for swap %s taken from the chain (Boltz lookup failed: %s)",
                swap.boltz_swap_id,
                err,
            )
            return chain_hex, None
        return None, f"lockup tx unavailable from the swap service ({err}) and from the chain ({chain_err})"

    async def _reverse_lockup_problem(
        self,
        swap: BoltzSwap,
        lockup_hex: Optional[str],
        *,
        require_full_amount: bool = True,
        require_confirmed: Optional[bool] = None,
    ) -> Optional[str]:
        """Why the wallet must not reveal this swap's preimage yet, or ``None``.

        A cooperative claim hands Boltz our preimage, which lets it settle
        our Lightning payment. So first the wallet's own chain backend must
        show an unspent output at the lockup address, from the lockup
        transaction we are about to spend (``lockup_hex``), worth at least
        the on-chain amount agreed at creation. A made-up, short or
        already-spent lockup fails here, and the swap waits; if Boltz never
        locks up properly, our payment fails back at the timeout. A result
        starting with ``_LOCKUP_UNCHECKED`` means the chain could not be
        asked. ``require_full_amount=False`` (the fallback claim) accepts any
        unspent value: by then our payment may already be settled, and what
        is in the lockup is better claimed than left.

        ``require_confirmed`` (default: the same as ``require_full_amount``,
        so on for the cooperative claim, off for the fallback claim) also
        wants the lockup output in a block. Until then the provider could
        take our preimage, settle our payment and replace its lockup; the
        result then starts with ``_LOCKUP_UNCONFIRMED`` and the claim waits.
        """
        if require_confirmed is None:
            require_confirmed = require_full_amount
        address = swap.boltz_lockup_address
        if not address:
            return "swap has no lockup address"
        from app.services.mempool_fee_service import mempool_fee_service

        utxos, err = await mempool_fee_service.get_address_utxos(address)
        if err is not None or utxos is None:
            return f"{_LOCKUP_UNCHECKED}: {err}"
        txid: Optional[str] = None
        if lockup_hex:
            from app.services.anonymize.txpolicy import compute_txid_from_hex

            try:
                txid = compute_txid_from_hex(lockup_hex)
            except Exception as exc:  # noqa: BLE001
                return f"lockup transaction does not parse: {exc}"
        vout: Optional[int] = None
        if lockup_hex:
            # The claim script spends exactly the selected output (the only
            # one paying the lockup address, or the largest): the checks
            # below are on that output alone. Before the preimage is out
            # (``require_full_amount``), a transaction with a look-alike
            # output or more than one output to the address is refused.
            selected, matches, shape_problem = _lockup_selection(lockup_hex, address)
            if selected is None:
                return shape_problem or "the lockup transaction does not pay the swap's lockup address"
            if shape_problem and require_full_amount:
                return shape_problem
            if len(matches) > 1 and require_full_amount:
                return (
                    f"{_LOCKUP_AMBIGUOUS} ({len(matches)} outputs); the claim would take only one, so "
                    "the wallet does not claim it"
                )
            vout = selected[0]
        expected = max(1, int(swap.onchain_amount_sats or 0)) if require_full_amount else 1
        unconfirmed = False
        for utxo in utxos:
            if txid is not None and str(utxo.get("txid") or "") != txid:
                continue
            if vout is not None and utxo.get("vout") is not None and int(utxo["vout"]) != vout:
                continue
            if int(utxo.get("value_sats") or 0) >= expected:
                if not require_confirmed or utxo.get("confirmed") is True:
                    return None
                unconfirmed = True
        if unconfirmed:
            return f"{_LOCKUP_UNCONFIRMED} (at least 1 confirmation before the claim)"
        return (
            f"the chain shows no unspent lockup of at least {expected} sats"
            + (f" from {txid}" if txid else "")
            + " at the lockup address"
        )

    async def _lockup_tx_hex_from_chain(self, swap: BoltzSwap) -> tuple[Optional[str], Optional[str]]:
        address = swap.boltz_lockup_address
        if not address:
            return None, "swap has no lockup address"
        from app.services.mempool_fee_service import mempool_fee_service

        utxos, err = await mempool_fee_service.get_address_utxos(address)
        if err is not None or not utxos:
            return None, err or "no unspent output at the lockup address"
        # One lockup per swap address; if someone sent more, prefer the one
        # closest to the amount the swap expects.
        expected = swap.onchain_amount_sats or 0
        utxo = min(utxos, key=lambda u: abs(int(u.get("value_sats") or 0) - expected))
        txid = utxo.get("txid")
        if not txid:
            return None, "chain backend returned a UTXO without a txid"
        return await mempool_fee_service.get_transaction_hex(str(txid))

    async def get_submarine_lockup_transaction(
        self,
        swap: BoltzSwap,
    ) -> tuple[Optional[str], Optional[str]]:
        """Fetch the lockup transaction hex for a submarine swap.

        Mirrors ``get_lockup_transaction`` (reverse swaps) but hits
        the ``/swap/submarine/{id}/transaction`` endpoint. Used by
        the cooperative-refund flow to rebuild the input outpoint
        from the on-chain UTXO the wallet locked at swap funding
        time.
        """
        data, error = await self._swap_request(
            swap,
            "GET",
            f"/swap/submarine/{quote(swap.boltz_swap_id, safe='')}/transaction",
        )
        if error:
            return None, error
        assert data is not None
        return data.get("hex") or data.get("transactionHex"), None

    async def get_submarine_swap_info(
        self,
        swap: BoltzSwap,
    ) -> tuple[Optional[dict], Optional[str]]:
        """Fetch full swap details from Boltz.

        Used by the cooperative-refund flow to backfill
        ``claimPublicKey`` for swaps that were created before the
        wallet started persisting it (i.e. before migration 034).

        Boltz exposes the type-agnostic ``GET /v2/swap/{id}``
        endpoint for this — there is no ``/v2/swap/submarine/{id}``
        (returns 404). Same endpoint ``get_swap_status_from_boltz``
        already uses successfully.
        """
        data, error = await self._swap_request(
            swap,
            "GET",
            f"/swap/{quote(swap.boltz_swap_id, safe='')}",
        )
        if error:
            return None, error
        return data, None

    async def _resolve_boltz_claim_pubkey(
        self,
        swap: BoltzSwap,
        claim_public_key_hex: Optional[str] = None,
    ) -> Optional[str]:
        """Boltz's claim pubkey for a submarine swap, for either refund mode.

        Both need it: the cooperative refund co-signs with it, and the
        unilateral one needs the Musig2 aggregate of both keys to find the
        lockup output and build the refund leaf's control block. Backfills
        rows created before ``boltzClaimPublicKey`` was persisted from what
        we stored at creation first: the claim leaf of the persisted swap
        tree (verified against the lockup address then), which yields an
        x-only key the refund script tries in both parities. Only then the
        type-agnostic status endpoint (some Boltz API revisions echo
        ``claimPublicKey``). Asking Boltz first let a Boltz that will not
        cooperate hand back a wrong key and disable the refund that exists
        for exactly that case.
        """
        claim_pubkey = claim_public_key_hex or swap.boltz_claim_public_key_hex
        if not claim_pubkey:
            claim_pubkey = _extract_claim_pubkey_from_swap_tree(swap.boltz_swap_tree_json)
        if not claim_pubkey:
            info, err = await self.get_submarine_swap_info(swap)
            if not err and info:
                candidate = info.get("claimPublicKey")
                if candidate:
                    claim_pubkey = candidate
        return claim_pubkey or None

    async def cooperative_refund_submarine(
        self,
        swap: BoltzSwap,
        refund_address: str,
        lockup_tx_hex: Optional[str] = None,
        claim_public_key_hex: Optional[str] = None,
        fee_rate_sat_vb: Optional[float] = None,
    ) -> tuple[Optional[str], Optional[str]]:
        """Cooperative (Musig2 key-path) submarine refund; ``(txid, error)``.

        Sends our refund-side pubNonce + unsigned refund tx to Boltz,
        aggregates its partial signature, and broadcasts through Boltz and
        our LND. The caller marks the swap row ``REFUNDED``.
        """
        txid, _hex, error = await self.refund_submarine_with_hex(
            swap,
            mode="cooperative",
            refund_address=refund_address,
            lockup_tx_hex=lockup_tx_hex,
            claim_public_key_hex=claim_public_key_hex,
            fee_rate_sat_vb=fee_rate_sat_vb,
        )
        return txid, error

    async def unilateral_refund_submarine(
        self,
        swap: BoltzSwap,
        refund_address: str,
        btc_tip_height: Optional[int],
        lockup_tx_hex: Optional[str] = None,
        fee_rate_sat_vb: Optional[float] = None,
    ) -> tuple[Optional[str], Optional[str]]:
        """Unilateral (script-path) submarine refund; ``(txid, error)``.

        The fallback for when Boltz will not co-sign. Spends the refund leaf
        with only our key, so it needs no Boltz cooperation, but the leaf
        carries a CHECKLOCKTIMEVERIFY: it is only valid once the tip reaches
        ``timeout_block_height``, and is refused before that.
        """
        txid, _hex, error = await self.refund_submarine_with_hex(
            swap,
            mode="unilateral",
            refund_address=refund_address,
            current_block_height=btc_tip_height,
            lockup_tx_hex=lockup_tx_hex,
            fee_rate_sat_vb=fee_rate_sat_vb,
        )
        return txid, error

    async def broadcast_submarine_refund(self, swap: BoltzSwap, tx_hex: str) -> tuple[bool, Optional[str]]:
        """Broadcast a signed submarine refund through our LND and through
        the swap's provider. ``(True, None)`` when either took it (a
        transaction already known counts)."""
        from app.services.lnd_service import lnd_service

        published, lnd_err = await lnd_service.publish_transaction(tx_hex)
        _data, provider_err = await self._swap_request(swap, "POST", "/chain/BTC/transaction", {"hex": tx_hex})
        if published or provider_err is None:
            return True, None
        return False, f"LND: {lnd_err}; swap service: {provider_err}"

    @_private_chain_lookups
    async def refund_submarine_with_hex(
        self,
        swap: BoltzSwap,
        *,
        mode: str,
        refund_address: str,
        current_block_height: Optional[int] = None,
        lockup_tx_hex: Optional[str] = None,
        claim_public_key_hex: Optional[str] = None,
        fee_rate_sat_vb: Optional[float] = None,
        broadcast: bool = True,
        boltz_url: Optional[str] = None,
        socks_proxy: Optional[str] = None,
    ) -> tuple[Optional[str], Optional[str], Optional[str]]:
        """Build a submarine refund; returns ``(txid, tx_hex, error)``.

        ``mode`` is ``cooperative`` or ``unilateral``. A caller with its own
        operator and channel (Anonymize) passes ``boltz_url``,
        ``socks_proxy``, ``lockup_tx_hex``, its fee rate and
        ``broadcast=False``: nothing then goes to the wallet's Boltz or LND,
        not even a lookup, and the signed refund comes back for the caller
        to broadcast.
        """
        if mode not in ("cooperative", "unilateral"):
            return None, None, f"unknown refund mode {mode!r}"
        if not REFUND_SCRIPT_PATH.exists():
            return None, None, f"Refund script not found at {REFUND_SCRIPT_PATH}"
        if not swap.claim_private_key_hex:
            return None, None, "swap is missing the encrypted refund private key"
        if not swap.boltz_swap_tree_json:
            return None, None, "swap is missing the persisted swap tree"
        own_channel = boltz_url is not None
        if boltz_url is not None and not boltz_url.strip():
            # A caller refunding through its own operator must name it; an
            # empty URL must not fall back to the wallet's Boltz and circuit.
            return None, None, "no swap operator URL for this refund"
        if mode == "unilateral":
            if swap.timeout_block_height is None:
                return None, None, "Swap has no recorded timeout height; cannot verify refund safety."
            if current_block_height is None:
                return (
                    None,
                    None,
                    (
                        "Chain tip is unavailable; cannot verify the lockup timeout has "
                        "passed. Refusing the unilateral refund until the tip is known."
                    ),
                )
            if current_block_height < swap.timeout_block_height:
                blocks_remaining = swap.timeout_block_height - current_block_height
                return (
                    None,
                    None,
                    (
                        f"Lockup timeout has not passed yet ({blocks_remaining} blocks "
                        "remaining); the unilateral refund only becomes valid at the "
                        "timeout. The cooperative refund is the only option until then."
                    ),
                )

        # Both modes need Boltz's claim pubkey: the cooperative refund
        # co-signs with it, and the unilateral one needs the Musig2 aggregate
        # to find the lockup output and build the control block. A caller on
        # its own channel never asks the wallet's Boltz for it.
        if own_channel:
            claim_pubkey = (
                claim_public_key_hex
                or swap.boltz_claim_public_key_hex
                or _extract_claim_pubkey_from_swap_tree(swap.boltz_swap_tree_json)
            )
        else:
            claim_pubkey = await self._resolve_boltz_claim_pubkey(swap, claim_public_key_hex)
        if not claim_pubkey:
            return (
                None,
                None,
                (
                    "cannot determine the swap service's claim public key "
                    "(missing on row, not returned by the service's status endpoint, "
                    "and could not be extracted from the persisted swap tree)"
                ),
            )

        if lockup_tx_hex is None:
            if own_channel:
                return None, None, "lockup tx hex is required when refunding through a caller's own channel"
            lockup_tx_hex, lookup_err = await self._lockup_tx_hex(swap, submarine=True)
            if lookup_err or not lockup_tx_hex:
                return None, None, f"cannot fetch lockup tx for {mode} refund: {lookup_err}"

        if own_channel:
            assert boltz_url is not None
            refund_url = boltz_url
        else:
            endpoint = self._endpoint(swap)
            if endpoint is None:
                return None, None, f"no address known for swap service {swap.provider_id!r}"
            refund_url = endpoint.base_url
            if fee_rate_sat_vb is None:
                fee_rate_sat_vb = await self._wallet_fee_rate()

        # The output the refund spends, by vout (see ``_lockup_selection``).
        if not swap.boltz_lockup_address:
            return None, None, "swap has no lockup address"
        selected, _matches, shape_problem = _lockup_selection(lockup_tx_hex, swap.boltz_lockup_address)
        if selected is None:
            return None, None, shape_problem or "the lockup transaction does not pay the swap's lockup address"
        from app.services.anonymize.txpolicy import compute_txid_from_hex

        refund_input: dict[str, Any] = {
            "mode": mode,
            "boltzUrl": refund_url,
            "swapId": swap.boltz_swap_id,
            "refundPrivateKey": decrypt_field(swap.claim_private_key_hex),
            "refundPublicKey": swap.claim_public_key_hex,
            "claimPublicKey": claim_pubkey,
            "swapTree": swap.boltz_swap_tree_json,
            "lockupTxHex": lockup_tx_hex,
            "lockupVout": selected[0],
            "lockupValue": selected[1],
            "refundAddress": refund_address,
            "timeoutBlockHeight": swap.timeout_block_height,
            "network": settings.bitcoin_network,
            # So the signed refund can also be broadcast through our LND.
            "emitTxHexStdout": True,
            "broadcast": broadcast,
        }
        if mode == "unilateral":
            refund_input["currentBlockHeight"] = current_block_height
        proxy = socks_proxy if own_channel else self._proxy
        if proxy:
            refund_input["socksProxy"] = proxy
        if fee_rate_sat_vb is not None and fee_rate_sat_vb > 0:
            # Clamp to the same sane ceiling the on-chain send path uses, so
            # an untrusted feerate cannot inflate the refund's miner fee and
            # burn the locked funds.
            from app.services.chain.backend import clamp_feerate_sat_per_vb

            clamped = clamp_feerate_sat_per_vb(fee_rate_sat_vb)
            if clamped is not None:
                refund_input["feeRate"] = float(clamped)

        label = "Refund script" if mode == "cooperative" else "Unilateral refund script"
        returncode, stdout_bytes, stderr_bytes, run_err = await self._run_node_script(
            REFUND_SCRIPT_PATH, refund_input, label=label, proxied=bool(proxy)
        )
        if run_err:
            return None, None, run_err
        return await self._finish_boltz_script(
            swap,
            label=label,
            returncode=returncode,
            stdout_bytes=stdout_bytes,
            stderr_bytes=stderr_bytes,
            verify_claim=False,
            publish_via_lnd=broadcast and not own_channel,
            expected_outpoint=(compute_txid_from_hex(lockup_tx_hex), selected[0]),
            # The script's fee rate (2 sat/vB when it was given none) over
            # 250 vB, well above a key- or script-path refund's size.
            verify_refund=(refund_address, selected[1], math.ceil(float(refund_input.get("feeRate") or 2.0) * 250)),
        )

    # ── Reverse swap claim safety (preimage before co-signature) ─────────
    #
    # The cooperative claim request carries our preimage, and the provider
    # answers with its partial signature only after it has it. A provider
    # that then refuses to co-sign can settle our Lightning payment with the
    # preimage and wait for its own refund at the timeout. So: no
    # cooperative claim close to the timeout; after any cooperative attempt
    # that did not give us our claim, the script-path claim (preimage and
    # our key, no provider) runs, and keeps being tried while the lockup is
    # unspent; and the provider's word alone never ends a swap whose claim
    # we have not broadcast.

    @classmethod
    def _external_payment_held(cls, swap: BoltzSwap) -> bool:
        """Paid from another wallet and the preimage never went out: that
        payment is only held by the provider and fails back once the
        lockup is gone."""
        return swap.managed_by == MANAGED_BY_EXTERNAL_PAYER and not cls._preimage_maybe_revealed(swap)

    @staticmethod
    def _preimage_maybe_revealed(swap: BoltzSwap) -> bool:
        """True once a claim request may have shown the provider our
        preimage: a cooperative claim was sent (recorded in
        ``status_history``), a claim was broadcast, or (rows from before
        the record existed) a claim attempt failed."""
        if swap.claim_txid:
            return True
        for entry in swap.status_history or []:
            if isinstance(entry, dict) and entry.get("event") in (_COOPERATIVE_CLAIM_SENT, _CLAIM_VANISHED):
                return True
        return swap.status == SwapStatus.CLAIMING and (swap.recovery_count or 0) > 0

    @staticmethod
    def _record_cooperative_claim_sent(swap: BoltzSwap) -> None:
        history = list(swap.status_history or [])
        history.append(
            {
                "event": _COOPERATIVE_CLAIM_SENT,
                "status": swap.status.value,
                "timestamp": _utc_now().isoformat(),
            }
        )
        swap.status_history = history

    @staticmethod
    async def _our_payment_status(swap: BoltzSwap) -> tuple[Optional[str], Optional[str]]:
        """Our LND's state for the swap's payment (``IN_FLIGHT``,
        ``SUCCEEDED``, ``FAILED``, ``INITIATED``, ``NOT_INITIATED``), looked
        up by hash, or ``(None, error)``."""
        from app.core.bolt11 import payment_hash_from_bolt11
        from app.services.lnd_service import lnd_service

        if swap.managed_by == MANAGED_BY_EXTERNAL_PAYER:
            # Paid from another wallet: our LND has no record of it. While
            # the preimage has not gone out the payer's HTLC is only held
            # (it fails back if the lockup goes elsewhere); once it may
            # have, the provider can settle it.
            return ("SUCCEEDED" if BoltzSwapService._preimage_maybe_revealed(swap) else "IN_FLIGHT"), None
        payment_hash = swap.lnd_payment_hash or (
            payment_hash_from_bolt11(swap.boltz_invoice) if swap.boltz_invoice else None
        )
        if not payment_hash:
            return None, "the swap has no payment hash"
        lookup, err = await lnd_service.track_payment(payment_hash)
        if err is not None or not lookup:
            return None, err or "LND gave no answer for the payment"
        return str(lookup.get("status") or "").upper(), None

    async def _unilateral_lockup_problem(self, swap: BoltzSwap, lockup_hex: Optional[str]) -> Optional[str]:
        """Why the script-path claim must not run now, or ``None``.

        It needs the full agreed amount in the lockup with at least one
        confirmation, as the cooperative claim does, unless our LND shows
        our payment SUCCEEDED: then the provider has the preimage already,
        and whatever is in the lockup, confirmed or not, is claimed (also
        when the chain cannot be asked: it is the last way to get it)."""
        status, _err = await self._our_payment_status(swap)
        if status == "SUCCEEDED":
            problem = await self._reverse_lockup_problem(
                swap, lockup_hex, require_full_amount=False, require_confirmed=False
            )
            if problem and problem.startswith(_LOCKUP_UNCHECKED):
                return None
            return problem
        return await self._reverse_lockup_problem(swap, lockup_hex, require_full_amount=True, require_confirmed=True)

    async def _claim_tip_height(self) -> Optional[int]:
        """The chain tip for the claim's blocks-left check (``None``: not
        known, and no cooperative claim then)."""
        return await self._tip_height_for_check()

    async def _claim_mode(self, swap: BoltzSwap) -> tuple[Optional[str], str]:
        """``("cooperative" | "unilateral" | None, why)`` for a swap to be
        claimed now. ``None``: no claim this tick.

        Script path once the provider may hold our preimage, and when fewer
        than ``BOLTZ_CLAIM_MIN_BLOCKS_LEFT`` blocks are left before the
        timeout. With fewer than ``_MIN_BLOCKS_FIRST_REVEAL`` blocks left
        (or past the timeout) and our preimage never sent, no claim at all: the provider can refund, so a claim would only show
        it the preimage in the mempool, and our payment comes back."""
        if self._preimage_maybe_revealed(swap):
            return "unilateral", (
                "a cooperative claim was sent and did not give us our claim, so the swap service may hold the preimage"
            )
        tip = await self._claim_tip_height()
        timeout = swap.timeout_block_height
        if tip is None or timeout is None:
            return None, "the chain tip or the swap's timeout is not known, so the claim waits"
        left = int(timeout) - int(tip)
        if left <= 0:
            return None, (
                f"the swap's timeout (block {timeout}) has passed and the preimage was never sent: "
                "no claim, the swap service can take its lockup back and your Lightning payment "
                "then comes back"
            )
        if left < _MIN_BLOCKS_FIRST_REVEAL:
            return None, (
                f"only {left} block(s) are left before the swap's timeout and the preimage was never "
                f"sent: a first claim this late (under {_MIN_BLOCKS_FIRST_REVEAL} blocks) could lose to "
                "the swap service's refund after showing it the preimage, so the wallet does not claim "
                "and your Lightning payment comes back"
            )
        if left < int(settings.boltz_claim_min_blocks_left):
            return "unilateral", (
                f"only {left} blocks are left before the swap's timeout "
                f"(BOLTZ_CLAIM_MIN_BLOCKS_LEFT={settings.boltz_claim_min_blocks_left})"
            )
        return "cooperative", ""

    async def _lockup_outpoint(self, swap: BoltzSwap) -> tuple[Optional[int], Optional[str], Optional[str]]:
        """``(vout, lockup_hex, error)``: the output of the recorded lockup
        transaction that pays the swap's lockup address, from our chain
        backend."""
        lockup_txid = (swap.lockup_txid or "").strip().lower()
        address = swap.boltz_lockup_address
        if not lockup_txid or not address:
            return None, None, "the swap has no recorded lockup transaction"
        from app.services.mempool_fee_service import mempool_fee_service

        hex_, err = await mempool_fee_service.get_transaction_hex(lockup_txid)
        if err or not hex_:
            return None, None, f"lockup transaction {lockup_txid}: {err or 'not found'}"
        # The output the claim script is given (see ``_lockup_selection``).
        selected, _matches, problem = _lockup_selection(hex_, address)
        if selected is None:
            return None, None, problem or f"lockup transaction {lockup_txid} does not pay the lockup address"
        return selected[0], hex_, None

    async def _lockup_spender(self, swap: BoltzSwap) -> tuple[str, Optional[str], Optional[str]]:
        """``("unspent" | "spent" | "unknown", spender txid, error)`` for the
        recorded lockup outpoint, from our chain backend's outspend lookup
        (mempool included)."""
        vout, _hex, err = await self._lockup_outpoint(swap)
        if vout is None:
            return "unknown", None, err
        from app.services.mempool_fee_service import mempool_fee_service

        out, oerr = await mempool_fee_service.get_outspend(
            str(swap.lockup_txid).lower(), vout, swap.boltz_lockup_address
        )
        if oerr is not None or out is None:
            return "unknown", None, f"lockup outspend: {oerr}"
        if out.get("spent"):
            spender = out.get("txid")
            return "spent", str(spender).lower() if spender else None, None
        return "unspent", None, None

    async def _lockup_output_state(self, swap: BoltzSwap) -> tuple[str, Optional[str], Optional[str]]:
        """``(state, lockup_hex, error)`` for the swap's lockup output, from
        our own chain backend: ``"unspent"`` (with the lockup tx hex),
        ``"spent"`` or ``"unknown"`` (the chain could not be asked).

        The recorded ``lockup_txid`` is set once. When it is not among the
        lockup address's unspent outputs and is not known to be spent (a
        reorg, or the provider re-broadcast its lockup under another txid),
        an output of the full amount at the address becomes the lockup:
        ``lockup_txid`` is refreshed to it, and the claim checks it as
        usual. Without a recorded txid, the provider's lockup transaction
        names it."""
        address = swap.boltz_lockup_address
        if not address:
            return "unknown", None, "swap has no lockup address"
        from app.services.mempool_fee_service import mempool_fee_service

        utxos, err = await mempool_fee_service.get_address_utxos(address)
        if err is not None or utxos is None:
            return "unknown", None, f"{_LOCKUP_UNCHECKED}: {err}"
        want = (swap.lockup_txid or "").strip().lower()
        expected = max(1, int(swap.onchain_amount_sats or 0))
        if not want:
            # With no lockup recorded, only an output of the full amount is
            # taken for it (not dust someone sent to the address).
            utxos = [u for u in utxos if int(u.get("value_sats") or 0) >= expected]
        if not want and not utxos:
            # Nothing at the address and no lockup recorded: ask the
            # provider which transaction it was, so the spender can be found.
            prov_hex, _perr = await self.get_lockup_transaction(swap)
            if prov_hex:
                from app.services.anonymize.txpolicy import compute_txid_from_hex

                try:
                    swap.lockup_txid = compute_txid_from_hex(prov_hex)
                    want = swap.lockup_txid
                except Exception:  # noqa: BLE001
                    pass
            return "spent", None, None
        for utxo in utxos:
            txid = str(utxo.get("txid") or "").lower()
            if want and txid != want:
                continue
            hex_, herr = await mempool_fee_service.get_transaction_hex(txid)
            if herr or not hex_:
                return "unknown", None, f"{_LOCKUP_UNCHECKED}: lockup transaction {txid}: {herr}"
            if not want:
                swap.lockup_txid = txid
            return "unspent", hex_, None
        if not utxos:
            return "spent", None, None
        # The recorded lockup is not unspent; another output is at the address.
        spend_state, _spender, _serr = await self._lockup_spender(swap)
        if spend_state == "spent":
            return "spent", None, None
        full = [u for u in utxos if int(u.get("value_sats") or 0) >= expected]
        if not full:
            return "spent", None, None
        utxo = max(full, key=lambda u: (u.get("confirmed") is True, int(u.get("value_sats") or 0)))
        txid = str(utxo.get("txid") or "").lower()
        hex_, herr = await mempool_fee_service.get_transaction_hex(txid)
        if herr or not hex_:
            return "unknown", None, f"{_LOCKUP_UNCHECKED}: lockup transaction {txid}: {herr}"
        logger.warning(
            "Swap %s: recorded lockup %s is gone; the lockup at the address is now %s",
            swap.boltz_swap_id,
            want,
            txid,
        )
        history = list(swap.status_history or [])
        history.append(
            {"event": "lockup_txid_refreshed", "old": want, "new": txid, "timestamp": _utc_now().isoformat()}
        )
        swap.status_history = history
        swap.lockup_txid = txid
        return "unspent", hex_, None

    async def _find_our_claim(self, swap: BoltzSwap) -> tuple[Optional[str], Optional[str]]:
        """``(txid, error)`` for the transaction that spent the swap's lockup
        outpoint, when it is our claim (it pays our destination address).

        The actual spender comes first, from our chain backend's outspend
        lookup for the lockup outpoint (txid and vout), so a claim whose txid
        was lost is found even after its output was spent onward, and a
        recorded claim that was replaced does not count. Only when the
        spender cannot be determined are the recorded claim and the
        outputs at the destination (our LND, then the chain backend) tried;
        a claim found that way completes the swap only once confirmed.
        ``(None, None)``: the spender is known and is not ours.
        ``(None, error)``: it is not known (the caller waits)."""
        lockup_txid = (swap.lockup_txid or "").strip().lower()
        if not lockup_txid:
            return None, "the swap has no recorded lockup transaction"
        try:
            from app.services.chain.electrum_protocol import address_to_script_pubkey

            dest_spk = address_to_script_pubkey(swap.destination_address, settings.bitcoin_network).hex().lower()
        except Exception as exc:  # noqa: BLE001
            return None, f"the destination address does not parse: {exc}"
        from app.services.lnd_service import lnd_service
        from app.services.mempool_fee_service import mempool_fee_service

        errors: list[str] = []
        vout, lockup_hex, verr = await self._lockup_outpoint(swap)
        if vout is None:
            errors.append(str(verr))
        lockup_value = _output_value(lockup_hex, vout)

        def _spends_lockup(hex_: str) -> tuple[bool, bool]:
            """``(spends the lockup, is our claim)``. With the outpoint
            known, "ours" means shaped like the claims we build: the lockup
            outpoint as its only input and one output to our destination
            worth the lockup less a bounded fee. A transaction that only adds
            an output to our address (the provider's refund paying us dust)
            is not our claim."""
            inputs, scripts = _tx_inputs_and_output_scripts(hex_)
            if vout is None:
                return any(t == lockup_txid for t, _v in inputs), dest_spk in scripts
            spends = (lockup_txid, vout) in inputs
            if not spends:
                return False, False
            return True, _is_claim_shaped(hex_, dest_spk, (lockup_txid, vout), lockup_value, swap)

        if vout is not None:
            out, oerr = await mempool_fee_service.get_outspend(lockup_txid, vout, swap.boltz_lockup_address)
            if oerr is not None or out is None:
                errors.append(f"lockup outspend: {oerr}")
            elif not out.get("spent"):
                return None, "the lockup is not spent"
            elif out.get("txid"):
                spender = str(out["txid"]).lower()
                hex_, herr = await mempool_fee_service.get_transaction_hex(spender)
                if herr or not hex_:
                    errors.append(f"{spender}: {herr}")
                else:
                    spends, pays_us = _spends_lockup(hex_)
                    if spends and pays_us:
                        return spender, None
                    if spends:
                        logger.error(
                            "Swap %s: lockup %s:%s was spent by %s, which does not pay our destination",
                            swap.boltz_swap_id,
                            lockup_txid,
                            vout,
                            spender,
                        )
                        return None, None
                    errors.append(f"{spender} reported as the spender does not spend the lockup")

        # The spender is not known: the recorded claim, then the outputs at
        # the destination.
        candidates: list[str] = []
        if swap.claim_txid:
            candidates.append(swap.claim_txid.lower())
        try:
            wallet_utxos, _wallet_err = await lnd_service.list_unspent(min_confs=0)
        except Exception:  # noqa: BLE001 — the chain lookup still runs
            wallet_utxos = None
        for wu in wallet_utxos or []:
            outpoint: Any = wu.get("outpoint") or {}
            if wu.get("address") == swap.destination_address and outpoint.get("txid_str"):
                candidates.append(str(outpoint["txid_str"]).lower())
        # The destination address goes only to Electrum (a backend of the
        # user's own); never to the HTTP backend, which may be a public
        # explorer that would then see where the swap paid out.
        if getattr(mempool_fee_service, "_electrum", None) is not None:
            chain_utxos, chain_err = await mempool_fee_service.get_address_utxos(swap.destination_address)
            if chain_err is not None:
                errors.append(f"destination address: {chain_err}")
            for cu in chain_utxos or []:
                if cu.get("txid"):
                    candidates.append(str(cu["txid"]).lower())
        recorded_claim = (swap.claim_txid or "").lower()
        seen: set[str] = set()
        for txid in candidates:
            if txid in seen or txid == lockup_txid:
                continue
            seen.add(txid)
            if vout is None and txid != recorded_claim:
                # Without the lockup output we can only tell that a
                # transaction spends *some* output of the lockup transaction:
                # one spending the provider's own change and paying dust to
                # our address would pass. Only the claim we built (against
                # the validated outpoint) counts until the outpoint is known.
                continue
            hex_, txerr = await mempool_fee_service.get_transaction_hex(txid)
            if txerr or not hex_:
                continue
            spends, pays_us = _spends_lockup(hex_)
            if spends and pays_us:
                return txid, None
        return None, "; ".join(errors) or "the transaction that spent the lockup was not found"

    async def _provider_kept_payment(self, swap: BoltzSwap, detail: str) -> None:
        """End a swap whose provider took our payment while its lockup went
        to something other than our claim: FAILED, an honest message, an
        alert."""
        swap.status = SwapStatus.FAILED
        swap.error_message = f"{PROVIDER_KEPT_PAYMENT_MARK} {detail}"
        swap.completed_at = _utc_now()
        logger.error("Swap %s: %s", swap.boltz_swap_id, swap.error_message)
        try:
            from app.services.alert_service import send_alert

            await send_alert(
                "swap_provider_kept_payment",
                f"Swap {swap.boltz_swap_id}: {swap.error_message}",
                details={
                    "swap_id": swap.boltz_swap_id,
                    "provider_id": swap.provider_id,
                    "lockup_txid": swap.lockup_txid,
                    "lockup_address": swap.boltz_lockup_address,
                },
            )
        except Exception:  # noqa: BLE001 — alerting must not mask the result
            logger.debug("provider-kept-payment alert emit failed", exc_info=True)

    async def _record_found_claim(self, swap: BoltzSwap, txid: str) -> None:
        """Our claim ``txid`` spent the lockup: record it. The swap is
        COMPLETED once it has ``_CLAIM_COMPLETE_CONFS`` confirmations,
        CLAIMED until then (a provider refund could still replace an
        unconfirmed claim after the timeout)."""
        from app.services.mempool_fee_service import mempool_fee_service

        swap.claim_txid = txid
        swap.error_message = None
        confs = 0
        try:
            info, _err = await mempool_fee_service.get_transaction_confirmations(txid)
            confs = int((info or {}).get("confirmations") or 0)
        except Exception:  # noqa: BLE001 — not confirmed as far as we know
            confs = 0
        if confs >= _CLAIM_COMPLETE_CONFS:
            swap.status = SwapStatus.COMPLETED
            swap.completed_at = _utc_now()
            logger.info("Swap %s: our claim %s spent the lockup (%d confs); complete", swap.boltz_swap_id, txid, confs)
        else:
            swap.status = SwapStatus.CLAIMED
            logger.info("Swap %s: our claim %s spent the lockup; waiting for confirmations", swap.boltz_swap_id, txid)

    async def _needs_review(self, swap: BoltzSwap, detail: str) -> None:
        """End a swap whose outcome the wallet cannot determine: FAILED with
        a review message and an alert."""
        swap.status = SwapStatus.FAILED
        swap.error_message = f"{SWAP_NEEDS_REVIEW_MARK} {detail}"
        swap.completed_at = _utc_now()
        logger.error("Swap %s: %s", swap.boltz_swap_id, swap.error_message)
        try:
            from app.services.alert_service import send_alert

            await send_alert(
                "swap_needs_review",
                f"Swap {swap.boltz_swap_id}: {swap.error_message}",
                details={"swap_id": swap.boltz_swap_id, "provider_id": swap.provider_id},
            )
        except Exception:  # noqa: BLE001
            logger.debug("needs-review alert emit failed", exc_info=True)

    async def _recheck_claimed(
        self, db: AsyncSession, swap: BoltzSwap, *, ended: Optional[str] = None
    ) -> Optional[str]:
        """A swap with a claim of ours on record: what the chain shows
        decides, not the provider.

        The lockup spent by our claim: complete once it has
        ``_CLAIM_COMPLETE_CONFS`` confirmations. Spent by something else:
        our LND decides (see :meth:`_resolve_spent_lockup`). Confirmed and
        unspent while our claim is in no block or mempool (after a grace
        period from its broadcast): the claim is gone, so it is cleared
        and made again by the script path."""
        from app.services.mempool_fee_service import mempool_fee_service

        state, _spender, err = await self._lockup_spender(swap)
        if state == "unknown":
            # The recorded lockup may be gone (a reorg, or the provider's
            # lockup re-broadcast under another txid): a lockup of the full
            # amount at the address takes its place, and our claim (which
            # spent the old one) is made again.
            old_lockup = swap.lockup_txid
            lstate, lhex, _lerr = await self._lockup_output_state(swap)
            if lstate == "unspent" and swap.lockup_txid != old_lockup:
                return await self._reclaim_vanished(db, swap, lhex)
            # The spender cannot be determined: the recorded claim completes
            # the swap only once buried.
            if swap.claim_txid:
                info, _cerr = await mempool_fee_service.get_transaction_confirmations(swap.claim_txid)
                if int((info or {}).get("confirmations") or 0) >= _CLAIM_COMPLETE_CONFS:
                    swap.status = SwapStatus.COMPLETED
                    swap.completed_at = _utc_now()
                    return None
            return err
        if state == "spent":
            found, ferr = await self._find_our_claim(swap)
            if found:
                await self._record_found_claim(swap, found)
                return None
            if ferr:
                return ferr
            return await self._resolve_spent_lockup(swap, ended=ended)
        return await self._reclaim_vanished(db, swap, None)

    async def _alert_ambiguous_lockup(self, swap: BoltzSwap, problem: str) -> None:
        """Once per swap: record and alert a lockup transaction that pays
        the lockup address more than once (the swap stays unclaimed, and
        our payment fails back at its timeout)."""
        if any(isinstance(e, dict) and e.get("event") == "lockup_ambiguous" for e in swap.status_history or []):
            return
        history = list(swap.status_history or [])
        history.append({"event": "lockup_ambiguous", "timestamp": _utc_now().isoformat()})
        swap.status_history = history
        swap.error_message = (
            f"{SWAP_NEEDS_REVIEW_MARK} {problem}. The preimage was not sent; if the swap service does not "
            "lock up again in a single output, your Lightning payment comes back at its timeout."
        )
        logger.error("Swap %s: %s", swap.boltz_swap_id, problem)
        try:
            from app.services.alert_service import send_alert

            await send_alert(
                "swap_needs_review",
                f"Swap {swap.boltz_swap_id}: {problem}",
                details={"swap_id": swap.boltz_swap_id, "provider_id": swap.provider_id},
            )
        except Exception:  # noqa: BLE001
            logger.debug("ambiguous-lockup alert emit failed", exc_info=True)

    async def _claimed_tick(self, db: AsyncSession, swap: BoltzSwap) -> Optional[str]:
        """A CLAIMED swap: COMPLETED once our claim has
        ``_CLAIM_COMPLETE_CONFS`` confirmations (a buried claim cannot be
        replaced); before that, :meth:`_recheck_claimed` checks that it is
        still what spends the lockup. Whatever the provider reports."""
        from app.services.mempool_fee_service import mempool_fee_service

        assert swap.claim_txid
        confs = 0
        try:
            info = await mempool_fee_service.optional_confirmations(swap.claim_txid)
            if not info:
                info, _err = await mempool_fee_service.get_transaction_confirmations(swap.claim_txid)
            confs = int((info or {}).get("confirmations") or 0)
        except Exception as exc:  # noqa: BLE001
            logger.debug("swap %s on-chain confirmation check failed: %s", swap.boltz_swap_id, exc)
        if confs >= _CLAIM_COMPLETE_CONFS:
            swap.status = SwapStatus.COMPLETED
            swap.completed_at = _utc_now()
            logger.info("Swap %s complete: claim %s has %d confirmations", swap.boltz_swap_id, swap.claim_txid, confs)
            return None
        if swap.lockup_txid:
            return await self._recheck_claimed(db, swap)
        return None

    async def _reclaim_vanished(self, db: AsyncSession, swap: BoltzSwap, lockup_hex: Optional[str]) -> Optional[str]:
        """Our recorded claim spends no current lockup (it left the mempool,
        or the lockup it spent was reorged away): once past the grace
        period from its broadcast, and with the lockup confirmed and
        unspent, clear it and claim again by the script path."""
        from app.services.mempool_fee_service import mempool_fee_service

        broadcast_at = swap.claim_broadcast_at
        if broadcast_at is not None:
            if broadcast_at.tzinfo is None:
                broadcast_at = broadcast_at.replace(tzinfo=timezone.utc)
            if (_utc_now() - broadcast_at).total_seconds() < _CLAIM_VANISH_GRACE_S:
                return None
        utxos, uerr = await mempool_fee_service.get_address_utxos(swap.boltz_lockup_address or "")
        lockup_confirmed = any(
            str(u.get("txid") or "").lower() == str(swap.lockup_txid or "").lower() and u.get("confirmed") is True
            for u in utxos or []
        )
        if uerr is not None or not lockup_confirmed:
            return uerr
        old = swap.claim_txid
        history = list(swap.status_history or [])
        history.append({"event": _CLAIM_VANISHED, "claim_txid": old, "timestamp": _utc_now().isoformat()})
        swap.status_history = history
        swap.claim_txid = None
        swap.claim_broadcast_at = None
        swap.status = SwapStatus.CLAIMING
        swap.error_message = (
            f"This wallet's claim {old} is no longer in a block or the mempool while the lockup is unspent. "
            "The wallet claims again without the swap service."
        )
        logger.error("Swap %s: claim %s vanished; claiming again by the script path", swap.boltz_swap_id, old)
        _swap, cerr = await self._claim_step(db, swap, force_unilateral=True, lockup_hex=lockup_hex)
        return cerr

    def _payment_came_back(self, swap: BoltzSwap, status: str, ended: Optional[str]) -> None:
        """Our payment failed back (or was never made): REFUNDED after the
        provider's refund, FAILED when it ended the swap otherwise."""
        lead = (
            "The swap service took its on-chain lockup back, so this swap did not complete. "
            if ended is None
            else f"The swap service ended the swap ({ended}), so it did not complete. "
        )
        swap.status = SwapStatus.REFUNDED if ended is None else SwapStatus.FAILED
        if status == _EXTERNAL_HELD:
            tail = (
                "It was paid from another wallet, and the swap service never received the preimage from "
                "this wallet, so that payment fails back to the wallet that paid it."
            )
        elif status == "FAILED":
            tail = "Your Lightning payment came back: LND shows it failed, and the sats are in your channel balance."
        else:
            tail = "LND shows no Lightning payment from this wallet for it, so nothing was taken."
        swap.error_message = lead + tail
        swap.completed_at = _utc_now()
        logger.warning("Swap %s ended by the swap service (%s); our payment %s", swap.boltz_swap_id, ended, status)

    async def _resolve_spent_lockup(
        self, swap: BoltzSwap, *, ended: Optional[str] = None, payment: Optional[str] = None
    ) -> Optional[str]:
        """The lockup is gone without a claim of ours on record. Our claim
        spent it: complete. Something else did: our LND decides (payment
        succeeded: the provider kept it, FAILED with an alert; failed or
        never made: it came back; pending or unknown: wait). Returns an
        error while it cannot be decided."""
        if not swap.lockup_txid:
            # Nothing at the lockup address and no record (nor the
            # provider) of which transaction the lockup was.
            if payment is None:
                payment, _perr = await self._our_payment_status(swap)
            if payment in ("FAILED", "NOT_INITIATED"):
                self._payment_came_back(swap, payment, ended)
                return None
            if payment == "SUCCEEDED":
                await self._needs_review(
                    swap,
                    "your Lightning payment succeeded, but the wallet has no record of the swap "
                    "service's lockup transaction and finds nothing at the lockup address, so it cannot "
                    "tell whether the on-chain funds reached your destination. Check the lockup address "
                    "on a block explorer.",
                )
                return None
            if self._external_payment_held(swap):
                self._payment_came_back(swap, _EXTERNAL_HELD, ended)
                return None
            swap.error_message = (
                "No lockup is at the lockup address and none is on record; your Lightning payment is "
                "still pending. The wallet keeps checking."
            )
            return None
        found, ferr = await self._find_our_claim(swap)
        if found:
            await self._record_found_claim(swap, found)
            return None
        if ferr:
            swap.error_message = (
                "The lockup of this swap is spent and no claim of this wallet is on record; the wallet "
                "could not yet find out what spent it, and checks again."
            )
            return ferr
        if payment is None:
            payment, perr = await self._our_payment_status(swap)
            if payment is None:
                swap.error_message = (
                    "The lockup of this swap was spent by a transaction that is not this wallet's claim. "
                    "The wallet could not check your Lightning payment yet, and checks again."
                )
                return perr
        if payment == "SUCCEEDED":
            await self._provider_kept_payment(
                swap,
                "LND shows your payment succeeded, so the service received the preimage, and the lockup "
                "was spent by a transaction that does not pay your destination (the service's refund, "
                "typically) instead of by this wallet's claim. The sats of this swap are lost to the service.",
            )
            return None
        if payment in ("FAILED", "NOT_INITIATED"):
            self._payment_came_back(swap, payment, ended)
            return None
        if self._external_payment_held(swap):
            self._payment_came_back(swap, _EXTERNAL_HELD, ended)
            return None
        swap.error_message = (
            "The lockup of this swap was spent by a transaction that is not this wallet's claim. Your "
            "Lightning payment is still pending and should come back; the wallet keeps checking."
        )
        return None

    async def _claim_unspent_lockup(self, db: AsyncSession, swap: BoltzSwap, message: str) -> Optional[str]:
        """The provider ended the swap on its side, but the lockup is still
        unspent: claim it. The script path is forced only when the preimage
        is out already (our payment succeeded, or a claim request went to
        the provider); otherwise the usual gates apply (no first claim at
        or near the timeout)."""
        swap.status = SwapStatus.CLAIMING
        swap.error_message = message
        logger.error("Swap %s: %s", swap.boltz_swap_id, message)
        payment, _perr = await self._our_payment_status(swap)
        force = payment == "SUCCEEDED" or self._preimage_maybe_revealed(swap)
        _swap, err = await self._claim_step(db, swap, force_unilateral=force)
        return err

    async def _settled_without_claim(self, db: AsyncSession, swap: BoltzSwap) -> Optional[str]:
        """``invoice.settled`` with no claim of ours recorded. The swap is
        complete only if our claim spent the lockup."""
        state, _hex, err = await self._lockup_output_state(swap)
        if state == "unknown":
            swap.error_message = (
                "The swap service reports your Lightning payment settled, but no claim of this wallet "
                "is on record and the lockup could not be checked on chain yet. The wallet checks again."
            )
            return err
        if state == "unspent":
            return await self._claim_unspent_lockup(
                db,
                swap,
                "The swap service reports your Lightning payment settled, but its lockup is still unspent "
                "and no claim of this wallet is on record. The wallet claims it without the service.",
            )
        return await self._resolve_spent_lockup(swap)

    async def _provider_refunded(
        self, db: AsyncSession, swap: BoltzSwap, *, ended: Optional[str] = None
    ) -> Optional[str]:
        """``transaction.refunded`` (or, with ``ended``, another status by
        which the provider ended a swap whose lockup we saw): what happened
        to our payment decides.

        Failed (or never made): it came back. Succeeded: the provider has
        the preimage and took the payment; an unspent lockup is claimed by
        the script path, a lockup our claim spent completes the swap,
        anything else is a failure with an alert. Still pending: an unspent
        lockup is claimed as usual, else we wait for the payment."""
        if swap.claim_txid:
            # A claim of ours is on record: the chain decides.
            return await self._recheck_claimed(db, swap, ended=ended)
        what = "it refunded its lockup" if ended is None else f"it ended the swap ({ended})"
        status, perr = await self._our_payment_status(swap)
        if perr is not None or status is None:
            swap.error_message = (
                f"The swap service reports {what}. The wallet could not check your Lightning payment yet, "
                "and checks again."
            )
            return perr
        if status in ("FAILED", "NOT_INITIATED"):
            self._payment_came_back(swap, status, ended)
            return None
        state, _hex, err = await self._lockup_output_state(swap)
        if state == "unknown":
            swap.error_message = (
                f"The swap service reports {what}. The wallet could not check the lockup on chain yet, "
                "and checks again."
            )
            return err
        if state == "unspent":
            if status != "SUCCEEDED":
                # Pending: the usual gates decide whether to claim.
                swap.status = SwapStatus.CLAIMING
                _swap, cerr = await self._claim_step(db, swap)
                return cerr
            return await self._claim_unspent_lockup(
                db,
                swap,
                f"The swap service reports {what}, but your Lightning payment went through and the "
                "lockup is still unspent. The wallet claims it without the service.",
            )
        return await self._resolve_spent_lockup(swap, ended=ended, payment=status)

    async def _claim_step(
        self,
        db: AsyncSession,
        swap: BoltzSwap,
        *,
        force_unilateral: bool = False,
        lockup_hex: Optional[str] = None,
    ) -> tuple[BoltzSwap, Optional[str]]:
        """Claim a CLAIMING swap's lockup (see :meth:`_claim_mode`) and
        commit. A cooperative claim is recorded as sent before it goes
        out; if it does not give us our claim, the script-path claim runs
        straight after."""
        if swap.claim_txid:
            await db.commit()
            return swap, None
        if force_unilateral:
            mode: Optional[str] = "unilateral"
            why = "the swap service ended the swap on its side with the lockup unspent"
        else:
            mode, why = await self._claim_mode(swap)
        if mode is None:
            logger.warning("Swap %s: not claiming: %s", swap.boltz_swap_id, why)
            await db.commit()
            return swap, why
        if mode == "cooperative":
            lockup_hex, lockup_err = await self.get_lockup_transaction(swap)
            if lockup_err or not lockup_hex:
                logger.warning("Failed to fetch lockup tx: %s", lockup_err)
                await db.commit()
                return swap, lockup_err or "Lockup transaction unavailable"
            lockup_problem = await self._reverse_lockup_problem(swap, lockup_hex)
        else:
            logger.warning("Swap %s: claiming without the swap service: %s", swap.boltz_swap_id, why)
            if lockup_hex is None and swap.boltz_lockup_address:
                state, state_hex, _state_err = await self._lockup_output_state(swap)
                if state == "spent" and swap.lockup_txid:
                    # Nothing left to claim. Our claim may have spent it (its
                    # txid lost when the script failed after broadcasting):
                    # complete; else our LND says what happened.
                    resolve_err = await self._resolve_spent_lockup(swap)
                    await db.commit()
                    return swap, resolve_err
                if state == "unspent":
                    # The lockup as our chain backend shows it (refreshed if
                    # the recorded one is gone), not the provider's word.
                    lockup_hex = state_hex
            if lockup_hex is None:
                lockup_hex, lockup_err = await self._lockup_tx_hex(swap, submarine=False)
                if lockup_err or not lockup_hex:
                    await db.commit()
                    return swap, lockup_err or "Lockup transaction unavailable"
            lockup_problem = await self._unilateral_lockup_problem(swap, lockup_hex)
        if lockup_problem and lockup_problem.startswith(_LOCKUP_UNCONFIRMED):
            # Not an error: the claim runs on a later tick, once the lockup
            # has a confirmation.
            logger.info("Swap %s: %s", swap.boltz_swap_id, lockup_problem)
            await db.commit()
            return swap, None
        if lockup_problem and lockup_problem.startswith((_LOCKUP_AMBIGUOUS, LOCKUP_LOOKALIKE)):
            await self._alert_ambiguous_lockup(swap, lockup_problem)
        if lockup_problem:
            logger.warning("Swap %s: not claiming yet: %s", swap.boltz_swap_id, lockup_problem)
            await db.commit()
            return swap, lockup_problem

        # Concurrent-claim guard. ``advance_swap`` can run at the same time
        # for the same swap (the user-driven ``process_boltz_swap`` retry
        # and the periodic ``recover_boltz_swaps``). The row is locked
        # ``FOR UPDATE`` (a narrow SELECT on ``claim_txid`` only, so the
        # uncommitted in-memory status is kept): a second worker blocks
        # here until the first commits its ``claim_txid``, then reads it
        # and does not claim again. (On SQLite the lock is a no-op; the
        # mempool's double-spend rejection is the backstop there.)
        existing = await self._claimed_elsewhere(db, swap)
        if existing:
            return swap, None

        fee_rate = await self._wallet_fee_rate("high")
        if mode == "cooperative":
            # The cooperative claim ran the full lockup checks on our own
            # chain view, so this hex is the lockup.
            _record_missing_lockup_txid(swap, lockup_hex)
            # Recorded (and committed) before the request carrying the
            # preimage goes out, so that a crash mid-claim still leaves the
            # swap on the script path. The commit releases the row lock;
            # take it again.
            self._record_cooperative_claim_sent(swap)
            await db.commit()
            if await self._claimed_elsewhere(db, swap):
                return swap, None
            claim_txid, claim_err = await self.cooperative_claim(swap, lockup_hex)
            if claim_err:
                logger.error("Claim failed for %s: %s", swap.boltz_swap_id, claim_err)
                swap.recovery_count = (swap.recovery_count or 0) + 1
                swap.recovery_attempted_at = _utc_now()
                fallback_problem = await self._unilateral_lockup_problem(swap, lockup_hex)
                if fallback_problem:
                    await db.commit()
                    return swap, f"{claim_err}; the claim without the swap service waits: {fallback_problem}"
                logger.warning(
                    "Swap %s: the cooperative claim did not go through; claiming without the swap service",
                    swap.boltz_swap_id,
                )
                claim_txid, unilateral_err = await self.unilateral_claim(swap, lockup_hex, fee_rate_sat_vb=fee_rate)
                if unilateral_err:
                    await db.commit()
                    return swap, f"{claim_err}; claim without the swap service: {unilateral_err}"
        else:
            claim_txid, claim_err = await self.unilateral_claim(swap, lockup_hex, fee_rate_sat_vb=fee_rate)
            if claim_err:
                logger.error("Claim without the swap service failed for %s: %s", swap.boltz_swap_id, claim_err)
                swap.recovery_count = (swap.recovery_count or 0) + 1
                swap.recovery_attempted_at = _utc_now()
                await db.commit()
                return swap, claim_err

        # One more check before persisting: if a concurrent worker
        # broadcast a different claim tx while our subprocess was running,
        # keep whichever was already written; the mempool decides which
        # confirms.
        post_claim_existing = (await db.execute(select(BoltzSwap.claim_txid).where(BoltzSwap.id == swap.id))).scalar()
        if post_claim_existing:
            logger.info(
                "Swap %s: concurrent claim already wrote txid=%s; not overwriting with %s",
                swap.boltz_swap_id,
                post_claim_existing,
                claim_txid,
            )
            swap.claim_txid = post_claim_existing
            swap.status = SwapStatus.CLAIMED
            await db.commit()
            return swap, None
        assert claim_txid is not None
        swap.claim_txid = claim_txid
        # A script-path claim may have used hex the chain could not check;
        # now that a claim spending it was accepted, it is the lockup.
        _record_missing_lockup_txid(swap, lockup_hex)
        swap.status = SwapStatus.CLAIMED
        swap.error_message = None
        logger.info("Swap %s claimed: txid=%s", swap.boltz_swap_id, claim_txid)

        # Auto-label the resulting UTXO so it shows up in the dashboard's
        # UTXO tab with sensible provenance. The claim script always sweeps
        # to a single output at index 0. Failures here must not break the
        # swap.
        try:
            from app.models.utxo_label import UtxoLabel, UtxoLabelSource

            amt = swap.onchain_amount_sats or swap.invoice_amount_sats
            db.add(
                UtxoLabel(
                    txid=claim_txid.lower(),
                    vout=0,
                    label=f"Loop-out: {amt} sats",
                    source=UtxoLabelSource.AUTO_SWAP,
                )
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("auto-label for claim %s failed: %s", claim_txid, exc)
        await db.commit()
        return swap, None

    @staticmethod
    async def _claimed_elsewhere(db: AsyncSession, swap: BoltzSwap) -> Optional[str]:
        """Lock the row and return a claim txid another worker recorded
        (promoting the in-memory swap to it), else ``None``."""
        existing = (
            await db.execute(select(BoltzSwap.claim_txid).where(BoltzSwap.id == swap.id).with_for_update())
        ).scalar()
        if existing:
            logger.info(
                "Swap %s: another worker already claimed (claim_txid=%s); not claiming again",
                swap.boltz_swap_id,
                existing,
            )
            swap.claim_txid = existing
            swap.status = SwapStatus.CLAIMED
            await db.commit()
        return existing

    @_private_chain_lookups
    async def advance_swap(
        self,
        db: AsyncSession,
        swap: BoltzSwap,
    ) -> tuple[BoltzSwap, Optional[str]]:
        """Check swap status and advance the lifecycle.

        Called by the Celery monitoring task. Handles all state transitions
        from CREATED through COMPLETED, including failure and refund states.
        Swaps another feature drives (``managed_by``) are left alone.
        """
        if _driven_elsewhere(swap):
            return swap, None
        boltz_status, boltz_data, err = await self.get_swap_status_from_boltz(swap)
        if err:
            logger.warning("Failed to check Boltz status for %s: %s", swap.boltz_swap_id, err)
            if swap.status == SwapStatus.CLAIMING and not swap.claim_txid and self._preimage_maybe_revealed(swap):
                # A provider that may hold our preimage and then stops
                # answering must not stall the claim without it.
                _swap, claim_err = await self._claim_step(db, swap)
                return swap, claim_err or err
            if swap.status == SwapStatus.CLAIMED and swap.claim_txid:
                await self._recheck_claimed(db, swap)
                await db.commit()
            return swap, err

        old_boltz_status = swap.boltz_status
        swap.boltz_status = boltz_status
        swap.updated_at = _utc_now()

        if boltz_status != old_boltz_status:
            history = swap.status_history or []
            history.append(
                {
                    "status": swap.status.value,
                    "boltz_status": boltz_status,
                    "timestamp": _utc_now().isoformat(),
                }
            )
            swap.status_history = history

        if swap.status == SwapStatus.CLAIMING and not swap.claim_txid and self._preimage_maybe_revealed(swap):
            # The provider may hold our preimage: whatever it now reports,
            # claim by the script path (or settle what happened to the
            # lockup) rather than take its word.
            return await self._claim_step(db, swap)

        # The provider ended a swap whose lockup we saw: our LND and the
        # chain decide, as for its refund.
        if boltz_status in ("invoice.expired", "swap.expired", "transaction.failed") and swap.status in (
            SwapStatus.CLAIMING,
            SwapStatus.CLAIMED,
        ):
            ended_err = await self._provider_refunded(db, swap, ended=boltz_status)
            await db.commit()
            return swap, ended_err

        # The provider ended a swap before we saw its lockup: our LND says
        # whether our payment is back (then the swap failed) or still out.
        if boltz_status in ("invoice.expired", "swap.expired", "transaction.failed") and swap.status in (
            SwapStatus.CREATED,
            SwapStatus.PAYING_INVOICE,
            SwapStatus.INVOICE_PAID,
        ):
            from app.core.bolt11 import payment_hash_from_bolt11

            has_hash = bool(
                swap.lnd_payment_hash or (payment_hash_from_bolt11(swap.boltz_invoice) if swap.boltz_invoice else None)
            )
            payment, perr = await self._our_payment_status(swap) if has_hash else ("NOT_INITIATED", None)
            if payment == "SUCCEEDED":
                # Paid: the provider has been paid, so the lockup decides.
                ended_err = await self._provider_refunded(db, swap, ended=boltz_status)
                await db.commit()
                return swap, ended_err
            if payment not in ("FAILED", "NOT_INITIATED") and not self._external_payment_held(swap):
                swap.error_message = (
                    f"The swap service ended the swap ({boltz_status}). Your Lightning payment is still "
                    "pending"
                    + ("" if payment else " or LND could not be asked")
                    + "; the wallet waits for it to come back."
                )
                await db.commit()
                return swap, perr

        # Terminal failure states
        if boltz_status in ("invoice.expired", "swap.expired", "transaction.failed"):
            swap.status = SwapStatus.FAILED
            swap.error_message = f"The swap service ended the swap: {boltz_status}"
            swap.completed_at = _utc_now()
            logger.warning("Swap %s failed: %s", swap.boltz_swap_id, boltz_status)

        elif boltz_status == "transaction.refunded":
            # The provider's word alone does not end the swap: our LND says
            # whether our payment came back or was taken, and the chain
            # whether the lockup is still there to claim.
            refund_err = await self._provider_refunded(db, swap)
            await db.commit()
            return swap, refund_err

        elif boltz_status == "invoice.settled" and not swap.claim_txid:
            # Settled with no claim of ours recorded: complete only if our
            # claim spent the lockup (a claim broadcast whose txid was not
            # saved is found again); an unspent lockup is claimed now.
            settled_err = await self._settled_without_claim(db, swap)
            await db.commit()
            return swap, settled_err

        elif boltz_status == "invoice.settled":
            # Settled with our claim on record. The provider settles when it
            # sees our claim, possibly only in the mempool, and could still
            # replace it with its refund near the timeout: the chain decides
            # (complete at ``_CLAIM_COMPLETE_CONFS`` confirmations).
            if swap.error_message and swap.error_message.startswith("Payment attempt encountered a transient"):
                swap.error_message = None
            swap.status = SwapStatus.CLAIMED
            settled_err = await self._claimed_tick(db, swap)
            await db.commit()
            return swap, settled_err

        # Defensive completion via on-chain confirmation. Boltz
        # reports ``invoice.settled`` once the LN HTLC is settled
        # (which requires our claim to be on-chain). In a healthy
        # Boltz, that report follows the on-chain claim within
        # seconds. But Boltz outages (their status feed has
        # occasional drops) can leave a successful swap stuck in
        # ``CLAIMED`` forever from our perspective — eventually
        # max_retries fires and we'd mark the swap FAILED even
        # though the user already has the on-chain funds.
        #
        # If we have a claim_txid and it has at least 3 chain
        # confirmations (best-effort via the optional electrum
        # backend), promote the swap to COMPLETED regardless of
        # what Boltz is reporting. This is the same threshold the
        # rest of the wallet treats as "settled enough" to count
        # as confirmed.
        elif swap.status == SwapStatus.CLAIMED and swap.claim_txid and boltz_status != "invoice.settled":
            claimed_err = await self._claimed_tick(db, swap)
            await db.commit()
            return swap, claimed_err

        # Lockup transaction appeared — attempt claim
        elif boltz_status in ("transaction.mempool", "transaction.confirmed"):
            if swap.status in (SwapStatus.INVOICE_PAID, SwapStatus.PAYING_INVOICE, SwapStatus.CREATED):
                # Clear any transient pay-invoice error message a
                # prior tick may have left on the row — the swap
                # has visibly advanced past PAYING_INVOICE on the
                # Boltz side so the "retrying automatically" copy
                # is no longer accurate.
                if swap.error_message and swap.error_message.startswith("Payment attempt encountered a transient"):
                    swap.error_message = None
                swap.status = SwapStatus.CLAIMING

            # defence-in-depth — independently verify the lockup TX via
            # electrs when available. An unavailable backend or a probe
            # error degrades silently (the cooperative co-signature still
            # constrains the claim), but a *positive* mismatch — electrs
            # reachable and the lockup tx does NOT pay the address
            # committed at swap creation — withholds the claim this tick
            # and surfaces the swap for operator review.
            lockup_addr_mismatch = False
            try:
                lockup_id = None
                tx_block = (boltz_data or {}).get("transaction") or {}
                if isinstance(tx_block, dict):
                    lockup_id = tx_block.get("id")
                if isinstance(lockup_id, str) and len(lockup_id) == 64:
                    # Persist the lockup txid the first time we see it
                    # so the dashboard can surface a Mempool link while
                    # the user waits for it to confirm. Reverse-swap
                    # lockups are broadcast by Boltz, not us — until
                    # this commit they were only referenced in the
                    # ephemeral verification path below.
                    if not swap.lockup_txid:
                        swap.lockup_txid = lockup_id
                    from app.services.mempool_fee_service import (
                        mempool_fee_service,
                    )

                    verified = await mempool_fee_service.optional_verify_tx(lockup_id)
                    if verified is None:
                        logger.debug(
                            "swap %s: lockup %s not independently verified (electrum unavailable or breaker open)",
                            swap.boltz_swap_id,
                            lockup_id,
                        )
                    elif swap.boltz_lockup_address and not _tx_pays_address(verified, swap.boltz_lockup_address):
                        lockup_addr_mismatch = True
                        logger.error(
                            "swap %s: lockup %s does NOT pay expected address %s — withholding claim for review",
                            swap.boltz_swap_id,
                            lockup_id,
                            swap.boltz_lockup_address,
                        )
                    else:
                        logger.info(
                            "swap %s: lockup %s independently verified",
                            swap.boltz_swap_id,
                            lockup_id,
                        )
            except Exception as exc:  # noqa: BLE001
                logger.debug("optional lockup verification failed: %s", exc)

            if lockup_addr_mismatch:
                swap.error_message = (
                    "Independent verification found the swap service's lockup transaction does "
                    "not pay the address committed at swap creation; the claim is "
                    "withheld pending operator review."
                )
                await db.commit()
                return swap, swap.error_message

            if swap.status == SwapStatus.CLAIMING and not swap.claim_txid:
                return await self._claim_step(db, swap)

        await db.commit()
        return swap, None

    async def recover_pending_swaps(self, db: AsyncSession) -> list[dict]:
        """Recover swaps interrupted by crash/restart."""
        result = await db.execute(
            select(BoltzSwap).where(
                or_(
                    BoltzSwap.status == SwapStatus.CREATED,
                    BoltzSwap.status == SwapStatus.PAYING_INVOICE,
                    BoltzSwap.status == SwapStatus.INVOICE_PAID,
                    BoltzSwap.status == SwapStatus.CLAIMING,
                    BoltzSwap.status == SwapStatus.CLAIMED,
                ),
                # Swaps another feature drives (Anonymize, submarine swaps)
                # are not the wallet processor's to pay or claim. Swaps
                # someone else pays are still driven and claimed here,
                # never paid.
                or_(
                    BoltzSwap.managed_by.is_(None),
                    BoltzSwap.managed_by == MANAGED_BY_EXTERNAL_PAYER,
                ),
            )
        )
        pending_swaps = result.scalars().all()

        if not pending_swaps:
            return []

        logger.info("Recovering %d pending Boltz swap(s)", len(pending_swaps))
        results = []
        for swap in pending_swaps:
            try:
                # Pre-payment states (CREATED / PAYING_INVOICE) need the full
                # pay driver, not just reconciliation: a swap interrupted at
                # the pay step (worker restart / app redeploy) has no live LN
                # payment, and advance_swap can only poll Boltz — which never
                # progresses because Boltz never saw an HTLC. Re-enqueue
                # process_boltz_swap so its (re-entrant, double-pay-safe) pay
                # step runs. advance_swap alone is right for post-payment
                # states (INVOICE_PAID / CLAIMING / CLAIMED), which only need
                # reconciliation and the claim.
                if swap.status in (SwapStatus.CREATED, SwapStatus.PAYING_INVOICE) and swap.managed_by is None:
                    from app.tasks.boltz_tasks import _provider_takes_new_swaps, process_boltz_swap

                    if swap.status == SwapStatus.CREATED and _provider_takes_new_swaps(swap.provider_id) is None:
                        # The registry does not verify: an unpaid swap is
                        # neither paid nor cancelled, and its own task keeps
                        # asking. Queuing another chain every pass would only
                        # pile them up.
                        results.append(
                            {
                                "boltz_swap_id": swap.boltz_swap_id,
                                "status": swap.status.value,
                                "error": None,
                                "requeued": False,
                            }
                        )
                        continue
                    process_boltz_swap.delay(str(swap.id))
                    results.append(
                        {
                            "boltz_swap_id": swap.boltz_swap_id,
                            "status": swap.status.value,
                            "error": None,
                            "requeued": True,
                        }
                    )
                    continue
                _, err = await self.advance_swap(db, swap)
                results.append(
                    {
                        "boltz_swap_id": swap.boltz_swap_id,
                        "status": swap.status.value,
                        "error": err,
                    }
                )
            except Exception as e:
                logger.error("Recovery failed for %s: %s", swap.boltz_swap_id, e)
                results.append(
                    {
                        "boltz_swap_id": swap.boltz_swap_id,
                        "status": swap.status.value,
                        "error": str(e),
                    }
                )
        return results

    async def get_swap_by_id(self, db: AsyncSession, swap_id: UUID) -> Optional[BoltzSwap]:
        """Fetch a swap by its internal UUID."""
        result = await db.execute(select(BoltzSwap).where(BoltzSwap.id == swap_id))
        return result.scalar_one_or_none()

    async def get_swaps_for_key(
        self,
        db: AsyncSession,
        api_key_id: UUID,
        limit: int = 20,
    ) -> list[BoltzSwap]:
        """Fetch recent swaps for an API key."""
        result = await db.execute(
            select(BoltzSwap)
            .where(BoltzSwap.api_key_id == api_key_id)
            .order_by(BoltzSwap.created_at.desc())
            .limit(limit)
        )
        return list(result.scalars().all())

    async def cancel_swap(
        self,
        db: AsyncSession,
        swap: BoltzSwap,
    ) -> tuple[bool, Optional[str]]:
        """Cancel a swap if still in early stages."""
        if swap.status not in (SwapStatus.CREATED,):
            return False, f"Cannot cancel swap in status '{swap.status.value}'. Only 'created' swaps can be cancelled."

        swap.status = SwapStatus.CANCELLED
        swap.completed_at = _utc_now()
        swap.error_message = "Cancelled by API client"
        history = swap.status_history or []
        history.append({"status": "cancelled", "timestamp": _utc_now().isoformat()})
        swap.status_history = history
        await db.commit()
        logger.info("Swap %s cancelled", swap.boltz_swap_id)
        return True, None


boltz_service = BoltzSwapService()

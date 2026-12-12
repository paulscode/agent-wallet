"""Shared Boltz submarine lockup-address verifier.

This lives outside the anonymize package so BOTH the anonymize submarine
path (``app.services.anonymize.boltz_egress``) and the mainline /
Braiins-deposit submarine path (``app.services.boltz_service``) can call
a single implementation.

Every verifier rebuilds the whole swap tree from values the wallet knows (the
payment hash, our key, the operator's key and the agreed timeout) and requires
the operator's tree to match it exactly before checking the lockup address,
as Boltz's own web app does. Without that, an operator could choose the claim
leaf's hash (taking a submarine lockup without paying our invoice), the
refund leaf's timeout, or add a leaf of its own.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

__all__ = [
    "check_lockup_pays",
    "tx_outputs",
    "verify_submarine_lockup_address",
    "verify_reverse_lockup_address",
    "verify_liquid_lockup_address",
    "scripts_dir",
]


def _serialize_swap_tree(swap_tree: Any) -> Any:
    """Coerce a swap tree into the ``{claimLeaf, refundLeaf}`` shape the
    ``boltz-core`` deserializer expects.

    Accepts either the raw dict Boltz returned (passed straight through)
    or the :class:`app.services.anonymize.liquid_swap.SwapTree` dataclass
    (serialized field-by-field).
    """
    if isinstance(swap_tree, dict):
        return swap_tree
    claim = getattr(swap_tree, "claim_leaf", None)
    refund = getattr(swap_tree, "refund_leaf", None)
    if claim is None or refund is None:
        return swap_tree
    return {
        "claimLeaf": {"version": claim.version, "output": claim.output},
        "refundLeaf": {"version": refund.version, "output": refund.output},
    }


def verify_liquid_lockup_address(
    *,
    swap_tree: Any,
    lockup_address: str,
    network: str,
    swap_type: str,
    verify_leaf: str,
    preimage_hash_hex: str,
    timeout_block_height: int,
    refund_public_key_hex: str | None = None,
    claim_public_key_hex: str | None = None,
    asset_id_hex: str | None = None,
) -> tuple[bool, str]:
    """Verify a **Liquid** lockup address commits to the swap tree + our key.

    The Liquid counterpart of :func:`verify_submarine_lockup_address`.
    Reconstructs the taproot witness program from the operator-supplied
    swap tree and the two public keys (via ``boltz-core``'s Liquid
    primitives) and confirms (1) the chosen leaf commits to our key —
    the refund leaf on the L-BTC→LN funding leg (``verify_leaf="refund"``)
    or the claim leaf on the LN→L-BTC reverse leg
    (``verify_leaf="claim"``) — and (2) the derived witness program
    equals the unconfidential scriptPubKey of ``lockup_address``. A
    malicious operator that returns an address it solely controls is
    rejected, preventing direct theft of the locked L-BTC.

    Returns ``(ok, reason)``. Fails closed on any subprocess / parse
    error so the caller refuses to fund or pay.
    """
    script = Path(scripts_dir()) / "boltz_verify_lockup_address_liquid.js"
    if not script.is_file():
        return False, "verifier_script_missing"
    payload: dict[str, Any] = {
        "swapTree": _serialize_swap_tree(swap_tree),
        "lockupAddress": lockup_address,
        "network": network,
        "swapType": "reverse" if swap_type == "reverse" else "submarine",
        "verifyLeaf": "claim" if verify_leaf == "claim" else "refund",
        "preimageHash": preimage_hash_hex,
        "timeoutBlockHeight": timeout_block_height,
    }
    if refund_public_key_hex:
        payload["refundPublicKey"] = refund_public_key_hex
    if claim_public_key_hex:
        payload["claimPublicKey"] = claim_public_key_hex
    if asset_id_hex:
        payload["assetId"] = asset_id_hex
    try:
        result = subprocess.run(
            ["node", str(script)],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
            cwd=scripts_dir(),
        )
    except subprocess.TimeoutExpired:
        return False, "verifier_timeout"
    except Exception as exc:  # noqa: BLE001
        return False, f"verifier_error:{type(exc).__name__}"
    if result.returncode != 0:
        return False, "verifier_nonzero_exit"
    try:
        parsed = json.loads(result.stdout.strip())
    except (ValueError, TypeError):
        return False, "verifier_bad_output"
    return bool(parsed.get("ok")), str(parsed.get("reason") or ("ok" if parsed.get("ok") else "unknown"))


def check_swap_timeout(
    kind: str,
    timeout_block_height: Any,
    current_block_height: int | None,
) -> tuple[bool, str]:
    """Is a swap's timeout in a sane range for us? ``(ok, reason)``.

    ``reverse``: we claim with our preimage before the timeout (after it,
    the operator can refund), so it must leave at least
    ``BOLTZ_REVERSE_MIN_TIMEOUT_BLOCKS``. ``submarine``: our funds are
    locked until the timeout (our refund leaf opens then), so it must be in
    the future and at most ``BOLTZ_SUBMARINE_MAX_TIMEOUT_BLOCKS`` away. An
    unknown tip fails closed: the check is what makes the terms safe.
    """
    from app.core.config import settings

    if current_block_height is None:
        return False, "timeout_unchecked_tip_unknown"
    try:
        timeout = int(timeout_block_height)
    except (TypeError, ValueError):
        return False, "timeout_missing"
    delta = timeout - int(current_block_height)
    if kind == "reverse":
        minimum = int(settings.boltz_reverse_min_timeout_blocks)
        if delta < minimum:
            return False, f"timeout_too_soon:{delta}<{minimum}"
        return True, "ok"
    if kind == "submarine":
        maximum = int(settings.boltz_submarine_max_timeout_blocks)
        if delta <= 0:
            return False, f"timeout_in_past:{delta}"
        if delta > maximum:
            return False, f"timeout_too_far:{delta}>{maximum}"
        return True, "ok"
    return False, f"unknown_swap_kind:{kind}"


def verify_reverse_lockup_address(
    *,
    swap_tree_json: Any,
    claim_public_key_hex: str,
    refund_public_key_hex: str | None,
    lockup_address: str,
    network: str,
    preimage_hash_hex: str,
    # As the operator returned it; ``check_swap_timeout`` validates it.
    timeout_block_height: Any,
    current_block_height: int | None,
) -> tuple[bool, str]:
    """Verify a reverse-swap lockup address commits to the swap tree + our
    claim key BEFORE the wallet pays the swap's hold invoice.

    The reverse counterpart of :func:`verify_submarine_lockup_address`: on
    a reverse swap we hold the *claim* key, so this confirms (1) the swap
    tree's claim leaf commits to our claim key — the path we spend with our
    preimage — and (2) the address derived from ``musig(claimKey,
    refundKey)`` tweaked by the swap tree equals ``lockup_address``. An
    operator that returns a lockup whose claim path it controls is rejected
    early, before any LN funds move.

    Returns ``(ok, reason)``. Fails closed on any subprocess / parse error.
    Also checks the timeout leaves us time to claim (``check_swap_timeout``).
    """
    ok, reason = check_swap_timeout("reverse", timeout_block_height, current_block_height)
    if not ok:
        return False, reason
    script = Path(scripts_dir()) / "boltz_verify_lockup_address.js"
    if not script.is_file():
        return False, "verifier_script_missing"
    payload = {
        "swapTree": swap_tree_json,
        "claimPublicKey": claim_public_key_hex,
        "refundPublicKey": refund_public_key_hex,
        "lockupAddress": lockup_address,
        "network": network,
        "verifyLeaf": "claim",
        "preimageHash": preimage_hash_hex,
        "timeoutBlockHeight": timeout_block_height,
    }
    try:
        result = subprocess.run(
            ["node", str(script)],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
            cwd=scripts_dir(),
        )
    except subprocess.TimeoutExpired:
        return False, "verifier_timeout"
    except Exception as exc:  # noqa: BLE001
        return False, f"verifier_error:{type(exc).__name__}"
    if result.returncode != 0:
        return False, "verifier_nonzero_exit"
    try:
        parsed = json.loads(result.stdout.strip())
    except (ValueError, TypeError):
        return False, "verifier_bad_output"
    return bool(parsed.get("ok")), str(parsed.get("reason") or ("ok" if parsed.get("ok") else "unknown"))


def scripts_dir() -> str:
    """Return the absolute path to the repo's ``scripts/`` directory.

    Node's ``require()`` resolves modules relative to the script's cwd,
    so the ``node`` subprocess must run from here — that's where
    ``scripts/package.json`` + ``scripts/node_modules`` (``ecpair``,
    ``tiny-secp256k1``, ...) live.

    This module sits at ``app/services/boltz_lockup_verify.py``, so the
    repo root is ``parents[2]``.
    """
    return str(Path(__file__).resolve().parents[2] / "scripts")


def verify_submarine_lockup_address(
    *,
    swap_tree_json: Any,
    refund_public_key_hex: str,
    lockup_address: str,
    network: str,
    preimage_hash_hex: str,
    # As the operator returned it; ``check_swap_timeout`` validates it.
    timeout_block_height: Any,
    current_block_height: int | None,
    claim_public_key_hex: str | None = None,
) -> tuple[bool, str]:
    """Verify a submarine lockup address commits to the swap tree + our
    refund key BEFORE the wallet funds it.

    Reconstructs the expected P2TR address from the operator-supplied
    swap tree and the two public keys (via ``boltz-core``) and confirms
    (1) the refund leaf commits to our refund key and (2) the derived
    address equals ``lockup_address``. A malicious operator that returns
    an address it controls (rather than a real swap output) is rejected,
    preventing direct theft of the funding amount.

    Returns ``(ok, reason)``. Fails closed: any subprocess / parse error
    yields ``(False, reason)`` so the caller refuses to fund. Also checks
    the timeout does not lock our funds too long (``check_swap_timeout``).
    """
    ok, reason = check_swap_timeout("submarine", timeout_block_height, current_block_height)
    if not ok:
        return False, reason
    script = Path(scripts_dir()) / "boltz_verify_lockup_address.js"
    if not script.is_file():
        return False, "verifier_script_missing"
    payload: dict[str, Any] = {
        "swapTree": swap_tree_json,
        "refundPublicKey": refund_public_key_hex,
        "lockupAddress": lockup_address,
        "network": network,
        "preimageHash": preimage_hash_hex,
        "timeoutBlockHeight": timeout_block_height,
    }
    if claim_public_key_hex:
        payload["claimPublicKey"] = claim_public_key_hex
    try:
        result = subprocess.run(
            ["node", str(script)],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
            cwd=scripts_dir(),
        )
    except subprocess.TimeoutExpired:
        return False, "verifier_timeout"
    except Exception as exc:  # noqa: BLE001
        return False, f"verifier_error:{type(exc).__name__}"
    if result.returncode != 0:
        return False, "verifier_nonzero_exit"
    try:
        parsed = json.loads(result.stdout.strip())
    except (ValueError, TypeError):
        return False, "verifier_bad_output"
    return bool(parsed.get("ok")), str(parsed.get("reason") or ("ok" if parsed.get("ok") else "unknown"))


def _read_varint(data: bytes, offset: int) -> tuple[int, int]:
    first = data[offset]
    if first < 0xFD:
        return first, offset + 1
    width = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
    return int.from_bytes(data[offset + 1 : offset + 1 + width], "little"), offset + 1 + width


def tx_outputs(tx_hex: str) -> list[tuple[int, str]]:
    """``(value_sats, script_pubkey_hex)`` for each output of a raw tx.

    Raises ``ValueError`` on anything that does not parse as a transaction.
    """
    try:
        data = bytes.fromhex(tx_hex.strip())
        pos = 4  # version
        if data[pos] == 0x00 and data[pos + 1] != 0x00:  # segwit marker + flag
            pos += 2
        n_in, pos = _read_varint(data, pos)
        for _ in range(n_in):
            pos += 36  # outpoint
            script_len, pos = _read_varint(data, pos)
            pos += script_len + 4  # script + sequence
        n_out, pos = _read_varint(data, pos)
        outputs: list[tuple[int, str]] = []
        for _ in range(n_out):
            value = int.from_bytes(data[pos : pos + 8], "little")
            pos += 8
            script_len, pos = _read_varint(data, pos)
            script = data[pos : pos + script_len]
            if len(script) != script_len:
                raise ValueError("truncated output script")
            pos += script_len
            outputs.append((value, script.hex()))
        if not outputs or pos > len(data):
            raise ValueError("no outputs")
        return outputs
    except (IndexError, KeyError) as exc:
        raise ValueError(f"not a transaction: {exc}") from exc


def check_lockup_pays(tx_hex: str, *, lockup_address: str, min_amount_sats: int, network: str) -> str | None:
    """``None`` when ``tx_hex`` pays ``lockup_address`` at least
    ``min_amount_sats`` in one output; otherwise why not.

    Run before a cooperative claim: that claim hands the swap operator our
    preimage, which lets it settle our Lightning payment, so the coins it
    promised must be in the lockup first. An operator that locks less (or
    nothing) then simply sees our payment fail back at its timeout.
    """
    from app.services.chain.electrum_protocol import address_to_script_pubkey

    try:
        expected = address_to_script_pubkey(lockup_address, network).hex()
    except Exception as exc:  # noqa: BLE001
        return f"cannot derive the lockup script: {exc}"
    try:
        outputs = tx_outputs(tx_hex)
    except ValueError as exc:
        return f"lockup transaction does not parse: {exc}"
    paid = [value for value, spk in outputs if spk == expected]
    if not paid:
        return "lockup transaction does not pay the swap's lockup address"
    if max(paid) < int(min_amount_sats):
        return f"lockup pays {max(paid)} sats, less than the {int(min_amount_sats)} sats agreed"
    return None

"""Shared Boltz submarine lockup-address verifier.

This lives outside the anonymize package so the anonymize swap paths
(``app.services.anonymize.boltz_egress``) and the wallet's own reverse
swaps (``app.services.boltz_service``) call a single implementation.

Every verifier rebuilds the whole swap tree from values the wallet knows (the
payment hash, our key, the operator's key and the agreed timeout) and requires
the operator's tree to match it exactly before checking the lockup address,
as Boltz's own web app does. Without that, an operator could choose the claim
leaf's hash (taking a submarine lockup without paying our invoice), the
refund leaf's timeout, or add a leaf of its own.
"""

from __future__ import annotations

import json
import math
import subprocess
from pathlib import Path
from typing import Any

__all__ = [
    "LOCKUP_LOOKALIKE",
    "check_lockup_pays",
    "lockup_outputs",
    "select_lockup_output",
    "tx_outputs",
    "verify_submarine_lockup_address",
    "verify_reverse_lockup_address",
    "scripts_dir",
]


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
    # A whole, finite, non-negative block height: a bool, a fraction, NaN
    # or an infinity (which int() overflows on) is refused, not coerced.
    if isinstance(timeout_block_height, bool):
        return False, "timeout_missing"
    if isinstance(timeout_block_height, float):
        if not math.isfinite(timeout_block_height) or not timeout_block_height.is_integer():
            return False, "timeout_missing"
    try:
        timeout = int(timeout_block_height)
    except (TypeError, ValueError, OverflowError):
        return False, "timeout_missing"
    if timeout < 0:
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


# RIPEMD-160 (for HASH160), in pure Python: hashlib's is an OpenSSL legacy
# algorithm that some builds leave out. Based on the reference algorithm
# (as in Bitcoin Core's test framework).
_RMD_ML = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
]  # fmt: skip
_RMD_MR = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
]  # fmt: skip
_RMD_RL = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
]  # fmt: skip
_RMD_RR = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
]  # fmt: skip
_RMD_KL = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
_RMD_KR = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]


def _rmd_f(x: int, y: int, z: int, i: int) -> int:
    if i == 0:
        return x ^ y ^ z
    if i == 1:
        return (x & y) | (~x & z)
    if i == 2:
        return (x | ~y) ^ z
    if i == 3:
        return (x & z) | (y & ~z)
    return x ^ (y | ~z)


def _rmd_rol(x: int, i: int) -> int:
    x &= 0xFFFFFFFF
    return ((x << i) | (x >> (32 - i))) & 0xFFFFFFFF


def _rmd_compress(h: tuple[int, int, int, int, int], block: bytes) -> tuple[int, int, int, int, int]:
    al, bl, cl, dl, el = h
    ar, br, cr, dr, er = h
    x = [int.from_bytes(block[4 * i : 4 * (i + 1)], "little") for i in range(16)]
    for j in range(80):
        rnd = j >> 4
        al = _rmd_rol(al + _rmd_f(bl, cl, dl, rnd) + x[_RMD_ML[j]] + _RMD_KL[rnd], _RMD_RL[j]) + el
        al, bl, cl, dl, el = el, al, bl, _rmd_rol(cl, 10), dl
        ar = _rmd_rol(ar + _rmd_f(br, cr, dr, 4 - rnd) + x[_RMD_MR[j]] + _RMD_KR[rnd], _RMD_RR[j]) + er
        ar, br, cr, dr, er = er, ar, br, _rmd_rol(cr, 10), dr
    h0, h1, h2, h3, h4 = h
    return (
        (h1 + cl + dr) & 0xFFFFFFFF,
        (h2 + dl + er) & 0xFFFFFFFF,
        (h3 + el + ar) & 0xFFFFFFFF,
        (h4 + al + br) & 0xFFFFFFFF,
        (h0 + bl + cr) & 0xFFFFFFFF,
    )


def ripemd160(data: bytes) -> bytes:
    """RIPEMD-160 of ``data``."""
    state = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)
    for b in range(len(data) >> 6):
        state = _rmd_compress(state, data[64 * b : 64 * (b + 1)])
    pad = b"\x80" + b"\x00" * ((119 - len(data)) & 63)
    fin = data[len(data) & ~63 :] + pad + (8 * len(data)).to_bytes(8, "little")
    for b in range(len(fin) >> 6):
        state = _rmd_compress(state, fin[64 * b : 64 * (b + 1)])
    return b"".join(h.to_bytes(4, "little") for h in state)


def _lookalike_scripts(tweaked_key: bytes) -> set[str]:
    """The P2SH, P2WSH and P2SH-P2WSH output scripts that boltz-core's
    ``detectSwap`` would also take for a swap with this tweaked key."""
    import hashlib

    def p2sh(script: bytes) -> bytes:
        return b"\xa9\x14" + ripemd160(hashlib.sha256(script).digest()) + b"\x87"

    p2wsh = b"\x00\x20" + hashlib.sha256(tweaked_key).digest()
    return {p2wsh.hex(), p2sh(tweaked_key).hex(), p2sh(p2wsh).hex()}


# Prefix of a lockup problem: an output pays a look-alike of the lockup key.
LOCKUP_LOOKALIKE = "the lockup transaction has an output paying a look-alike of the lockup key"


def lockup_outputs(tx_hex: str, *, lockup_address: str, network: str) -> tuple[list[tuple[int, int]], str | None]:
    """``(outputs paying lockup_address as (vout, value), problem)``.

    ``problem`` is set when the transaction does not parse, the address is
    not a Taproot one, or an output pays the P2SH, P2WSH or P2SH-P2WSH form
    of the lockup key (whose tweaked key is public: it is the address's
    witness program); the outputs are still listed in that last case."""
    from app.services.chain.electrum_protocol import address_to_script_pubkey

    try:
        expected = address_to_script_pubkey(lockup_address, network)
    except Exception as exc:  # noqa: BLE001
        return [], f"cannot derive the lockup script: {exc}"
    if len(expected) != 34 or expected[:2] != b"\x51\x20":
        return [], "the lockup address is not a Taproot address"
    try:
        outputs = tx_outputs(tx_hex)
    except ValueError as exc:
        return [], f"lockup transaction does not parse: {exc}"
    matches = [(i, value) for i, (value, spk) in enumerate(outputs) if spk == expected.hex()]
    lookalikes = _lookalike_scripts(expected[2:])
    bad = [i for i, (_value, spk) in enumerate(outputs) if spk in lookalikes]
    if bad:
        return matches, (
            f"{LOCKUP_LOOKALIKE} (output {bad[0]}, a P2SH or P2WSH form of it); a swap script picking the "
            "first matching output would claim that one, so it is not claimed"
        )
    return matches, None


def select_lockup_output(matches: list[tuple[int, int]]) -> tuple[int, int] | None:
    """The output a claim or refund spends among ``matches``: the only one,
    or the largest (the first of equal ones). ``None`` when there is none."""
    if not matches:
        return None
    return max(matches, key=lambda m: (m[1], -m[0]))


def check_lockup_pays(tx_hex: str, *, lockup_address: str, min_amount_sats: int, network: str) -> str | None:
    """``None`` when ``tx_hex`` pays ``lockup_address`` in exactly one
    output, of at least ``min_amount_sats``, and has no output paying a
    look-alike of the lockup key; otherwise why not.

    Run before a cooperative claim: that claim hands the swap operator our
    preimage, which lets it settle our Lightning payment, so the coins it
    promised must be in the lockup first. An operator that locks less (or
    nothing) then simply sees our payment fail back at its timeout.
    """
    matches, problem = lockup_outputs(tx_hex, lockup_address=lockup_address, network=network)
    if problem is not None:
        return problem
    if not matches:
        return "lockup transaction does not pay the swap's lockup address"
    if len(matches) > 1:
        # The claim spends one output; checking another would let the
        # preimage go for the smaller one.
        return (
            f"lockup transaction pays the swap's lockup address in {len(matches)} outputs; the claim "
            "would take only one, so it is not claimed"
        )
    value = matches[0][1]
    if value < int(min_amount_sats):
        return f"lockup pays {value} sats, less than the {int(min_amount_sats)} sats agreed"
    return None

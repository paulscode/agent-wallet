# SPDX-License-Identifier: MIT
"""Swap provider registry loader + signature verification + pair sampler.

One registry lists the swap providers (all running the Boltz backend,
API v2) for both the wallet's own swaps and Anonymize. Each entry says
whether it is enabled for new swaps and which directions it supports
(``reverse``: Lightning to chain, ``submarine``: chain to Lightning).

Curated registry shipped in repo at
``app/services/anonymize/operators.json``; it is trusted only when its
detached signature ``operators.sig`` verifies against the pinned
release-key fingerprint. ``SWAP_PROVIDERS_OVERRIDE`` replaces it (see
:func:`load_registry_state`).

``make_create_swap_request()`` is the single Boltz request
builder so CI tests can assert no extra fields / no internal IDs leak.

Which operators a session uses is decided elsewhere: on-chain sessions in
:mod:`operator_selection` (one leg at each of two distinct enabled
operators, the reverse one at random among those whose limits fit), and
Lightning-source sessions in :mod:`quote_builder` (the first enabled
reverse operator, in registry order, whose limits fit the bin).
``sample_operator_pair()`` is a uniform pair sampler kept for tests and
tooling; session selection does not use it.
"""

from __future__ import annotations

import json
import logging
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from app.core.config import settings

from .http import EgressFingerprintError
from .metadata import ANONYMIZE_FORBIDDEN_EGRESS_FIELDS

logger = logging.getLogger(__name__)

SWAP_DIRECTIONS: tuple[str, ...] = ("reverse", "submarine")


@dataclass(frozen=True)
class OperatorEntry:
    """One row of ``operators.json`` (schema).

    ``display_name``, ``enabled_for_new_swaps`` and ``directions`` were
    added with the multi-provider wallet (0.5.0). An entry without them
    reads as its id, enabled, both directions.
    """

    operator_id: str
    onion: str
    public_key_hex: str
    attested_min_24h_volume_satoshis: int = 0
    clearnet_fallback: str | None = None
    last_audit_date: str | None = None
    display_name: str = ""
    enabled_for_new_swaps: bool = True
    directions: tuple[str, ...] = SWAP_DIRECTIONS

    @property
    def name(self) -> str:
        """The name shown to users."""
        return self.display_name or self.operator_id

    def supports(self, direction: str) -> bool:
        return direction in self.directions


# documented Boltz create-swap fields. The set is conservative
# — anything not in here is a fingerprint-grade "this wallet sends
# extra fields" beacon to the operator.
_REVERSE_SWAP_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {
        "type",  # "reversesubmarine"
        "pairId",  # "BTC/BTC"
        "orderSide",  # "buy"
        "invoiceAmount",  # binned amount in sat
        "preimageHash",  # hex
        "claimPublicKey",  # hex
        "pairHash",  # operator-supplied
        "address",  # destination address (only when claim_address mode)
        "addressSignature",
    }
)
_SUBMARINE_SWAP_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {
        "type",  # "submarine"
        "pairId",
        "orderSide",  # "sell"
        "invoice",  # BOLT11
        "refundPublicKey",
        "pairHash",
    }
)


def make_create_swap_request(
    *,
    swap_type: Literal["reverse", "submarine"],
    fields: dict[str, Any],
) -> dict[str, Any]:
    """Build a Boltz create-swap request body.

    Strict shape gate — only fields listed in the per-direction
    allow-list above are admitted. The function refuses to build a
    request body that includes:

    * any field outside the allow-list (: no ``referralId``,
      no custom preimage-hash algorithm, no internal IDs).
    * any of:data:`ANONYMIZE_FORBIDDEN_EGRESS_FIELDS` (:
      ``session_id``, ``quote_token``, ``idempotency_key``,
      ``internal_swap_id``, ``our_node_pubkey``, etc.).

    The output is a fresh dict the caller can pass to ``json.dumps``;
    the function does not perform the egress itself (that lives in
    :mod:`http`). LN-source deployments use only the ``"reverse"``
    path (``"submarine"`` accompanies the on-chain self-source
    operator-registry).
    """
    if swap_type == "reverse":
        allowed = _REVERSE_SWAP_ALLOWED_FIELDS
    elif swap_type == "submarine":
        allowed = _SUBMARINE_SWAP_ALLOWED_FIELDS
    else:
        raise ValueError(f"unknown swap_type: {swap_type!r}")

    extras = set(fields.keys()) - allowed
    if extras:
        raise EgressFingerprintError(
            f"create-swap body contains disallowed extra field(s): "
            f"{sorted(extras)}. Boltz pinned-shape policy admits only "
            f"{sorted(allowed)}."
        )
    forbidden = ANONYMIZE_FORBIDDEN_EGRESS_FIELDS & set(fields.keys())
    if forbidden:
        raise EgressFingerprintError(f"create-swap body contains forbidden egress field(s): {sorted(forbidden)}")
    # Return a new dict so the caller's mutation can't affect us.
    return dict(fields)


class RegistryLoadError(RuntimeError):
    """Raised when ``operators.json`` cannot be loaded or is malformed."""


def _host_of(url: str) -> str:
    """Lowercased hostname of a URL or bare host (``""`` when unparsable)."""
    from urllib.parse import urlsplit

    raw = url.strip().lower()
    if "://" not in raw:
        return raw.split("/", 1)[0].split(":", 1)[0]
    try:
        return (urlsplit(raw).hostname or "").lower()
    except ValueError:
        return ""


def _optional_str(item: dict[str, Any], key: str) -> str | None:
    """``item[key]`` as a stripped string, ``None`` when absent, null or
    blank. Any other type is refused."""
    value = item.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{key} must be a string or null")
    return value.strip() or None


def _parse_registry_entry(item: dict[str, Any], *, require_onion: bool) -> OperatorEntry:
    """One registry entry, every field type-checked. Raises
    :class:`ValueError` on any field of the wrong type or value."""
    operator_id = item.get("operator_id")
    if not isinstance(operator_id, str) or not operator_id.strip():
        raise ValueError("operator_id must be a non-empty string")
    onion = _optional_str(item, "onion")
    clearnet = _optional_str(item, "clearnet_fallback")
    if require_onion and "public_key_hex" not in item:
        raise ValueError("public_key_hex is required")
    public_key_hex = item.get("public_key_hex", "")
    if not isinstance(public_key_hex, str):
        raise ValueError("public_key_hex must be a string")
    volume = item.get("attested_min_24h_volume_satoshis", 0)
    if isinstance(volume, bool) or not isinstance(volume, int) or volume < 0:
        raise ValueError("attested_min_24h_volume_satoshis must be a non-negative integer")
    last_audit_date = _optional_str(item, "last_audit_date")
    display_name = _optional_str(item, "display_name") or ""
    enabled = item.get("enabled_for_new_swaps", True)
    if not isinstance(enabled, bool):
        raise ValueError("enabled_for_new_swaps must be true or false")
    raw_directions = item.get("directions", list(SWAP_DIRECTIONS))
    if not isinstance(raw_directions, list) or not all(
        isinstance(d, str) and d in SWAP_DIRECTIONS for d in raw_directions
    ):
        raise ValueError(f"directions must be a list drawn from {list(SWAP_DIRECTIONS)}")

    # The signed registry's operators must publish a v3 onion (Anonymize
    # only ever egresses to it). ``SWAP_PROVIDERS_OVERRIDE`` may list a
    # provider with only a clearnet URL (a self-hosted regtest backend, no
    # Tor). The field accepts a raw hostname or a full URL with the API
    # path (``/api/v2`` for Boltz, ``/v2`` for the community operators).
    if onion is not None and not _host_of(onion).endswith(".onion"):
        raise ValueError("`onion` is not a v3 .onion hostname")
    if onion is None and require_onion:
        raise ValueError("`onion` is required")
    if onion is None and clearnet is None:
        raise ValueError("an entry needs an onion or a clearnet_fallback URL")
    if clearnet is not None and not _host_of(clearnet):
        raise ValueError("clearnet_fallback is not a URL")

    return OperatorEntry(
        operator_id=operator_id.strip(),
        onion=onion or "",
        public_key_hex=public_key_hex.strip(),
        attested_min_24h_volume_satoshis=volume,
        clearnet_fallback=clearnet,
        last_audit_date=last_audit_date,
        display_name=display_name,
        enabled_for_new_swaps=enabled,
        directions=tuple(d for d in SWAP_DIRECTIONS if d in raw_directions),
    )


def load_operator_registry(
    path: str | Path | None = None,
    *,
    text: str | None = None,
    require_onion: bool = True,
) -> list[OperatorEntry]:
    """Load and parse ``operators.json``.

    A single-operator deployment ships an empty file (or no file at
    all). Its startup wires the ``operators.sig`` detached-signature
    verification in front of this loader.

    When ``text`` is supplied the parser uses those exact bytes instead
    of re-reading ``path`` — the signed loader passes the bytes it just
    verified so the verified content and the parsed content cannot differ
    (closes a verify-then-reread TOCTOU).

    Every field is type-checked; anything malformed raises
    :class:`RegistryLoadError`. ``require_onion=False`` (the
    ``SWAP_PROVIDERS_OVERRIDE`` path) admits an entry with only a clearnet
    URL.

    Returns ``[]`` when the file is absent or empty.
    """
    if path is None:
        path = settings.anonymize_boltz_operator_registry_path
    p = Path(path)
    if text is None:
        if not p.is_file():
            return []
        try:
            text = p.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise RegistryLoadError(f"could not read {p}: {exc}") from exc
    else:
        text = text.strip()
    if not text:
        return []
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as exc:
        raise RegistryLoadError(f"{p} is not valid JSON: {exc}") from exc

    if not isinstance(raw, list):
        raise RegistryLoadError(f"{p} must be a JSON array of operator entries")
    out: list[OperatorEntry] = []
    seen_ids: set[str] = set()
    seen_keys: set[str] = set()
    for i, item in enumerate(raw):
        if not isinstance(item, dict):
            raise RegistryLoadError(f"{p}[{i}]: entry is not an object")
        try:
            entry = _parse_registry_entry(item, require_onion=require_onion)
        except (KeyError, TypeError, ValueError) as exc:
            raise RegistryLoadError(f"{p}[{i}]: malformed entry ({exc})") from exc
        if entry.operator_id in seen_ids:
            raise RegistryLoadError(f"{p}: duplicate operator_id {entry.operator_id!r}")
        # Skip dedupe for blank ``public_key_hex`` — an empty value is
        # not a signing key but a "operator hasn't opted into
        # response signing yet" marker (see boltz_egress.py:205). Two
        # operators that both omit the key are not collision-equivalent
        # in any meaningful sense.
        if entry.public_key_hex and entry.public_key_hex in seen_keys:
            raise RegistryLoadError(f"{p}: duplicate public_key_hex for operator_id {entry.operator_id!r}")
        seen_ids.add(entry.operator_id)
        if entry.public_key_hex:
            seen_keys.add(entry.public_key_hex)
        out.append(entry)
    return out


def sample_operator_pair(
    registry: list[OperatorEntry],
    *,
    excluded_ids: frozenset[str] = frozenset(),
) -> tuple[OperatorEntry, OperatorEntry] | None:
    """Sample ``(submarine, reverse)`` ordered pair.

    Returns ``None`` when fewer than 2 eligible operators are
    available — single-operator deployments have a single-entry
    registry, so this path is the common case. The orchestrator falls
    back to
    the legacy single-operator flow on ``None``.

    The sample uses ``secrets.SystemRandom`` so that:
    1. Operator pair selection is unpredictable to anyone not running
       our process (denies a "predict the next pair after a
       restart" attack).
    2. The selection is uniform over the ordered-pair space, not just
       over each operator independently.
    """
    eligible = [op for op in registry if op.operator_id not in excluded_ids]
    if len(eligible) < 2:
        return None
    rng = secrets.SystemRandom()
    submarine = rng.choice(eligible)
    # Reverse must differ from submarine (distinct-host invariant).
    reverse_candidates = [op for op in eligible if op.operator_id != submarine.operator_id]
    reverse = rng.choice(reverse_candidates)
    return submarine, reverse


def canonicalize_operator_url(raw: str) -> str:
    """onion-canonicalization for operator-distinctness comparison.

    Returns the lowercased hostname of the URL. Two raw URLs that
    differ only in casing, scheme, port, or path produce the same
    canonical form. The empty / unparsable case returns ``""``.

    The distinct-operator invariant is enforced by comparing
    canonical hostnames; with a curated registry the *operator_id*
    + *public_key_hex* are the authoritative tuple, but the URL-level
    comparison catches the common mis-config where an operator runs
    multiple front-ends pointing at the same backend.
    """
    if not raw:
        return ""
    from urllib.parse import urlparse

    candidate = raw.strip()
    if "://" not in candidate:
        candidate = "http://" + candidate
    parsed = urlparse(candidate)
    return (parsed.hostname or "").lower()


def resolve_operator_url_from_registry(operator_id: str | None) -> str | None:
    """Return the onion URL for ``operator_id`` from the current registry
    (see :func:`load_registry_state`), or ``None`` when the operator is
    not in it.

    Used by :mod:`hop_dispatcher` to route a session's swap egress to the
    operator its quote picked, when no swap row (with its own recorded
    URL) exists yet.
    """
    if not operator_id:
        return None
    entry = load_registry_state().by_id(operator_id)
    return (entry.onion or None) if entry is not None else None


def distinct_operators_available(state: "RegistryState | None" = None) -> bool:
    """True iff an on-chain session can put its two legs at different
    operators: some enabled submarine operator and a different enabled
    reverse operator."""
    st = state if state is not None else load_registry_state()
    subs = st.enabled("submarine")
    revs = st.enabled("reverse")
    return any(s.operator_id != r.operator_id for s in subs for r in revs)


def assert_operators_distinct(
    submarine: OperatorEntry,
    reverse: OperatorEntry,
) -> None:
    """Refuse a session whose two legs share an operator.

    Two operators are "distinct" when:
    1. Their ``operator_id`` differs (registry-level).
    2. Their ``public_key_hex`` differs (signature-key-level — even
       a malicious operator that publishes two ``operator_id`` rows
       pointing at the same backend cannot share a signing key).
    3. Their canonicalized onion hostnames differ.

    Raises :class:`ValueError` on any collision. The orchestrator
    routes the offending session to ``failed`` rather than admitting
    a single-operator on-chain pipeline.
    """
    if submarine.operator_id == reverse.operator_id:
        raise ValueError(f"submarine and reverse operators share operator_id {submarine.operator_id!r}")
    if submarine.public_key_hex == reverse.public_key_hex:
        raise ValueError("submarine and reverse operators share public_key_hex")
    sub_host = canonicalize_operator_url(submarine.onion)
    rev_host = canonicalize_operator_url(reverse.onion)
    if sub_host and sub_host == rev_host:
        raise ValueError(f"submarine and reverse operators share onion host {sub_host!r}")


class RegistrySignatureError(RuntimeError):
    """Raised when ``operators.json``'s detached signature does not verify."""


def _canonicalize_registry_for_signing(text: str | bytes) -> bytes:
    """Return the bytes that the release key signs.

    The signature is computed over the *exact bytes* of ``operators.json``
    after stripping trailing whitespace + a single trailing newline. This
    avoids editor-introduced whitespace breaking the signature without
    requiring the operator to know how their editor was configured.
    """
    return (
        text.rstrip(b"\n " if isinstance(text, bytes) else "\n ").encode("utf-8")
        if isinstance(text, str)
        else text.rstrip(b"\n ")
    )


def verify_operator_api_response(
    *,
    operator: "OperatorEntry",
    response_body: bytes,
    signature_bytes: bytes,
) -> bool:
    """Verify a Boltz API response signature against the
    operator's pinned ``public_key_hex``.

    Boltz operators in the curated registry sign each response with
    their pinned ed25519 key. The anonymize HTTP wrapper extracts the
    signature from a documented header (``X-Operator-Signature``,
    raw hex of the 64-byte ed25519 signature) and calls this helper
    before admitting the response.

    Returns False — never raises — on any verification failure so
    the caller can route the session through reconciliation with a
    structured ``operator_response_unverified`` event.
    """
    if not signature_bytes:
        return False
    pub_hex = (operator.public_key_hex or "").strip()
    if not pub_hex:
        return False
    return verify_detached_signature(
        canonical_bytes=response_body,
        signature_bytes=signature_bytes,
        fingerprint=pub_hex,
    )


def _decode_release_key_fingerprint(fingerprint: str) -> bytes | None:
    """Decode a release-key fingerprint into the raw 32-byte ed25519
    public key.

    The trust-set is a list of release-key fingerprints —
    each is the hex-encoded 32-byte ed25519 public key (64 hex chars).
    Returns ``None`` for malformed input so the verify path can skip
    that fingerprint without raising.
    """
    if not fingerprint:
        return None
    candidate = fingerprint.strip().replace(":", "").replace(" ", "")
    if len(candidate) != 64:
        return None
    try:
        return bytes.fromhex(candidate)
    except ValueError:
        return None


def _looks_like_pgp_armored_signature(signature_bytes: bytes) -> bool:
    """True iff ``signature_bytes`` starts with the OpenPGP armored
    detached-signature header.

    The wallet's signed-registry path accepts two signature formats:

    * **Raw 32-byte ed25519** — single-purpose key generated for
      ``operators.json``; fingerprint is the 64-char hex of the raw
      public key. Verification delegates to
      ``cryptography.hazmat.primitives.asymmetric.ed25519``.
    * **OpenPGP detached signature** (RSA or EdDSA) — produced by
      ``gpg --armor --detach-sign``; fingerprint is the GPG v4 (40
      hex) or v5 (64 hex) key fingerprint. Verification shells out
      to the system ``gpg`` against an isolated keyring that imports
      the bundled ``app/services/anonymize/maintainer.asc``.

    This predicate routes the verifier to the right path. A signature
    that is neither raw ed25519 nor armored OpenPGP returns False from
    the verifier without raising.
    """
    if not signature_bytes:
        return False
    head = signature_bytes[:32].lstrip()
    return head.startswith(b"-----BEGIN PGP SIGNATURE-----")


# Bundled in-repo maintainer pubkey. The release-engineering
# workflow signs ``operators.json`` with the matching private half on
# an air-gapped system; the wallet imports this public half into an
# isolated GPG keyring at verify time so the host's own keyring is
# never consulted. Path is resolved relative to this module so a
# subset-install (e.g., pytest tmp dir) still finds it.
_MAINTAINER_PUBKEY_PATH = Path(__file__).resolve().parent / "maintainer.asc"


def _verify_gpg_armored_signature(
    *,
    canonical_bytes: bytes,
    signature_bytes: bytes,
    fingerprint: str,
) -> bool:
    """Verify an armored OpenPGP detached signature via
    a system ``gpg`` running against an isolated keyring.

    The keyring is built fresh per call from
    ``app/services/anonymize/maintainer.asc`` so the verification does
    not depend on whatever's in the deployment host's main keyring,
    and so a compromised host keyring (where an attacker added a
    public key the wallet hadn't whitelisted) cannot influence the
    decision.

    The ``fingerprint`` is matched against the ``VALIDSIG`` line in
    gpg's status-fd output — both v4 (40 hex) and v5 (64 hex) GPG
    fingerprints are supported. Returns ``False`` (never raises) on
    any failure so the caller can iterate the allow-list cleanly.
    """
    if not signature_bytes:
        return False
    if not fingerprint:
        return False
    want_fp = fingerprint.strip().replace(":", "").replace(" ", "").upper()
    if not want_fp or any(c not in "0123456789ABCDEF" for c in want_fp):
        return False
    if not _MAINTAINER_PUBKEY_PATH.is_file():
        return False

    import shutil
    import subprocess
    import tempfile

    gpg_bin = shutil.which("gpg") or shutil.which("gpg2")
    if gpg_bin is None:
        # System has no gpg available — refuse but don't crash; the
        # caller may fall back to other fingerprints in the allow-list
        # (e.g., a raw ed25519 fingerprint paired with a raw .sig).
        # Emit a single log line so deployments shipping an armored
        # signature against a gpg-less image surface a clear hint
        # instead of the generic "no fingerprint matched" error.
        import logging as _logging

        _logging.getLogger(__name__).error(
            "operators.sig.asc is OpenPGP-armored but no gpg/gpg2 binary "
            "was found on PATH — install ``gnupg`` in the runtime image "
            "or switch to a raw ed25519 signature."
        )
        return False

    with tempfile.TemporaryDirectory(prefix="anonymize-gpg-") as gpg_home:
        # Lock down the gpg home directory (gpg refuses 0700 enforcement
        # when permissions are too open).
        import os as _os

        _os.chmod(gpg_home, 0o700)

        # Import the bundled maintainer pubkey into the isolated keyring.
        import_proc = subprocess.run(
            [
                gpg_bin,
                "--homedir",
                gpg_home,
                "--batch",
                "--no-tty",
                "--no-default-keyring",
                "--keyring",
                str(Path(gpg_home) / "trusted.gpg"),
                "--import",
                str(_MAINTAINER_PUBKEY_PATH),
            ],
            capture_output=True,
            timeout=10,
        )
        if import_proc.returncode != 0:
            return False

        # Verify with --status-fd so we get a machine-readable VALIDSIG
        # line that contains the SIGNING-key fingerprint. The signature
        # + canonical bytes are passed via temp files; gpg's stdin
        # interface for detached verification is awkward across versions.
        with (
            tempfile.NamedTemporaryFile(
                mode="wb",
                suffix=".sig",
                delete=False,
            ) as sig_f,
            tempfile.NamedTemporaryFile(
                mode="wb",
                suffix=".bin",
                delete=False,
            ) as data_f,
        ):
            sig_f.write(signature_bytes)
            data_f.write(canonical_bytes)
            sig_path = sig_f.name
            data_path = data_f.name

        try:
            verify_proc = subprocess.run(
                [
                    gpg_bin,
                    "--homedir",
                    gpg_home,
                    "--batch",
                    "--no-tty",
                    "--status-fd",
                    "1",
                    "--keyring",
                    str(Path(gpg_home) / "trusted.gpg"),
                    "--verify",
                    sig_path,
                    data_path,
                ],
                capture_output=True,
                timeout=15,
            )
        finally:
            _os.unlink(sig_path)
            _os.unlink(data_path)

        if verify_proc.returncode != 0:
            return False

        # Parse status-fd output for VALIDSIG <fingerprint> ...
        # Reference: doc/DETAILS in the gnupg source.
        for line in verify_proc.stdout.decode(
            "utf-8",
            errors="replace",
        ).splitlines():
            if not line.startswith("[GNUPG:] VALIDSIG"):
                continue
            parts = line.split()
            if len(parts) < 3:
                continue
            got_fp = parts[2].upper()
            if got_fp == want_fp:
                return True
        return False


def verify_detached_signature(
    *,
    canonical_bytes: bytes,
    signature_bytes: bytes,
    fingerprint: str,
) -> bool:
    """Verify a detached signature against ``fingerprint``.

    Dispatches based on the signature format:

    * Armored OpenPGP (``-----BEGIN PGP SIGNATURE-----``) → shells out
      to system ``gpg`` via :func:`_verify_gpg_armored_signature` with
      an isolated keyring loaded from the bundled
      ``app/services/anonymize/maintainer.asc``. Supports RSA + EdDSA
      keys; fingerprint format is the GPG v4 (40 hex) or v5 (64 hex)
      key fingerprint.
    * Anything else → treated as a raw 64-byte ed25519 signature with
      a 64-hex-char ed25519 public-key fingerprint.

    The ``ANONYMIZE_REGISTRY_RELEASE_KEY_FINGERPRINTS`` allow-list may
    contain BOTH formats simultaneously (a maintainer who rotates from
    GPG to raw ed25519 or vice versa keeps both pinned during the
    overlap window). The verifier walks each pinned fingerprint and
    accepts the registry iff any one verifies.

    Returns False — never raises — on any verification failure so the
    caller can iterate the fingerprint allow-list cleanly.
    """
    if not signature_bytes:
        return False
    if not fingerprint:
        return False

    if _looks_like_pgp_armored_signature(signature_bytes):
        return _verify_gpg_armored_signature(
            canonical_bytes=canonical_bytes,
            signature_bytes=signature_bytes,
            fingerprint=fingerprint,
        )

    # Raw ed25519 fallback path (also used by response-signature
    # verification, which always uses raw ed25519 against the
    # operator's pinned ``public_key_hex``).
    public_bytes = _decode_release_key_fingerprint(fingerprint)
    if public_bytes is None:
        return False
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey,
        )
    except ImportError:
        # The project already depends on ``cryptography``; this guard
        # keeps the helper testable in stripped-down dev environments.
        return False

    try:
        pub = Ed25519PublicKey.from_public_bytes(public_bytes)
        pub.verify(bytes(signature_bytes), bytes(canonical_bytes))
        return True
    except (InvalidSignature, ValueError):
        return False
    except Exception:  # noqa: BLE001
        return False


def load_signed_operator_registry(
    *,
    registry_path: str | None = None,
    signature_path: str | None = None,
    fingerprints: list[str] | None = None,
) -> list[OperatorEntry]:
    """Load + signature-verify ``operators.json``.

    Single-operator deployments often run with an empty / missing
    registry file (the legacy single-operator flow), so the function
    honors a
    documented escape hatch: when the registry is empty AND the
    signature path is empty, the loader returns ``[]`` without
    requiring a signature. As soon as the registry has at least one
    entry, the signature is mandatory.

    Failure modes:
    * ``operators.json`` non-empty but ``operators.sig`` missing →
      :class:`RegistrySignatureError`.
    * Signature does not verify against any pinned fingerprint →
      :class:`RegistrySignatureError`.
    * Registry parse error → existing :class:`RegistryLoadError`.

    The returned list is identical to :func:`load_operator_registry`
    when verification passes; the wrapper exists so the orchestrator
    has a single signed-load entry point.

    When ``ANONYMIZE_REGISTRY_REQUIRE_THRESHOLD_SIG`` is set, this
    wrapper transparently enforces the configured k-of-n threshold by
    delegating to :func:`load_threshold_signed_operator_registry`. This
    makes the threshold the *default* enforcement for every call site —
    previously only the (unused) ``load_operator_registry_dispatching``
    honored the flag, so threshold mode was silently a no-op. (security
    review follow-up H3)
    """
    from app.core.config import settings as _settings

    if _settings.anonymize_registry_require_threshold_sig:
        return load_threshold_signed_operator_registry(
            registry_path=registry_path,
            signature_path=signature_path,
            fingerprints=fingerprints,
        )

    if registry_path is None:
        registry_path = _settings.anonymize_boltz_operator_registry_path
    if signature_path is None:
        signature_path = _settings.anonymize_registry_sig_path
    if fingerprints is None:
        fingerprints = _settings.anonymize_registry_release_key_fingerprints_list

    from pathlib import Path

    reg_p = Path(registry_path)
    sig_p = Path(signature_path)
    # Accept both armored OpenPGP (``.sig.asc``) and raw
    # ed25519 (``.sig``) signature file extensions. The verifier
    # auto-detects the format. When both are present (e.g., a
    # rotation overlap), the armored signature takes precedence;
    # the raw ed25519 path remains as fallback.
    sig_asc_p = sig_p.with_suffix(sig_p.suffix + ".asc")
    if sig_asc_p.is_file():
        sig_p = sig_asc_p

    if not reg_p.is_file() or not reg_p.read_text(encoding="utf-8").strip():
        # Empty / missing registry — single-operator deployment
        # without a curated registry. No signature required.
        return []

    canonical = reg_p.read_text(encoding="utf-8").rstrip("\n ").encode("utf-8")

    if not sig_p.is_file():
        raise RegistrySignatureError(
            f"operators.json present but signature file is missing "
            f"(checked {sig_asc_p} and {sig_p}) — refusing to load the "
            "registry without a detached signature."
        )
    sig_bytes = sig_p.read_bytes()

    if not fingerprints:
        raise RegistrySignatureError(
            "operators.json + operators.sig are present but "
            "ANONYMIZE_REGISTRY_RELEASE_KEY_FINGERPRINTS is unset — "
            "the loader cannot decide which release key to trust."
        )

    if not any(
        verify_detached_signature(
            canonical_bytes=canonical,
            signature_bytes=sig_bytes,
            fingerprint=fp,
        )
        for fp in fingerprints
    ):
        raise RegistrySignatureError(
            "operators.sig does not verify against any pinned release "
            f"key fingerprint ({len(fingerprints)} fingerprint(s) tried)."
        )

    # Parse the exact bytes we verified — never re-read the file (TOCTOU).
    return load_operator_registry(reg_p, text=canonical.decode("utf-8"))


def count_distinct_verifying_fingerprints(
    *,
    canonical_bytes: bytes,
    signature_paths: list[str],
    fingerprints: list[str],
) -> int:
    """Count k-of-n threshold-sig verifications.

    For each signature file, find which (if any) pinned fingerprint
    verifies against it. Return the number of *distinct* fingerprints
    that have at least one verifying signature.

    A maintainer who provides two signatures under the same key only
    counts once; this is what makes k-of-n meaningful (k *distinct*
    maintainers must sign).

    Signature files that don't exist or don't verify under any pinned
    fingerprint are silently skipped — the caller decides whether the
    final count meets the threshold.
    """
    from pathlib import Path

    distinct: set[str] = set()
    for path_str in signature_paths:
        p = Path(path_str)
        if not p.is_file():
            continue
        try:
            sig_bytes = p.read_bytes()
        except OSError:
            continue
        for fp in fingerprints:
            if fp in distinct:
                continue
            if verify_detached_signature(
                canonical_bytes=canonical_bytes,
                signature_bytes=sig_bytes,
                fingerprint=fp,
            ):
                distinct.add(fp)
                break
    return len(distinct)


def load_threshold_signed_operator_registry(
    *,
    registry_path: str | None = None,
    signature_path: str | None = None,
    extra_signature_paths: list[str] | None = None,
    fingerprints: list[str] | None = None,
    threshold_k: int | None = None,
) -> list[OperatorEntry]:
    """k-of-n threshold-signed registry loader.

    Requires at least ``threshold_k`` *distinct* maintainer fingerprints
    to have a verifying signature. The main ``operators.sig`` is loaded
    alongside each additional path from ``extra_signature_paths``.

    Raises :class:`RegistrySignatureError` when fewer than ``k`` distinct
    fingerprints verify. The k-of-n contract is strict: a single
    maintainer who submits two signatures under the same key counts
    once.

    Opt-in via ``ANONYMIZE_REGISTRY_REQUIRE_THRESHOLD_SIG=true``
    and ``ANONYMIZE_REGISTRY_THRESHOLD_K``.
    """
    from pathlib import Path

    from app.core.config import settings as _settings

    if registry_path is None:
        registry_path = _settings.anonymize_boltz_operator_registry_path
    if signature_path is None:
        signature_path = _settings.anonymize_registry_sig_path
    if fingerprints is None:
        fingerprints = _settings.anonymize_registry_release_key_fingerprints_list
    if extra_signature_paths is None:
        extra_signature_paths = _settings.anonymize_registry_threshold_sig_paths_list
    if threshold_k is None:
        threshold_k = int(_settings.anonymize_registry_threshold_k)

    if threshold_k <= 0:
        raise RegistrySignatureError("threshold-signed registry mode requires ANONYMIZE_REGISTRY_THRESHOLD_K >= 1.")

    reg_p = Path(registry_path)
    if not reg_p.is_file() or not reg_p.read_text(encoding="utf-8").strip():
        return []

    canonical = reg_p.read_text(encoding="utf-8").rstrip("\n ").encode("utf-8")

    if not fingerprints:
        raise RegistrySignatureError(
            "operators.json is present but "
            "ANONYMIZE_REGISTRY_RELEASE_KEY_FINGERPRINTS is unset — "
            "the loader cannot decide which release keys to trust."
        )
    if len(fingerprints) < threshold_k:
        raise RegistrySignatureError(
            f"threshold k={threshold_k} exceeds the number of pinned "
            f"fingerprints ({len(fingerprints)}); the threshold is "
            "unsatisfiable as configured."
        )

    sig_paths: list[str] = []
    if signature_path:
        sig_paths.append(str(signature_path))
    sig_paths.extend(str(p) for p in (extra_signature_paths or []))

    distinct = count_distinct_verifying_fingerprints(
        canonical_bytes=canonical,
        signature_paths=sig_paths,
        fingerprints=fingerprints,
    )
    if distinct < threshold_k:
        raise RegistrySignatureError(
            f"threshold-signed registry requires k={threshold_k} distinct "
            f"verifying fingerprints, found {distinct} of "
            f"{len(fingerprints)} pinned."
        )

    # Parse the exact bytes we verified — never re-read the file (TOCTOU).
    return load_operator_registry(reg_p, text=canonical.decode("utf-8"))


def load_operator_registry_dispatching(
    *,
    registry_path: str | None = None,
    signature_path: str | None = None,
    fingerprints: list[str] | None = None,
) -> list[OperatorEntry]:
    """Phase-aware loader: dispatches to threshold mode when the flag is on.

    The orchestrator's startup invokes this helper so the at-least-one
    vs. k-of-n choice is centralized at the config layer.
    """
    from app.core.config import settings as _settings

    if _settings.anonymize_registry_require_threshold_sig:
        return load_threshold_signed_operator_registry(
            registry_path=registry_path,
            signature_path=signature_path,
            fingerprints=fingerprints,
        )
    return load_signed_operator_registry(
        registry_path=registry_path,
        signature_path=signature_path,
        fingerprints=fingerprints,
    )


# ── Registry state (signed file, override, or unverified) ─────────

RegistrySource = Literal["signed", "override", "unverified", "empty", "invalid"]


@dataclass(frozen=True)
class RegistryState:
    """The provider registry as the wallet and Anonymize see it.

    ``source``:

    * ``signed``: ``operators.json`` verified against the release key.
    * ``override``: ``SWAP_PROVIDERS_OVERRIDE`` is set and parsed; the
      signed file is not read.
    * ``unverified``: the file parsed but its signature did not verify.
      Nothing routes by it: Anonymize refuses to start, the wallet makes
      no new swaps (existing swaps use the URL on their row).
    * ``empty``: no entries.
    * ``invalid``: the file or the override could not be parsed.

    ``new_swaps_allowed`` is False for the signed (mainnet) registry on a
    test network (testnet, signet, regtest): its providers are mainnet
    services, so it offers none for new swaps there (only the override
    does). Lookups by id still work, for display names and old rows.
    """

    entries: tuple[OperatorEntry, ...]
    source: RegistrySource
    error: str | None = None
    new_swaps_allowed: bool = True

    @property
    def verified(self) -> bool:
        return self.source in ("signed", "override")

    @property
    def trusted_entries(self) -> tuple[OperatorEntry, ...]:
        """The entries, or none when the registry is not verified: an
        unverified file may have been tampered with, so nothing routes by
        it (Anonymize refuses to start; the wallet makes no new swaps)."""
        return self.entries if self.verified else ()

    def by_id(self, operator_id: str | None) -> OperatorEntry | None:
        if not operator_id:
            return None
        for entry in self.trusted_entries:
            if entry.operator_id == operator_id:
                return entry
        return None

    def enabled(self, direction: str | None = None) -> list[OperatorEntry]:
        """Entries enabled for new swaps, in registry order, optionally
        only those supporting ``direction``."""
        if not self.new_swaps_allowed:
            return []
        return [
            e for e in self.trusted_entries if e.enabled_for_new_swaps and (direction is None or e.supports(direction))
        ]


_REGISTRY_STATE_CACHE: dict[tuple[Any, ...], RegistryState] = {}


def _mtime(path: Path) -> int:
    try:
        return path.stat().st_mtime_ns
    except OSError:
        return -1


def _is_mainnet() -> bool:
    return (settings.bitcoin_network or "bitcoin").strip().lower() in ("bitcoin", "mainnet")


def _registry_state_cache_key() -> tuple[Any, ...]:
    override = (settings.swap_providers_override or "").strip()
    if override:
        return ("override", override)
    reg = Path(settings.anonymize_boltz_operator_registry_path)
    sig = Path(settings.anonymize_registry_sig_path)
    sig_asc = sig.with_suffix(sig.suffix + ".asc")
    return (
        "file",
        _is_mainnet(),
        str(reg),
        _mtime(reg),
        str(sig),
        _mtime(sig),
        _mtime(sig_asc),
        tuple(settings.anonymize_registry_release_key_fingerprints_list),
        bool(settings.anonymize_registry_require_threshold_sig),
        int(settings.anonymize_registry_threshold_k),
        tuple(settings.anonymize_registry_threshold_sig_paths_list),
    )


def _compute_registry_state() -> RegistryState:
    override = (settings.swap_providers_override or "").strip()
    if override:
        try:
            entries = load_operator_registry("SWAP_PROVIDERS_OVERRIDE", text=override, require_onion=False)
        except RegistryLoadError as exc:
            return RegistryState((), "invalid", str(exc))
        return RegistryState(tuple(entries), "override" if entries else "empty")
    try:
        entries = load_signed_operator_registry()
    except RegistrySignatureError as exc:
        try:
            unverified = load_operator_registry()
        except RegistryLoadError as load_exc:
            return RegistryState((), "invalid", str(load_exc))
        return RegistryState(tuple(unverified), "unverified", str(exc))
    except RegistryLoadError as exc:
        return RegistryState((), "invalid", str(exc))
    if not entries:
        return RegistryState((), "empty")
    # The signed registry lists mainnet services: on a test network it
    # offers no provider for new swaps (set SWAP_PROVIDERS_OVERRIDE).
    return RegistryState(tuple(entries), "signed", new_swaps_allowed=_is_mainnet())


def load_registry_state() -> RegistryState:
    """The current provider registry. Never raises: any failure to read or
    parse it (including an unexpected exception) is an ``invalid`` state,
    logged.

    Cached per (override, network, file paths, file mtimes, trusted keys),
    so a signature check runs once per change rather than on every call.
    """
    try:
        key = _registry_state_cache_key()
    except Exception as exc:  # noqa: BLE001
        logger.error("Swap provider registry: could not read its settings: %s", exc)
        return RegistryState((), "invalid", f"settings unreadable: {exc}")
    cached = _REGISTRY_STATE_CACHE.get(key)
    if cached is not None:
        return cached
    try:
        state = _compute_registry_state()
    except Exception as exc:  # noqa: BLE001
        logger.exception("Swap provider registry could not be loaded")
        state = RegistryState((), "invalid", f"{type(exc).__name__}: {exc}")
    _REGISTRY_STATE_CACHE.clear()
    _REGISTRY_STATE_CACHE[key] = state
    return state


def reset_registry_state_cache() -> None:
    """Forget the cached registry state (tests, or after a config change)."""
    _REGISTRY_STATE_CACHE.clear()


# The
# ``lowest_attested_volume`` / ``operator_pair_caps_at_moderate``
# helpers modeled the joint-min volume cap, which explicitly
# rejects: only the reverse-leg operator's logs contain the
# destination, so per-operator-compromise attacks turn on the
# reverse operator's anonymity set only. The reverse-only cap
# lives directly in ``policy.score()`` against the new
# ``PipelineEnv.reverse_attested_volume_satoshis`` field. The
# helpers are removed rather than kept around because their model
# is no longer supported.


__all__ = [
    "OperatorEntry",
    "RegistryLoadError",
    "RegistrySignatureError",
    "load_operator_registry",
    "load_signed_operator_registry",
    "verify_detached_signature",
    "verify_operator_api_response",
    "sample_operator_pair",
    "make_create_swap_request",
    "canonicalize_operator_url",
    "assert_operators_distinct",
    "resolve_operator_url_from_registry",
    "distinct_operators_available",
    "RegistryState",
    "load_registry_state",
    "SWAP_DIRECTIONS",
]

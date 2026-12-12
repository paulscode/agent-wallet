# SPDX-License-Identifier: MIT
"""Release check: does the shipped swap provider registry verify?

Usage (from the repository root, with the venv active):

    python scripts/verify_operator_registry.py

Verifies ``app/services/anonymize/operators.json`` against its detached
signature (``operators.sig.asc``, else ``operators.sig``) with the release
key fingerprint that is the code default
(``ANONYMIZE_REGISTRY_RELEASE_KEY_FINGERPRINTS`` in ``app/core/config.py``),
through the app's own loader. Environment and ``.env`` are ignored: this
checks what a fresh install trusts. Prints one line; exits 0 when the
registry verifies, 1 when it does not.

``--registry``, ``--signature`` and ``--fingerprint`` override the paths and
the key (tests use a throwaway key).
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]


def _prepare_env() -> None:
    # Check what the code ships, not this machine's configuration.
    os.environ["AGENT_WALLET_NO_DOTENV"] = "1"
    for key in list(os.environ):
        if key.startswith("ANONYMIZE_REGISTRY_") or key == "SWAP_PROVIDERS_OVERRIDE":
            del os.environ[key]
    # Required by the settings model; never used here.
    os.environ.setdefault("SECRET_KEY", "verify-operator-registry-not-a-secret")
    os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite://")
    if str(_ROOT) not in sys.path:
        sys.path.insert(0, str(_ROOT))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--registry", default=str(_ROOT / "app/services/anonymize/operators.json"))
    parser.add_argument("--signature", default=str(_ROOT / "app/services/anonymize/operators.sig"))
    parser.add_argument("--fingerprint", action="append", default=None)
    args = parser.parse_args(argv)

    _prepare_env()
    from app.core.config import Settings
    from app.services.anonymize.operators import (
        RegistryLoadError,
        RegistrySignatureError,
        load_signed_operator_registry,
    )

    if args.fingerprint:
        fingerprints = list(args.fingerprint)
    else:
        default = Settings.model_fields["anonymize_registry_release_key_fingerprints"].default
        fingerprints = [fp.strip() for fp in str(default).split(",") if fp.strip()]

    registry = Path(args.registry)
    if not registry.is_file() or not registry.read_text(encoding="utf-8").strip():
        print(f"FAIL: {registry} is missing or empty")
        return 1
    try:
        entries = load_signed_operator_registry(
            registry_path=str(registry),
            signature_path=args.signature,
            fingerprints=fingerprints,
        )
    except (RegistrySignatureError, RegistryLoadError) as exc:
        print(f"FAIL: {registry.name} does not verify: {exc}")
        return 1
    ids = ", ".join(e.operator_id for e in entries)
    print(f"OK: {registry.name} verifies against {', '.join(fingerprints)} ({len(entries)} providers: {ids})")
    return 0


if __name__ == "__main__":
    sys.exit(main())

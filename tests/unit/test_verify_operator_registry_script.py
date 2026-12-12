# SPDX-License-Identifier: MIT
"""``scripts/verify_operator_registry.py``: the release check (plan 8.7).

Run as a subprocess: the script rewrites its own environment so it checks
what the code ships, not the machine's configuration.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

_ROOT = Path(__file__).resolve().parents[2]
_SCRIPT = _ROOT / "scripts" / "verify_operator_registry.py"


def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(_SCRIPT), *args],
        capture_output=True,
        text=True,
        cwd=str(_ROOT),
        timeout=60,
    )


def test_shipped_registry_verifies() -> None:
    """The committed operators.json carries Paul's release signature. An
    edit without re-signing fails here (and in the release check) instead
    of shipping a registry that makes the wallet stop taking new swaps."""
    proc = _run()
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert proc.stdout.startswith("OK: operators.json verifies against FF76D4843EBD7FA06D92DC0CB8AB7B8E7E280E1A")
    assert len(proc.stdout.strip().splitlines()) == 1


def test_verifies_with_a_throwaway_key(tmp_path) -> None:
    text = (_ROOT / "app/services/anonymize/operators.json").read_text(encoding="utf-8")
    reg = tmp_path / "operators.json"
    reg.write_text(text, encoding="utf-8")
    key = Ed25519PrivateKey.generate()
    sig = tmp_path / "operators.sig"
    sig.write_bytes(key.sign(text.rstrip("\n ").encode("utf-8")))
    fp = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    ok = _run("--registry", str(reg), "--signature", str(sig), "--fingerprint", fp)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert ok.stdout.startswith("OK: operators.json verifies")
    assert "satsrouting, middleway, boltz-canonical" in ok.stdout

    # One changed byte and it no longer verifies.
    reg.write_text(text.replace("SATS Routing", "SATS Routinh"), encoding="utf-8")
    bad = _run("--registry", str(reg), "--signature", str(sig), "--fingerprint", fp)
    assert bad.returncode == 1
    assert bad.stdout.startswith("FAIL:")

    # The wrong key does not verify either.
    reg.write_text(text, encoding="utf-8")
    other = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    assert _run("--registry", str(reg), "--signature", str(sig), "--fingerprint", other).returncode == 1


def test_every_failure_exits_non_zero(tmp_path) -> None:
    """F9 (review): a failed check must not exit 0. A missing signature,
    a missing or empty registry and a signature from no trusted key all
    exit 1."""
    text = (_ROOT / "app/services/anonymize/operators.json").read_text(encoding="utf-8")
    reg = tmp_path / "operators.json"
    reg.write_text(text, encoding="utf-8")
    assert _run("--registry", str(reg), "--signature", str(tmp_path / "missing.sig")).returncode == 1
    assert _run("--registry", str(tmp_path / "missing.json")).returncode == 1
    (tmp_path / "empty.json").write_text("", encoding="utf-8")
    assert _run("--registry", str(tmp_path / "empty.json")).returncode == 1
    (tmp_path / "zero.sig").write_bytes(b"\x00" * 64)
    assert _run("--registry", str(reg), "--signature", str(tmp_path / "zero.sig")).returncode == 1

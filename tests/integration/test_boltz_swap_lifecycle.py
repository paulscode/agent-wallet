# SPDX-License-Identifier: MIT
"""
End-to-end lifecycle test for a Boltz reverse swap (the cold-storage
withdrawal path), driven through the real ``BoltzSwapService.advance_swap``
state machine against an in-process fake Boltz API.

What this exercises for real: the HTTP layer (``_request`` → ``request_capped``
→ retry/breaker → injected MockTransport), the swap status state machine,
the cooperative-claim flow (minus the Node crypto subprocess, which is
stubbed), DB persistence, UTXO auto-labelling, and the model's
``claim_broadcast_at`` auto-stamp event. The Node crypto and the
create-time cryptographic gates (preimage binding, lockup-address
verification) are covered by their own unit tests; this test owns the
multi-step lifecycle the unit tests can't.
"""

import json
from unittest.mock import MagicMock

import pytest
import pytest_asyncio
from sqlalchemy import select

from app.models.boltz_swap import SwapStatus
from app.models.utxo_label import UtxoLabel
from app.services.boltz_service import BoltzSwapService
from tests._fake_boltz import FakeBoltzServer
from tests.helpers import make_boltz_swap

_CLAIM_TXID = "ce" * 32


@pytest.fixture(autouse=True)
def _reset_boltz_breaker():
    """The per-provider circuit breakers are module-level singletons; reset
    them around each test so the 5xx-failure case can't open one for an
    unrelated test under parallel/randomized ordering."""
    import app.services.boltz_service as bs

    for breaker in bs._PROVIDER_BREAKERS.values():
        breaker.reset()
    yield
    for breaker in bs._PROVIDER_BREAKERS.values():
        breaker.reset()


@pytest_asyncio.fixture
async def service(monkeypatch):
    svc = BoltzSwapService()
    fake = FakeBoltzServer()
    fake.install(svc, monkeypatch)
    svc._fake = fake  # handle for the test body
    yield svc
    # Close the injected MockTransport client so it isn't GC'd unclosed
    # (an unclosed httpx.AsyncClient warning would surface as an error on
    # an unrelated test under the suite's warnings-as-errors policy).
    await svc.close()


def _stub_node_claim(monkeypatch, *, returncode: int = 0, txid: str | None = _CLAIM_TXID):
    """Stub the Node claim subprocess (no real secp256k1 / boltz-core).

    The claim runs via ``asyncio.create_subprocess_exec`` +
    ``proc.communicate()`` (moved off the blocking ``subprocess.run`` so the
    60-120 s wait doesn't freeze the event loop); the synchronous
    ``subprocess.run`` path is still used for keypair generation. Stub both so
    no real Node crypto runs.
    """
    # Emit only a txid (no txHex) so the claim-output cross-check is skipped —
    # building a real spendable tx is the Node script's job.
    stdout_str = json.dumps({"txid": txid}) if returncode == 0 else ""
    stderr_str = "" if returncode == 0 else "claim script boom"

    def _fake_run(cmd, *args, **kwargs):
        result = MagicMock()
        result.returncode = returncode
        result.stdout = stdout_str
        result.stderr = stderr_str
        return result

    monkeypatch.setattr("subprocess.run", _fake_run)

    class _FakeProc:
        def __init__(self) -> None:
            self.returncode = returncode

        async def communicate(self, input=None):  # noqa: A002 - mirror asyncio API
            return stdout_str.encode(), stderr_str.encode()

        def kill(self) -> None:
            pass

        async def wait(self) -> int:
            return returncode

    async def _fake_exec(*cmd, **kwargs):
        return _FakeProc()

    monkeypatch.setattr("asyncio.create_subprocess_exec", _fake_exec)


async def _persist(db, swap):
    db.add(swap)
    await db.commit()
    return swap


@pytest.mark.asyncio
async def test_reverse_swap_claims_then_completes(service, db_session, monkeypatch):
    """mempool → CLAIMING → CLAIMED (claim broadcast) → COMPLETED."""
    _stub_node_claim(monkeypatch)
    swap = await _persist(db_session, make_boltz_swap(status=SwapStatus.INVOICE_PAID))

    # Phase 1: Boltz reports the on-chain lockup is in the mempool.
    service._fake.swap_status = "transaction.mempool"
    swap, err = await service.advance_swap(db_session, swap)
    assert err is None
    assert swap.status == SwapStatus.CLAIMED
    assert swap.claim_txid == _CLAIM_TXID
    assert swap.claim_broadcast_at is not None  # auto-stamped on first txid

    # The claim swept to a single output that gets auto-labelled.
    label = (await db_session.execute(select(UtxoLabel).where(UtxoLabel.txid == _CLAIM_TXID))).scalar_one_or_none()
    assert label is not None and label.vout == 0

    # Phase 2: Boltz settles the hold invoice; the swap completes once our
    # claim has 3 confirmations.
    from unittest.mock import AsyncMock

    from app.services.mempool_fee_service import mempool_fee_service

    monkeypatch.setattr(mempool_fee_service, "optional_confirmations", AsyncMock(return_value={"confirmations": 3}))
    service._fake.swap_status = "invoice.settled"
    swap, err = await service.advance_swap(db_session, swap)
    assert err is None
    assert swap.status == SwapStatus.COMPLETED
    assert swap.completed_at is not None

    # The lifecycle hit Boltz for status and the lockup transaction.
    assert any(p.endswith("/transaction") for p in service._fake.paths("GET"))


@pytest.mark.asyncio
async def test_reverse_swap_refunded_marks_refunded(service, db_session, monkeypatch):
    """Boltz refunding the on-chain lockup, with our LND showing the payment
    failed back → REFUNDED, saying the payment came back."""
    from unittest.mock import AsyncMock

    from app.services.lnd_service import lnd_service

    row = make_boltz_swap(status=SwapStatus.INVOICE_PAID)
    row.lnd_payment_hash = "ab" * 32
    swap = await _persist(db_session, row)
    track = AsyncMock(return_value=({"status": "FAILED"}, None))
    monkeypatch.setattr(lnd_service, "track_payment", track)

    service._fake.swap_status = "transaction.refunded"
    swap, err = await service.advance_swap(db_session, swap)
    track.assert_awaited_once_with("ab" * 32)
    assert "came back" in swap.error_message
    assert err is None
    assert swap.status == SwapStatus.REFUNDED
    assert swap.completed_at is not None
    assert swap.error_message and "lockup back" in swap.error_message


@pytest.mark.asyncio
async def test_reverse_swap_terminal_failure(service, db_session):
    """A Boltz-reported expiry is a terminal FAILED state."""
    swap = await _persist(db_session, make_boltz_swap(status=SwapStatus.INVOICE_PAID))

    service._fake.swap_status = "swap.expired"
    swap, err = await service.advance_swap(db_session, swap)
    assert err is None
    assert swap.status == SwapStatus.FAILED
    assert swap.completed_at is not None


@pytest.mark.asyncio
async def test_failed_claim_keeps_claiming_and_counts_retry(service, db_session, monkeypatch):
    """A failing claim subprocess leaves the swap recoverable: still
    CLAIMING, no txid, with the retry counter advanced."""
    _stub_node_claim(monkeypatch, returncode=1, txid=None)
    swap = await _persist(db_session, make_boltz_swap(status=SwapStatus.INVOICE_PAID))

    service._fake.swap_status = "transaction.mempool"
    swap, err = await service.advance_swap(db_session, swap)

    assert err is not None  # the claim error is surfaced
    assert swap.status == SwapStatus.CLAIMING
    assert swap.claim_txid is None
    assert swap.recovery_count == 1


@pytest.mark.asyncio
async def test_status_query_failure_is_surfaced(service, db_session):
    """If the Boltz status query fails, advance_swap reports the error and
    does not advance the swap."""
    service._fake.force_status_code = 500
    swap = await _persist(db_session, make_boltz_swap(status=SwapStatus.INVOICE_PAID))

    swap, err = await service.advance_swap(db_session, swap)
    assert err is not None
    assert swap.status == SwapStatus.INVOICE_PAID  # unchanged

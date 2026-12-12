# SPDX-License-Identifier: MIT
"""F4: a failed Anonymize startup check no longer stops the whole wallet.

End to end with the signed provider list failing its signature check (not
via the override): the lifespan completes, swap recovery is still queued,
Anonymize stays off (no orchestrator) and its endpoints answer 503 with the
reason, while the wallet's own endpoints (the swap lockup banner) answer.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.core.config import settings
from app.services.anonymize.operators import load_registry_state, reset_registry_state_cache

_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def tampered_signed_registry(monkeypatch, tmp_path):
    """The shipped operators.json with one byte changed, next to the
    shipped signature: the signature check fails."""
    text = (_ROOT / "app/services/anonymize/operators.json").read_text(encoding="utf-8")
    reg = tmp_path / "operators.json"
    reg.write_text(text.replace("SATS Routing", "SATS Routinh"), encoding="utf-8")
    monkeypatch.setattr(settings, "swap_providers_override", "")
    monkeypatch.setattr(settings, "anonymize_boltz_operator_registry_path", str(reg))
    monkeypatch.setattr(settings, "anonymize_registry_sig_path", str(_ROOT / "app/services/anonymize/operators.sig"))
    monkeypatch.setattr(settings, "anonymize_enabled", True)
    # The gate before the registry one (test settings use clearnet URLs).
    monkeypatch.setattr(settings, "anonymize_enforce_onion_only_egress", False)
    reset_registry_state_cache()
    assert load_registry_state().source == "unverified"
    yield
    reset_registry_state_cache()


@pytest.mark.asyncio
async def test_unverified_signed_registry_keeps_the_wallet_running(tampered_signed_registry, db_engine) -> None:
    from app.dashboard import api as dash_api
    from app.main import lifespan

    app = FastAPI()
    with (
        patch("app.main.settings") as main_settings,
        patch("app.main.engine_registry", {}),
        patch("app.tasks.boltz_tasks.recover_boltz_swaps") as recover,
        patch("app.services.lnd_service.lnd_service") as lnd,
        patch("app.services.boltz_service.boltz_service") as boltz,
        patch("app.services.mempool_fee_service.mempool_fee_service") as mempool,
        patch("app.core.rate_limit.close_redis", new_callable=AsyncMock),
        patch("app.services.anonymize.service.bootstrap_anonymize_orchestrator", new_callable=AsyncMock) as bootstrap,
    ):
        main_settings.secret_key = "a" * 64
        main_settings.bitcoin_network = "regtest"
        main_settings.boltz_use_tor = False
        main_settings.anonymize_enabled = True
        lnd.close = AsyncMock()
        boltz.close = AsyncMock()
        mempool.close = AsyncMock()
        async with lifespan(app):
            # The wallet came up: swap recovery queued, Anonymize off.
            recover.delay.assert_called_once()
            bootstrap.assert_not_awaited()
            reason = app.state.anonymize_unavailable_reason
            assert reason and "operators.sig verification failed" in reason

            app.include_router(dash_api.router)
            session_factory = async_sessionmaker(db_engine, expire_on_commit=False)

            async def _db():
                async with session_factory() as s:
                    yield s

            app.dependency_overrides[dash_api.get_db] = _db
            app.dependency_overrides[dash_api._require_auth] = lambda: None
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
                for path in ("/dashboard/api/anonymize/policy", "/dashboard/api/anonymize/sessions"):
                    resp = await client.get(path)
                    assert resp.status_code == 503, path
                    assert resp.json()["detail"].startswith("Anonymize is unavailable: ")
                    assert "operators.sig verification failed" in resp.json()["detail"]
                # The lockup banner (a wallet feature) still answers.
                with patch(
                    "app.services.submarine_lockup_service.list_funded_lockups",
                    new_callable=AsyncMock,
                    return_value={"items": [], "error": None},
                ):
                    resp = await client.get("/dashboard/api/swap-lockups")
                assert resp.status_code == 200 and resp.json() == {"items": [], "error": None}


@pytest.mark.asyncio
async def test_endpoints_answer_when_anonymize_is_fine(monkeypatch) -> None:
    """No reason set: the dependency lets the request through."""
    from app.dashboard.api import _require_anonymize_available

    monkeypatch.setattr(settings, "anonymize_enabled", True)
    request = MagicMock()
    request.app.state.anonymize_unavailable_reason = None
    assert await _require_anonymize_available(request) is None


@pytest.mark.asyncio
async def test_dashboard_page_carries_the_reason(monkeypatch) -> None:
    """The dashboard page puts the reason in its config, for the banner."""
    from app.dashboard import routes

    monkeypatch.setattr(settings, "anonymize_enabled", True)
    request = MagicMock()
    request.app.state.anonymize_unavailable_reason = "operators.sig verification failed: x"
    captured = {}

    def _render(_request, name, context):
        captured.update(context)
        return MagicMock()

    with (
        patch.object(routes, "verify_session", new=AsyncMock(return_value=True)),
        patch.object(routes, "get_csrf_token", new=AsyncMock(return_value="t")),
        patch.object(routes.templates, "TemplateResponse", side_effect=_render),
    ):
        await routes.dashboard_page(request)
    assert captured["anonymize_unavailable_reason"] == "operators.sig verification failed: x"


# ── A4/A5: any startup failure keeps the wallet up; recovery sweeps run ──


async def _run_lifespan_with(*, gates=None, bootstrap_exc=None, open_sessions=3):
    """Run the lifespan with Anonymize's gates/bootstrap made to fail; return
    (reason, recovery-sweeps mock, recover mock, critical log lines)."""
    from app.main import lifespan

    app = FastAPI()
    sweeps = AsyncMock()
    bootstrap = AsyncMock(side_effect=bootstrap_exc)
    with (
        patch("app.main.settings") as main_settings,
        patch("app.main.engine_registry", {}),
        patch("app.tasks.boltz_tasks.recover_boltz_swaps") as recover,
        patch("app.services.lnd_service.lnd_service") as lnd,
        patch("app.services.boltz_service.boltz_service") as boltz,
        patch("app.services.mempool_fee_service.mempool_fee_service") as mempool,
        patch("app.core.rate_limit.close_redis", new_callable=AsyncMock),
        patch("app.services.anonymize.startup.run_anonymize_startup_gates", side_effect=gates, return_value={}),
        patch("app.services.anonymize.service.bootstrap_anonymize_orchestrator", bootstrap),
        patch("app.services.anonymize.service.start_anonymize_recovery_sweeps", sweeps),
        patch(
            "app.services.anonymize.service.count_non_terminal_anonymize_sessions",
            AsyncMock(return_value=open_sessions),
        ),
        patch("app.main.logger") as main_logger,
    ):
        main_settings.secret_key = "a" * 64
        main_settings.bitcoin_network = "regtest"
        main_settings.boltz_use_tor = False
        main_settings.anonymize_enabled = True
        lnd.close = AsyncMock()
        boltz.close = AsyncMock()
        mempool.close = AsyncMock()
        async with lifespan(app):
            recover.delay.assert_called_once()
            reason = app.state.anonymize_unavailable_reason
        criticals = [c.args[0] % c.args[1:] for c in main_logger.critical.call_args_list]
    return reason, sweeps, criticals


@pytest.mark.asyncio
async def test_bootstrap_failure_keeps_the_wallet_running_with_recovery_sweeps(monkeypatch) -> None:
    """A failure in the orchestrator's bootstrap (the canary decrypt here)
    used to abort the whole app."""
    reason, sweeps, criticals = await _run_lifespan_with(bootstrap_exc=RuntimeError("canary decrypt failed"))
    assert reason == "RuntimeError: canary decrypt failed"
    sweeps.assert_awaited_once()
    assert any("Non-terminal Anonymize sessions: 3" in line and "running" in line for line in criticals)


@pytest.mark.asyncio
async def test_unconfigured_quote_token_key_keeps_the_wallet_running(monkeypatch) -> None:
    from app.services.anonymize.quote_token import QuoteTokenKeysetUnconfiguredError

    reason, sweeps, criticals = await _run_lifespan_with(gates=QuoteTokenKeysetUnconfiguredError("no key"))
    assert reason.startswith("QuoteTokenKeysetUnconfiguredError")
    sweeps.assert_awaited_once()
    assert criticals


@pytest.mark.asyncio
async def test_recovery_sweeps_run_only_the_money_recovery_tasks(db_engine, monkeypatch) -> None:
    """Unavailable: the claim self-broadcast and submarine refund sweeps
    run; nothing else (no session tasks, no quote refresh)."""
    from app.services.anonymize import service as anon_service

    anon_service.reset_anonymize_service()
    partial = anon_service.get_anonymize_service()
    await partial.start()
    try:
        svc = await anon_service.start_anonymize_recovery_sweeps()
        assert svc is not partial
        assert partial._state.started is False
        names = sorted(t.name for t in svc._state.scheduler.tasks())
        assert names == ["self_broadcast_fallback", "submarine_refund_sweep"]
        assert svc._state.per_session_tasks == {}
    finally:
        await anon_service.get_anonymize_service().stop()
        anon_service.reset_anonymize_service()


@pytest.mark.asyncio
async def test_count_non_terminal_sessions(db_engine, monkeypatch) -> None:
    from uuid import uuid4

    from app.models.anonymize_session import AnonymizeSession, AnonymizeStatus
    from app.services.anonymize.service import count_non_terminal_anonymize_sessions

    factory = async_sessionmaker(db_engine, expire_on_commit=False)
    monkeypatch.setattr("app.core.database.get_session_maker", lambda: factory)
    async with factory() as db:
        for status in (AnonymizeStatus.LN_HOLDING, AnonymizeStatus.AWAITING_RECONCILIATION, AnonymizeStatus.COMPLETED):
            db.add(
                AnonymizeSession(
                    id=uuid4(),
                    status=status.value,
                    source_kind="onchain-self",
                    requested_amount_sat=250_000,
                    bin_amount_sat=250_000,
                    pipeline_json={},
                    quote_hmac=b"x" * 32,
                    destination_address_enc=b"ct",
                    destination_script_type="p2tr",
                    pipeline_schema_version=10,
                    destination_address_blake2b_keyed=b"\xab" * 32,
                    destination_reuse_key_generation=0,
                )
            )
        await db.commit()
    assert await count_non_terminal_anonymize_sessions() == 2

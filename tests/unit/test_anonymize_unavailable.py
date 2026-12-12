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

# SPDX-License-Identifier: MIT
"""Swap providers: registry, per-swap routing, failover (0.5.0, item A).

* Every call on an existing swap goes to the provider and URL on its row,
  also after the registry changes (or drops the provider).
* New swaps go to the enabled providers in order, skipping one that does
  not answer or whose live limits do not fit the amount.
* ``SWAP_PROVIDERS_OVERRIDE`` replaces the signed registry; an unverified
  registry means no new wallet swaps.
* A provider that does not answer does not block startup recovery.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import httpx
import pytest

from app.core.config import settings
from app.models.boltz_swap import BoltzSwap, SwapStatus
from app.services.anonymize.operators import load_registry_state
from app.services.boltz_service import BoltzSwapService
from app.services.swap_providers import (
    KNOWN_PROVIDER_URLS,
    endpoint_for_swap,
    new_swap_endpoints,
    providers_for_new_swaps,
)

_A_ONION = "http://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaad.onion/v2"
_B_ONION = "http://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbad.onion/v2"


def _override(monkeypatch, entries: list[dict]) -> None:
    monkeypatch.setattr(settings, "swap_providers_override", json.dumps(entries))


def _entry(oid: str, onion: str, clearnet: str, **kw) -> dict:
    return {
        "operator_id": oid,
        "display_name": oid.upper(),
        "onion": onion,
        "clearnet_fallback": clearnet,
        "public_key_hex": "",
        **kw,
    }


@pytest.fixture
def two_providers(monkeypatch):
    monkeypatch.setattr(settings, "boltz_use_tor", False)
    _override(
        monkeypatch,
        [
            _entry("a", _A_ONION, "https://a.test/v2"),
            _entry("b", _B_ONION, "https://b.test/v2"),
            _entry("old", "http://old.onion/v2", "https://old.test/v2", enabled_for_new_swaps=False),
        ],
    )


class _Router:
    """MockTransport answering per host: pair info, create, status, lockup tx."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, str]] = []
        self.down: set[str] = set()
        self.limits: dict[str, tuple[int, int]] = {}
        self.create_error: set[str] = set()

    def handler(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        self.calls.append((host, request.method, request.url.path))
        if host in self.down:
            raise httpx.ConnectError("down", request=request)
        path = request.url.path
        if request.method == "GET" and path.endswith("/swap/reverse"):
            lo, hi = self.limits.get(host, (25_000, 25_000_000))
            return httpx.Response(
                200,
                json={
                    "BTC": {
                        "BTC": {
                            "limits": {"minimal": lo, "maximal": hi},
                            "fees": {"percentage": 0.5, "minerFees": {"lockup": 200, "claim": 200}},
                            "hash": "h",
                        }
                    }
                },
            )
        if request.method == "POST" and path.endswith("/swap/reverse"):
            if host in self.create_error:
                return httpx.Response(400, json={"error": "nope"})
            return httpx.Response(201, json={"id": f"swap-{host}"})
        if path.endswith("/transaction"):
            return httpx.Response(200, json={"hex": "02" + host.encode().hex()})
        if "/swap/" in path:
            return httpx.Response(200, json={"status": "swap.created"})
        return httpx.Response(404, json={"error": "unrouted"})

    def hosts(self) -> list[str]:
        return [h for h, _m, _p in self.calls]


def _service(router: _Router) -> BoltzSwapService:
    svc = BoltzSwapService()
    svc._client = httpx.AsyncClient(transport=httpx.MockTransport(router.handler))
    return svc


def _row(provider_id: str, base_url: str | None) -> BoltzSwap:
    return BoltzSwap(
        id=uuid4(),
        api_key_id=uuid4(),
        boltz_swap_id="sw1",
        provider_id=provider_id,
        provider_base_url=base_url,
        status=SwapStatus.CLAIMING,
        invoice_amount_sats=100_000,
        destination_address="bcrt1qdest",
        status_history=[],
    )


# ── registry ─────────────────────────────────────────────────────────


def test_shipped_registry_order_and_flags() -> None:
    text = (Path(__file__).resolve().parents[2] / "app/services/anonymize/operators.json").read_text()
    entries = json.loads(text)
    assert [e["operator_id"] for e in entries] == ["satsrouting", "middleway", "boltz-canonical"]
    assert [e["enabled_for_new_swaps"] for e in entries] == [True, True, False]
    assert "eldamar" not in text


def test_override_replaces_signed_registry(monkeypatch, two_providers) -> None:
    st = load_registry_state()
    assert st.source == "override" and st.verified
    assert [e.operator_id for e in providers_for_new_swaps("reverse")] == ["a", "b"]


def test_invalid_override_means_no_new_swaps(monkeypatch) -> None:
    monkeypatch.setattr(settings, "swap_providers_override", "[{not json")
    st = load_registry_state()
    assert st.source == "invalid"
    assert providers_for_new_swaps("reverse") == []


def test_unverified_registry_means_no_new_wallet_swaps(monkeypatch, tmp_path) -> None:
    """The signed file without a valid signature: nothing routes by it.
    The wallet gets no providers, and no lookup by id or enabled list
    returns an entry from it."""
    monkeypatch.setattr(settings, "swap_providers_override", "")
    reg = tmp_path / "operators.json"
    reg.write_text(json.dumps([_entry("a", _A_ONION, "https://a.test/v2")]))
    (tmp_path / "operators.sig").write_bytes(b"\x00" * 64)
    monkeypatch.setattr(settings, "anonymize_boltz_operator_registry_path", str(reg))
    monkeypatch.setattr(settings, "anonymize_registry_sig_path", str(tmp_path / "operators.sig"))
    st = load_registry_state()
    assert st.source == "unverified"
    assert [e.operator_id for e in st.entries] == ["a"]
    assert st.enabled() == [] and st.by_id("a") is None
    assert providers_for_new_swaps("reverse") == []
    assert new_swap_endpoints("reverse") == []


def test_unverified_registry_anonymize_refuses_to_start(monkeypatch, tmp_path) -> None:
    """Fail closed: a registry that does not verify may have been
    tampered with, so the Anonymize startup gate raises (as before 0.5.0).
    With the override set, the signed file is not consulted."""
    from app.services.anonymize.startup import AnonymizeStartupError, assert_signed_operator_registry_loadable

    monkeypatch.setattr(settings, "swap_providers_override", "")
    reg = tmp_path / "operators.json"
    reg.write_text(json.dumps([_entry("a", _A_ONION, "https://a.test/v2")]))
    (tmp_path / "operators.sig").write_bytes(b"\x00" * 64)
    monkeypatch.setattr(settings, "anonymize_boltz_operator_registry_path", str(reg))
    monkeypatch.setattr(settings, "anonymize_registry_sig_path", str(tmp_path / "operators.sig"))
    with pytest.raises(AnonymizeStartupError, match="verification failed"):
        assert_signed_operator_registry_loadable()

    _override(monkeypatch, [_entry("a", _A_ONION, "https://a.test/v2")])
    assert assert_signed_operator_registry_loadable() == (True, 1)


@pytest.mark.asyncio
async def test_unverified_registry_existing_swap_still_reaches_its_provider(monkeypatch, tmp_path) -> None:
    """Recovery of existing swaps does not need the registry: the URL is
    on the row."""
    monkeypatch.setattr(settings, "swap_providers_override", "")
    monkeypatch.setattr(settings, "boltz_use_tor", False)
    monkeypatch.setattr(settings, "anonymize_registry_sig_path", str(tmp_path / "missing.sig"))
    router = _Router()
    svc = _service(router)
    await svc.get_swap_status_from_boltz(_row("a", "https://a.test/v2"))
    assert router.hosts() == ["a.test"]


@pytest.mark.asyncio
async def test_unverified_registry_create_refused_without_network(monkeypatch, tmp_path, db_session) -> None:
    monkeypatch.setattr(settings, "swap_providers_override", "")
    reg = tmp_path / "operators.json"
    reg.write_text(json.dumps([_entry("a", _A_ONION, "https://a.test/v2")]))
    monkeypatch.setattr(settings, "anonymize_boltz_operator_registry_path", str(reg))
    monkeypatch.setattr(settings, "anonymize_registry_sig_path", str(tmp_path / "missing.sig"))
    router = _Router()
    svc = _service(router)
    swap, err = await svc.create_reverse_swap(db_session, uuid4(), 100_000, "bcrt1qdest")
    assert swap is None
    assert "signature check" in err
    assert router.calls == []


def test_loader_accepts_new_fields_and_defaults() -> None:
    from app.services.anonymize.operators import RegistryLoadError, load_operator_registry

    entries = load_operator_registry(
        "x",
        text=json.dumps(
            [
                {"operator_id": "a", "onion": _A_ONION, "public_key_hex": ""},
                _entry("b", _B_ONION, "https://b.test/v2", directions=["reverse"], enabled_for_new_swaps=False),
            ]
        ),
    )
    assert entries[0].enabled_for_new_swaps is True
    assert entries[0].directions == ("reverse", "submarine")
    assert entries[0].name == "a"
    assert entries[1].name == "B"
    assert entries[1].directions == ("reverse",)
    with pytest.raises(RegistryLoadError):
        load_operator_registry("x", text=json.dumps([_entry("c", _A_ONION, "", directions=["sideways"])]))
    with pytest.raises(RegistryLoadError):
        load_operator_registry("x", text=json.dumps([_entry("c", _A_ONION, "", enabled_for_new_swaps="yes")]))


def test_migration_constants_match_known_providers() -> None:
    import importlib.util

    path = Path(__file__).resolve().parents[2] / "alembic/versions/055_boltz_swap_provider.py"
    spec = importlib.util.spec_from_file_location("m055", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.down_revision == "054_remove_braiins_deposit"
    for pid, url in mod.ONION_URLS.items():
        assert KNOWN_PROVIDER_URLS[pid][0] == url
    assert KNOWN_PROVIDER_URLS["boltz-canonical"][1] == mod.BOLTZ_CLEARNET_URL


# ── existing swaps keep their provider ───────────────────────────────


def test_endpoint_for_swap_uses_row_url_even_when_provider_left_registry(monkeypatch, two_providers) -> None:
    """Eldamar is not in the registry any more; its swap still goes to the
    URL on its row (with the clearnet alternative from the known list)."""
    monkeypatch.setattr(settings, "boltz_use_tor", True)
    monkeypatch.setattr(settings, "lnd_tor_proxy", "socks5://127.0.0.1:9050")
    url = KNOWN_PROVIDER_URLS["eldamar"][0]
    ep = endpoint_for_swap(_row("eldamar", url))
    assert ep is not None
    assert ep.base_url == url
    assert ep.provider_id == "eldamar"
    assert ep.display_name == "Eldamar"


def test_endpoint_for_swap_onion_row_without_tor_uses_same_providers_clearnet(monkeypatch, two_providers) -> None:
    ep = endpoint_for_swap(_row("a", _A_ONION))
    assert ep is not None and ep.base_url == "https://a.test/v2"


def test_endpoint_for_swap_legacy_row_without_url(monkeypatch, two_providers) -> None:
    ep = endpoint_for_swap(_row("boltz-canonical", None))
    assert ep is not None and ep.base_url == "https://api.boltz.exchange/v2"


@pytest.mark.asyncio
async def test_every_call_on_a_swap_goes_to_its_row_provider(monkeypatch, two_providers) -> None:
    """Status, lockup tx (reverse and submarine), swap info, claim and
    refund all go to the row's provider, not the first enabled one."""
    router = _Router()
    svc = _service(router)
    swap = _row("b", "https://b.test/v2")

    await svc.get_swap_status_from_boltz(swap)
    await svc.get_lockup_transaction(swap)
    await svc.get_submarine_lockup_transaction(swap)
    await svc.get_submarine_swap_info(swap)
    assert set(router.hosts()) == {"b.test"}

    captured: list[str] = []

    async def _run(script, payload, **_kw):
        captured.append(payload["boltzUrl"])
        return 0, b'{"txid": "t"}', b"", None

    swap.preimage_hex = "x"
    swap.claim_private_key_hex = "y"
    swap.boltz_swap_tree_json = {"claimLeaf": {}}
    swap.timeout_block_height = 100
    swap.boltz_claim_public_key_hex = "02" + "11" * 32
    with (
        patch("app.services.boltz_service.decrypt_field", side_effect=lambda v: v),
        patch.object(svc, "_run_node_script", side_effect=_run),
        patch.object(svc, "_finish_boltz_script", new_callable=AsyncMock, return_value=("t", "h", None)),
        patch("app.services.boltz_service.CLAIM_SCRIPT_PATH") as cpath,
        patch("app.services.boltz_service.REFUND_SCRIPT_PATH") as rpath,
    ):
        cpath.exists.return_value = True
        rpath.exists.return_value = True
        await svc.cooperative_claim(swap, "0200")
        await svc.unilateral_claim(swap, "0200")
        await svc.refund_submarine_with_hex(swap, mode="cooperative", refund_address="bcrt1q", lockup_tx_hex="02")
        await svc.refund_submarine_with_hex(
            swap, mode="unilateral", refund_address="bcrt1q", lockup_tx_hex="02", current_block_height=200
        )
    assert captured == ["https://b.test/v2"] * 4


@pytest.mark.asyncio
async def test_old_swap_keeps_provider_after_registry_change(monkeypatch, two_providers) -> None:
    router = _Router()
    svc = _service(router)
    swap = _row("a", "https://a.test/v2")
    # The registry drops ``a`` and adds another provider.
    _override(monkeypatch, [_entry("c", "http://c.onion/v2", "https://c.test/v2")])
    await svc.get_swap_status_from_boltz(swap)
    assert router.hosts() == ["a.test"]


# ── new swaps: order, failover, limits ───────────────────────────────


@pytest.mark.asyncio
async def test_new_swap_goes_to_first_provider_and_records_it(monkeypatch, two_providers, db_session) -> None:
    router = _Router()
    svc = _service(router)
    made = BoltzSwap(
        id=uuid4(),
        api_key_id=uuid4(),
        boltz_swap_id="x",
        provider_id="a",
        provider_base_url="https://a.test/v2",
        status=SwapStatus.CREATED,
        invoice_amount_sats=100_000,
        destination_address="d",
    )
    with patch.object(svc, "_create_reverse_swap_at", new_callable=AsyncMock, return_value=(made, None)) as at:
        swap, err = await svc.create_reverse_swap(db_session, uuid4(), 100_000, "bcrt1qdest")
    assert err is None and swap is made
    assert at.await_args.args[1].provider_id == "a"
    assert "old.test" not in router.hosts()


@pytest.mark.asyncio
async def test_failover_skips_dead_provider_and_limit_misfit(monkeypatch, two_providers, db_session) -> None:
    router = _Router()
    svc = _service(router)
    seen: list[str] = []

    async def _at(db, endpoint, pair_info, **kw):
        seen.append(endpoint.provider_id)
        return MagicMock(provider_id=endpoint.provider_id), None

    # a is down: b is used.
    router.down.add("a.test")
    with patch.object(svc, "_create_reverse_swap_at", side_effect=_at):
        swap, err = await svc.create_reverse_swap(db_session, uuid4(), 100_000, "bcrt1qdest")
    assert err is None and swap.provider_id == "b"
    assert seen == ["b"]

    # a answers but its maximum is below the amount: skipped for b.
    router.down.clear()
    svc._pair_info_fresh.clear()
    svc._pair_info_stale.clear()
    router.limits["a.test"] = (2_000, 2_000_000)
    router.limits["b.test"] = (100_000, 10_000_000)
    seen.clear()
    with patch.object(svc, "_create_reverse_swap_at", side_effect=_at):
        swap, err = await svc.create_reverse_swap(db_session, uuid4(), 5_000_000, "bcrt1qdest")
    assert err is None and seen == ["b"]

    # Creation failing at the first provider fails over to the next.
    seen.clear()

    async def _at_fail_a(db, endpoint, pair_info, **kw):
        seen.append(endpoint.provider_id)
        if endpoint.provider_id == "a":
            return None, "refused"
        return MagicMock(provider_id=endpoint.provider_id), None

    with patch.object(svc, "_create_reverse_swap_at", side_effect=_at_fail_a):
        swap, err = await svc.create_reverse_swap(db_session, uuid4(), 1_000_000, "bcrt1qdest")
    assert err is None and seen == ["a", "b"]


@pytest.mark.asyncio
async def test_amount_above_largest_maximum_refused_with_limit(monkeypatch, two_providers, db_session) -> None:
    """Q19: above every answering provider's maximum, the error gives the
    largest one."""
    from app.services.boltz_service import public_swap_error

    router = _Router()
    router.limits["a.test"] = (2_000, 2_000_000)
    router.limits["b.test"] = (100_000, 10_000_000)
    svc = _service(router)
    swap, err = await svc.create_reverse_swap(db_session, uuid4(), 12_000_000, "bcrt1qdest")
    assert swap is None
    assert "10,000,000 sats" in err
    assert public_swap_error(err) == err
    assert ("a.test", "POST", "/v2/swap/reverse") not in router.calls

    limits, lerr = await svc.get_swap_limits()
    assert lerr is None and limits == (2_000, 10_000_000)


@pytest.mark.asyncio
async def test_aggregate_pair_info_and_availability(monkeypatch, two_providers) -> None:
    router = _Router()
    router.limits["a.test"] = (2_000, 2_000_000)
    router.limits["b.test"] = (100_000, 10_000_000)
    svc = _service(router)
    info, err = await svc.get_reverse_pair_info()
    assert err is None
    assert (info["min"], info["max"]) == (2_000, 10_000_000)
    assert info["provider_id"] == "a"
    assert [p["provider_id"] for p in info["providers"]] == ["a", "b"]
    assert await svc.any_provider_answering() is True

    router.down.update({"a.test", "b.test"})
    svc2 = _service(router)
    assert await svc2.any_provider_answering() is False
    info2, err2 = await svc2.get_reverse_pair_info()
    assert info2 is None and err2.startswith("No swap service is answering")


@pytest.mark.asyncio
async def test_dead_provider_does_not_block_recovery(monkeypatch, two_providers, db_session) -> None:
    """Recovery advances each swap at its own provider; one that does not
    answer only fails its own swap."""
    router = _Router()
    router.down.add("a.test")
    svc = _service(router)
    s1 = _row("a", "https://a.test/v2")
    s1.boltz_swap_id = "on-a"
    s2 = _row("b", "https://b.test/v2")
    s2.boltz_swap_id = "on-b"
    s1.status = s2.status = SwapStatus.CLAIMED
    db_session.add_all([s1, s2])
    await db_session.commit()
    results = await svc.recover_pending_swaps(db_session)
    by_id = {r["boltz_swap_id"]: r for r in results}
    assert by_id["on-a"]["error"]
    assert by_id["on-b"]["error"] is None
    assert "b.test" in router.hosts()


# ── Anonymize: an existing swap goes to its row's operator ───────────


@pytest.mark.asyncio
async def test_anonymize_status_goes_to_row_url_not_session_operator(monkeypatch, db_session, db_engine) -> None:
    """A session bound to Eldamar (gone from the registry) still polls its
    swap at the onion recorded on the swap row; with no row the operator's
    onion from the known list is used."""
    from sqlalchemy.ext.asyncio import async_sessionmaker

    from app.services.anonymize import hop_dispatcher

    factory = async_sessionmaker(db_engine, expire_on_commit=False)
    monkeypatch.setattr("app.core.database.get_session_maker", lambda: factory)
    row = _row("eldamar", "http://row-recorded.onion/v2")
    row.boltz_swap_id = "anon-1"
    row.managed_by = "anonymize"
    db_session.add(row)
    await db_session.commit()

    assert await hop_dispatcher._existing_swap_base_url("anon-1", "middleway") == "http://row-recorded.onion/v2"
    assert await hop_dispatcher._existing_swap_base_url("no-row", "eldamar") == KNOWN_PROVIDER_URLS["eldamar"][0]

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
from tests.helpers import TEST_LOCKUP_ADDRESS, TEST_LOCKUP_HEX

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
        # host: (percentage, lockup miner fee, claim miner fee)
        self.fees: dict[str, tuple[float, int, int]] = {}

    def handler(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        self.calls.append((host, request.method, request.url.path))
        if host in self.down:
            raise httpx.ConnectError("down", request=request)
        path = request.url.path
        if request.method == "GET" and path.endswith("/swap/reverse"):
            lo, hi = self.limits.get(host, (25_000, 25_000_000))
            pct, lockup, claim = self.fees.get(host, (0.5, 200, 200))
            return httpx.Response(
                200,
                json={
                    "BTC": {
                        "BTC": {
                            "limits": {"minimal": lo, "maximal": hi},
                            "fees": {"percentage": pct, "minerFees": {"lockup": lockup, "claim": claim}},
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


# Our own claim fee shown with a quote: 111 vB at this rate (2 sat/vB).
_CLAIM_FEE = 222


def _service(router: _Router) -> BoltzSwapService:
    svc = BoltzSwapService()
    svc._client = httpx.AsyncClient(transport=httpx.MockTransport(router.handler))
    svc._wallet_fee_rate = AsyncMock(return_value=2.0)  # type: ignore[method-assign]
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


def _migration_055():
    import importlib.util

    path = Path(__file__).resolve().parents[2] / "alembic/versions/055_boltz_swap_provider.py"
    spec = importlib.util.spec_from_file_location("m055", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_M055_ENV = (
    "BOLTZ_USE_TOR",
    "LND_TOR_PROXY",
    "LEGACY_BOLTZ_API_URL",
    "BOLTZ_API_URL",
    "LEGACY_BOLTZ_ONION_URL",
    "BOLTZ_ONION_URL",
)
_TOR = {"LND_TOR_PROXY": "socks5://tor-proxy:9050"}
_API = "http://boltz-regtest:9001/v2"
_ONION = "http://custompin.onion/api/v2"


@pytest.mark.parametrize(
    "env, want",
    [
        # 0.4.21 used BOLTZ_ONION_URL whenever Tor was on for Boltz,
        # whatever BOLTZ_API_URL said.
        ({**_TOR, "LEGACY_BOLTZ_API_URL": _API, "LEGACY_BOLTZ_ONION_URL": _ONION}, _ONION),
        (
            {**_TOR, "BOLTZ_API_URL": _API, "BOLTZ_ONION_URL": "'http://plain.onion/api/v2/'"},
            "http://plain.onion/api/v2",
        ),
        ({**_TOR, "LEGACY_BOLTZ_API_URL": _API, "BOLTZ_API_URL": _API}, "BOLTZ_ONION"),
        ({**_TOR, "BOLTZ_USE_TOR": "true"}, "BOLTZ_ONION"),
        # Without Tor: its BOLTZ_API_URL, never the onion.
        ({"LEGACY_BOLTZ_API_URL": _API, "LEGACY_BOLTZ_ONION_URL": _ONION}, _API),
        ({"BOLTZ_API_URL": _API}, _API),
        ({"LEGACY_BOLTZ_ONION_URL": _ONION}, "BOLTZ_API"),
        ({**_TOR, "BOLTZ_USE_TOR": "false", "LEGACY_BOLTZ_API_URL": _API, "LEGACY_BOLTZ_ONION_URL": _ONION}, _API),
        ({**_TOR, "BOLTZ_USE_TOR": "false", "LEGACY_BOLTZ_ONION_URL": _ONION}, "BOLTZ_API"),
        ({}, "BOLTZ_API"),
    ],
)
def test_migration_055_wallet_rows_url_follows_0_4_21_routing(monkeypatch, env, want) -> None:
    """Migration 055 records the URL 0.4.21 really sent a wallet swap to."""
    mod = _migration_055()
    for name in _M055_ENV:
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    expected = {"BOLTZ_ONION": mod.ONION_URLS["boltz-canonical"], "BOLTZ_API": mod.BOLTZ_CLEARNET_URL}.get(want, want)
    assert mod.wallet_rows_url() == expected


def test_every_shipped_provider_is_known() -> None:
    """A swap whose provider later leaves the signed list still has its
    onion and clearnet addresses: every shipped provider is in the known
    list with the same URLs."""
    text = (Path(__file__).resolve().parents[2] / "app/services/anonymize/operators.json").read_text()
    for e in json.loads(text):
        onion, clearnet, _name = KNOWN_PROVIDER_URLS[e["operator_id"]]
        assert (onion, clearnet) == (e["onion"], e["clearnet_fallback"])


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
    swap.boltz_lockup_address = TEST_LOCKUP_ADDRESS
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
        await svc.cooperative_claim(swap, TEST_LOCKUP_HEX)
        await svc.unilateral_claim(swap, TEST_LOCKUP_HEX)
        await svc.refund_submarine_with_hex(
            swap, mode="cooperative", refund_address="bcrt1q", lockup_tx_hex=TEST_LOCKUP_HEX
        )
        await svc.refund_submarine_with_hex(
            swap, mode="unilateral", refund_address="bcrt1q", lockup_tx_hex=TEST_LOCKUP_HEX, current_block_height=200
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
    svc._pair_info_failed.clear()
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
async def test_a_slow_provider_is_cut_off_and_then_left_out_for_a_minute(monkeypatch, two_providers) -> None:
    """One dead onion (retried for up to a minute inside ``_request``) must
    not stall every quote: each provider gets a few seconds, and one that
    did not answer is not asked again for a minute."""
    import asyncio
    from datetime import timedelta

    from app.services import boltz_service as bs

    monkeypatch.setattr(bs, "_PAIR_INFO_TIMEOUT_S", 0.05)
    router = _Router()
    svc = _service(router)
    real = svc.get_reverse_pair_info
    asked: list[str] = []

    async def _pair(ep=None):
        asked.append(ep.provider_id)
        if ep.provider_id == "a":
            await asyncio.sleep(30)
        return await real(ep)

    monkeypatch.setattr(svc, "get_reverse_pair_info", _pair)
    loop = asyncio.get_running_loop()
    started = loop.time()
    infos, err = await svc._pair_infos()
    assert loop.time() - started < 5
    assert err is None
    assert [(ep.provider_id, info is not None) for ep, info, _why in infos] == [("a", False), ("b", True)]
    assert "no answer within" in infos[0][2]

    # Within the minute: a is not asked again.
    infos, _err = await svc._pair_infos()
    assert asked == ["a", "b", "b"] and infos[0][1] is None

    # After it: a is asked again.
    why, at = svc._pair_info_failed["a"]
    svc._pair_info_failed["a"] = (why, at - timedelta(seconds=61))
    svc._pair_info_fresh.clear()
    await svc._pair_infos()
    assert asked.count("a") == 2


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


# ── review fixes (0.5.0) ─────────────────────────────────────────────


@pytest.mark.parametrize(
    "bad",
    [
        {"onion": None},
        {"public_key_hex": ["a"]},
        {"clearnet_fallback": 5},
        {"display_name": 7},
        {"last_audit_date": 20261212},
        {"attested_min_24h_volume_satoshis": "lots"},
        {"attested_min_24h_volume_satoshis": True},
        {"directions": "reverse"},
        {"directions": [["reverse"]]},
        {"operator_id": 3},
    ],
)
def test_loader_type_checks_every_field(bad) -> None:
    """P1: a field of the wrong type is a RegistryLoadError (never an
    AttributeError or TypeError), and an override carrying one is an
    ``invalid`` state rather than an exception."""
    from app.services.anonymize.operators import RegistryLoadError, load_operator_registry

    entry = {**_entry("a", _A_ONION, "https://a.test/v2"), **bad}
    with pytest.raises(RegistryLoadError):
        load_operator_registry("x", text=json.dumps([entry]))


def test_bad_override_field_types_never_raise(monkeypatch) -> None:
    for bad in ({"onion": None, "clearnet_fallback": None}, {"public_key_hex": ["a"]}, {"clearnet_fallback": 5}):
        _override(monkeypatch, [{**_entry("a", _A_ONION, "https://a.test/v2"), **bad}])
        st = load_registry_state()
        assert st.source == "invalid", bad
        assert new_swap_endpoints("reverse") == []


def test_load_registry_state_never_raises(monkeypatch) -> None:
    from app.services.anonymize import operators

    def _boom():
        raise AttributeError("unexpected")

    operators.reset_registry_state_cache()
    monkeypatch.setattr(operators, "_compute_registry_state", _boom)
    st = load_registry_state()
    assert st.source == "invalid" and "unexpected" in (st.error or "")
    operators.reset_registry_state_cache()


def test_endpoint_for_swap_survives_a_broken_registry(monkeypatch, two_providers) -> None:
    """Calls on an existing swap never fail because of the registry; the
    display name falls back to the provider id."""
    from app.services import swap_providers

    def _boom():
        raise RuntimeError("registry exploded")

    monkeypatch.setattr(swap_providers, "load_registry_state", _boom)
    ep = endpoint_for_swap(_row("myprov", "https://my.test/v2"))
    assert ep is not None
    assert ep.base_url == "https://my.test/v2"
    assert ep.display_name == "myprov"


def test_override_accepts_clearnet_only_entry_signed_file_does_not(monkeypatch) -> None:
    """P3: a self-hosted regtest backend without Tor needs only a clearnet
    URL in the override; the signed file still requires an onion."""
    from app.services.anonymize.operators import RegistryLoadError, load_operator_registry

    entry = {"operator_id": "local", "clearnet_fallback": "http://boltz-backend:9001/v2"}
    with pytest.raises(RegistryLoadError):
        load_operator_registry("x", text=json.dumps([entry]))
    monkeypatch.setattr(settings, "boltz_use_tor", False)
    _override(monkeypatch, [entry])
    st = load_registry_state()
    assert st.source == "override"
    eps = new_swap_endpoints("reverse")
    assert [(e.provider_id, e.base_url) for e in eps] == [("local", "http://boltz-backend:9001/v2")]
    # Neither onion nor clearnet: refused.
    _override(monkeypatch, [{"operator_id": "nowhere"}])
    assert load_registry_state().source == "invalid"


def _signed_registry(monkeypatch, tmp_path) -> None:
    """A registry file whose signature verifies (signing key generated here)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from app.services.anonymize.operators import _canonicalize_registry_for_signing

    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    reg = tmp_path / "operators.json"
    reg.write_text(json.dumps([_entry("a", _A_ONION, "https://a.test/v2")]))
    sig = tmp_path / "operators.sig"
    sig.write_bytes(key.sign(_canonicalize_registry_for_signing(reg.read_bytes())))
    monkeypatch.setattr(settings, "swap_providers_override", "")
    monkeypatch.setattr(settings, "anonymize_boltz_operator_registry_path", str(reg))
    monkeypatch.setattr(settings, "anonymize_registry_sig_path", str(sig))
    monkeypatch.setattr(settings, "anonymize_registry_release_key_fingerprints", pub)


@pytest.mark.parametrize("network", ["testnet", "signet", "regtest"])
@pytest.mark.asyncio
async def test_signed_registry_offers_nothing_off_mainnet(monkeypatch, tmp_path, network) -> None:
    """P3: the signed (mainnet) registry offers no provider for new swaps on
    a test network; only the override does."""
    monkeypatch.setattr(settings, "boltz_use_tor", False)
    _signed_registry(monkeypatch, tmp_path)
    monkeypatch.setattr(settings, "bitcoin_network", "bitcoin")
    st = load_registry_state()
    assert st.source == "signed" and [e.operator_id for e in st.enabled()] == ["a"]

    monkeypatch.setattr(settings, "bitcoin_network", network)
    st = load_registry_state()
    assert st.source == "signed" and st.enabled() == [] and st.enabled("reverse") == []
    assert st.by_id("a") is not None  # names and old rows still resolve
    assert new_swap_endpoints("reverse") == []
    from app.services.swap_providers import why_no_providers

    assert network in why_no_providers("reverse")
    router = _Router()
    assert await _service(router).any_provider_answering() is False
    assert router.calls == []

    _override(monkeypatch, [_entry("b", _B_ONION, "https://b.test/v2")])
    assert [e.provider_id for e in new_swap_endpoints("reverse")] == ["b"]


@pytest.mark.asyncio
async def test_provider_for_amount_is_first_fitting_one(monkeypatch, two_providers) -> None:
    """F2: the provider for an amount is the first enabled one whose live
    limits fit it and whose fees pass the ceilings; the quote gives its
    name and total fee: its own fee (percentage and lockup miner fee) plus
    our claim, not its declared claim fee (H6)."""
    router = _Router()
    router.limits["a.test"] = (2_000, 1_000_000)
    router.limits["b.test"] = (100_000, 10_000_000)
    router.fees["a.test"] = (0.5, 200, 300)
    router.fees["b.test"] = (0.9, 400, 600)
    svc = _service(router)
    q, err = await svc.quote_reverse_swap(500_000)
    assert err is None
    assert q["provider_id"] == "a" and q["provider_name"] == "A"
    assert q["total_fee_sats"] == 2_500 + 200 + _CLAIM_FEE and q["percentage_fee_sats"] == 2_500
    assert q["miner_fee_sats"] == 200 and q["amount_sats"] == 500_000
    assert q["provider_fee_sats"] == 2_700 and q["claim_fee_estimate_sats"] == _CLAIM_FEE
    q, err = await svc.quote_reverse_swap(5_000_000)
    assert err is None and q["provider_id"] == "b"
    assert q["total_fee_sats"] == 45_000 + 400 + _CLAIM_FEE
    # No provider fits: the error names the limits.
    q, err = await svc.quote_reverse_swap(20_000_000)
    assert q is None and "10,000,000 sats" in err


@pytest.mark.asyncio
async def test_failover_only_within_the_fee_shown(monkeypatch, two_providers, db_session) -> None:
    """F2: with the total fee shown, failover goes on only to a provider
    whose total for the amount is no higher; otherwise a clear error."""
    from app.services.boltz_service import public_swap_error

    router = _Router()
    router.fees["a.test"] = (0.5, 200, 200)
    router.fees["b.test"] = (0.9, 200, 200)
    svc = _service(router)
    q, _ = await svc.quote_reverse_swap(100_000)
    assert q["provider_id"] == "a"
    shown = q["total_fee_sats"]
    assert shown == 500 + 200 + _CLAIM_FEE

    async def _fail_a(db, endpoint, pair_info, **kw):
        assert kw["max_total_fee_sats"] == shown
        if endpoint.provider_id == "a":
            return None, "refused"
        return MagicMock(provider_id=endpoint.provider_id), None

    with patch.object(svc, "_create_reverse_swap_at", side_effect=_fail_a) as at:
        swap, err = await svc.create_reverse_swap(db_session, uuid4(), 100_000, "bcrt1qdest", max_total_fee_sats=shown)
    assert swap is None
    assert [c.args[1].provider_id for c in at.call_args_list] == ["a"]
    assert "Swap creation failed at every swap service" in err

    # Only b fits the amount, and it costs more than shown: refused with
    # the fee in the message, nothing created.
    router.limits["a.test"] = (2_000, 50_000)
    svc2 = _service(router)
    with patch.object(svc2, "_create_reverse_swap_at", side_effect=_fail_a) as at2:
        swap, err = await svc2.create_reverse_swap(db_session, uuid4(), 100_000, "bcrt1qdest", max_total_fee_sats=shown)
    assert swap is None and at2.call_count == 0
    assert public_swap_error(err) == (
        "No swap service can take this swap within the fee shown of 922 sats right now; check the fee again."
    )

    # Same total or lower: the fallback is used.
    router.limits["a.test"] = (25_000, 25_000_000)
    router.fees["b.test"] = (0.4, 100, 300)
    svc3 = _service(router)
    with patch.object(svc3, "_create_reverse_swap_at", side_effect=_fail_a):
        swap, err = await svc3.create_reverse_swap(db_session, uuid4(), 100_000, "bcrt1qdest", max_total_fee_sats=shown)
    assert err is None and swap.provider_id == "b"

    # No bound (automated callers): the ceilings alone apply.
    router.fees["b.test"] = (0.9, 200, 200)
    svc4 = _service(router)
    with patch.object(svc4, "_create_reverse_swap_at", side_effect=_fail_a_unbound(shown)):
        swap, err = await svc4.create_reverse_swap(db_session, uuid4(), 100_000, "bcrt1qdest")
    assert err is None and swap.provider_id == "b"


def _fail_a_unbound(_shown: int):
    async def _at(db, endpoint, pair_info, **kw):
        assert kw["max_total_fee_sats"] is None
        if endpoint.provider_id == "a":
            return None, "refused"
        return MagicMock(provider_id=endpoint.provider_id), None

    return _at


@pytest.mark.asyncio
async def test_huge_miner_fee_is_never_used(monkeypatch, two_providers, db_session) -> None:
    """F1: a provider declaring miner fees above SWAP_MAX_MINER_FEE_SATS
    (default 25,000) is never used or shown, also by callers that pass no
    fee bound (bootstrap)."""
    assert settings.swap_max_miner_fee_sats == 25_000
    router = _Router()
    router.fees["a.test"] = (0.1, 20_000, 90_000)
    router.fees["b.test"] = (0.5, 200, 200)
    svc = _service(router)
    info, _ = await svc.get_reverse_pair_info()
    assert info["provider_id"] == "b" and [p["provider_id"] for p in info["providers"]] == ["b"]
    seen: list[str] = []

    async def _at(db, endpoint, pair_info, **kw):
        seen.append(endpoint.provider_id)
        return MagicMock(provider_id=endpoint.provider_id), None

    with patch.object(svc, "_create_reverse_swap_at", side_effect=_at):
        swap, err = await svc.create_reverse_swap(db_session, uuid4(), 200_000, "bcrt1qdest")
    assert err is None and seen == ["b"]

    router.fees["b.test"] = (0.5, 25_000, 1)
    svc2 = _service(router)
    seen.clear()
    with patch.object(svc2, "_create_reverse_swap_at", side_effect=_at):
        swap, err = await svc2.create_reverse_swap(db_session, uuid4(), 200_000, "bcrt1qdest")
    assert swap is None and seen == []
    assert "SWAP_MAX_MINER_FEE_SATS" in err


def _pair_response(pct, lockup, claim, lo=25_000, hi=25_000_000) -> httpx.Response:
    body = (
        '{"BTC": {"BTC": {"limits": {"minimal": %s, "maximal": %s}, '
        '"fees": {"percentage": %s, "minerFees": {"lockup": %s, "claim": %s}}, "hash": "h"}}}'
        % (lo, hi, pct, lockup, claim)
    )
    return httpx.Response(200, content=body.encode(), headers={"content-type": "application/json"})


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "fields",
    [
        ("NaN", 200, 200, 25_000, 25_000_000),
        ("Infinity", 200, 200, 25_000, 25_000_000),
        (-0.5, 200, 200, 25_000, 25_000_000),
        ('"0.5"', 200, 200, 25_000, 25_000_000),
        (0.5, "NaN", 200, 25_000, 25_000_000),
        (0.5, 200, "Infinity", 25_000, 25_000_000),
        (0.5, -200, 200, 25_000, 25_000_000),
        (0.5, 200.5, 200, 25_000, 25_000_000),
        (0.5, 200, 200, "NaN", 25_000_000),
        (0.5, 200, 200, 25_000, "Infinity"),
        (0.5, 200, 200, 30_000, 20_000),
        (0.5, 200, 200, 25_000, 1e400),
    ],
)
async def test_pair_info_numbers_must_be_finite_and_non_negative(monkeypatch, two_providers, fields) -> None:
    """F1: a NaN percentage used to pass the ceiling (NaN > x is False);
    every number in a provider's pair info must be finite and
    non-negative, else the provider is not used."""
    svc = BoltzSwapService()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "a.test":
            return _pair_response(*fields)
        return _pair_response(0.5, 200, 200)

    svc._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    info, err = await svc.get_reverse_pair_info()
    assert err is None
    assert [p["provider_id"] for p in info["providers"]] == ["b"]
    q, err = await svc.quote_reverse_swap(100_000)
    assert q["provider_id"] == "b"


@pytest.mark.asyncio
async def test_dashboard_fees_endpoint_quotes_the_amount(monkeypatch, two_providers) -> None:
    """F2: ``/cold-storage/fees?amount_sats=N`` returns the provider for N
    and its total fee; an amount no provider takes is a 400 naming the
    limit."""
    from app.dashboard import api as dash_api

    router = _Router()
    router.limits["a.test"] = (2_000, 1_000_000)
    router.limits["b.test"] = (100_000, 10_000_000)
    svc = _service(router)
    monkeypatch.setattr(dash_api, "boltz_service", svc)
    body = await dash_api.cold_storage_fees(amount_sats=2_000_000)
    assert body["provider_name"] == "B" and body["total_fee_sats"] == 10_000 + 200 + _CLAIM_FEE
    assert body["claim_fee_estimate_sats"] == _CLAIM_FEE
    resp = await dash_api.cold_storage_fees(amount_sats=20_000_000)
    assert resp.status_code == 400
    assert b"10,000,000 sats" in resp.body
    agg = await dash_api.cold_storage_fees(amount_sats=None)
    assert (agg["min"], agg["max"]) == (2_000, 10_000_000)


@pytest.mark.asyncio
async def test_v1_fees_endpoint_quotes_the_amount(monkeypatch, two_providers) -> None:
    from fastapi import HTTPException

    from app.api import cold_storage as cs_api

    router = _Router()
    router.limits["a.test"] = (2_000, 1_000_000)
    svc = _service(router)
    monkeypatch.setattr(cs_api, "boltz_service", svc)
    body = await cs_api.get_swap_fees(amount_sats=500_000, api_key=MagicMock())
    assert body["provider_id"] == "a" and body["total_fee_sats"] == 2_500 + 200 + _CLAIM_FEE
    assert body["claim_fee_estimate_sats"] == _CLAIM_FEE and body["provider_fee_sats"] == 2_700
    with pytest.raises(HTTPException) as exc:
        await cs_api.get_swap_fees(amount_sats=30_000_000, api_key=MagicMock())
    assert exc.value.status_code == 400


@pytest.mark.asyncio
async def test_fee_ceiling(monkeypatch, two_providers, db_session) -> None:
    """P2: SWAP_MAX_FEE_PERCENT (default 1.5): a provider above it is never
    used nor shown; nothing below it gives a clear error."""
    from app.services.boltz_service import public_swap_error

    assert settings.swap_max_fee_percent == 1.5
    router = _Router()
    router.fees["a.test"] = (2.0, 200, 200)
    router.fees["b.test"] = (0.6, 200, 200)
    svc = _service(router)
    info, _ = await svc.get_reverse_pair_info()
    assert info["provider_id"] == "b"
    assert [p["provider_id"] for p in info["providers"]] == ["b"]
    seen: list[str] = []

    async def _at(db, endpoint, pair_info, **kw):
        seen.append(endpoint.provider_id)
        return MagicMock(provider_id=endpoint.provider_id), None

    with patch.object(svc, "_create_reverse_swap_at", side_effect=_at):
        swap, err = await svc.create_reverse_swap(db_session, uuid4(), 100_000, "bcrt1qdest")
    assert err is None and seen == ["b"]

    router.fees["b.test"] = (1.6, 200, 200)
    svc2 = _service(router)
    seen.clear()
    with patch.object(svc2, "_create_reverse_swap_at", side_effect=_at):
        swap, err = await svc2.create_reverse_swap(db_session, uuid4(), 100_000, "bcrt1qdest")
    assert swap is None and seen == []
    assert "fee ceiling" in public_swap_error(err)
    assert await svc2.any_provider_answering() is False


@pytest.mark.asyncio
async def test_amount_in_gap_between_ranges_names_the_ranges(monkeypatch, two_providers, db_session) -> None:
    """P5: an amount between two providers' ranges gets the 'no swap
    service accepts this amount' message with the ranges (a 400, not a
    generic upstream error)."""
    from app.services.boltz_service import public_swap_error

    router = _Router()
    router.limits["a.test"] = (2_000, 1_000_000)
    router.limits["b.test"] = (3_000_000, 10_000_000)
    svc = _service(router)
    swap, err = await svc.create_reverse_swap(db_session, uuid4(), 2_000_000, "bcrt1qdest")
    assert swap is None
    assert "no swap service accepts this amount" in err
    assert "2,000 to 1,000,000 sats" in err and "3,000,000 to 10,000,000 sats" in err
    assert public_swap_error(err) == err and err.startswith("Amount ")


@pytest.mark.asyncio
async def test_aggregate_health_counts_enabled_providers_only(monkeypatch, two_providers) -> None:
    """P5: polls for old swaps at a disabled provider (the dead Boltz) do
    not mark the swap service unhealthy."""
    from app.services import boltz_service as bs
    from app.services.health import get_health

    agg = get_health("boltz")
    agg.consecutive_failures = 0
    agg.last_success_at = None
    router = _Router()
    router.down.add("old.test")
    svc = _service(router)
    await svc.get_swap_status_from_boltz(_row("old", "https://old.test/v2"))
    assert agg.consecutive_failures == 0
    assert get_health("swap:old").enabled is False
    bs._record_failure("a", "boom")
    assert agg.consecutive_failures == 1
    bs._record_success("a")


def test_wallet_uses_tor_defined_once() -> None:
    from app.services import boltz_service, swap_providers

    assert boltz_service.wallet_uses_tor is swap_providers.wallet_uses_tor


@pytest.mark.asyncio
async def test_created_swap_above_the_fee_shown_and_unknown_tip_get_public_messages(
    monkeypatch, two_providers, db_session
) -> None:
    """A created swap that costs more than shown, and a swap timeout that
    could not be checked, tell the user what to do instead of the generic
    "Swap service error"."""
    from app.services.boltz_service import PUBLIC_FEE_CHANGED, PUBLIC_TIP_UNKNOWN, public_swap_error

    svc = _service(_Router())

    async def _above_shown(db, endpoint, pair_info, **kw):
        return None, f"{endpoint.display_name} reverse swap would cost 3,000 sats, above the 2,000 sats shown; refusing"

    with patch.object(svc, "_create_reverse_swap_at", side_effect=_above_shown):
        swap, err = await svc.create_reverse_swap(db_session, uuid4(), 100_000, "bcrt1qdest", max_total_fee_sats=5_000)
    assert swap is None and err.startswith("Swap creation failed at every swap service")
    assert public_swap_error(err) == PUBLIC_FEE_CHANGED

    err = "Swap creation failed at every swap service (A: A reverse lockup address failed verification: timeout_unchecked_tip_unknown)"
    assert public_swap_error(err) == PUBLIC_TIP_UNKNOWN
    assert public_swap_error("Swap creation failed at every swap service (A: boom)") is None


@pytest.mark.parametrize("field", ["onion", "clearnet_fallback"])
def test_override_needs_full_urls(field):
    """A bare hostname in the override would only fail later, on every
    request; it is refused when the override is loaded."""
    from app.services.anonymize.operators import _parse_registry_entry

    entry = {
        "operator_id": "local",
        "onion": "http://" + "a" * 56 + ".onion/v2",
        "clearnet_fallback": "http://boltz.local:9001/v2",
    }
    entry[field] = "a" * 56 + ".onion" if field == "onion" else "boltz.local:9001"
    with pytest.raises(ValueError, match="full http"):
        _parse_registry_entry(entry, require_onion=False)
    entry[field] = ("http://" + "a" * 56 + ".onion/v2") if field == "onion" else "https://boltz.local/v2"
    assert _parse_registry_entry(entry, require_onion=False).operator_id == "local"


# ── automated swaps (channel mix): fee bound from the real quote ─────


@pytest.mark.asyncio
async def test_automated_swap_fee_bound_uses_the_quoted_provider(monkeypatch, two_providers) -> None:
    """H2: the percentage part of an automated swap's fee bound is the
    percentage of the provider the quote picks for the amount, not the
    highest any provider declares."""
    from app.tasks import channel_mix_tasks as cmix

    router = _Router()
    router.fees["a.test"] = (0.1, 200, 200)
    router.fees["b.test"] = (1.4, 200, 200)
    svc = _service(router)
    fees = MagicMock()
    fees.get_recommended_fees = AsyncMock(return_value=({"fastestFee": 1}, None))
    monkeypatch.setattr("app.services.boltz_service.boltz_service", svc)
    monkeypatch.setattr("app.services.mempool_fee_service.mempool_fee_service", fees)
    # a is quoted: 0.1% of 200,000 = 200 x 1.5 = 300; miner floor 1,500 x 1.5.
    # (The dearest declared, 1.4%, would give 4,200 + 2,250.)
    assert await cmix._automated_swap_fee_bound(200_000) == 300 + 2_250


@pytest.mark.asyncio
@pytest.mark.parametrize("fastest", [10_000_000, 1e12, float("inf")])
async def test_automated_swap_fee_bound_clamps_the_feerate(monkeypatch, two_providers, fastest) -> None:
    """H2: a chain backend's huge (or non-finite) fastestFee is clamped,
    and the miner part is bounded on its own by SWAP_MAX_MINER_FEE_SATS: the
    bound is not simply the whole global fee cap."""
    from app.services.boltz_service import fee_cap_sats
    from app.services.chain.backend import MAX_SANE_FEERATE_SAT_PER_VB
    from app.services.channel_mix_planner import bootstrap_swap_miner_fee_sats
    from app.tasks import channel_mix_tasks as cmix

    router = _Router()
    router.fees["a.test"] = (0.5, 200, 200)
    svc = _service(router)
    fees = MagicMock()
    fees.get_recommended_fees = AsyncMock(return_value=({"fastestFee": fastest}, None))
    monkeypatch.setattr("app.services.boltz_service.boltz_service", svc)
    monkeypatch.setattr("app.services.mempool_fee_service.mempool_fee_service", fees)
    amount = 2_000_000
    pct_part = 15_000  # 0.5% = 10,000 x 1.5
    clamped_miner = min(
        int(bootstrap_swap_miner_fee_sats(MAX_SANE_FEERATE_SAT_PER_VB) * 1.5), settings.swap_max_miner_fee_sats
    )
    bound = await cmix._automated_swap_fee_bound(amount)
    if fastest == float("inf"):
        # Not a feerate at all: the planner's fallback rate is used.
        from app.services.channel_mix_planner import FALLBACK_SAT_PER_VB

        assert bound == pct_part + int(bootstrap_swap_miner_fee_sats(FALLBACK_SAT_PER_VB) * 1.5)
    else:
        assert bound == pct_part + clamped_miner
    assert bound - pct_part <= settings.swap_max_miner_fee_sats
    assert bound < fee_cap_sats(amount)

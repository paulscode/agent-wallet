# SPDX-License-Identifier: MIT
"""A1: the submarine lockup's raw hex is recorded, so the lockup can be refunded.

LND's send calls answer with a txid only (``SendCoins``) or with the signed
tx in base64 (WalletKit ``SendOutputs``). Before 0.5.0 the funding adapter
stored ``submarine_funding_tx_hex = ""`` on both paths, and every refund
path needs the hex or gated on it: a timed-out Anonymize lockup was never
refunded. These tests use the adapters' real return shapes (LND answers
mocked at the REST layer, no hex seeded) and run a 0.4.21-shaped session
(txid, empty hex) end to end through the refund sweep.
"""

from __future__ import annotations

import base64
import dataclasses
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.models.anonymize_session import AnonymizeSession, AnonymizeStatus
from app.services.anonymize import chain_egress
from app.services.anonymize.txpolicy import compute_txid_from_hex

LOCKUP = "bcrt1p" + "a" * 58
TIMEOUT = 900_100


def _tx_hex(seed: int) -> str:
    """A well-formed one-input, one-output (p2tr) non-witness transaction."""
    return (
        "02000000"
        + "01"
        + bytes([seed]).hex() * 32
        + "00000000"
        + "00"
        + "ffffffff"
        + "01"
        + (250_000).to_bytes(8, "little").hex()
        + "22"
        + "5120"
        + "bb" * 32
        + "00000000"
    )


FUNDING_HEX = _tx_hex(7)
FUNDING_TXID = compute_txid_from_hex(FUNDING_HEX)


def _session(*, status: str, pj: dict) -> AnonymizeSession:
    return AnonymizeSession(
        id=uuid4(),
        status=status,
        source_kind="onchain-self",
        requested_amount_sat=250_000,
        bin_amount_sat=250_000,
        pipeline_json=pj,
        quote_hmac=b"x" * 32,
        destination_address_enc=b"ct",
        destination_script_type="p2tr",
        pipeline_schema_version=10,
        destination_address_blake2b_keyed=b"\xab" * 32,
        destination_reuse_key_generation=0,
    )


class _FakeLndRest:
    """LND's REST answers, shaped as LND sends them."""

    def __init__(self, *, wallet_txs: list[dict], send_outputs_raw: str | None = None) -> None:
        self.wallet_txs = wallet_txs
        self.send_outputs_raw = send_outputs_raw
        self.calls: list[tuple[str, str]] = []
        self.bodies: dict[str, dict] = {}

    async def __call__(self, method: str, path: str, **kw):
        self.calls.append((method, path))
        if isinstance(kw.get("json"), dict):
            self.bodies[path] = kw["json"]
        if method == "POST" and path == "/v1/transactions":
            return {"txid": FUNDING_TXID}, None
        if method == "GET" and path == "/v1/transactions":
            return {"transactions": self.wallet_txs}, None
        if method == "POST" and path == "/v2/wallet/sendoutputs":
            return {"raw_tx": self.send_outputs_raw}, None
        if method == "GET" and path == "/v2/wallet/estimatefee/6":
            return {"sat_per_kw": "2500"}, None
        return None, f"unexpected LND call {method} {path}"


def _wallet_tx(raw_hex: str) -> dict:
    return {
        "tx_hash": compute_txid_from_hex(raw_hex),
        "amount": "-250400",
        "num_confirmations": 0,
        "raw_tx_hex": raw_hex,
        "label": "anonymize-submarine",
    }


@pytest.fixture
def lnd(monkeypatch):
    """The real ``lnd_service`` with its REST layer faked."""
    from app.services.lnd_service import lnd_service

    rest = _FakeLndRest(wallet_txs=[_wallet_tx(_tx_hex(1)), _wallet_tx(FUNDING_HEX)])
    monkeypatch.setattr(lnd_service, "_request", rest)
    monkeypatch.setattr(lnd_service, "list_unspent", AsyncMock(return_value=([], None)))

    async def _fee(**_kw):
        return None, "no fee oracle in tests"

    monkeypatch.setattr(chain_egress, "get_anonymize_economy_feerate", _fee)
    return lnd_service, rest


@pytest.mark.asyncio
async def test_send_coins_funding_records_the_raw_hex_from_lnd(lnd, monkeypatch) -> None:
    from app.services.anonymize.hop_dispatcher import build_default_submarine_hop_deps

    lnd_service, rest = lnd
    monkeypatch.setattr(lnd_service, "new_address", AsyncMock(return_value=(None, "no decoy address")))
    chain_hex = AsyncMock(return_value=(None, "must not be asked"))
    monkeypatch.setattr(chain_egress, "get_anonymize_tx_hex", chain_hex)

    deps = build_default_submarine_hop_deps()
    sess = _session(status=AnonymizeStatus.FUNDING.value, pj={})
    result, err = await deps.build_and_broadcast_funding_tx(lockup_address=LOCKUP, amount_sat=250_000, session=sess)

    assert err is None
    assert result["txid"] == FUNDING_TXID
    assert result["tx_hex"] == FUNDING_HEX
    # Found locally: the anonymize chain client was not needed.
    chain_hex.assert_not_awaited()
    assert ("GET", "/v1/transactions") in rest.calls


@pytest.mark.asyncio
async def test_send_outputs_funding_records_the_hex_lnd_returned(lnd, monkeypatch) -> None:
    from app.core.config import settings
    from app.services.anonymize.hop_dispatcher import build_default_submarine_hop_deps
    from app.services.chain.electrum_protocol import address_to_script_pubkey

    # Real addresses: SendOutputs needs each output's script.
    lockup = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
    decoy = "bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297"
    monkeypatch.setattr(settings, "bitcoin_network", "bitcoin")
    lnd_service, rest = lnd
    rest.send_outputs_raw = base64.b64encode(bytes.fromhex(FUNDING_HEX)).decode("ascii")
    monkeypatch.setattr(lnd_service, "new_address", AsyncMock(return_value=({"address": decoy}, None)))

    deps = build_default_submarine_hop_deps()
    sess = _session(status=AnonymizeStatus.FUNDING.value, pj={})
    result, err = await deps.build_and_broadcast_funding_tx(lockup_address=lockup, amount_sat=250_000, session=sess)

    assert err is None
    assert result["tx_hex"] == FUNDING_HEX
    # SendOutputs answers with the tx, not a txid: it is derived from it.
    assert result["txid"] == FUNDING_TXID
    # The request is WalletKit's own shape: TxOuts (value + base64 script)
    # and a fee rate in sat/kw. An address map or sat/vB would be dropped by
    # LND's REST gateway and the request refused as having no outputs.
    body = rest.bodies["/v2/wallet/sendoutputs"]
    assert "AddrToAmount" not in body and "sat_per_vbyte" not in body
    assert int(body["sat_per_kw"]) >= 253
    scripts = {o["pk_script"]: int(o["value"]) for o in body["outputs"]}
    lockup_spk = base64.b64encode(address_to_script_pubkey(lockup, "bitcoin")).decode("ascii")
    assert scripts[lockup_spk] == 250_000
    assert len(body["outputs"]) == 2


@pytest.mark.asyncio
async def test_hex_falls_back_to_the_anonymize_chain_client(lnd, monkeypatch) -> None:
    from app.services.anonymize.hop_dispatcher import funding_tx_hex_by_txid

    _lnd_service, rest = lnd
    rest.wallet_txs = []
    asked = []

    async def _chain_hex(txid, **_kw):
        asked.append(txid)
        return FUNDING_HEX, None

    monkeypatch.setattr(chain_egress, "get_anonymize_tx_hex", _chain_hex)
    assert await funding_tx_hex_by_txid(FUNDING_TXID) == (FUNDING_HEX, None)
    assert asked == [FUNDING_TXID]


@pytest.mark.asyncio
async def test_chain_client_hex_must_hash_to_the_txid(monkeypatch) -> None:
    """A backend cannot hand back some other transaction."""
    from contextlib import asynccontextmanager

    class _Resp:
        status_code = 200
        text = _tx_hex(9)

        def raise_for_status(self) -> None:
            return None

    @asynccontextmanager
    async def _client(**_kw):
        yield object()

    async def _get(_client, _method, url, **_kw):
        assert url.endswith(f"/api/tx/{FUNDING_TXID}/hex")
        return _Resp()

    monkeypatch.setattr(chain_egress, "get_anonymize_client", _client)
    monkeypatch.setattr(chain_egress, "request_capped", _get)
    hex_, err = await chain_egress.get_anonymize_tx_hex(FUNDING_TXID, base_url="http://chain.onion")
    assert hex_ is None and "not " + FUNDING_TXID in err

    _Resp.text = FUNDING_HEX
    assert await chain_egress.get_anonymize_tx_hex(FUNDING_TXID, base_url="http://chain.onion") == (FUNDING_HEX, None)


@pytest.mark.asyncio
async def test_fund_lockup_step_stores_the_hex(lnd, monkeypatch, db_session) -> None:
    """Through the hop step: pipeline_json carries the real hex."""
    from app.services.anonymize.hop_dispatcher import build_default_submarine_hop_deps
    from app.services.anonymize.hops.submarine import _step_fund_lockup

    lnd_service, _rest = lnd
    monkeypatch.setattr(lnd_service, "new_address", AsyncMock(return_value=(None, "no decoy address")))
    deps = dataclasses.replace(build_default_submarine_hop_deps(), check_inbound_sufficient=None)
    sess = _session(status=AnonymizeStatus.FUNDING.value, pj={"submarine_lockup_address": LOCKUP})
    db_session.add(sess)
    await db_session.flush()

    out = await _step_fund_lockup(db_session, sess, deps)

    assert out.kind == "funded"
    assert sess.pipeline_json["submarine_funding_tx_hex"] == FUNDING_HEX
    assert sess.pipeline_json["submarine_funding_txid"] == FUNDING_TXID


# ── a session stuck by 0.4.20 / 0.4.21 is refunded ────────────────────


def _stuck_session() -> AnonymizeSession:
    """What 0.4.20 / 0.4.21 left: the txid, an empty hex."""
    return _session(
        status=AnonymizeStatus.FAILED.value,
        pj={
            "submarine_swap_id": "stuck-sub",
            "submarine_invoice": "lnbcrt1invoice",
            "submarine_timeout_block_height": TIMEOUT,
            "submarine_funding_tx_hex": "",
            "submarine_funding_txid": FUNDING_TXID,
            "submarine_swap_status": "transaction.mempool",
        },
    )


async def _seed_swap(factory) -> None:
    from app.core.encryption import encrypt_field
    from app.models.boltz_swap import BoltzSwap, SwapStatus

    async with factory() as db:
        db.add(
            BoltzSwap(
                id=uuid4(),
                api_key_id=uuid4(),
                boltz_swap_id="stuck-sub",
                status=SwapStatus.CREATED,
                managed_by="anonymize",
                invoice_amount_sats=250_000,
                destination_address="bcrt1qdest",
                status_history=[],
                claim_private_key_hex=encrypt_field("ab" * 32),
                claim_public_key_hex="02" + "cd" * 32,
                boltz_swap_tree_json={"claimLeaf": {}},
                timeout_block_height=TIMEOUT,
                provider_base_url="http://operator.onion/v2",
            )
        )
        await db.commit()


@pytest.mark.asyncio
@pytest.mark.parametrize("hex_source", ["lnd", "chain"])
async def test_sweep_refunds_a_session_stuck_with_only_a_txid(lnd, monkeypatch, db_engine, hex_source) -> None:
    import app.services.boltz_service as boltz_mod
    from app.services.anonymize import service as anon_service

    lnd_service, rest = lnd
    if hex_source == "chain":
        rest.wallet_txs = []  # e.g. LND restored from seed: no raw hex
    factory = async_sessionmaker(db_engine, expire_on_commit=False)
    monkeypatch.setattr("app.core.database.get_session_maker", lambda: factory)
    await _seed_swap(factory)
    row = _stuck_session()
    async with factory() as db:
        db.add(row)
        await db.commit()

    monkeypatch.setattr(lnd_service, "new_address", AsyncMock(return_value=({"address": "bcrt1p" + "f" * 58}, None)))
    monkeypatch.setattr(
        lnd_service, "lookup_invoice", AsyncMock(return_value=({"settled": False, "state": "OPEN"}, None))
    )
    monkeypatch.setattr("app.core.bolt11.payment_hash_from_bolt11", lambda _inv: "cd" * 32)

    async def _tip(**_kw):
        return TIMEOUT, None

    async def _confs(txid, **_kw):
        return {"txid": txid, "seen": True, "confirmed": True, "confirmations": 6, "block_height": 1}, None

    async def _chain_hex(txid, **_kw):
        return (FUNDING_HEX, None) if txid == FUNDING_TXID else (None, "unknown")

    sent = []

    async def _broadcast(tx_hex, **_kw):
        sent.append(tx_hex)
        return compute_txid_from_hex(tx_hex), None

    monkeypatch.setattr(chain_egress, "get_anonymize_tip_height", _tip)
    monkeypatch.setattr(chain_egress, "get_anonymize_tx_confirmations", _confs)
    monkeypatch.setattr(chain_egress, "get_anonymize_tx_hex", _chain_hex)
    monkeypatch.setattr(chain_egress, "anonymize_broadcast_tx", _broadcast)

    refund_hex = _tx_hex(3)
    refund_calls = []

    async def _refund(swap, **kw):
        refund_calls.append(kw)
        return compute_txid_from_hex(refund_hex), refund_hex, None

    monkeypatch.setattr(boltz_mod.boltz_service, "refund_submarine_with_hex", _refund)

    await anon_service._submarine_refund_sweep_run()

    assert len(refund_calls) == 1
    assert refund_calls[0]["lockup_tx_hex"] == FUNDING_HEX
    assert sent == [refund_hex]
    async with factory() as db:
        stored = await db.get(AnonymizeSession, row.id)
        assert stored.pipeline_json["submarine_funding_tx_hex"] == FUNDING_HEX
        assert stored.pipeline_json["submarine_refund_tx_hex"] == refund_hex


@pytest.mark.asyncio
async def test_timed_out_hop_refunds_on_a_recorded_txid(monkeypatch) -> None:
    """The hop's own timeout branch (operator unreachable, swap timed out)
    gates on the txid too, not only on the hex."""
    from app.services.anonymize.hops import submarine as sub_mod
    from app.services.anonymize.hops.submarine import SubmarineHopDeps, SubmarineHopOutcome

    sess = _stuck_session()
    sess.status = AnonymizeStatus.LN_HOLDING.value
    refunded = []

    async def _fake_refund(db, session, deps):
        refunded.append(session.id)
        return SubmarineHopOutcome(kind="refund_broadcast", detail="")

    monkeypatch.setattr(sub_mod, "_step_refund", _fake_refund)
    deps = SubmarineHopDeps(
        boltz_create_submarine_swap=AsyncMock(),
        boltz_get_swap_status=AsyncMock(return_value=(None, None, "operator unreachable")),
        lnd_add_invoice=AsyncMock(),
        build_and_broadcast_funding_tx=AsyncMock(),
        run_refund_subprocess=AsyncMock(),
        chain_broadcast_tx=AsyncMock(),
        get_chain_tip=AsyncMock(return_value=(TIMEOUT, None)),
    )
    db = AsyncMock()
    await sub_mod._step_observe_settlement(db, sess, deps)
    assert refunded == [sess.id]


@pytest.mark.asyncio
async def test_send_outputs_uses_walletkits_request_shape(lnd, monkeypatch) -> None:
    """An explicit rate becomes sat/kw (floor 253); without one, LND's own
    estimate is used; an address that does not encode is refused."""
    from app.core.config import settings

    monkeypatch.setattr(settings, "bitcoin_network", "bitcoin")
    lnd_service, rest = lnd
    rest.send_outputs_raw = base64.b64encode(bytes.fromhex(FUNDING_HEX)).decode("ascii")
    out = [{"address": "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", "amount": 1000}]

    _res, err = await lnd_service.send_outputs(out, sat_per_vbyte=4)
    assert err is None and rest.bodies["/v2/wallet/sendoutputs"]["sat_per_kw"] == "1000"
    _res, err = await lnd_service.send_outputs(out, sat_per_vbyte=1)
    assert err is None and rest.bodies["/v2/wallet/sendoutputs"]["sat_per_kw"] == "253"
    _res, err = await lnd_service.send_outputs(out)
    assert err is None and rest.bodies["/v2/wallet/sendoutputs"]["sat_per_kw"] == "2500"
    _res, err = await lnd_service.send_outputs([{"address": "not-an-address", "amount": 1000}], sat_per_vbyte=4)
    assert err is not None and "malformed output address" in err


@pytest.mark.asyncio
async def test_refund_retries_reuse_the_recorded_refund_address(lnd, monkeypatch, db_engine) -> None:
    """The refund address is recorded before signing: a retry after a failed
    attempt pays the same address instead of taking a new one each time."""
    import app.services.boltz_service as boltz_mod
    from app.services.anonymize import service as anon_service

    lnd_service, _rest = lnd
    factory = async_sessionmaker(db_engine, expire_on_commit=False)
    monkeypatch.setattr("app.core.database.get_session_maker", lambda: factory)
    await _seed_swap(factory)
    row = _stuck_session()
    async with factory() as db:
        db.add(row)
        await db.commit()

    addresses = iter(["bcrt1p" + "1" * 58, "bcrt1p" + "2" * 58])
    new_address = AsyncMock(side_effect=lambda **_kw: ({"address": next(addresses)}, None))
    monkeypatch.setattr(lnd_service, "new_address", new_address)
    monkeypatch.setattr(
        lnd_service, "lookup_invoice", AsyncMock(return_value=({"settled": False, "state": "OPEN"}, None))
    )
    monkeypatch.setattr("app.core.bolt11.payment_hash_from_bolt11", lambda _inv: "cd" * 32)

    async def _tip(**_kw):
        return TIMEOUT, None

    async def _confs(txid, **_kw):
        return {"txid": txid, "seen": True, "confirmed": True, "confirmations": 6, "block_height": 1}, None

    async def _chain_hex(txid, **_kw):
        return (FUNDING_HEX, None) if txid == FUNDING_TXID else (None, "unknown")

    async def _broadcast(tx_hex, **_kw):
        return compute_txid_from_hex(tx_hex), None

    monkeypatch.setattr(chain_egress, "get_anonymize_tip_height", _tip)
    monkeypatch.setattr(chain_egress, "get_anonymize_tx_confirmations", _confs)
    monkeypatch.setattr(chain_egress, "get_anonymize_tx_hex", _chain_hex)
    monkeypatch.setattr(chain_egress, "anonymize_broadcast_tx", _broadcast)

    refund_hex = _tx_hex(3)
    refund_calls: list[dict] = []
    fail = [True]

    async def _refund(swap, **kw):
        refund_calls.append(kw)
        if fail[0]:
            return None, None, "operator gone and the chain backend timed out"
        return compute_txid_from_hex(refund_hex), refund_hex, None

    monkeypatch.setattr(boltz_mod.boltz_service, "refund_submarine_with_hex", _refund)

    await anon_service._submarine_refund_sweep_run()
    async with factory() as db:
        stored = await db.get(AnonymizeSession, row.id)
        assert stored.pipeline_json["submarine_refund_address"] == "bcrt1p" + "1" * 58
        assert "submarine_refund_tx_hex" not in stored.pipeline_json

    fail[0] = False
    await anon_service._submarine_refund_sweep_run()

    assert new_address.await_count == 1
    assert {c["refund_address"] for c in refund_calls} == {"bcrt1p" + "1" * 58}
    assert [c.get("current_block_height") is None for c in refund_calls] == [True, False, True]
    async with factory() as db:
        stored = await db.get(AnonymizeSession, row.id)
        assert stored.pipeline_json["submarine_refund_tx_hex"] == refund_hex


def _raw_tx(scripts: list[bytes]) -> str:
    out = b"\x02\x00\x00\x00" + b"\x01" + b"\x11" * 32 + b"\x00\x00\x00\x00" + b"\x00" + b"\xff\xff\xff\xff"
    out += bytes([len(scripts)])
    for spk in scripts:
        out += (1000).to_bytes(8, "little") + bytes([len(spk)]) + spk
    return (out + b"\x00\x00\x00\x00").hex()


@pytest.mark.parametrize("position", [0, 1, 2])
def test_decoy_outpoint_found_by_script_wherever_lnd_put_it(monkeypatch, position):
    from app.services.anonymize import hop_dispatcher as hd

    decoy = b"\x00\x14" + b"\xdd" * 20
    others = [b"\x51\x20" + b"\xaa" * 32, b"\x00\x14" + b"\xcc" * 20]
    scripts = others[:]
    scripts.insert(position, decoy)
    monkeypatch.setattr("app.services.chain.electrum_protocol.address_to_script_pubkey", lambda a, n="bitcoin": decoy)
    assert hd._decoy_outpoint("ab" * 32, _raw_tx(scripts), "bc1qdecoy") == f"{'ab' * 32}:{position}"


def test_decoy_outpoint_unknown_without_hex_or_match(monkeypatch):
    from app.services.anonymize import hop_dispatcher as hd

    monkeypatch.setattr(
        "app.services.chain.electrum_protocol.address_to_script_pubkey",
        lambda a, n="bitcoin": b"\x00\x14" + b"\xee" * 20,
    )
    assert hd._decoy_outpoint("ab" * 32, "", "x") is None
    assert hd._decoy_outpoint("ab" * 32, _raw_tx([b"\x51\x20" + b"\xaa" * 32]), "x") is None

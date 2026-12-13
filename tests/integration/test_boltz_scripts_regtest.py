# SPDX-License-Identifier: MIT
"""Run the BTC Boltz claim and refund scripts against a real regtest node.

Covers ``scripts/boltz_claim.js`` and ``scripts/submarine_refund.js`` in both
cooperative (Musig2 key path, co-signed by a fake Boltz) and unilateral
(script path) modes. The node's ``sendrawtransaction`` decides pass or fail,
so an invalid witness, control block or signature fails here rather than on
mainnet when Boltz is unreachable. Unit tests stub these subprocesses; this is
the only test that checks the transactions they build are valid.

Needs ``node``, ``scripts/node_modules`` (``cd scripts && npm ci``) and a
``bitcoind`` (on PATH, or ``AW_REGTEST_BITCOIND=/path/to/bitcoind``). Skipped
without them, unless ``AW_REGTEST_REQUIRED`` is set (CI), which fails instead.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPTS = REPO / "scripts"
HARNESS = Path(__file__).with_name("boltz_scripts_regtest.js")
BITCOIND = os.environ.get("AW_REGTEST_BITCOIND") or shutil.which("bitcoind")
NODE = shutil.which("node")

_READY = bool(BITCOIND and NODE and (SCRIPTS / "node_modules" / "boltz-core").is_dir())
if not _READY and os.environ.get("AW_REGTEST_REQUIRED"):
    # CI's regtest job sets this, so a broken setup step fails the job
    # instead of turning it green with the test skipped.
    raise RuntimeError(
        f"AW_REGTEST_REQUIRED is set but bitcoind={BITCOIND!r}, node={NODE!r}, "
        f"boltz-core installed={(SCRIPTS / 'node_modules' / 'boltz-core').is_dir()}"
    )

pytestmark = pytest.mark.skipif(not _READY, reason="needs bitcoind, node and scripts/node_modules")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def regtest_node(tmp_path):
    assert BITCOIND is not None
    cli = Path(BITCOIND).with_name("bitcoin-cli")
    rpc_port, p2p_port = _free_port(), _free_port()
    common = [
        "-regtest",
        f"-datadir={tmp_path}",
        "-rpcuser=aw",
        "-rpcpassword=aw",
        f"-rpcport={rpc_port}",
    ]
    proc = subprocess.Popen(
        [
            BITCOIND,
            *common,
            f"-port={p2p_port}",
            "-listen=0",
            "-txindex=1",
            "-fallbackfee=0.0002",
            "-server=1",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    def call(*args: str) -> str:
        return subprocess.run([str(cli), *common, *args], capture_output=True, text=True, check=True).stdout.strip()

    try:
        deadline = time.monotonic() + 60
        while True:
            try:
                call("getblockcount")
                break
            except subprocess.CalledProcessError:
                if time.monotonic() > deadline or proc.poll() is not None:
                    raise RuntimeError("regtest bitcoind did not start") from None
                time.sleep(0.2)
        call("createwallet", "w")
        call("-rpcwallet=w", "-generate", "101")
        yield rpc_port
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()


def test_btc_claim_and_refund_scripts_are_valid_on_regtest(regtest_node) -> None:
    result = subprocess.run(
        [str(NODE), str(HARNESS), str(SCRIPTS), str(regtest_node), "aw", "aw"],
        capture_output=True,
        text=True,
        timeout=300,
    )
    report = result.stdout + result.stderr
    assert result.returncode == 0, report
    for case in (
        "claim/cooperative",
        "claim/unilateral",
        "refund/cooperative",
        "refund/unilateral",
        "refund-xonly/cooperative",
        "refund-xonly/unilateral",
        # Boltz rejects the broadcast, or claims one it did not make: the
        # script exits 6 with the signed tx and its own txid, and the node
        # accepts that tx when the harness broadcasts it (as LND does).
        "claim-boltz-fail/cooperative",
        "claim-boltz-fakeid/unilateral",
        "refund-boltz-fail/unilateral",
        "refund-boltz-fakeid/cooperative",
        # Boltz never answers: the broadcast deadline fires before the
        # caller would kill the script, so the signed tx is not lost.
        "claim-boltz-stall/unilateral",
        "refund-boltz-stall/unilateral",
        # broadcast:false (Anonymize): sign only, at the requested fee rate;
        # the caller's broadcast of the signed tx is accepted.
        "claim-sign-only/cooperative",
        "claim-sign-only/unilateral",
        "refund-sign-only/cooperative",
        "refund-sign-only/unilateral",
        # A P2WSH look-alike of the (public) tweaked key before the real
        # lockup: boltz-core's detectSwap would take it; the scripts spend
        # the vout they are given, and refuse a vout that is not the swap's
        # Taproot output before any request (no preimage sent).
        # The unilateral refund at tip == timeout (its locktime boundary).
        "refund-at-timeout/unilateral",
        # The refund script requires the validated amount too.
        "refund-without-value-refused/cooperative",
        "claim-decoy-first/cooperative",
        "claim-decoy-first/unilateral",
        "claim-decoy-vout-refused/cooperative",
        "claim-decoy-vout-refused/unilateral",
    ):
        assert f"PASS {case}" in report, report

// SPDX-License-Identifier: MIT
/**
 * Boltz Submarine Refund Script
 *
 * Constructs and broadcasts a refund transaction for a Boltz
 * submarine swap that ended without settlement (Boltz reported
 * ``invoice.failedToPay``, ``swap.expired``, etc.).
 *
 * Two modes are supported:
 *
 *  * mode="cooperative"  — uses Musig2 (BIP-327) key-path spend.
 *    Boltz cooperates by returning a partial signature against the
 *    same aggregated key the lockup output is locked to. Works
 *    immediately after a failure; no need to wait for
 *    ``timeoutBlockHeight``. Requires Boltz's claim public key.
 *
 *  * mode="unilateral"   — uses the refund leaf script-path. Only
 *    valid past ``timeoutBlockHeight``. Used as a backstop if
 *    Boltz refuses cooperation (e.g. server outage).
 *
 * Input: JSON on stdin. Output: JSON event on stdout; refund-tx
 * hex on fd 3 when the parent opened it.
 *
 * Uses boltz-core (reference impl) for swap-tree parsing, Musig2
 * via @vulpemventures/secp256k1-zkp, and bitcoinjs-lib for tx
 * assembly. Mirrors ``scripts/boltz_claim.js`` for parity.
 *
 * @see https://docs.boltz.exchange/v/api/lifecycle#submarine-swaps
 */
'use strict';

// Refuse grandchild spawns. The parent expects this process to be a
// leaf in the process tree; any spawn from a transitively-loaded dep
// is a sandbox-escape signal.
(function lockChildProcess() {
  const cp = require('child_process');
  const refuse = (method) => function refusedSpawn() {
    process.stderr.write(
      JSON.stringify({ event: 'forbidden_grandchild_spawn', method }) + '\n'
    );
    process.exit(2);
  };
  cp.spawn = refuse('spawn');
  cp.spawnSync = refuse('spawnSync');
  cp.exec = refuse('exec');
  cp.execSync = refuse('execSync');
  cp.execFile = refuse('execFile');
  cp.execFileSync = refuse('execFileSync');
  cp.fork = refuse('fork');
})();

const crypto = require('crypto');
const fs = require('fs');
const { ECPairFactory } = require('ecpair');
const ecc = require('tiny-secp256k1');
const {
  constructRefundTransaction,
  targetFee,
  Networks,
  Musig,
  TaprootUtils,
  OutputType,
  Scripts,
} = require('boltz-core');
const { Transaction, address, initEccLib } = require('bitcoinjs-lib');
const { tapleafHash } = require('bitcoinjs-lib/src/payments/bip341');
const http = require('http');
const https = require('https');

let SocksProxyAgent;
try {
  SocksProxyAgent = require('socks-proxy-agent').SocksProxyAgent;
} catch {
  // optional
}

initEccLib(ecc);
const ECPair = ECPairFactory(ecc);

let proxyAgent = null;

async function httpRequest(url, method, body = null) {
  return new Promise((resolve, reject) => {
    const urlObj = new URL(url);
    const isHttps = urlObj.protocol === 'https:';
    const lib = isHttps ? https : http;
    const options = {
      hostname: urlObj.hostname,
      port: urlObj.port || (isHttps ? 443 : 80),
      path: urlObj.pathname + urlObj.search,
      method,
      headers: { 'Content-Type': 'application/json' },
      timeout: 60000,
    };
    if (proxyAgent) options.agent = proxyAgent;
    const req = lib.request(options, (res) => {
      let data = '';
      res.on('data', (chunk) => (data += chunk));
      res.on('end', () => {
        try {
          resolve({ status: res.statusCode, data: JSON.parse(data) });
        } catch {
          resolve({ status: res.statusCode, data });
        }
      });
    });
    req.on('timeout', () => {
      req.destroy();
      reject(new Error(`HTTP request timed out: ${method} ${url}`));
    });
    req.on('error', reject);
    if (body) req.write(JSON.stringify(body));
    req.end();
  });
}

/**
 * Hand a fully signed transaction to Boltz to broadcast, and return its txid.
 * The txid is always computed from our own transaction, never taken from
 * Boltz's reply, so a Boltz that reports a broadcast it did not make cannot
 * hand us a wrong id. If Boltz cannot take it (unreachable, an error status,
 * or a reply naming another txid), print a ``broadcast_failed`` event and
 * exit 6: the caller then broadcasts the signed transaction through its own
 * node, so a signed claim or refund is never thrown away. The hex goes on
 * stdout only when the caller asked for it (``emitTxHexStdout``), and to
 * ``BOLTZ_TX_OUT_FILE`` when that is set.
 */
async function broadcastViaBoltz(
  boltzUrl, tx, txHex, { emitTxHexStdout, onFail, deadlineMs = 15000 } = {},
) {
  const txid = tx.getId();
  const fail = (error) => {
    if (onFail) onFail(txHex);
    console.log(JSON.stringify({
      event: 'broadcast_failed',
      txid,
      error,
      ...(emitTxHexStdout ? { txHex } : {}),
    }));
    process.exit(6);
  };
  // A hard deadline on the whole request, not just the socket's idle timer:
  // a Boltz that stalls (or trickles bytes) must not hold the signed tx until
  // the caller kills this script, which would lose it. Well inside the
  // caller's 60 s script timeout, so the caller still gets the tx.
  let timer;
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(
      () => reject(new Error(`no answer within ${Math.round(deadlineMs / 1000)} s`)),
      deadlineMs,
    );
  });
  let res;
  try {
    res = await Promise.race([
      httpRequest(`${boltzUrl}/chain/BTC/transaction`, 'POST', { hex: txHex }),
      deadline,
    ]);
  } catch (e) {
    return fail(`Boltz unreachable: ${e && e.message ? e.message : String(e)}`);
  } finally {
    clearTimeout(timer);
  }
  if (res.status !== 200 && res.status !== 201) {
    return fail(`Boltz broadcast status ${res.status}: ${JSON.stringify(res.data).slice(0, 300)}`);
  }
  const reported = res.data && (res.data.id || res.data.txid);
  if (reported && reported !== txid) {
    return fail(`Boltz reported txid ${reported}, but ours is ${txid}`);
  }
  return txid;
}

/**
 * Sign the single script-path input again over the transaction as it
 * will be broadcast. boltz-core's construct*Transaction signs a version-1
 * transaction; we then set version 2 (and, for claims, the sequence), which
 * changes the sighash, so the signature it made no longer verifies.
 * Witness slot 0 is the signature in both the claim and the refund leaf.
 */
function resignScriptPath(tx, prevout, keys, leaf) {
  if (tx.ins.length !== 1) {
    throw new Error(`expected a 1-input transaction, got ${tx.ins.length}`);
  }
  const sigHash = tx.hashForWitnessV1(
    0,
    [prevout.script],
    [prevout.value],
    Transaction.SIGHASH_DEFAULT,
    tapleafHash(leaf)
  );
  tx.ins[0].witness[0] = Buffer.from(keys.signSchnorr(sigHash));
}

/**
 * Find the lockup output from Boltz's claim pubkey. A 33-byte compressed
 * key (``02`` / ``03``) is canonical and tried as is. A 32-byte x-only key
 * (recovered from the claim leaf script when the create response wasn't
 * persisted) carries no y-parity, so both parities are tried and the one
 * whose Musig2 aggregate matches the lockup output wins. The key order
 * matches the lockup: Boltz's claim pubkey first, our refund pubkey second.
 * Both refund modes need this: the unilateral one spends a script leaf, but
 * the control block commits to the same untweaked aggregate key.
 */
function findSwapOutput(secp, keys, claimPublicKeyHex, tree, lockupTx, lockupVout, lockupValue) {
  // The output the caller validated: exactly the swap's Taproot output
  // (``OP_1 <tweakedKey>``), never boltz-core's detectSwap first match (which
  // also accepts P2SH/P2WSH look-alikes of the public tweaked key).
  if (!Number.isInteger(lockupVout) || lockupVout < 0 || lockupVout >= lockupTx.outs.length) {
    throw new Error(`lockupVout ${lockupVout} is not an output of lockup transaction ${lockupTx.getId()}`);
  }
  const out = lockupTx.outs[lockupVout];
  if (lockupValue !== undefined && lockupValue !== null && out.value !== lockupValue) {
    throw new Error(`lockup output ${lockupVout} holds ${out.value} sats, not the ${lockupValue} validated; refusing`);
  }
  const rawClaimBuf = Buffer.from(claimPublicKeyHex, 'hex');
  let candidates;
  if (rawClaimBuf.length === 33) {
    candidates = [rawClaimBuf];
  } else if (rawClaimBuf.length === 32) {
    candidates = [
      Buffer.concat([Buffer.from([0x02]), rawClaimBuf]),
      Buffer.concat([Buffer.from([0x03]), rawClaimBuf]),
    ];
  } else {
    throw new Error(
      `Boltz claim public key must be 32 or 33 bytes, got ${rawClaimBuf.length}`
    );
  }
  for (const candidate of candidates) {
    const musig = new Musig(secp, keys, crypto.randomBytes(32), [
      candidate,
      keys.publicKey,
    ]);
    const tweakedKey = TaprootUtils.tweakMusig(musig, tree.tree);
    if (out.script.equals(Scripts.p2trOutput(tweakedKey))) {
      const swapOutput = { vout: lockupVout, type: OutputType.Taproot, script: out.script, value: out.value };
      return { musig, tweakedKey, swapOutput, claimPubKey: candidate };
    }
  }
  throw new Error(
    `Could not find swap output in lockup tx ${lockupTx.getId()}`
      + ` (tried ${candidates.length} claim-pubkey parity variant(s))`
  );
}

function parseSwapTree(swapTreeJson) {
  const tree = {
    claimLeaf: {
      version: swapTreeJson.claimLeaf.version,
      output: Buffer.from(swapTreeJson.claimLeaf.output, 'hex'),
    },
    refundLeaf: {
      version: swapTreeJson.refundLeaf.version,
      output: Buffer.from(swapTreeJson.refundLeaf.output, 'hex'),
    },
  };
  tree.tree = [tree.claimLeaf, tree.refundLeaf];
  return tree;
}

function pickBtcNetwork(name) {
  if (name === 'testnet' || name === 'signet') return Networks.bitcoinTestnet;
  if (name === 'regtest') return Networks.bitcoinRegtest;
  return Networks.bitcoinMainnet;
}

/**
 * Surface the final refund-tx hex out-of-band to the parent.
 *
 * The transport is ``BOLTZ_TX_OUT_FILE`` (a temp-file path the
 * anonymize wrapper exports), the same protocol as the other Boltz scripts and
 * robust against Node's own fd 3.
 */
function maybeWriteFd3(hex) {
  const outFile = process.env.BOLTZ_TX_OUT_FILE;
  if (outFile) {
    try {
      fs.writeFileSync(outFile, hex);
      return;
    } catch (err) {
      process.stderr.write(
        JSON.stringify({
          event: 'tx_out_file_write_failed',
          error: err && err.message ? err.message : String(err),
        }) + '\n'
      );
      // The refund is already broadcast; do not fail the run over this.
    }
  }
  // No fd-3 fallback: in Node fd 3 is its own epoll handle unless the
  // parent passes one, so writing there only ever failed. Every caller
  // that wants the hex sets BOLTZ_TX_OUT_FILE or reads stdout.
}

async function main() {
  const inputChunks = [];
  for await (const chunk of process.stdin) inputChunks.push(chunk);
  const input = JSON.parse(Buffer.concat(inputChunks).toString());

  const {
    mode = 'cooperative',
    boltzUrl,
    swapId,
    refundPrivateKey,
    refundPublicKey,
    claimPublicKey, // Boltz's side of the Musig2 key set
    swapTree: swapTreeJson,
    lockupTxHex,
    // The lockup output the caller validated (required) and its value.
    lockupVout,
    lockupValue,
    refundAddress,
    timeoutBlockHeight,
    currentBlockHeight,
    socksProxy,
    network,
    feeRate, // sat/vB; defaults to 2
    // When true, the refund-tx hex is included on the stdout event (and on
    // a ``broadcast_failed`` event) so the caller can broadcast it itself.
    // The anonymize wrapper leaves it off and uses BOLTZ_TX_OUT_FILE.
    emitTxHexStdout = false,
    // Total time allowed for Boltz to take the broadcast (tests shorten it).
    broadcastDeadlineMs = 15000,
    // false: sign without sending it anywhere; the caller broadcasts. The
    // event is {event: 'refund_signed', txid}, plus txHex when
    // emitTxHexStdout is set; BOLTZ_TX_OUT_FILE gets the hex when set.
    broadcast = true,
  } = input;

  const refundFeeRate = Number.isFinite(feeRate) && feeRate > 0
    ? Number(feeRate)
    : 2;

  if (!refundAddress) {
    process.stderr.write(
      JSON.stringify({ event: 'refund_missing_destination', swapId }) + '\n'
    );
    process.exit(5);
  }
  if (!refundPrivateKey || !swapTreeJson || !lockupTxHex) {
    process.stderr.write(
      JSON.stringify({ event: 'refund_missing_input', swapId }) + '\n'
    );
    process.exit(7);
  }

  if (socksProxy) {
    if (!SocksProxyAgent) {
      process.stderr.write(
        JSON.stringify({
          event: 'refund_missing_socks_agent',
          error: 'socks-proxy-agent not installed',
        }) + '\n'
      );
      process.exit(8);
    }
    const normalizedProxy = socksProxy.replace(/^socks5:\/\//, 'socks5h://');
    proxyAgent = new SocksProxyAgent(normalizedProxy);
    process.stderr.write(`[refund] Routing through Tor proxy: ${normalizedProxy}\n`);
  }

  const zkpInit = require('@vulpemventures/secp256k1-zkp');
  const secp = await (zkpInit.default || zkpInit)();

  const keys = ECPair.fromPrivateKey(Buffer.from(refundPrivateKey, 'hex'));
  const tree = parseSwapTree(swapTreeJson);
  const lockupTx = Transaction.fromHex(lockupTxHex);
  const btcNetwork = pickBtcNetwork(network);
  const destinationScript = address.toOutputScript(refundAddress, btcNetwork);

  if (mode === 'cooperative') {
    if (!claimPublicKey) {
      process.stderr.write(
        JSON.stringify({
          event: 'refund_missing_claim_pubkey',
          swapId,
          note: (
            'cooperative refund requires Boltz claim public key; '
            + 'use mode=unilateral past timeoutBlockHeight'
          ),
        }) + '\n'
      );
      process.exit(9);
    }
    const { musig, swapOutput, claimPubKey } = findSwapOutput(
      secp, keys, claimPublicKey, tree, lockupTx, lockupVout, lockupValue
    );

    // Cooperative refund tx: key-path spend, no witness script,
    // cooperative=true tells boltz-core to skip the script-leaf path.
    // ``targetFee(feeRate, …)`` produces a feeRate sat/vB refund tx;
    // the network sees it as a normal taproot spend.
    const refundTx = targetFee(refundFeeRate, (fee) =>
      constructRefundTransaction(
        [
          {
            ...swapOutput,
            txHash: lockupTx.getHash(),
            keys,
            cooperative: true,
            type: OutputType.Taproot,
            swapTree: tree,
          },
        ],
        destinationScript,
        // ``timeoutBlockHeight`` is irrelevant for key-path
        // cooperative spends (no script-leaf CHECKLOCKTIMEVERIFY)
        // but boltz-core's API still takes it; passing 0 keeps the
        // locktime out of the way.
        0,
        fee,
        true // isRbf
      )
    );

    // Fingerprint hygiene — match the boltz_claim.js envelope.
    refundTx.version = 2;
    for (const inp of refundTx.ins) inp.sequence = 0xfffffffd;

    const sigHash = refundTx.hashForWitnessV1(
      0,
      [swapOutput.script],
      [swapOutput.value],
      Transaction.SIGHASH_DEFAULT
    );

    const ourPubNonce = Buffer.from(musig.getPublicNonce()).toString('hex');

    const refundResponse = await httpRequest(
      `${boltzUrl}/swap/submarine/${swapId}/refund`,
      'POST',
      {
        pubNonce: ourPubNonce,
        transaction: refundTx.toHex(),
        index: 0,
      }
    );
    if (refundResponse.status !== 200) {
      throw new Error(
        `Boltz refund partial-sig request failed (${refundResponse.status}): `
          + JSON.stringify(refundResponse.data)
      );
    }
    const {
      pubNonce: boltzPubNonce,
      partialSignature: boltzPartialSig,
    } = refundResponse.data;
    if (!boltzPubNonce || !boltzPartialSig) {
      throw new Error(
        'Boltz refund response missing pubNonce/partialSignature: '
          + JSON.stringify(refundResponse.data)
      );
    }

    musig.aggregateNonces([
      [claimPubKey, Musig.parsePubNonce(boltzPubNonce)],
    ]);
    musig.initializeSession(sigHash);
    musig.signPartial();
    musig.addPartial(claimPubKey, Buffer.from(boltzPartialSig, 'hex'));
    const finalSig = musig.aggregatePartials();

    refundTx.ins[0].witness = [finalSig];

    const finalTxHex = refundTx.toHex();
    if (!broadcast) {
      maybeWriteFd3(finalTxHex);
      console.log(JSON.stringify({
        event: 'refund_signed', txid: refundTx.getId(), mode: 'cooperative', ...(emitTxHexStdout ? { txHex: finalTxHex } : {}),
      }));
      return;
    }
    const txid = await broadcastViaBoltz(boltzUrl, refundTx, finalTxHex, {
      emitTxHexStdout, onFail: maybeWriteFd3, deadlineMs: broadcastDeadlineMs,
    });

    maybeWriteFd3(finalTxHex);
    console.log(JSON.stringify({
      event: 'submarine_refund_broadcast',
      mode: 'cooperative',
      swapId,
      txid,
      ...(emitTxHexStdout ? { txHex: finalTxHex } : {}),
    }));
    return;
  }

  if (mode === 'unilateral') {
    // Script-path refund. Requires currentBlockHeight >=
    // timeoutBlockHeight or the network will reject for non-final.
    if (
      typeof timeoutBlockHeight === 'number'
      && typeof currentBlockHeight === 'number'
      && currentBlockHeight < timeoutBlockHeight
    ) {
      process.stderr.write(
        JSON.stringify({
          event: 'refund_not_yet_eligible',
          swapId,
          currentBlockHeight,
          timeoutBlockHeight,
        }) + '\n'
      );
      process.exit(4);
    }

    // The refund leaf is satisfied by our signature alone once the CLTV
    // timeout has passed, so Boltz does not co-sign. Finding the lockup
    // output and building the control block still need Boltz's claim
    // pubkey: the output key is the Musig2 aggregate of both keys, tweaked
    // with the swap tree.
    if (!claimPublicKey) {
      process.stderr.write(
        JSON.stringify({
          event: 'refund_missing_claim_pubkey',
          swapId,
        }) + '\n'
      );
      process.exit(9);
    }
    const { musig, swapOutput } = findSwapOutput(
      secp, keys, claimPublicKey, tree, lockupTx, lockupVout, lockupValue
    );

    const refundTx = targetFee(refundFeeRate, (fee) =>
      constructRefundTransaction(
        [
          {
            ...swapOutput,
            txHash: lockupTx.getHash(),
            keys,
            cooperative: false,
            type: OutputType.Taproot,
            swapTree: tree,
            // Script-path spends need the untweaked aggregate key for
            // the control block; without it boltz-core refused to build
            // the refund ("not all Taproot inputs have an internal key").
            internalKey: musig.getAggregatedPublicKey(),
          },
        ],
        destinationScript,
        timeoutBlockHeight,
        fee,
        true
      )
    );
    refundTx.version = 2;
    // constructRefundTransaction sets nLockTime to the timeout (for the
    // refund leaf's CHECKLOCKTIMEVERIFY) and the input sequence; don't
    // override them.
    resignScriptPath(refundTx, swapOutput, keys, tree.refundLeaf);

    const finalTxHex = refundTx.toHex();
    if (!broadcast) {
      maybeWriteFd3(finalTxHex);
      console.log(JSON.stringify({
        event: 'refund_signed', txid: refundTx.getId(), mode: 'unilateral', ...(emitTxHexStdout ? { txHex: finalTxHex } : {}),
      }));
      return;
    }
    const txid = await broadcastViaBoltz(boltzUrl, refundTx, finalTxHex, {
      emitTxHexStdout, onFail: maybeWriteFd3, deadlineMs: broadcastDeadlineMs,
    });
    maybeWriteFd3(finalTxHex);
    console.log(JSON.stringify({
      event: 'submarine_refund_broadcast',
      mode: 'unilateral',
      swapId,
      txid,
      ...(emitTxHexStdout ? { txHex: finalTxHex } : {}),
    }));
    return;
  }

  process.stderr.write(
    JSON.stringify({ event: 'refund_unknown_mode', mode, swapId }) + '\n'
  );
  process.exit(10);
}

main().catch((err) => {
  process.stderr.write(
    JSON.stringify({ event: 'submarine_refund_error', error: err.message, stack: err.stack }) + '\n'
  );
  process.exit(1);
});

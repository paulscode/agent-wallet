// SPDX-License-Identifier: MIT
/**
 * Boltz Cooperative Taproot Claim Script
 *
 * Constructs and broadcasts a cooperative claim transaction for a Boltz
 * reverse submarine swap using Musig2 (BIP-327) key-path spending.
 *
 * Input: JSON on stdin with swap details
 * Output: JSON on stdout with { txid, txHex }
 *
 * Uses boltz-core@3.1.x (reference implementation) for:
 * - Taproot tree construction (the swap output is the one the caller validated)
 * - Musig2 nonce exchange + partial signatures via @vulpemventures/secp256k1-zkp
 * - Transaction construction + witness building via bitcoinjs-lib
 *
 * @see https://docs.boltz.exchange/v/api/lifecycle#reverse-submarine-swaps
 */
'use strict';

// Refuse grandchild spawns.
// The parent expects this process to be a leaf in the process tree.
// Any spawn/fork from within boltz_claim.js (e.g., a transitively-loaded
// dep that shells out) is a sandbox-escape signal — emit a structured
// event so the parent can flag it and crash the run.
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
const { ECPairFactory } = require('ecpair');
const ecc = require('tiny-secp256k1');
const {
  constructClaimTransaction,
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

// Optional SOCKS proxy support for Tor routing
let SocksProxyAgent;
try {
  SocksProxyAgent = require('socks-proxy-agent').SocksProxyAgent;
} catch {
  // socks-proxy-agent not installed — proxy will not be available
}

// Initialize ECC library for bitcoinjs-lib
initEccLib(ecc);
const ECPair = ECPairFactory(ecc);

// Shared proxy agent instance (initialized in main() if socksProxy is provided)
let proxyAgent = null;

/**
 * Make an HTTP(S) request, optionally routed through a SOCKS5 proxy (Tor).
 */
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

    if (proxyAgent) {
      options.agent = proxyAgent;
    }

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
 * The lockup output to spend: output ``lockupVout`` of ``lockupTx``, which
 * must be exactly the swap's Taproot output (``OP_1 <tweakedKey>``) holding
 * ``lockupValue`` sats. The caller validated that output (amount,
 * confirmation, no look-alikes) and passes it here.
 *
 * boltz-core's ``detectSwap`` is not used: it returns the FIRST output whose
 * script is the P2SH, P2SH-P2WSH, P2WSH or P2TR form of the tweaked key, and
 * the tweaked key is public (it is the lockup address), so a provider could
 * put a small look-alike output first and have us claim (and reveal the
 * preimage for) that instead of the real one. Throws before any network
 * request.
 */
function selectLockupOutput(tweakedKey, lockupTx, lockupVout, lockupValue) {
  if (!Number.isInteger(lockupVout) || lockupVout < 0 || lockupVout >= lockupTx.outs.length) {
    throw new Error(`lockupVout ${lockupVout} is not an output of lockup transaction ${lockupTx.getId()}`);
  }
  const out = lockupTx.outs[lockupVout];
  if (!out.script.equals(Scripts.p2trOutput(tweakedKey))) {
    throw new Error(`lockup output ${lockupVout} is not the swap's Taproot output; refusing`);
  }
  if (!Number.isSafeInteger(lockupValue) || out.value !== lockupValue) {
    throw new Error(`lockup output ${lockupVout} holds ${out.value} sats, not the ${lockupValue} validated; refusing`);
  }
  return { vout: lockupVout, type: OutputType.Taproot, script: out.script, value: out.value };
}

/**
 * Parse swap tree from Boltz API response into boltz-core format.
 */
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

/**
 * Main claim flow. Dispatches on ``input.mode``:
 *
 * * ``"cooperative"`` (default) — Musig2 key-path spend negotiated
 *   with Boltz. Fastest, cheapest witness, but requires the
 *   counterparty to co-sign.
 * * ``"unilateral"`` — script-path spend using the swap's claim
 *   leaf (preimage + claim key). No counterparty interaction;
 *   used as the post-timeout escape hatch when Boltz refuses or
 *   is unreachable.
 *
 * Both modes broadcast via Boltz's ``/chain/BTC/transaction`` and
 * emit the same ``claim_broadcast_complete`` event on stdout.
 */
async function main() {
  const inputChunks = [];
  for await (const chunk of process.stdin) {
    inputChunks.push(chunk);
  }
  const input = JSON.parse(Buffer.concat(inputChunks).toString());

  const {
    boltzUrl,
    swapId,
    preimage,
    claimPrivateKey,
    refundPublicKey,
    swapTree: swapTreeJson,
    lockupTxHex,
    // The lockup output the caller validated, and its value (required).
    lockupVout,
    lockupValue,
    destinationAddress,
    socksProxy,
    network,
    mode = 'cooperative',
    // When true, the broadcast claim-tx hex is included on the stdout
    // event so the caller can cross-check the output script against the
    // intended destination (boltz_service always sets it). The hex is
    // public chain data once broadcast; leave it off to keep stdout to the
    // event line alone.
    emitTxHexStdout = false,
    // Total time allowed for Boltz to take the broadcast (tests shorten it).
    broadcastDeadlineMs = 15000,
    // sat/vB for the claim. The caller passes a current estimate; 2 is
    // only the fallback when it has none.
    feeRate,
    // false: sign without sending it anywhere ({event: 'claim_signed',
    // txid}, plus txHex when emitTxHexStdout is set). The cooperative claim still
    // asks Boltz for its partial signature; only the broadcast is left to
    // the caller (Anonymize broadcasts on its own schedule and channel).
    broadcast = true,
  } = input;

  const claimFeeRate = Number.isFinite(feeRate) && feeRate > 0 ? Number(feeRate) : 2;

  // ── Step 0: Initialize SOCKS proxy for Tor routing ──
  if (socksProxy) {
    if (!SocksProxyAgent) {
      throw new Error(
        'SOCKS proxy requested but socks-proxy-agent is not installed. ' +
        'Run: npm install socks-proxy-agent'
      );
    }
    // socks-proxy-agent treats `socks5://` as "client-side DNS lookup",
    // which breaks `.onion` hostnames (the system resolver can't resolve
    // them). `socks5h://` defers DNS to the proxy, which is required for
    // hidden-service URLs and is what the Python httpx side already does.
    const normalizedProxy = socksProxy.replace(/^socks5:\/\//, 'socks5h://');
    proxyAgent = new SocksProxyAgent(normalizedProxy);
    process.stderr.write(`[claim] Routing through Tor proxy: ${normalizedProxy}\n`);
  }

  // ── Step 1: Initialize secp256k1-zkp ──
  const zkpInit = require('@vulpemventures/secp256k1-zkp');
  const secp = await (zkpInit.default || zkpInit)();

  // ── Step 2: Derive keys and parse inputs ──
  const keys = ECPair.fromPrivateKey(Buffer.from(claimPrivateKey, 'hex'));
  const preimageBuffer = Buffer.from(preimage, 'hex');
  const refundPubKey = Buffer.from(refundPublicKey, 'hex');
  const tree = parseSwapTree(swapTreeJson);
  const lockupTx = Transaction.fromHex(lockupTxHex);

  // ── Step 3: Create Musig2 session and tweak for Taproot ──
  const musig = new Musig(secp, keys, crypto.randomBytes(32), [
    refundPubKey,
    keys.publicKey,
  ]);

  const tweakedKey = TaprootUtils.tweakMusig(musig, tree.tree);

  // ── Step 4: The validated swap output (never detectSwap's first match) ──
  const swapOutput = selectLockupOutput(tweakedKey, lockupTx, lockupVout, lockupValue);

  // ── Step 5: Build claim transaction ──
  // Determine network for address parsing
  let btcNetwork = Networks.bitcoinMainnet;
  if (network === 'testnet' || network === 'signet') {
    btcNetwork = Networks.bitcoinTestnet;
  } else if (network === 'regtest') {
    btcNetwork = Networks.bitcoinRegtest;
  }

  const destinationScript = address.toOutputScript(
    destinationAddress,
    btcNetwork
  );

  // Mode dispatch: cooperative (Musig2 key-path) is the default;
  // unilateral falls through to the script-path branch below.
  if (mode === 'unilateral') {
    // ── Unilateral script-path claim ──
    // Spend the lockup via the claim leaf using preimage + claim
    // key. ``cooperative: false`` instructs ``constructClaimTransaction``
    // to build the script-path witness (control block + leaf script
    // + signature + preimage) rather than the empty key-path witness
    // it leaves room for under cooperative mode.
    const claimTx = targetFee(claimFeeRate, (fee) =>
      constructClaimTransaction(
        [
          {
            ...swapOutput,
            txHash: lockupTx.getHash(),
            keys,
            preimage: preimageBuffer,
            cooperative: false,
            type: OutputType.Taproot,
            swapTree: tree,
            // The control block carries the untweaked aggregate key;
            // passing the tweaked output key made every unilateral claim
            // fail with "Witness program hash mismatch".
            internalKey: musig.getAggregatedPublicKey(),
          },
        ],
        destinationScript,
        fee,
        true // isRbf
      )
    );

    claimTx.version = 2;
    for (const inp of claimTx.ins) {
      inp.sequence = 0xfffffffd;
    }
    resignScriptPath(claimTx, swapOutput, keys, tree.claimLeaf);

    const finalTxHex = claimTx.toHex();

    if (!broadcast) {
      console.log(JSON.stringify({
        event: 'claim_signed', txid: claimTx.getId(), mode: 'unilateral', ...(emitTxHexStdout ? { txHex: finalTxHex } : {}),
      }));
      return;
    }

    const txid = await broadcastViaBoltz(boltzUrl, claimTx, finalTxHex, { emitTxHexStdout, deadlineMs: broadcastDeadlineMs });

    console.log(JSON.stringify({
      event: 'claim_broadcast_complete',
      txid,
      mode: 'unilateral',
      ...(emitTxHexStdout ? { txHex: finalTxHex } : {}),
    }));
    return;
  }

  // ── Cooperative Musig2 key-path claim (default) ──
  const claimTx = targetFee(claimFeeRate, (fee) =>
    constructClaimTransaction(
      [
        {
          ...swapOutput,
          txHash: lockupTx.getHash(),
          keys,
          preimage: preimageBuffer,
          cooperative: true,
          type: OutputType.Taproot,
          swapTree: tree,
        },
      ],
      destinationScript,
      fee,
      true // isRbf
    )
  );

  // Bitcoin-Core-shaped envelope policy:
  // nVersion=2 + nSequence=0xfffffffd (BIP-125 RBF-opt-in) so the
  // claim TX doesn't fingerprint us against organic mainnet
  // traffic. ``constructClaimTransaction(isRbf=true)`` already sets
  // nSequence to 0xfffffffd; we explicitly enforce nVersion=2 here
  // so the Python-side assertion can hard-refuse otherwise.
  claimTx.version = 2;
  for (const inp of claimTx.ins) {
    inp.sequence = 0xfffffffd;
  }

  // ── Step 6: Compute sighash for Taproot key-path spend ──
  const sigHash = claimTx.hashForWitnessV1(
    0,
    [swapOutput.script],
    [swapOutput.value],
    Transaction.SIGHASH_DEFAULT
  );

  // ── Step 7: Get our public nonce and request Boltz's ──
  const ourPubNonce = Buffer.from(musig.getPublicNonce()).toString('hex');

  const claimResponse = await httpRequest(
    `${boltzUrl}/swap/reverse/${swapId}/claim`,
    'POST',
    {
      preimage,
      pubNonce: ourPubNonce,
      transaction: claimTx.toHex(),
      index: 0,
    }
  );

  if (claimResponse.status !== 200) {
    throw new Error(
      `Boltz claim request failed (${claimResponse.status}): ` +
        JSON.stringify(claimResponse.data)
    );
  }

  const { pubNonce: boltzPubNonce, partialSignature: boltzPartialSig } =
    claimResponse.data;

  // ── Step 8: Musig2 signing ceremony ──
  musig.aggregateNonces([
    [refundPubKey, Musig.parsePubNonce(boltzPubNonce)],
  ]);

  musig.initializeSession(sigHash);
  musig.signPartial();
  musig.addPartial(refundPubKey, Buffer.from(boltzPartialSig, 'hex'));

  const finalSig = musig.aggregatePartials();

  // ── Step 9: Set the real witness and broadcast ──
  claimTx.ins[0].witness = [finalSig];

  const finalTxHex = claimTx.toHex();

  if (!broadcast) {
    console.log(JSON.stringify({
      event: 'claim_signed', txid: claimTx.getId(), ...(emitTxHexStdout ? { txHex: finalTxHex } : {}),
    }));
    return;
  }

  const txid = await broadcastViaBoltz(boltzUrl, claimTx, finalTxHex, { emitTxHexStdout, deadlineMs: broadcastDeadlineMs });

  // No out-of-band fd here. This script used to probe fd 3 and write the
  // hex to it, but in Node fd 3 is always taken by its own epoll handle
  // when the parent passes nothing there, so the write failed and the
  // script exited 3 after a successful broadcast; the caller then
  // recorded a broadcast claim as failed. The hex goes on stdout when the
  // caller asks for it (emitTxHexStdout), and nothing reads fd 3.
  console.log(JSON.stringify({
    event: 'claim_broadcast_complete',
    txid,
    ...(emitTxHexStdout ? { txHex: finalTxHex } : {}),
  }));
}

main().catch((err) => {
  process.stderr.write(
    JSON.stringify({ error: err.message, stack: err.stack }) + '\n'
  );
  process.exit(1);
});

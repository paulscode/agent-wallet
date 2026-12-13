// SPDX-License-Identifier: MIT
// Regtest check of scripts/boltz_claim.js and scripts/submarine_refund.js in
// every mode. A fake Boltz co-signs Musig2; its broadcast endpoint is the real
// node's sendrawtransaction, so consensus + policy decide pass/fail.
//   node boltz_scripts_regtest.js <agent-wallet/scripts> <rpcport> <user> <pass>
// Driven by test_boltz_scripts_regtest.py, which starts a throwaway bitcoind.
'use strict';
const path = require('path');
const http = require('http');
const crypto = require('crypto');
const { spawn } = require('child_process');
const { createRequire } = require('module');

const [scriptsDir, rpcPort, rpcUser, rpcPass] = [path.resolve(process.argv[2]), +process.argv[3], process.argv[4], process.argv[5]];
const req = createRequire(path.join(scriptsDir, 'package.json'));
const ecc = req('tiny-secp256k1');
const { ECPairFactory } = req('ecpair');
const bitcoin = req('bitcoinjs-lib');
const { reverseSwapTree, swapTree, SwapTreeSerializer, Musig, TaprootUtils, Networks } = req('boltz-core');
bitcoin.initEccLib(ecc);
const ECPair = ECPairFactory(ecc);
const net = Networks.bitcoinRegtest;

// Retries a dropped connection: under a parallel test run the node's RPC can
// reset or refuse a connection briefly. RPC errors are not retried.
async function rpc(method, params = [], wallet = '') {
  for (let attempt = 1; ; attempt++) {
    try {
      return await rpcOnce(method, params, wallet);
    } catch (e) {
      if (!e.code || attempt >= 5) throw e;
      await new Promise((r) => setTimeout(r, 500 * attempt));
    }
  }
}

function rpcOnce(method, params, wallet) {
  const body = JSON.stringify({ jsonrpc: '1.0', id: 1, method, params });
  return new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port: rpcPort, path: wallet ? `/wallet/${wallet}` : '/', method: 'POST',
      auth: `${rpcUser}:${rpcPass}`, headers: { 'content-type': 'application/json' } }, (rs) => {
      let d = ''; rs.on('data', (c) => (d += c)); rs.on('end', () => {
        let j;
        try { j = JSON.parse(d); } catch {
          return reject(new Error(`${method}: HTTP ${rs.statusCode}, non-JSON reply: ${d.slice(0, 120)}`));
        }
        j.error ? reject(new Error(j.error.message)) : resolve(j.result);
      });
    });
    r.on('error', reject); r.end(body);
  });
}

// The output of a funding tx paying ``script`` (the scripts are told which
// output to spend, as the wallet tells them the one it validated).
function voutOf(hex, script) {
  const tx = bitcoin.Transaction.fromHex(hex);
  const i = tx.outs.findIndex((o) => o.script.equals(script));
  if (i < 0) throw new Error('funding tx does not pay the lockup');
  return { vout: i, value: tx.outs[i].value };
}

// A funding tx with outputs in this order (the wallet's change last).
async function fundOrdered(outputs) {
  const raw = await rpc('createrawtransaction', [[], outputs.map(([addr, sats]) => ({ [addr]: sats / 1e8 }))]);
  const funded = await rpc('fundrawtransaction', [raw, { changePosition: outputs.length }], 'w');
  const signed = await rpc('signrawtransactionwithwallet', [funded.hex], 'w');
  await rpc('sendrawtransaction', [signed.hex]);
  await rpc('generatetoaddress', [1, await rpc('getnewaddress', [], 'w')]);
  return signed.hex;
}

async function fund(outputKey, sats) {
  const addr = bitcoin.payments.p2tr({ pubkey: outputKey, network: net }).address;
  const txid = await rpc('sendtoaddress', [addr, sats / 1e8], 'w');
  // The wallet's own record of the tx: getrawtransaction right after
  // sendtoaddress could miss it under load.
  const hex = (await rpc('gettransaction', [txid], 'w')).hex;
  await rpc('generatetoaddress', [1, await rpc('getnewaddress', [], 'w')]);
  return hex;
}

// boltzBroadcast: 'ok' relays to the node; 'fail' answers 500; 'fakeid'
// answers 201 with a made-up txid and does not broadcast; 'stall' never
// answers (the script's broadcast deadline must fire). In the last two
// the script must exit 6 with the signed tx, which the harness then
// broadcasts itself, as the wallet does through LND. 'none' passes
// broadcast:false and a 7 sat/vB fee rate: the script must sign without
// contacting the broadcast endpoint, and the harness broadcasts the signed
// tx (as Anonymize does) and checks its txid and fee rate.
function runScript(file, input, handlers, boltzBroadcast = 'ok') {
  return new Promise(async (resolve) => {
    let broadcastHex = null, broadcastErr = null, requests = 0;
    const server = http.createServer((rq, rs) => {
      requests++;
      let body = ''; rq.on('data', (c) => (body += c));
      rq.on('end', async () => {
        const data = JSON.parse(body || '{}');
        const send = (code, obj) => { rs.writeHead(code, { 'content-type': 'application/json' }); rs.end(JSON.stringify(obj)); };
        if (rq.url === '/chain/BTC/transaction') {
          if (boltzBroadcast === 'none') { broadcastErr = 'script broadcast despite broadcast:false'; return send(500, {}); }
          if (boltzBroadcast === 'fail') return send(500, { error: 'boltz is having a bad day' });
          if (boltzBroadcast === 'fakeid') return send(201, { id: 'ab'.repeat(32) });
          if (boltzBroadcast === 'stall') return; // never answers
          broadcastHex = data.hex;
          try { return send(201, { id: await rpc('sendrawtransaction', [data.hex]) }); }
          catch (e) { broadcastErr = e.message; return send(400, { error: e.message }); }
        }
        for (const [suffix, fn] of handlers) if (rq.url.endsWith(suffix)) return send(200, fn(data));
        send(404, {});
      });
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    input.boltzUrl = `http://127.0.0.1:${server.address().port}`;
    if (boltzBroadcast === 'stall') input.broadcastDeadlineMs = 2000;
    if (boltzBroadcast === 'none') { input.broadcast = false; input.feeRate = 7; }
    const child = spawn(process.execPath, [path.join(scriptsDir, file)], { stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '', err = '';
    child.stdout.on('data', (d) => (out += d)); child.stderr.on('data', (d) => (err += d));
    child.stdin.end(JSON.stringify(input));
    child.on('close', async (code) => {
      server.closeAllConnections && server.closeAllConnections();
      server.close();
      if (code === 0 && boltzBroadcast === 'none' && !broadcastErr) {
        const ev = JSON.parse(out.trim().split('\n').pop());
        if (!/_signed$/.test(ev.event) || !ev.txHex) {
          broadcastErr = `expected a *_signed event with txHex, got ${ev.event}`;
        } else {
          broadcastHex = ev.txHex;
          try {
            const txid = await rpc('sendrawtransaction', [ev.txHex]);
            if (txid !== ev.txid) broadcastErr = `script txid ${ev.txid} != node txid ${txid}`;
            const entry = await rpc('getmempoolentry', [txid]);
            const rate = (entry.fees.base * 1e8) / entry.vsize;
            if (rate < 6.5 || rate > 8) broadcastErr = `fee rate ${rate.toFixed(2)} sat/vB, expected ~7`;
          } catch (e) { broadcastErr = e.message; }
        }
      }
      if (code === 6 && boltzBroadcast !== 'ok' && boltzBroadcast !== 'none') {
        const ev = JSON.parse(out.trim().split('\n').pop());
        if (ev.event === 'broadcast_failed' && ev.txHex) {
          broadcastHex = ev.txHex;
          try {
            const txid = await rpc('sendrawtransaction', [ev.txHex]);
            if (txid !== ev.txid) broadcastErr = `script txid ${ev.txid} != node txid ${txid}`;
            else code = 0;
          } catch (e) { broadcastErr = e.message; }
        }
      }
      resolve({ code, out: out.trim(), err: err.trim(), broadcastHex, broadcastErr, requests });
    });
  });
}

function boltzCosigner(secp, boltzKeys, keyOrder, tree, getPrevout, ourPub) {
  return (data) => {
    const tx = bitcoin.Transaction.fromHex(data.transaction);
    const m = new Musig(secp, boltzKeys, crypto.randomBytes(32), keyOrder);
    TaprootUtils.tweakMusig(m, tree.tree);
    m.aggregateNonces([[ourPub, Musig.parsePubNonce(data.pubNonce)]]);
    const { script, value } = getPrevout();
    m.initializeSession(tx.hashForWitnessV1(0, [script], [value], bitcoin.Transaction.SIGHASH_DEFAULT));
    const partial = m.signPartial();
    return { pubNonce: Buffer.from(m.getPublicNonce()).toString('hex'), partialSignature: Buffer.from(partial).toString('hex') };
  };
}

// keyForm 'decoy' puts a P2WSH output of the (public) tweaked key before the
// real lockup, which boltz-core's detectSwap would pick; the script is given
// the real vout and must spend it. 'decoy-wrong' gives it the decoy's vout:
// the script must refuse before any request (the harness checks requests).
async function claimCase(secp, mode, keyForm, boltzBroadcast) {
  const ours = ECPair.makeRandom(), boltz = ECPair.makeRandom();
  const preimage = crypto.randomBytes(32);
  const height = await rpc('getblockcount');
  const tree = reverseSwapTree(false, crypto.createHash('sha256').update(preimage).digest(), ours.publicKey, boltz.publicKey, height + 100);
  const order = [boltz.publicKey, ours.publicKey];
  const outKey = TaprootUtils.tweakMusig(new Musig(secp, boltz, crypto.randomBytes(32), order), tree.tree);
  const value = 200000;
  const script = bitcoin.payments.p2tr({ pubkey: outKey }).output;
  let lockupHex;
  if (keyForm === 'decoy' || keyForm === 'decoy-wrong') {
    const decoy = bitcoin.payments.p2wsh({ hash: crypto.createHash('sha256').update(outKey).digest(), network: net }).address;
    const lockupAddr = bitcoin.payments.p2tr({ pubkey: outKey, network: net }).address;
    lockupHex = await fundOrdered([[decoy, 1000], [lockupAddr, value]]);
  } else {
    lockupHex = await fund(outKey, value);
  }
  const real = voutOf(lockupHex, script);
  const lockupVout = keyForm === 'decoy-wrong' ? 0 : real.vout;
  const lockupValue = keyForm === 'decoy-wrong' ? 1000 : real.value;
  const dest = await rpc('getnewaddress', ['', 'bech32m'], 'w');
  const r = await runScript('boltz_claim.js', {
    swapId: 's', mode, network: 'regtest', preimage: preimage.toString('hex'),
    claimPrivateKey: ours.privateKey.toString('hex'), refundPublicKey: boltz.publicKey.toString('hex'),
    swapTree: SwapTreeSerializer.serializeSwapTree(tree), lockupTxHex: lockupHex, lockupVout, lockupValue,
    destinationAddress: dest, emitTxHexStdout: true,
  }, [['/claim', (d) => {
    if (d.preimage !== preimage.toString('hex')) throw new Error('bad preimage');
    return boltzCosigner(secp, boltz, order, tree, () => ({ script, value }), ours.publicKey)(d);
  }]], boltzBroadcast);
  if (keyForm === 'decoy' && r.broadcastHex) {
    const spent = bitcoin.Transaction.fromHex(r.broadcastHex).ins[0].index;
    if (spent !== real.vout) r.broadcastErr = `claim spent vout ${spent}, not the real lockup ${real.vout}`;
  }
  return r;
}

// keyForm 'xonly' passes Boltz's claim key as 32 bytes, as boltz_service
// does for rows whose key comes from the swap tree; the script must find the
// parity that matches the lockup.
async function refundCase(secp, mode, keyForm = 'compressed', boltzBroadcast = 'ok') {
  const ours = ECPair.makeRandom(), boltz = ECPair.makeRandom();
  const preimage = crypto.randomBytes(32);
  const height = await rpc('getblockcount');
  // Unilateral refund needs the timeout already reached. keyForm
  // 'boundary': the timeout is exactly the tip once the lockup is mined
  // (fund() mines one block), the first height the refund is valid at.
  const timeout = keyForm === 'boundary' ? height + 1 : mode === 'unilateral' ? height - 5 : height + 100;
  const tree = swapTree(false, crypto.createHash('sha256').update(preimage).digest(), boltz.publicKey, ours.publicKey, timeout);
  const order = [boltz.publicKey, ours.publicKey];
  const outKey = TaprootUtils.tweakMusig(new Musig(secp, boltz, crypto.randomBytes(32), order), tree.tree);
  const value = 200000;
  const lockupHex = await fund(outKey, value);
  const script = bitcoin.payments.p2tr({ pubkey: outKey }).output;
  const { vout: lockupVout, value: realValue } = voutOf(lockupHex, script);
  // keyForm 'novalue': no lockupValue; the script must refuse before any request.
  const lockupValue = keyForm === 'novalue' ? undefined : realValue;
  const dest = await rpc('getnewaddress', ['', 'bech32m'], 'w');
  return runScript('submarine_refund.js', {
    swapId: 's', mode, network: 'regtest', refundPrivateKey: ours.privateKey.toString('hex'),
    refundPublicKey: ours.publicKey.toString('hex'),
    claimPublicKey: (keyForm === 'xonly' ? boltz.publicKey.subarray(1) : boltz.publicKey).toString('hex'),
    swapTree: SwapTreeSerializer.serializeSwapTree(tree), lockupTxHex: lockupHex, lockupVout, lockupValue, refundAddress: dest,
    timeoutBlockHeight: timeout, currentBlockHeight: await rpc('getblockcount'), emitTxHexStdout: true,
  }, [['/refund', boltzCosigner(secp, boltz, order, tree, () => ({ script, value }), ours.publicKey)]], boltzBroadcast);
}

(async () => {
  const zkpInit = req('@vulpemventures/secp256k1-zkp');
  const secp = await (zkpInit.default || zkpInit)();
  console.log(`node ${process.version}`);
  let failed = 0;
  for (const [name, fn, mode, keyForm, boltzBroadcast = 'ok'] of [['claim', claimCase, 'cooperative'], ['claim', claimCase, 'unilateral'],
    ['refund', refundCase, 'cooperative'], ['refund', refundCase, 'unilateral'],
    ['refund-xonly', refundCase, 'cooperative', 'xonly'], ['refund-xonly', refundCase, 'unilateral', 'xonly'],
    ['claim-boltz-fail', claimCase, 'cooperative', undefined, 'fail'],
    ['claim-boltz-fakeid', claimCase, 'unilateral', undefined, 'fakeid'],
    ['refund-boltz-fail', refundCase, 'unilateral', 'compressed', 'fail'],
    ['refund-boltz-fakeid', refundCase, 'cooperative', 'compressed', 'fakeid'],
    ['claim-boltz-stall', claimCase, 'unilateral', undefined, 'stall'],
    ['refund-boltz-stall', refundCase, 'unilateral', 'compressed', 'stall'],
    ['claim-sign-only', claimCase, 'cooperative', undefined, 'none'],
    ['claim-sign-only', claimCase, 'unilateral', undefined, 'none'],
    ['refund-sign-only', refundCase, 'cooperative', 'compressed', 'none'],
    ['refund-sign-only', refundCase, 'unilateral', 'xonly', 'none'],
    ['refund-at-timeout', refundCase, 'unilateral', 'boundary'],
    ['refund-without-value-refused', refundCase, 'cooperative', 'novalue'],
    ['claim-decoy-first', claimCase, 'cooperative', 'decoy'],
    ['claim-decoy-first', claimCase, 'unilateral', 'decoy'],
    ['claim-decoy-vout-refused', claimCase, 'cooperative', 'decoy-wrong'],
    ['claim-decoy-vout-refused', claimCase, 'unilateral', 'decoy-wrong']]) {
    const r = await fn(secp, mode, keyForm, boltzBroadcast);
    const ok = keyForm === 'decoy-wrong'
      // Refused before any request: no preimage sent, nothing broadcast.
      ? r.code !== 0 && r.requests === 0 && !r.broadcastHex && /not the swap's Taproot output/.test(r.err)
      : keyForm === 'novalue'
        ? r.code !== 0 && r.requests === 0 && !r.broadcastHex && /not the undefined validated/.test(r.err)
        : r.code === 0 && r.broadcastHex && !r.broadcastErr;
    if (!ok) failed++;
    const v = r.broadcastHex ? bitcoin.Transaction.fromHex(r.broadcastHex) : null;
    console.log(`${ok ? 'PASS' : 'FAIL'} ${name}/${mode}: exit=${r.code}` +
      (v ? ` v${v.version} seq=${v.ins[0].sequence.toString(16)} locktime=${v.locktime}` : '') +
      (r.broadcastErr ? ` node: ${r.broadcastErr}` : '') + (r.code !== 0 ? ` stderr: ${r.err.slice(0, 300)}` : ''));
  }
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error('HARNESS ERROR', e); process.exit(2); });

# SPDX-License-Identifier: MIT
"""A failed swap fee quote is fetched again by itself.

The swap forms keep their submit button disabled until a quote for the
typed amount is on screen. A quote that failed (the swap service briefly
unreachable) used to stay failed until the amount was edited. Now the
dashboard asks again after ``SWAP_QUOTE_RETRY_MS`` while a swap dialog is
open, and shows a "retry" link next to the error.

The behaviour test runs dashboard.js under node with fake timers.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[2]
_JS = _REPO / "app/dashboard/static/dashboard.js"
_HTML = _REPO / "app/dashboard/templates/dashboard.html"

_HARNESS = r"""
const fs = require('fs');
const vm = require('vm');
let initCb = null, factory = null;
const timers = [];
const ctx = {
  document: { addEventListener: (ev, cb) => { if (ev === 'alpine:init') initCb = cb; } },
  Alpine: { data: (name, f) => { if (name === 'dashboard') factory = f; } },
  window: {}, console,
  setTimeout: (fn, ms) => { timers.push({ fn, ms }); return timers.length; },
  clearTimeout: (id) => { if (timers[id - 1]) timers[id - 1].fn = null; },
  Date, Math, Number, Boolean, Set, Map, Object, Promise, JSON, Array, String, Error,
};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), ctx);
initCb();
const d = factory();
const flush = () => new Promise((r) => setImmediate(r));
const pending = (ms) => timers.filter((t) => t.fn && t.ms === ms);
const fire = async (ms) => {
  for (const t of pending(ms)) { const fn = t.fn; t.fn = null; fn(); }
  await flush(); await flush();
};
(async () => {
  const out = {};
  let calls = 0;
  let fail = true;
  d.api = async () => {
    calls += 1;
    if (fail) throw new Error('swap service unreachable');
    return { total_fee_sats: 600, percentage_fee_sats: 250, miner_fee_sats: 350, fees_percentage: 0.25, provider_name: 'P' };
  };
  d.showColdStorage = true;
  d.coldBoltzAmount = 100000;
  await d.fetchSwapQuote(100000);
  out.errorShown = d.coldSwapQuoteError !== '';
  out.retryLinkShown = d.coldSwapQuoteRetryable;
  out.retryScheduled = pending(15000).length;
  // Still failing: it keeps asking while the dialog is open.
  await fire(15000);
  out.callsAfterFirstRetry = calls;
  out.retryScheduledAgain = pending(15000).length;
  // The service is back: the next timed retry gets the quote.
  fail = false;
  await fire(15000);
  out.callsAfterSecondRetry = calls;
  out.ready = d.swapQuoteReady(100000);
  out.errorAfter = d.coldSwapQuoteError;
  out.retryAfterSuccess = pending(15000).length;

  // Dialog closed: the timed retry does nothing.
  fail = true;
  d.swapQuote = d._emptySwapQuote();
  await d.fetchSwapQuote(200000);
  d.showColdStorage = false;
  const before = calls;
  await fire(15000);
  out.callsWhileClosed = calls - before;

  // The retry link asks at once.
  d.showColdStorage = true;
  fail = false;
  await d.fetchSwapQuote(300000).catch(() => {});
  fail = true;
  d.swapQuote = d._emptySwapQuote();
  await d.fetchSwapQuote(300000);
  fail = false;
  const beforeLink = calls;
  d.retrySwapQuote();
  await flush(); await flush();
  out.linkCalls = calls - beforeLink;
  out.linkReady = d.swapQuoteReady(300000);
  console.log(JSON.stringify(out));
})();
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_failed_quote_is_fetched_again_while_the_dialog_is_open(tmp_path) -> None:
    harness = tmp_path / "harness.js"
    harness.write_text(_HARNESS)
    proc = subprocess.run(["node", str(harness), str(_JS)], capture_output=True, text=True, check=True, timeout=60)
    out = json.loads(proc.stdout.strip().splitlines()[-1])
    assert out["errorShown"] is True
    assert out["retryLinkShown"] is True
    assert out["retryScheduled"] == 1
    assert out["callsAfterFirstRetry"] == 2
    assert out["retryScheduledAgain"] == 1
    assert out["callsAfterSecondRetry"] == 3
    assert out["ready"] is True
    assert out["errorAfter"] == ""
    assert out["retryAfterSuccess"] == 0
    assert out["callsWhileClosed"] == 0
    assert out["linkCalls"] == 1
    assert out["linkReady"] is True


def test_retry_link_in_each_swap_form() -> None:
    """Each swap form shows the link; CSP build: a bare method call and a
    getter, no inline statements."""
    html = _HTML.read_text(encoding="utf-8")
    for getter in ("coldSwapQuoteRetryable", "inboundSwapQuoteRetryable", "ciSwapQuoteRetryable"):
        assert f'x-show="{getter}" @click="retrySwapQuote()">retry</button>' in html

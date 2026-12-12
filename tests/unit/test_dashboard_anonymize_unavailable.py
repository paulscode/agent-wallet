# SPDX-License-Identifier: MIT
"""Anonymize unavailable: the wizard cannot start a session, and the tab
does not poll Anonymize's endpoints (they answer 503 with the reason the
banner already shows).

The behaviour test runs dashboard.js under node.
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
  clearTimeout: () => {},
  setInterval: (fn, ms) => { timers.push({ fn, ms }); return timers.length; },
  clearInterval: () => {},
  Date, Math, Number, Boolean, Set, Map, Object, Promise, JSON, Array, String, Error,
};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), ctx);
initCb();
const run = async (reason) => {
  const d = factory();
  const calls = [];
  d.api = async (method, path) => { calls.push(path); return { sessions: [{ id: 1, status: 'ln_holding' }] }; };
  d.anonymizeEnabled = true;
  d.anonymizeUnavailableReason = reason;
  d.activeTab = 'anonymize';
  await d.anonymizeFetchSessions();
  d.anonymizeStartSessionsPolling();
  d.anonymizeWizardOpenAndReset();
  await d.anonymizeFetchPolicy();
  await new Promise((r) => setImmediate(r));
  return {
    calls: calls.length,
    polling: d._isPolling('anonymizeSessions'),
    wizardOpen: d.anonymizeWizardOpen,
    disabled: d.anonymizeNewSessionDisabled,
  };
};
(async () => {
  const off = await run('operators.sig verification failed');
  const on = await run('');
  console.log(JSON.stringify({ off, on }));
})();
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_unavailable_anonymize_is_not_polled_and_cannot_start(tmp_path) -> None:
    harness = tmp_path / "harness.js"
    harness.write_text(_HARNESS)
    proc = subprocess.run(["node", str(harness), str(_JS)], capture_output=True, text=True, check=True, timeout=60)
    out = json.loads(proc.stdout.strip().splitlines()[-1])
    assert out["off"] == {"calls": 0, "polling": False, "wizardOpen": False, "disabled": True}
    # Available: the same calls reach the API and the wizard opens.
    assert out["on"]["calls"] >= 2
    assert out["on"]["polling"] is True
    assert out["on"]["wizardOpen"] is True
    assert out["on"]["disabled"] is False


def test_new_session_button_is_disabled_by_a_getter() -> None:
    """CSP build: a bare getter, no inline statements or dotted access."""
    html = _HTML.read_text(encoding="utf-8")
    assert ':disabled="anonymizeNewSessionDisabled"' in html

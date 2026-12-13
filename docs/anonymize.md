# Anonymize — forward-anonymity sessions

> **Lawful use only.** This privacy feature is provided for lawful
> financial-privacy purposes. Mixing and coinjoin-style techniques may be
> regulated or restricted in some jurisdictions, and you are solely responsible
> for ensuring your use complies with all applicable laws. See the
> [DISCLAIMER](../DISCLAIMER.md).

The **Anonymize** feature produces a base-layer UTXO at a
user-supplied destination address with materially improved forward
anonymity relative to the chosen input. Sources may be the on-chain
wallet, Lightning channels, or an external deposit; all on-chain
sources are mandatorily normalised to the Lightning side via a
submarine swap (made through a swap service, see [swaps.md](swaps.md))
before any mixing hop runs.

The multi-hop pipeline composes from: Lightning self-routing,
reverse swaps through a swap service, and an optional private-channel ephemeral hop
(`priv_channel`). Score tiers are `weak` / `moderate` / `strong`.
With the swap providers in the shipped registry, every session is capped
at `moderate` today, Lightning sources included: neither provider attests
enough swap volume (see [Score tiers](#score-tiers)). On-chain sources
are capped at `moderate` in any case.

This guide focuses on **what operators need to do** to deploy and
run the feature. Per-reason recovery steps for sessions stuck in
`awaiting_reconciliation` are split out into a dedicated
[troubleshooting guide](anonymize_troubleshooting.md). The
operator-diversity threat model and registry rationale live in
[`anonymize_operator_diversity.md`](anonymize_operator_diversity.md).

## Contents

- [How a session flows](#how-a-session-flows)
- [Score tiers](#score-tiers)
- [Quick start](#quick-start)
- [Staged adoption](#staged-adoption)
- [Operator registry](#operator-registry)
- [BIP-353 destinations](#bip-353-destinations)
- [BOLT 12 deposit acceptance](#bolt-12-deposit-acceptance)
- [Step-up re-auth for overrides](#step-up-re-auth-for-overrides)
- [Operator runbook](#operator-runbook)
- [Security posture](#security-posture)

---

## How a session flows

At a high level, every anonymize session normalises its input onto
Lightning, runs one or more mixing hops, then exits to the
destination:

```
  source ──► (submarine swap, if on-chain) ──► LN
                                                │
                                                ▼
                                   (optional priv_channel hop)
                                                │
                                                ▼
                                          reverse swap
                                                │
                                                ▼
                                  destination address (on-chain)
                                              or
                                       BOLT 12 / BIP-353 exit
```

Each hop runs as an idempotent step machine under a per-session
control loop. Sessions are persisted, survive restarts, and emit
an append-only audit-log row per state transition.

The dashboard exposes three source kinds:

- **`onchain-self`** — UTXO already in the wallet's on-chain account.
- **`lightning-self`** — outbound balance on a channel the wallet owns.
- **`ext-lightning`** — external Lightning deposit via a one-shot
  BOLT 11 invoice or per-session BOLT 12 offer (with optional
  BIP-353 handle).

## Score tiers

The wizard advertises an **advisory tier** at quote time, computed
from the pipeline that will run. The scorer adds points for what the
session does, turns them into a tier, then applies hard caps; the
lowest cap wins.

Points: a Lightning source +3 (no on-chain entry), an external
on-chain source +1, the `ln_self_pay` hop +1, the `priv_channel` hop
+2, an exit delay of at least 1 hour +1, an inter-leg delay of at
least 6 hours (on-chain sources) +1, a cooperative-only claim +1, a
binned amount +1, distinct submarine and reverse operators +1, and
Tor exits in distinct networks (ASNs) +1.

| Tier | What it takes |
|---|---|
| `weak` | Fewer than 3 points, or any `weak` cap: an un-binned amount, a public chain backend, exact audit logs, a plain BOLT 11 external deposit, non-onion endpoints, and similar. |
| `moderate` | 3 to 5 points, or any `moderate` cap. Every on-chain source is capped here (see below). With the shipped registry every Lightning source is too (see [The reverse operator's volume](#the-reverse-operators-volume)). |
| `strong` | 6 or more points and no cap. A Lightning source with the default binning, exit delay and cooperative claim has the points, but no session reaches `strong` until a reverse operator attests enough volume. |

The quote lists every cap that applied, so the user sees why before
committing. If the operator registry doesn't have enough diverse
operators available at quote time, that is one of the caps.

### The reverse operator's volume

The reverse operator is the one that pays your destination, so its
records hold the destination address. Your session hides among that
operator's other swaps, so the scorer caps every session at `moderate`
when the reverse operator's attested 24 hour swap volume
(`attested_min_24h_volume_satoshis` in the registry) is below 100 times
the bin (`ANONYMIZE_OPERATOR_MIN_VOLUME_MULTIPLE`). An operator that
attests no volume counts as zero.

In the shipped registry SATS Routing attests no volume and Middle Way
attests 2,000,000 sats, while the smallest bin (100,000 sats) needs
10,000,000. So every session is capped at `moderate` today, whichever
operator takes the reverse leg and whatever the source; the quote says
so in its notes. A Lightning source can reach `strong` once a reverse
operator attests at least 100 times its bin (a registry update, not a
setting on your side).

### On-chain sources are capped at `moderate`

For an on-chain source the wallet already:

- **bins the amount.** A session moves one of a fixed set of amounts,
  so an entry and an exit can only be matched to "the same bin", not
  to an exact amount;
- **delays the legs.** 6 to 48 hours (uniform) pass between the
  submarine leg and the reverse leg, plus a 1 to 6 hour exit delay;
- **splits the operators.** The submarine and reverse legs go to
  different operators, so neither alone sees both ends.

What remains is the cap note the quote shows: "An on-chain entry and
exit are the same amount bin within a few days. Anyone who sees both
can narrow your session to the other sessions of that size in that
window." When the operators are small, that is a set of only a few
sessions, so `moderate` is the honest label. While fewer than three
operators are enabled for new swaps, a second cap holds on-chain
sources at `moderate` as well. A registry entry that is disabled for
new swaps (Boltz today) does not count. The current registry enables
two (SATS Routing and Middle Way), so this cap applies. A Lightning
source has no on-chain entry, so these caps do not apply to it.

### Amount bins and live limits

The default bins are 100,000, 250,000, 500,000, 1,000,000 and
2,000,000 sats (`ANONYMIZE_AMOUNT_BINS_SAT`; 50,000 and 5,000,000 were
dropped). A bin is offered only when the enabled operators' live limits
fit it: a Lightning source needs one reverse operator that takes the
bin; an on-chain source needs two different operators that can each
take either leg, so which of them gets the reverse leg (and sees the
destination) is random. Without live limits cached for an operator,
only bins inside the default range count for it; the quote endpoint
applies the same rule to a typed amount or an API call. `GET /dashboard/api/anonymize/policy`
returns `amount_bins_sat` (bins usable by Lightning sources) and
`onchain_amount_bins_sat` (bins usable by on-chain sources); the
wizard's amount chips follow the source you pick.

### Chain backend and the tier cap

Tiers above `weak` require a **private** chain backend. A self-hosted
Electrum/Electrs (`LND_ELECTRUM_URL`, including an `.onion`) qualifies and
carries no cap. A **public** backend (e.g. a remote Mempool HTTP endpoint
that can observe every address/tx the wallet looks up) must be opted into
with `ANONYMIZE_ALLOW_PUBLIC_CHAIN_BACKEND=true` and caps the session at
`weak` — that operator can correlate your chain queries.

A **co-resident / private-network** backend (loopback, RFC1918, or a
non-public hostname such as `electrs.embassy` / `fulcrum.startos`) is a
different case: the query never leaves the host, so there is no third-party
observer to leak to. Set `ANONYMIZE_TRUSTED_LOCAL_CHAIN_BACKEND=true` to
exempt such a backend from the onion-only egress gate **without** the tier
cap. The opt-in is honored only when *every* configured chain host is
actually local — it is ignored on a genuinely public backend, so it cannot
be used to relax a remote endpoint by mistake. The privacy-critical swap
legs are unaffected and still must go to the operators' `.onion` URLs.

---

## Quick start

Minimum production configuration for the default tier
(Lightning source, `priv_channel` hop):

```ini
ANONYMIZE_ENABLED=true
ANONYMIZE_REQUIRE_TOR=true

# Fernet bundle for at-rest destination address + claim_tx_hex.
FERNET_KEYS=<key1>,<key2>

# Separate seed for decoy outputs.
ANONYMIZE_DECOY_SEED_FERNET=<bundle>
ANONYMIZE_DECOY_SEED_ACCOUNT_KEY=<32+ random bytes, base64>

# Step-up re-auth nonces for refund / decoy spend overrides.
ANONYMIZE_STEPUP_COOKIE_HMAC_KEY_FERNET=<bundle>

# Pin the project release-key fingerprint(s) for the operator registry.
ANONYMIZE_REGISTRY_RELEASE_KEY_FINGERPRINTS=<fp1>,<fp2>
```

## Staged adoption

Each major capability is opt-in via its own knob so operators can
stage adoption without re-rolling their base configuration:

| Knob | Default | Enables |
|---|---|---|
| `ANONYMIZE_ENABLED` | `false` | The whole feature. |
| `ANONYMIZE_REGISTRY_REQUIRE_THRESHOLD_SIG` | `false` | k-of-n operator-registry signatures. |
| `ANONYMIZE_REFUSE_DECOY_OVERRIDE_SPENDS` | `false` | Hard-refuse decoy override spends (recommended once a deployment has matured). |
| `ANONYMIZE_REFUSE_REFUND_OVERRIDE_SPENDS` | `false` | Hard-refuse refund override spends. |

---

## Operator registry

`app/services/anonymize/operators.json` is the curated list of
swap operators (swap services running the Boltz backend) that both
Anonymize and the wallet's own swaps use. Only entries with
`enabled_for_new_swaps: true` take part in new sessions; today those
are SATS Routing (`satsrouting`) and Middle Way (`middleway`). Boltz
(`boltz-canonical`) stays in the list, disabled, so existing swaps made
with it keep working. Eldamar has been removed. No operator is a
hardcoded default for either leg. For an on-chain source, two
different operators that can each take either leg for the bin are
chosen, and which of them takes the reverse leg (and so sees the
destination) is random. For a Lightning source there is only the reverse
leg, and it goes to the first enabled operator, in registry order, whose
live limits fit the bin.
See [swaps.md](swaps.md) for the entry format.

The registry is trusted when its detached signature verifies against a
pinned fingerprint in `ANONYMIZE_REGISTRY_RELEASE_KEY_FINGERPRINTS`
(comma-separated; rotation is supported by pinning the old + new
fingerprints simultaneously). When it does not verify, the wallet
still starts but Anonymize stays unavailable (its endpoints answer 503
with the reason), and only its recovery sweeps keep running so funds
already in a session are not stranded. `SWAP_PROVIDERS_OVERRIDE` (a JSON list in the same
format) replaces the signed registry; the wallet logs it at startup.

For the threat-model rationale behind why operator diversity
matters, how the default chain is composed, and how to vet a
third-party operator, see
[`anonymize_operator_diversity.md`](anonymize_operator_diversity.md).

### Threshold-signed registry (recommended for mature deployments)

Operators are encouraged to flip
`ANONYMIZE_REGISTRY_REQUIRE_THRESHOLD_SIG=true` and require **k
distinct maintainer fingerprints** to have a verifying signature
before the registry loads. This defends against a single
compromised maintainer credential.

```ini
ANONYMIZE_REGISTRY_REQUIRE_THRESHOLD_SIG=true
ANONYMIZE_REGISTRY_THRESHOLD_K=2
ANONYMIZE_REGISTRY_THRESHOLD_SIG_PATHS=app/services/anonymize/operators.sig.maint-1,app/services/anonymize/operators.sig.maint-2
ANONYMIZE_REGISTRY_RELEASE_KEY_FINGERPRINTS=<fp-primary>,<fp-maint-1>,<fp-maint-2>
```

A single maintainer who submits two signatures under the same key
only counts **once** — that's what makes k-of-n meaningful. The
loader refuses configurations where `k` exceeds the number of
pinned fingerprints. Flipping the flag back to `false` reverts to
single-signature mode without re-rolling signatures.

A `RegistrySignatureError` at startup with the message
`threshold-signed registry requires k=K distinct verifying
fingerprints, found N` means the deployed signatures do not yet
meet the threshold.

---

## BIP-353 destinations

The wizard's destination field accepts both raw Bitcoin addresses
and BIP-353-style handles (``user@domain``). The handle is
resolved at quote time via DoH-over-Tor through a dedicated
``bip353_dns`` listener that is never shared with the swap operators or
chain-backend traffic.

| Setting | Default | Role |
|---|---|---|
| `ANONYMIZE_BIP353_DOH_ENDPOINT` | `https://dns.mullvad.net/dns-query` | Tor-routable DoH provider. Must be a non-logging provider; Mullvad and Quad9 are the supported defaults. |
| `ANONYMIZE_BIP353_CACHE_MIN_TTL_S` | `86400` (24 h) | Floor for per-handle cache TTL. Even when the DNSSEC record advertises shorter, the wallet caches for at least this long so repeat-lookup-as-confirmation cannot trigger fresh DNS egress per session. The published TTL caps cache lifetime at 7 days. |

The resolver refuses DoH answers that don't carry the DNSSEC ``AD``
(Authenticated Data) flag — an upstream that doesn't validate
could forge any ``user@domain`` → offer mapping. All
resolver-internal errors (NXDOMAIN, DNSSEC fail, multiple TXT
records, malformed BIP-21 URI) surface as the same generic
``destination_rejected`` shape so a probing payer cannot
distinguish sub-failures.

### Resolution outcomes

The published TXT record content is a BIP-21 URI:
``bitcoin:<address>?lno=<offer>&lightning=<bolt11>``. The
anonymize stack chooses an exit primitive based on what's present:

| Published handle | Outcome |
|---|---|
| `bitcoin:bc1q...` (with or without `lno=` / `lightning=`) | The on-chain handle is validated through the standard address gate and feeds the reverse-swap exit. |
| `bitcoin:?lno=lno1...` (BOLT 12 offer only, no on-chain fallback) | The session terminates via the ``bolt12_pay`` exit hop, paying the offer through the wallet's BOLT 12 outbound subsystem. **LN-source pipelines only.** |
| `bitcoin:?lightning=lnbc...` (BOLT 11 only) | **Refused** — a BOLT 11 invoice's sub-hour expiry cannot survive a meaningful mixing dwell. |

The SPA renders the resolved address-or-offer as a confirmation
step before the user commits to the quote.

### Choosing a DoH provider

Mullvad's `dns.mullvad.net/dns-query` is the default for
consistency with the wallet's Tor-only egress policy. Any
override must:

- Respond with `application/dns-message` (RFC 8484 wire format);
  the resolver refuses HTML / JSON responses.
- Perform upstream DNSSEC validation and set ``AD=1`` on
  validated answers.
- Be reachable over Tor.

Examples that meet all three: Mullvad
(`https://dns.mullvad.net/dns-query`), Quad9
(`https://dns.quad9.net/dns-query`).

---

## BOLT 12 deposit acceptance

The wizard's ``ext-lightning`` source kind admits two deposit modes:

* **BOLT 11** (default) — the wallet mints a single-use blinded
  payment-request when the session is created. The depositor's
  wallet pays the invoice once.
* **BOLT 12** — the wallet mints a **per-session BOLT 12 offer**.
  The depositor's wallet sends an ``invoice_request`` to the
  offer's blinded paths; the wallet signs an invoice for the fixed
  session amount and LND settles it. Optionally also publishes a
  **BIP-353 handle** the depositor can paste into a wallet that
  supports ``user@domain`` resolution.

| Setting | Default | Role |
|---|---|---|
| `ANONYMIZE_EXT_LIGHTNING_DEPOSIT_METHOD` | `bolt11` | Operator-wide default. Per-quote override via the ``deposit_method`` field on ``POST /anonymize/quote``. |
| `ANONYMIZE_BIP353_DEPOSIT_DOMAIN` | (unset) | Parent domain for per-session BIP-353 handles (``<random-subdomain>@<domain>``). Leaving this unset suppresses handle generation; the BOLT 12 offer is still issued. |

### Publishing the BIP-353 handle

The wallet emits an RFC 1035 zone-file fragment in the
session-create response but does **not** push it to any DNS host
— operators are responsible for the publishing path. A wallet
that auto-pushed records to a third-party DNS API would leak the
wallet's liveness to that provider on every session. Sample:

```
xa3kz7p9w2qf.user._bitcoin-payment.wallet.example.com. 3600 IN TXT "bitcoin:?lno=lno1..."
```

Until the record is served, depositors can still pay the BOLT 12
offer directly.

### Threat-model notes

- BOLT 11 + BOLT 12 deposit modes are mutually exclusive on a
  given session. Accepting both at once would let an attacker
  race payments across two listeners.
- The BIP-353 ``user`` portion is 48 bits of random entropy per
  session so live handles cannot be enumerated. Operators that
  publish a wildcard or short handle defeat this property.
- BOLT 12 deposit sessions require both the BOLT 12 inbound
  responder and the recurring reconciliation sweep to be running
  (both ship in the default Celery task config). Deployments with
  `BOLT12_DISABLED=true` should prefer the BOLT 11 deposit
  method.

---

## Step-up re-auth for overrides

The dashboard's spend-override flow (used to spend a refund UTXO
or a decoy output on a session that has otherwise concluded) is
gated on a **fresh server-issued step-up nonce** — single-use and
bound to the caller's session and the specific override scope — that
the client echoes back to confirm the action. It is a deliberate
confirmation step on top of the session's existing authentication and
CSRF protection, not an independent second factor.

- `POST /anonymize/stepup/issue` — issues a nonce scoped to either
  `anonymize_decoy_spend_override` or `anonymize_refund_spend_override`.
- `POST /anonymize/sessions/{id}/spend-override` — verifies the
  nonce (single-use, TTL-bounded) and records an audit event.

`ANONYMIZE_STEPUP_NONCE_TTL_S` (default 60 s) bounds replay; rate
limits and lockouts defend against brute-forcing or replay of
stale nonces. After
`ANONYMIZE_STEPUP_NONCE_VERIFY_RATE_LIMIT_PER_MIN` failed
verifications under one cookie, the cookie is locked out of the
override path for `ANONYMIZE_STEPUP_NONCE_VERIFY_LOCKOUT_S`. The
lockout is per-cookie-HMAC (not per-IP), so a hostile client
can't lock out a legitimate operator on the same network.

Mature deployments are encouraged to flip
`ANONYMIZE_REFUSE_{DECOY,REFUND}_OVERRIDE_SPENDS=true` so the
override path is **hard-refused** even with a valid nonce — the
operator must consolidate decoy/refund UTXOs through a separate
non-anonymize payment instead.

---

## Operator runbook

### Backup envelope discipline

Two independent secrets must be backed up in
**separately-labelled envelopes**:

1. **Primary LND wallet seed**: the existing wallet's BIP-39 seed.
2. **`ANONYMIZE_DECOY_SEED_FERNET`**: the decoy-output seed.

Mixing them up is the primary operational risk. Each envelope should
call out its purpose + its associated config knob name, and the recovery
procedure should walk an operator through restoring **only one**
seed without contaminating the others.

### Per-call-site Tor isolation

Each call site (submarine swap operator, reverse swap operator, chain backend,
BIP-353 DNS, quote-cache refresh) uses its own Tor SOCKS listener
(`ANONYMIZE_TOR_SOCKS_PORTS`), distinct from LND traffic, so its
circuit identity stays uncorrelated with the wallet's other egress.

### Sessions stuck in `awaiting_reconciliation`

When a session lands in `awaiting_reconciliation`, the wallet's
auto-retry loop decides whether to retry, escalate, or wait for
operator action based on the **reason code** persisted on the
row. See the dedicated
[troubleshooting guide](anonymize_troubleshooting.md) for the
per-reason decision tree.

---

## Security posture

Key points operators must understand:

- The wallet delivers **forward anonymity**, not full
  unlinkability between the chosen input and the produced output.
- The pipeline does **not** defeat a global passive adversary
  watching all of LN + chain + the swap operators simultaneously.
- Coinjoin / payjoin are **out of scope**: there is no
  production-grade two-party coinjoin protocol that fits a
  single-sig, LND-only daemon. The wallet leans on LN + swaps
  instead.
- Operator-attested 24 h volumes published in the registry are
  not cryptographically verified — community audit is the
  mitigation.

For the operator-diversity threat model and the rationale behind
the default operator chain, see
[`anonymize_operator_diversity.md`](anonymize_operator_diversity.md).

---

## Pointers

- Operator diversity & registry vetting: [`anonymize_operator_diversity.md`](anonymize_operator_diversity.md)
- Troubleshooting `awaiting_reconciliation`: [`anonymize_troubleshooting.md`](anonymize_troubleshooting.md)
- Swaps and swap services (cold-storage sweeps, provider list): [`swaps.md`](swaps.md)
- BOLT 12 subsystem: [`bolt12.md`](bolt12.md)
- API-key model: [`api-keys.md`](api-keys.md)
- Chain backend (Bitcoin side): [`electrs.md`](electrs.md)
- Tor operator runbook: [`operator_tor_runbook.md`](operator_tor_runbook.md)

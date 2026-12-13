# Swaps and swap services

The wallet moves sats between Lightning and on-chain Bitcoin with
**swaps** made through a **swap service**. Cold Storage (Lightning to a
cold address), Add Receive Capacity, Open Inbound on a channel, and the
two swap legs of Anonymize all use them.

Every swap service the wallet knows runs the Boltz backend (API v2), so
the wallet talks to each of them the same way. None of them takes
custody of your funds: a swap locks the funds in a Taproot output that
the wallet can claim or refund on its own, without the service.

A reverse swap (Lightning to on-chain) goes like this:

1. The wallet generates a fresh preimage and claim keypair.
2. The swap service returns a hold invoice plus a Taproot lockup script.
3. The wallet pays the invoice over Lightning.
4. The swap service publishes a lockup transaction to that address.
5. Once the lockup has at least one confirmation, the wallet co-signs a
   cooperative Musig2 claim with the swap service (or, if the service does
   not cooperate, spends the script path itself) and sweeps the funds to
   your destination address. The cooperative claim hands the service the
   preimage, which settles our Lightning payment, so it waits for the
   lockup to be in a block: an unconfirmed lockup could be replaced
   (RBF) after the payment settles. Reverse swaps are only accepted with at
   least 24 blocks to their timeout, so there is room for that wait.
   The service sees the preimage before it co-signs, so it could take the
   payment and refuse. The wallet therefore asks for the cooperative claim
   only with at least `BOLTZ_CLAIM_MIN_BLOCKS_LEFT` blocks (default 12)
   left before the timeout; closer than that it claims by the script path.
   After a cooperative attempt that did not give it its claim, the wallet
   claims by the script path straight away, and keeps trying while the
   lockup is unspent, whatever the service reports. With fewer than 3
   blocks left (or past the timeout) and the preimage never sent, it does
   not claim: the service can refund, and the payment comes back.

The wallet can claim the lockup with its preimage, without the swap
service, any time before the swap's timeout block. After the timeout
the swap service can refund itself.

---

## The swap services

| Id                | Name         | New swaps | Notes |
| ----------------- | ------------ | --------- | ----- |
| `satsrouting`     | SATS Routing | yes, tried first  | Reverse limits about 2,000 to 2,000,000 sats, 0.7% fee. |
| `middleway`       | Middle Way   | yes, tried second | Reverse limits about 100,000 to 10,000,000 sats, 0.59% fee. |
| `boltz-canonical` | Boltz        | no        | Known only so existing swaps made with Boltz keep working. |

Eldamar has been removed from the list. A swap made with it earlier
still goes to Eldamar (see below).

The limits and fees above are what the services published when this
page was written. The wallet always uses each service's **live** limits
and fees, read from its pair-info endpoint; they change without notice
and are much smaller than the 25,000 to 25,000,000 sats Boltz used to
accept.

### Which service a new swap uses

For a new swap the wallet walks the services that are enabled for new
swaps and support the direction (`reverse` for Lightning to on-chain,
`submarine` for on-chain to Lightning), in registry order. It skips a
service that does not answer (each gets 10 seconds; one that did not
answer is left out for a minute before it is asked again), and a service
whose live limits do not fit the amount, and uses the first one left. If none fits, the swap is
refused with a message that gives the limit, for example "Amount
12,000,000 sats is above the largest swap the swap services accept
right now (10,000,000 sats)." An amount that falls between two
services' ranges is refused with each service's range.

The service for an amount is the first enabled service, in registry
order, whose live limits fit the amount and whose fees pass the fee
ceilings. Two rules keep the fee within what you agreed to:

- **Fee ceilings.** A service whose live percentage fee is above
  `SWAP_MAX_FEE_PERCENT` (default 1.5), or whose miner fees (lockup plus
  claim) are above `SWAP_MAX_MINER_FEE_SATS` (default 25,000), is never
  used for a new swap, and its fees are not shown. The total fee for the
  amount (percentage plus miner fees) must be within
  `SWAP_MAX_FEE_PERCENT` of the amount plus `SWAP_MAX_MINER_FEE_SATS`,
  and so must the swap the service creates (the invoice less the
  on-chain amount), or the swap is refused before anything is paid.
  Every number a service sends must be a finite, non-negative number.
- **No higher fee than shown.** The dashboard asks for a quote for the
  amount (`GET /dashboard/api/cold-storage/fees?amount_sats=N`) and shows
  that service's name, its fee (percentage fee plus its lockup miner
  fee, `provider_fee_sats`) and, separately, the wallet's own estimate of
  its claim transaction (`claim_fee_estimate_sats`), which is paid from
  the locked-up coins. The total shown (`total_fee_sats`) is the two
  together. The dashboard sends that total (`max_total_fee_sats`) and the
  claim estimate (`claim_fee_estimate_sats`) with the swap. The wallet
  then skips any service whose own fee for the amount is above the total
  less the claim estimate (failover goes on to the next service only
  within that bound), and refuses a created swap whose invoice less
  on-chain amount is above it, before paying. The service's declared
  claim fee is not part of what it may keep: the claim is the wallet's
  own transaction. A client that sends no claim estimate gets the
  wallet's current one taken off. When no service qualifies, the swap is
  refused with the reason (the limits, or the fee shown). Swaps nobody
  sees a fee for (the channel bootstrap's drains and seed swaps) carry a
  bound too: 1.5 times an estimate for the amount (the percentage fee of
  the service quoted for it, at most `SWAP_MAX_FEE_PERCENT`, plus both
  on-chain legs at the chain backend's fastest feerate, clamped, at
  least 1,500 sats, with that miner part at most
  `SWAP_MAX_MINER_FEE_SATS`), never above the ceilings.

The dashboard reads the limits from `GET /dashboard/api/cold-storage/fees`:
`min` is the smallest minimum and `max` the largest maximum across the
enabled services that answer, and `providers` lists each one with its
own limits and fee. The fee breakdown shows the quote for the amount
typed (the service that takes it and its total fee). The REST API has the
same quote (`GET /v1/cold-storage/fees?amount_sats=N`, and
`max_total_fee_sats` on `POST /v1/cold-storage/initiate`). The dashboard has no built-in
limits: until that response arrives it says the limits are loading, and
it does not let you start a swap.

### A swap stays with its service

Every swap row records the service it was made with (`provider_id` and
the URL used). Status, claim and refund calls for that swap always go
to that service, whatever the registry says now. The swap list and
detail responses include `provider_id` and `provider_name`, and the
dashboard shows the name on each swap.

Swaps made before services were recorded are recorded as Boltz
(`boltz-canonical`), which is the service they were made with.

---

## The provider registry

The list of swap services lives in
[`app/services/anonymize/operators.json`](../app/services/anonymize/operators.json).
The wallet's own swaps and Anonymize share it. It is trusted only when
its detached signature (`operators.sig.asc` or `operators.sig`) verifies against the pinned
release key.

Each entry has these fields:

| Field | Meaning |
| ----- | ------- |
| `operator_id` | Stable id, recorded on every swap row. |
| `display_name` | Name shown to users. |
| `onion` | Onion URL of the service's API v2 root (used through Tor). Required in the signed registry; optional in `SWAP_PROVIDERS_OVERRIDE` when `clearnet_fallback` is set. |
| `clearnet_fallback` | Clearnet URL of the same API, used without Tor, or with `BOLTZ_FALLBACK_CLEARNET=true` when Tor fails. |
| `public_key_hex` | Operator public key (may be empty; optional in the override). |
| `attested_min_24h_volume_satoshis` | Attested minimum daily volume. |
| `last_audit_date` | Date of the last review of the entry. |
| `enabled_for_new_swaps` | `false` keeps the service known for existing swaps only. |
| `directions` | `["reverse", "submarine"]` or a subset. |

### SWAP_PROVIDERS_OVERRIDE

`SWAP_PROVIDERS_OVERRIDE` replaces the signed registry. It is a JSON
list in the same format as `operators.json`. When it is set the signed
file is not read, and the wallet logs a warning at startup that names
the services it uses. It is meant for installs that run their own
swap service, and for development before a registry change is signed.

Every field is type-checked; an override with a field of the wrong type
is refused as a whole (the wallet then makes no new swaps and logs why).
An override entry may leave out `onion` when it has a
`clearnet_fallback`, for example a self-hosted regtest backend reached
without Tor (`BOLTZ_USE_TOR=false`):

```bash
SWAP_PROVIDERS_OVERRIDE='[{"operator_id":"local","display_name":"Local Boltz","clearnet_fallback":"http://boltz-backend:9001/v2"}]'
```

A full entry looks like this:

```bash
SWAP_PROVIDERS_OVERRIDE='[{"operator_id":"myboltz","display_name":"My Boltz","onion":"http://example...onion/v2","clearnet_fallback":"https://boltz.example.com/v2","public_key_hex":"","attested_min_24h_volume_satoshis":0,"last_audit_date":"2026-12-12","enabled_for_new_swaps":true,"directions":["reverse","submarine"]}]'
```

At startup the wallet logs one line saying where the services come
from (the signed registry or the override) and which ones are disabled.

### Testnet, signet and regtest

The signed registry lists mainnet services. On any other
`BITCOIN_NETWORK` it offers no service for new swaps: the wallet makes
new swaps only with services listed in `SWAP_PROVIDERS_OVERRIDE`, and
features that need a swap say "No swap service is available for new
swaps on regtest". Existing swaps still go to their own service.

### When the registry does not verify

If `operators.json` fails its signature check and no override is set:

- the wallet makes **no new swaps** (Cold Storage, Add Receive Capacity
  and Open Inbound say "No swap service is available for new swaps"),
- Anonymize stays off (a list that does not verify may have been
  tampered with): its endpoints answer 503 with the reason and the
  Anonymize tab shows it. The rest of the wallet keeps running (swap
  recovery, the swap lockup banner and refunds, payments),
- existing swaps keep going to their own service; one created but not
  yet paid waits, neither paid nor cancelled, while the wallet keeps
  asking. If the list still does not verify after about 14 hours (the
  swap task's retries), the swap is marked failed. Nothing was paid, so
  nothing is lost; make a new swap once the list verifies.

The startup log says so at error level. Setting
`SWAP_PROVIDERS_OVERRIDE` replaces the signed list, so both work again.

While Anonymize is off because its startup check failed, its in-flight
sessions are not driven (fix the registry or the override and restart
the wallet), and a paid reverse swap that is not claimed by its timeout
has its Lightning payment fail back to you then.

---

## Where to use it

### Dashboard

**Wallet → Cold storage → Lightning**. Enter an amount and a
destination address; the dashboard shows the fee breakdown (swap
service percentage fee plus miner fees for lockup and claim) and the
live limits. Submitting starts the swap; the progress view names the
service ("Swap initiated with SATS Routing") and the recent swaps list
shows the service of each swap.

The dashboard uses a single **sentinel API key** for every
operator-initiated swap (see [api-keys.md](api-keys.md)). All swaps
are visible to any authenticated dashboard user; there is no
per-user filtering on the dashboard surface.

### REST API

Under `/api/v1/cold-storage` (see [`app/api/cold_storage.py`](../app/api/cold_storage.py)):

| Method | Path                              | Scope     | Purpose |
| ------ | --------------------------------- | --------- | ------- |
| `GET`  | `/cold-storage/fees`              | read      | Live pair info: percentage fee, lockup and claim miner fees, min/max amounts, Tor status |
| `POST` | `/cold-storage/initiate`          | **admin** | Start a swap. Body: `amount_sats`, `destination_address`, `routing_fee_limit_percent` |
| `GET`  | `/cold-storage/swaps`             | read      | List recent swaps owned by the calling key |
| `GET`  | `/cold-storage/swaps/{id}`        | read      | Single swap, augmented with `claim_confirmations`, `current_block_height`, `blocks_until_timeout` when the chain backend is reachable |
| `POST` | `/cold-storage/swaps/{id}/cancel` | **admin** | Cancel a swap that has not yet paid the swap service's invoice |

REST swaps are owned by the calling API key: `GET /swaps` and
`/swaps/{id}` only return swaps initiated by that key.

---

## Lifecycle

`SwapStatus` (see [`app/models/boltz_swap.py`](../app/models/boltz_swap.py))
transitions through these states. Every transition is appended to
`status_history` on the swap row for forensics:

| State            | Meaning |
| ---------------- | ------- |
| `created`        | The swap service accepted the swap; hold invoice and lockup details persisted. |
| `paying_invoice` | Celery worker has called LND `SendPaymentV2` on the hold invoice. |
| `invoice_paid`   | Lightning HTLC settled into the swap service, which now owes us the lockup TX. |
| `claiming`       | Lockup TX seen on-chain; the cooperative Musig2 claim runs once it has a confirmation. |
| `claimed`        | Claim TX broadcast. |
| `completed`      | Claim TX has at least 3 confirmations. Funds are in your destination address. |
| `failed`         | Unrecoverable error; see `error_message` and the audit chain. |
| `cancelled`      | Operator cancelled before invoice payment, or the swap service timed out before lockup. |
| `refunded`       | The swap service took its lockup back and your LND shows the Lightning payment failed back (or was never made). |

The swap service's own status never ends a swap on its own. When it
reports the payment settled and no claim of the wallet is on record, the
wallet checks the lockup on its chain backend: unspent, it claims it
(by the usual rules, unless the preimage is already out; a lockup
re-broadcast under a new txid is found at the lockup address); spent, it
asks its chain backend which transaction spent the lockup output. If
that pays the destination it is the wallet's own claim, which it records
(also after the claim's output was spent onward), and the swap completes
once that claim has 3 confirmations. If the spender pays elsewhere and
LND shows the payment succeeded, the swap fails with "The
swap service took your Lightning payment ..." and a
`swap_provider_kept_payment` alert. If it cannot be found, the wallet
waits. When the service reports a refund, or fails or expires a swap
whose lockup the wallet saw, the wallet asks LND about its payment (by
hash): failed means the payment came back; succeeded means the service
had the preimage, and the swap fails with the same message and alert
unless the lockup can still be claimed.

A recorded claim is checked against the chain the same way whatever the
service reports, "settled" included: the swap completes only once the
claim has 3 confirmations, since a service can settle on seeing the claim
in the mempool and then replace it with its refund near the timeout. A
claim that left the mempool while the lockup is confirmed and unspent, or
whose lockup a reorg replaced with another lockup at the same address, is
made again by the script path. With no record of the lockup, only an
output of at least the swap's amount counts as the lockup; with nothing
to go on and the payment succeeded, the swap fails with "This swap needs
review: ..." and a `swap_needs_review` alert. With an Electrum backend,
these lookups (the lockup, its address, what spent it, a claim's
confirmations) never fall back to the mempool HTTP API, which may be
public, and the destination address is never asked of that API.

A lockup transaction must pay the lockup address in exactly one output,
that output must hold the agreed amount with a confirmation, and no
output may pay a P2SH, P2WSH or P2SH-P2WSH form of the lockup key (which
is public: it is the lockup address). The claim and refund scripts are
given that output's index and amount and spend exactly it, refusing
before contacting anyone if it is not the swap's Taproot output of that
amount (boltz-core's `detectSwap`, which takes the first output paying any
form of the key, is not used). A lockup that breaks these rules is not
claimed: the preimage is not sent, the swap says it needs review, and a
`swap_needs_review` alert goes out once. Once LND shows the payment
succeeded, the largest output paying the lockup address is claimed.
Anonymize applies the same rules. When the service fails or expires a swap before the wallet saw its
lockup, the swap fails only once LND shows the payment failed back.

Funds are never lost in any of these terminal states: a Lightning
HTLC that doesn't settle is automatically refunded by LND, and a
lockup TX that we fail to claim cooperatively is swept via the
script-path spend.

### Background processing

Swap progression runs in the **Celery worker** (`app.tasks.boltz_tasks`),
not in the request handler: `POST /initiate` returns as soon as
the swap row is persisted. The worker:

* Polls the swap's own service on a tiered backoff (15 s for the first
  10 attempts, 60 s for the next 20, 300 s thereafter) and caps at
  200 retries (about 16 hours).
* Schedules a `recover_boltz_swaps` task every 5 minutes to pick
  up any swap left mid-flight by a worker crash, plus a
  synchronous recovery pass on app startup.
* Stamps `claim_txid`, `boltz_status`, and `status_history` as it
  goes. The dashboard polls these fields for live progress.

This means **the worker container must be running** for swaps to
make progress. With `docker-compose up`, the `celery` service
covers it; on bare-metal deployments run
`celery -A app.tasks.boltz_tasks.celery_app worker` alongside the
API process.

---

## Configuration

| Variable                  | Description | Default |
| ------------------------- | ----------- | ------- |
| `SWAP_PROVIDERS_OVERRIDE` | JSON list that replaces the signed registry (see above). The only source of services on testnet, signet and regtest. | `""` (use the signed registry) |
| `SWAP_MAX_FEE_PERCENT`    | Fee ceiling for new swaps, in percent (above 0, at most 10). A service whose percentage fee is above it is not used. | `1.5` |
| `SWAP_MAX_MINER_FEE_SATS` | Miner fee ceiling for new swaps, in sats (0 to 200,000). A service whose miner fees are above it is not used; a swap's total fee must stay within `SWAP_MAX_FEE_PERCENT` of the amount plus this. | `25000` |
| `BOLTZ_CLAIM_MIN_BLOCKS_LEFT` | Reverse swaps: with fewer blocks than this left before the timeout, the claim skips the swap service and uses the script path (1 to 144). | `12` |
| `BOLTZ_USE_TOR`           | Route swap service calls through `LND_TOR_PROXY`, to each service's onion. Strongly recommended: swap traffic reveals swap intent. | `true` |
| `BOLTZ_FALLBACK_CLEARNET` | If Tor is unreachable, retry against the service's clearnet URL. Less private but more reliable. | `false` |
| `LND_TOR_PROXY`           | SOCKS5 proxy used when `BOLTZ_USE_TOR=true`. Shared with LND and Mempool egress. | `""` |
| `LND_MAX_PAYMENT_SATS`    | Per-payment safety limit. Swaps above this size are rejected before any swap service is contacted. | enforced |
| `BITCOIN_NETWORK`         | `bitcoin` \| `testnet` \| `signet` \| `regtest`. Determines address validation. On any network but `bitcoin` the signed registry offers no service for new swaps; point `SWAP_PROVIDERS_OVERRIDE` at one (for regtest, a self-hosted Boltz backend; a clearnet URL is enough). | `bitcoin` |

`BOLTZ_USE_TOR` and `BOLTZ_FALLBACK_CLEARNET` keep their names and
apply to every swap service.

**Removed settings.** `BOLTZ_API_URL`, `BOLTZ_ONION_URL` and the per-leg
`BOLTZ_SUBMARINE_API_URL`, `BOLTZ_SUBMARINE_ONION_URL`,
`BOLTZ_REVERSE_API_URL` and `BOLTZ_REVERSE_ONION_URL` are gone. The
service URLs come from the registry (or `SWAP_PROVIDERS_OVERRIDE`).
`start.sh` removes the old lines from an existing `.env`.

### Tor egress

Every swap service in the signed registry has an onion URL, so swap requests
don't correlate your clearnet IP with the on-chain destination address.
`BOLTZ_USE_TOR=true` (the default) routes every swap service call
through `LND_TOR_PROXY`. With `BOLTZ_FALLBACK_CLEARNET=false`
(also the default), Tor failures cause the swap to error out
rather than silently leaking; flip it to `true` only if your
operational reliability budget outweighs the privacy hit. Without Tor,
the wallet can only use services that publish a clearnet URL.

The `tor-proxy` container shipped in `docker-compose.yml` is a
ready-made SOCKS5 endpoint; no extra setup required if you use
the bundled compose file.

---

## Recovery without the swap service

The swap row keeps everything needed to finish or undo a swap without
its service: the encrypted preimage and keys, the lockup script, the
timeout block and the lockup address. If the service is down, gone, or
removed from the registry:

- **Reverse swaps (Lightning to on-chain), before the timeout:** the
  wallet makes the fallback claim, a script-path spend with the
  preimage, to your destination. It needs no co-signature.
- **Submarine swaps (on-chain to Lightning), after the timeout:** the
  wallet refunds the lockup to itself by the script path. Before the
  timeout a refund needs the service to co-sign (the cooperative
  refund).
- **Lockup transaction:** when the service does not answer, the wallet
  finds the lockup transaction on the chain through its own chain
  backend, from the lockup address on the row.

See [boltz_recovery.md](boltz_recovery.md) for the recovery banner and
its actions, and section 6 there for funds still in a submarine lockup.

---

## Cooperative claim: Node.js dependency

The cooperative Musig2 claim path uses the upstream `boltz-core`
JavaScript reference implementation rather than re-deriving the
Taproot logic in Python. This is invoked as a sandboxed Node.js
subprocess from `app/services/boltz_service.py` via
[`scripts/boltz_claim.js`](../scripts/boltz_claim.js):

```bash
cd scripts
npm install   # one-time, pulls boltz-core@3.1.x
```

The subprocess runs with a **scrubbed environment**: only `PATH`,
`HOME`, and `NODE_PATH` are exposed, never `SECRET_KEY` or
`DATABASE_URL`. If the cooperative claim fails for any reason
(service uncooperative, Node missing, network flake), the swap
falls back to the script-path spend without operator intervention.

Node.js 20+ is required. See
[`CONTRIBUTING.md`](../CONTRIBUTING.md) for a full development
setup.

---

## Security posture

| Concern | Mitigation |
| ------- | ---------- |
| **A swap service acts maliciously** | Funds are locked in a Taproot output the wallet can spend by the script path without the service. The cooperative path is an optimization, not a trust assumption. |
| **A swap service disappears** | The swap row has what the script-path claim or refund needs, and the lockup transaction can be read from the chain (see "Recovery without the swap service"). |
| **Tampered provider list** | `operators.json` is used for new swaps only when its signature verifies against the pinned release key; otherwise the wallet makes no new swaps unless you set `SWAP_PROVIDERS_OVERRIDE` yourself. |
| **Service takes the preimage and refuses to co-sign** | The cooperative claim request carries the preimage. It is recorded before it is sent; if it does not give the wallet its claim, the script-path claim runs at once and on every later tick while the lockup is unspent, whatever the service reports and also when it stops answering. No cooperative claim with fewer than `BOLTZ_CLAIM_MIN_BLOCKS_LEFT` blocks to the timeout, and no first claim at all with fewer than 3. |
| **Lockup replaced after the preimage is out** | The cooperative claim (which reveals the preimage to the service) runs only when the wallet's own chain backend shows the lockup output, in full, with at least 1 confirmation. Until then the swap waits in `claiming`, without an error. Anonymize's claim waits the same way. |
| **Lockup TX paid the wrong address** | Before claiming, the wallet verifies via the chain backend that a vout in the lockup TX actually pays the address the service committed to during swap creation (`_tx_pays_address`). |
| **Sensitive material on disk** | `preimage_hex` and `claim_private_key_hex` are encrypted at rest with Fernet (key derived from `SECRET_KEY`). Loss of `SECRET_KEY` means in-flight swaps cannot be claimed cooperatively, but the script path still works. |
| **Worker crash mid-swap** | A `recover_boltz_swaps` Celery beat task plus a synchronous startup pass requeue any swap in a non-terminal state. Status history records every transition for after-the-fact reconciliation. |
| **Address poisoning** | All destination addresses are validated against `BITCOIN_NETWORK` before any swap service call (`app/core/validation.py`). Cross-network addresses (mainnet on testnet, etc.) are rejected. |
| **Spend caps** | Both `LND_MAX_PAYMENT_SATS` and the cumulative/velocity rate limits in `app/core/rate_limit.py` are enforced before reserving the Lightning payment. The reservation is rolled back if the swap service refuses the swap. |
| **Egress correlation** | `BOLTZ_USE_TOR=true` routes all swap service traffic via the same Tor SOCKS5 proxy LND uses, so no service sees the wallet's clearnet IP. |
| **Upstream error leakage** | Swap service error bodies are passed through `sanitize_upstream_error` before reaching the API or dashboard, stripping potentially sensitive headers/tracebacks. |
| **Circuit breaker** | Each swap service has its own breaker around its HTTP calls (`failure_threshold=8`, `open_duration_s=60`), so one service going down doesn't block the others and the worker doesn't hammer a degraded endpoint. |

---

## Recovering a swap

If the worker dies between *invoice paid* and *claim broadcast*,
the swap can always be resumed:

1. **Periodic recovery** picks it up automatically within 5
   minutes (`recover_boltz_swaps` Celery beat task).
2. **Startup recovery** runs synchronously on app startup with a
   60 s budget, enough for the common case after `docker-compose
   restart`.
3. **Manual:** `GET /api/v1/cold-storage/swaps/{id}` shows
   the current state including `provider_name`, `boltz_status`,
   `error_message`, and `blocks_until_timeout`. The script-path
   spend is your safety net: it requires no cooperation from the swap
   service and uses only the encrypted material on the swap row.

The **audit chain** records every swap action (initiate, cancel,
status transition) under `category=cold_storage` /
`resource=swap`, hashed into the tamper-evident chain alongside
all other actions. See [`app/services/audit_service.py`](../app/services/audit_service.py).

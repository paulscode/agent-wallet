# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- **The outbound address check no longer depends on the Python patch
  release.** An IPv6 address that carries an IPv4 one (6to4, mapped,
  Teredo) is judged by that IPv4 alone; newer Python releases mark the
  6to4 range as not global, which refused a 6to4 address of a public host.
- **Stopping the Electrum client can no longer hang on Python 3.11.** A
  cancel could be lost there while the client waited on its connection,
  so shutdown waited forever; it now stops the connection directly and
  waits at most five seconds.
- CI installs the pinned dependency set (`constraints.txt`) in every job,
  as the image does, now including the test tools, and the audit log's
  action list uses a query SQLAlchemy 2.1 accepts.

## [0.5.0] - 2026-12-12

### Removed

- **Eldamar** is no longer a swap provider: its API and onion stopped
  answering. Swaps made with it keep their recorded address.
- **Braiins Hashpower deposits are gone.** Finish or cancel any deposit
  before you update. The Braiins Deposit tab, its deposit dialog, the
  "Depositing to Braiins Hashpower?" hint in the on-chain send dialog, the
  `BRAIINS_DEPOSIT_*` settings and `scripts/diagnose_braiins_submarine.py`
  and `scripts/recover_braiins_submarine.py` are removed. An existing
  `.env` that still lists the settings keeps working; they are ignored.
  The database upgrade drops the deposit sessions table and writes any
  unfinished deposit to the log once. The swaps behind deposits stay, so a
  deposit that was still open when you update ends like this:
  - Paid from another Lightning wallet: the wallet claims the swap to one
    of its own addresses as before, but the funds stay in this wallet
    instead of going on to Braiins.
  - Funded on chain (a submarine swap): if its funds are still in the swap
    lockup, the dashboard shows a banner with a refund to this wallet (see
    Added).
  - Any other step: the funds are already in this wallet (a UTXO or a
    channel), or were never sent.
- **The Liquid option in Anonymize is gone.** "Route through Liquid" never
  actually routed through Liquid: no session ever entered the Liquid step,
  so sessions that chose it ran as ordinary sessions, and the wallet never
  held any L-BTC. No funds are affected. With it go the Liquid settings,
  the `docker-compose.liquid.yml` overlay and its `elementsd` and
  `electrs-liquid` containers (stopping the wallet with `start.sh` now
  removes leftover ones), the Liquid banners and recovery buttons, and
  the `liquid=9052` Tor listener. `start.sh` removes `liquid=9052` from an
  existing `.env`, and the wallet ignores it (with one log line) if it is
  still listed. On Docker, an `ANONYMIZE_LIQUID_SEED_FERNET` already in
  your `.env` is left there; nothing uses it. On StartOS, the update to
  0.5.0:0 deletes the stored Liquid seed, which nothing used (the wallet
  never held any L-BTC). The database upgrade moves any session left in
  the Liquid step to failed (none are expected) and drops the Liquid
  columns and table; `scripts/check_liquid_sessions.py` lists what it would
  touch, so you can check before upgrading.
  If you ran the Liquid overlay on Docker, its data volumes (a full Liquid
  chain and index) are left on disk: `docker volume ls | grep -E
  'elementsd_data|electrs_liquid_data'` lists them, and `docker volume rm`
  with those names frees the space.

### Added

- **Funds in a swap lockup.** At startup (in the background, so a slow
  chain backend does not hold up startup) and every 10 minutes the wallet
  checks, through its own chain backend, whether a submarine swap's lockup
  address still holds funds. Each unspent output gets a dashboard banner
  ("N sats are in a swap lockup, refundable from block N") with **Refund
  to wallet**, which refunds that output to a new wallet address: right
  away if the swap provider co-signs, otherwise once that block is
  reached. A second deposit to the same address is its own banner and
  its own refund, since a refund spends one lockup transaction. A lockup
  that is spent drops out by itself. A refund still waiting to confirm
  shows as pending (also after a reload), and the banner says when the
  chain backend could not be asked about a lockup.
  `scripts/recover_submarine_swap.py list` and
  `refund <swap-id> [<lockup-txid>]` do the same from the command line. A
  refund of an output runs once: another is refused while the first is
  waiting to confirm or has confirmed, and the refund is recorded before
  it is broadcast, so a retry after a crash sends the same refund again
  rather than a different one.
  A lockup the chain backend once reported empty is checked again after
  six hours. The refund without the provider is refused when your LND
  shows the swap's invoice paid, since the lockup is then the provider's,
  and when LND cannot say. An invoice your LND no longer has whose expiry
  has passed counts as never paid (LND never deletes a paid invoice), so
  that refund is no longer refused for good. A refund recorded by 0.4.x
  (which did not record the lockup transaction it spent) counts only for
  the swap's own lockup, so a second deposit to the same address can
  still be refunded.

### Changed

- **Honest tier wording.** The docs said the strongest tier needed the
  Liquid hop; it never did, and on-chain sources were always capped at
  `moderate`. That cap now says why: "An on-chain entry and exit are the
  same amount bin within a few days. Anyone who sees both can narrow your
  session to the other sessions of that size in that window." With the
  shipped providers, Lightning sources are capped at `moderate` too: a
  session is capped there when the reverse operator's attested 24 hour
  swap volume is below 100 times the bin, and SATS Routing attests none
  while Middle Way attests 2,000,000 sats (the smallest bin, 100,000 sats,
  needs 10,000,000). So no session reaches `strong` today; a Lightning
  source can once a reverse provider attests enough volume. The quote's
  notes say so.
- **New swap providers: SATS Routing and Middle Way.** Boltz stopped
  serving the wallet, so new swaps (withdrawals to cold storage, "Add
  receive capacity", channel bootstrap and Anonymize) now go to SATS
  Routing first and Middle Way second, both running the same open-source
  Boltz backend. A provider that does not answer, or whose limits do not fit
  the amount, is skipped for the next. Every swap records the provider it
  was made with, and its status, claim and refund always go there; your
  existing swaps stay with Boltz, which is kept for them but takes no new
  swaps. If a provider is gone, the fallback claim and the after-timeout
  refund still work without it. The dashboard says "swap service" and shows
  each swap's provider. The providers come from the signed provider list;
  `SWAP_PROVIDERS_OVERRIDE` (a JSON list in the same format) replaces it,
  for example to use a provider you run. If the list fails its signature
  check and no override is set, the wallet makes no new swaps (existing
  swaps are not affected) and Anonymize stays off (see below).
  `BOLTZ_API_URL`, `BOLTZ_ONION_URL` and the per-leg
  `BOLTZ_SUBMARINE_*_URL` / `BOLTZ_REVERSE_*_URL` settings are gone;
  `start.sh` removes them from an existing `.env` and says so. A
  `BOLTZ_API_URL` that pointed somewhere other than Boltz's mainnet API
  (testnet, regtest, your own backend) is kept as `LEGACY_BOLTZ_API_URL`,
  and so are your own `BOLTZ_ONION_URL`, `BOLTZ_REVERSE_ONION_URL` and
  `BOLTZ_SUBMARINE_ONION_URL` (as `LEGACY_BOLTZ_*`), so the database
  upgrade records those addresses on the swaps made with them. The
  wallet's own swaps get the address 0.4.21 really sent them to: when it
  used Tor for swaps (`BOLTZ_USE_TOR` not false and `LND_TOR_PROXY` set),
  your old onion, else Boltz's onion, whatever `BOLTZ_API_URL` said;
  without Tor, your old `BOLTZ_API_URL`, else Boltz's clearnet address.
  The Docker `migrate` service now gets `LND_TOR_PROXY` so it can tell.
  Those swaps are all listed as Boltz's, even one made against your own
  address; they still go to the address recorded on them.
  Reconfigure
  in `start.sh` keeps `SWAP_PROVIDERS_OVERRIDE`, the fee ceilings and these
  `LEGACY_BOLTZ_*` lines. An override that contains a `'` is written back
  double-quoted (with `\` and `"` escaped) instead of unquoted, where a
  ` #` in it would have cut it short. A provider that does not answer is
  given 10 seconds and then left out for a minute, so one dead provider
  no longer stalls every quote and swap.
- **Swap fees: ceilings, and the swap service never charges more than you
  were shown.** A provider
  whose percentage fee is above `SWAP_MAX_FEE_PERCENT` (default 1.5%) or
  whose miner fees are above the new `SWAP_MAX_MINER_FEE_SATS` (default
  25,000 sats) is never used, and a swap whose total fee is above
  `SWAP_MAX_FEE_PERCENT` of the amount plus `SWAP_MAX_MINER_FEE_SATS` is
  refused before it is paid. That covers swaps nobody sees a fee for, such
  as the channel bootstrap's. Every number a provider sends must be a
  finite, non-negative number. The provider for an amount is the first
  enabled one whose live limits fit it and whose fees pass the ceilings.
  The swap dialogs (Cold Storage, Add receive capacity, Open inbound) ask
  for a quote for the amount typed, show that provider, its fee (the
  percentage fee and its lockup miner fee) and, as a separate line, the
  wallet's own estimate of its claim transaction ("Your claim transaction
  (estimate)"), which is paid from the locked-up coins. The total shown
  is the two together. The dialog sends that total and the claim estimate
  with the swap: the wallet then fails over only to a provider charging
  no more, and refuses, before paying, a created swap whose charge is
  above the total less the claim estimate. The charge is what the swap
  service keeps: the invoice less what it locks up on-chain. Before, the
  total shown included the service's declared claim fee, so a service
  could deduct that too while the wallet paid its real claim fee on top.
  Lightning routing fees are not bound by it. The REST API has the same
  quote (`GET /v1/cold-storage/fees?amount_sats=N`, now with
  `provider_fee_sats` and `claim_fee_estimate_sats`) and bound
  (`max_total_fee_sats`, with an optional `claim_fee_estimate_sats`;
  without it the wallet's current estimate is taken off). A quote that fails is asked for again every
  15 seconds while the dialog is open, and a "retry" link next to the
  error asks at once. When no provider qualifies, the swap is refused
  with the reason (the limits, or the fee shown). A swap refused because
  the created swap costs more than the fee shown says "The swap fee
  changed since it was shown. Check the fee again." (and the next try
  asks for a fresh quote), and one refused because the chain tip could
  not be read says so, instead of "Swap service error". The channel
  bootstrap and seed swaps, which nobody sees a fee for, are bound to
  1.5 times an estimate for the amount: the percentage fee of the
  provider quoted for it, at most `SWAP_MAX_FEE_PERCENT`, plus both
  on-chain legs at the chain backend's fastest feerate (clamped to the
  wallet's feerate bounds, at least 1,500 sats), that miner part on its
  own at most `SWAP_MAX_MINER_FEE_SATS`, so a provider declaring a large
  miner fee cannot take a big share of a small drain. When the swap limits cannot be loaded, the swap dialogs
  ask again every 15 seconds (with a "retry" link) instead of staying
  blocked until reopened, and no fee quote is asked for an amount outside
  the limits. `SWAP_MAX_FEE_PERCENT`
  must be above 0 and at most 10, and `SWAP_MAX_MINER_FEE_SATS` 0 to
  200,000, or the wallet does not start. An amount that falls between two
  providers' ranges is refused with each provider's range.
- **Anonymize can no longer stop the wallet.** When an Anonymize startup
  check fails (for example the provider list does not pass its signature
  check, or `SWAP_PROVIDERS_OVERRIDE` is malformed), the wallet used to
  refuse to start altogether, taking swap recovery, the swap lockup banner
  and refunds with it. Now Anonymize alone stays off: the log says why at
  critical level, its dashboard endpoints answer 503 with the reason, and
  the Anonymize tab shows it. Everything else keeps running. This covers
  any failure while Anonymize starts (a missing quote-token key, the
  destination-key check, anything in starting its background work), not
  only the startup checks. While Anonymize is off, sessions already under
  way still get their money-recovery sweeps (sending a signed claim
  ourselves, refunding a timed-out swap lockup), and the critical log line
  and the alert say how many sessions are not finished. New sessions,
  quotes and hop progress stay off, and the Anonymize tab disables New
  session and stops polling.
- **Unpaid old Boltz swaps are cancelled, not paid.** A wallet swap that
  was created but not yet paid at a provider that no longer takes new
  swaps (a Boltz swap left waiting when you update) is marked cancelled
  with a message saying nothing was paid. A swap still in the created
  step is cancelled without asking LND: the wallet records that it is
  paying before it sends anything, so a created swap has never been
  paid. A swap recorded as paying is cancelled only when LND reports the
  payment failed or never made (looked up by its hash, however old). In
  both cases only when the verified provider list or
  `SWAP_PROVIDERS_OVERRIDE` leaves the provider out: while the provider
  list does not verify, such a swap is left waiting, neither paid nor
  cancelled. Swaps already paid are still driven and claimed as before.
- **Testnet, signet and regtest use only `SWAP_PROVIDERS_OVERRIDE`.** The
  signed provider list names mainnet services, so on any other network it
  offers none for new swaps. An override entry may give just a clearnet
  URL (no onion), so a self-hosted regtest backend works without Tor.
- **Smaller swap limits.** Limits now come from each provider's live answer
  instead of Boltz's fixed 25,000 to 25,000,000 sats: today SATS Routing
  takes 2,000 to 2,000,000 sats and Middle Way 100,000 to 10,000,000 sats
  (Lightning to chain). An amount above the largest maximum among the
  providers that answer is refused, and the dialog says what that maximum
  is. Bootstrap plans size their rounds from the same limits.
- **Anonymize amount bins are 100,000 to 2,000,000 sats** (100k, 250k, 500k,
  1M, 2M; 50k and 5M are dropped), and a bin is offered only when the
  enabled operators' live limits fit it. Each on-chain session puts its two
  legs at the two operators, chosen at random among those that fit; Boltz is
  no longer the fixed reverse operator. With two operators, on-chain
  sessions stay capped at `moderate` (the cap now counts enabled operators,
  not registry entries). On chain a bin is offered only when two different
  operators can take its two legs, and without live limits only bins inside
  the default range are offered. On Docker installs `start.sh` rewrites the
  old default bins and `ANONYMIZE_MIN_SAT=50000` in `.env` to the new
  defaults; bins you set yourself are kept, with a note.
- **Anonymize sessions from 0.4.x pick a new operator when theirs is
  gone.** A session bound to Boltz or Eldamar that has no swap yet for that
  leg moves to an enabled operator (never the one its other leg uses),
  picked at random among those whose live limits are known and fit its
  amount, and the log says so. When none fits, the session waits in
  reconciliation ("No swap service fits this amount") and is retried
  instead of trying forever. A session step that fails the same way again
  and again also goes to reconciliation; steps that watch, claim or
  refund a funded swap keep retrying, and so do the private channel's
  steps once the channel is funded (status check, push payment, close)
  and the Lightning self-payment's send. A leg whose swap exists stays
  where it is. An
  `ANONYMIZE_*_OPERATOR*` setting that names an operator no longer enabled
  is ignored with a warning instead of stopping the wallet, and a reverse
  operator picked at random is never the one pinned to the submarine leg.
- **The multi-output Anonymize API is off.** `/anonymize/quote/multi` and
  `/anonymize/sessions/multi` return 404 unless
  `ANONYMIZE_MULTI_OUTPUT_ENABLED` is set, and Anonymize refuses to start
  with it set: nothing pays out the extra outputs yet. The dashboard never
  used these routes.
- **A swap is claimed only once its lockup has a confirmation.** The
  cooperative claim hands the swap provider our preimage, which settles
  our Lightning payment; on a lockup still in the mempool a provider could
  then replace (RBF) its lockup. The wallet's claim (withdrawals, "Add
  receive capacity", channel bootstrap) and Anonymize's now wait until the
  wallet's chain backend shows the lockup output in a block. The swap
  stays in its claiming step meanwhile, without an error. The claim
  without the provider (script path) waits the same way, for the full
  amount with a confirmation, unless your LND shows the swap's payment
  succeeded: the provider then has the preimage, and whatever is in the
  lockup is claimed at once. Reverse swaps are accepted only with at least
  24 blocks to their timeout, which leaves room for it.
- **Channel bootstrap: "no swap service is answering".** While no swap
  service answers, a bootstrap round (or the next round) says so after a
  while, instead of saying the wait can happen when fees are low.
- **`start.sh` Start removes leftover containers** of services the stack
  no longer has (the old Liquid `elementsd` and `electrs-liquid`), with
  `--remove-orphans`. When `liquid=9052` was the only entry in
  `ANONYMIZE_TOR_SOCKS_PORTS`, the upgrade removes the line instead of
  leaving it empty (which would turn the listeners off).
- **`scripts/check_liquid_sessions.py`** says the database is already
  upgraded when run after the upgrade, instead of "safe to upgrade".

### Fixed

- **The web app no longer loses its Electrum connection after 30
  minutes.** Its periodic HTTP client refresh also shut down the
  Electrum client, which never came back until a restart. Every lookup
  the web app sent to Electrum then waited about 20 seconds and fell back
  to the Mempool backend: a public explorer, if that is what you set as
  the fallback, saw those addresses and transactions. Dashboard pages
  that show confirmations ran slow, and the swap progress dialog showed
  "Request timed out" while the swap itself finished. The refresh now
  leaves Electrum alone. Background jobs were not affected. Found on a
  live swap test.
- **An outage can no longer jam a circuit breaker.** After an outage
  the breaker lets one test request through and holds the others back. If
  that request was cancelled, ended in a way its caller did not record
  (LND answering a payment or channel request with an error, for one), or
  was overtaken by the request waiting behind it, the breaker could stay
  locked, and every later call to that service (LND, Electrum, a swap
  service) then waited until a restart. Every ending now unlocks it, the
  keepalive's forced reset wakes requests already waiting, and a request
  cancelled by its caller (a page that stopped waiting) no longer counts
  as a failure of the service.
- **The 30-minute connection refresh no longer cuts off requests in
  flight.** A payment still in progress, or a swap request, could be cut
  off and reported as failed while it was still going through. The old
  connections are now closed ten minutes after new ones take over. The
  BOLT 12 payment and invoice subscriptions now stream on an LND
  connection of their own, so the refresh no longer breaks them every 30
  minutes; each break had looked like a Tor fault to them and could make
  the wallet change Tor circuits (including Anonymize's) for nothing.
- **Background swap jobs no longer reuse a closed connection.** The
  swap service connection is now rebuilt for each background job, so a
  job no longer fails with "Event loop is closed" on a connection left by
  the previous one, and jobs no longer leak connections.
- **Swap lockup checks and refunds stay private.** Like the claim
  checks, they never fall back from Electrum to the HTTP backend (which
  may be a public explorer), so a short Electrum outage does not show
  that explorer your lockup addresses. The dashboard's lockup list shares
  one check across tabs and waits for it at most 10 seconds, showing the
  last result meanwhile; the check carries on and the next look shows it.
- **Rare claim cases closed:**
  - a transaction that spends the lockup and pays your address only a
    little (the service's refund with a dust output to you) is no longer
    taken for your claim: only a claim shaped like the wallet's own counts,
    so such a swap ends with the alert that the service kept the payment,
    not as complete;
  - when the lockup output cannot be found, a transaction that only
    spends something of the lockup transaction and pays your address is
    no longer taken for your claim;
  - a script-path claim records the lockup it spends, so it is made again
    if it drops out of the mempool;
  - a swap paid from another wallet (an open Braiins deposit) is judged
    by whether the preimage went out, not by your LND, which never saw
    that payment.
- **While the provider list does not verify, unpaid swaps are no longer
  queued again** every five minutes on top of their own retries.
- **Anonymize quotes follow the amounts the wizard offers:** without live
  limits only amounts inside the default range are quoted, also for a
  typed amount or an API call. The decoy output of an on-chain session is
  recorded at its real position in the transaction.
- **A swap amount no service takes is not asked about again every 15
  seconds** while the dialog stays open; the retry link remains.
- **Swap progress stays responsive when the chain backend is slow.**
  The confirmation counts shown beside a swap are fetched together and
  given at most 5 seconds, so a slow backend leaves them out instead of
  making the dialog time out. A slow poll now says the swap carries on
  regardless, and the general timeout message no longer suggests
  checking Tor when no Tor connection is involved.
- **A swap service that takes the preimage and will not co-sign can no
  longer keep your swap's sats.** A reverse swap (withdrawal to cold
  storage, "Add receive capacity", channel bootstrap) is claimed with a
  request that hands the swap service the preimage before it co-signs.
  A service could then refuse, settle your Lightning payment with the
  preimage, and wait to take its lockup back at the timeout; the wallet
  kept asking it to co-sign, and then believed its status. Now:
  - The cooperative claim is asked for only with at least
    `BOLTZ_CLAIM_MIN_BLOCKS_LEFT` blocks (new setting, default 12, 1 to
    144) left before the swap's timeout. Closer than that the wallet
    claims by the script path (preimage and its own key, no service).
    With fewer than 3 blocks left (or past the timeout) and the preimage
    never sent, it does not claim, and the payment comes back; the manual
    "Unilateral claim" is refused there too (unless LND shows the payment
    succeeded) and the recovery panel no longer offers it.
  - The wallet records the cooperative claim request before sending it.
    If that does not give it its claim, the script-path claim runs at
    once and on every later check while the lockup is unspent, whatever
    the service reports and also when it stops answering, and the manual
    "Retry cooperative claim" does the same.
  - "Settled" from the service completes a swap only when the wallet's
    own claim spent the lockup. The wallet asks its chain backend which
    transaction spent the lockup output (the outspend of that txid and
    output), so a claim whose txid was not saved is found, also after
    its output was spent onward and while the service does not answer,
    and a recorded claim that was replaced does not count. A claim found
    this way completes the swap once it has 3 confirmations. An unspent
    lockup is claimed, by the usual rules unless the preimage is already
    out; a lockup re-broadcast under a new txid (or after a reorg) is
    found at the lockup address and claimed. A lockup spent by a
    transaction that does not pay your destination, with your payment
    succeeded, fails the swap with "The swap service took your Lightning
    payment ..." and a new `swap_provider_kept_payment` alert (in the
    default `ALERT_WEBHOOK_EVENTS`; add it to yours). When the spender
    cannot be found, the wallet waits and checks again; with no record
    of the lockup at all and the payment succeeded, the swap fails with
    "This swap needs review: ..." and a new `swap_needs_review` alert
    (also in the default `ALERT_WEBHOOK_EVENTS`). An output at the lockup
    address smaller than the swap's amount is never taken for its lockup.
  - A claim of the wallet's (swap at "claimed") is checked against the
    chain whatever the service reports, "settled" included: the swap
    completes once the claim has 3 confirmations. A claim that left the
    mempool while the lockup is confirmed and unspent, or whose lockup a
    reorg replaced with another lockup at the same address, is made again
    by the script path, on the lockup the chain backend shows. With an
    Electrum backend, these checks (the lockup, its address, what spent
    it, a claim's confirmations) never fall back to the mempool HTTP API,
    which may be public, and the destination address is never asked of
    that API at all.
  - The claim and refund scripts spend exactly the lockup output the
    wallet checked: they are given its output index and amount, and refuse,
    before contacting anyone, an output that is not the swap's Taproot
    output of that amount. They used boltz-core's `detectSwap`, which takes
    the first output paying any P2SH, P2WSH or Taproot form of the lockup
    key; that key is public (it is the lockup address), so a provider could
    put a small look-alike output before the real lockup, have the wallet
    show the preimage while claiming the look-alike, and refund the real
    one to itself. A lockup transaction with such a look-alike output, or
    paying the lockup address in more than one output, is not claimed: the
    preimage is not sent, the swap says it needs review and a
    `swap_needs_review` alert goes out once; the payment then comes back at
    its timeout. (Once LND shows the payment succeeded, the preimage is out
    anyway, and the largest output paying the lockup address is claimed.)
    Anonymize refuses such a lockup too, and checks the amount on the one
    output. Before the wallet or Anonymize broadcasts a signed claim, it
    checks the claim spends exactly that lockup output (and refuses a
    claim whose destination address cannot be parsed, rather than skip the
    check); a signed refund is now checked the same way: one input (the
    lockup output), one output to the refund address, worth the lockup
    less at most the fee its rate allows. The manual "Unilateral claim"
    spends the lockup the chain backend shows, as the automatic claim does.
  - The Docker image installs the swap scripts' dependencies only from
    `scripts/package-lock.json` (`npm ci --omit=dev`), never with a
    lockfile-less `npm install`.
  - When the service fails or expires a swap before the wallet saw its
    lockup, the swap fails only once LND shows the payment failed back
    (or was never made); while it is pending the wallet waits, and a
    payment that went through is handled like the refund case below.
  - "Refunded" from the service, and "failed" or "expired" for a swap
    whose lockup the wallet saw, are checked against your LND (the
    payment by its hash): failed means your payment came back, and the
    swap says so; succeeded means the service had the preimage and took
    the payment, and the swap fails with the same message and alert
    unless the lockup can still be claimed; still pending, the wallet
    waits.
  - The recovery panel says "Claiming without the swap service" while
    that claim runs, "The swap service kept your payment" for the
    failure, and no longer says the funds were delivered for a swap
    completed on the service's word alone.
- **Anonymize swaps obey the swap fee ceilings.** `SWAP_MAX_FEE_PERCENT`
  and `SWAP_MAX_MINER_FEE_SATS` now bound both Anonymize legs, as they
  bound every other swap: a provider whose fees are above them is not
  picked, and a created swap that charges more is refused before it is
  paid or funded (a submarine invoice whose amount cannot be read is
  refused too). `ANONYMIZE_REVERSE_MAX_TOTAL_FEE_PCT` still applies on
  top.
- **Anonymize on-chain amounts need a random leg assignment.** An
  on-chain amount size is offered only when two enabled providers can
  each take either leg for it, and which of them sees the destination is
  picked at random. Before, a provider whose submarine limits left out
  an amount always got the reverse leg for it, the one that sees the
  destination.
- **Anonymize refunds while Anonymize is unavailable.** The refund sweep
  then also refunds sessions still in progress whose submarine lockup
  has timed out with our invoice unpaid, with the same checks.
  `scripts/recover_submarine_swap.py` lists Anonymize submarine swaps
  and refunds them through the same checks and the provider recorded for
  the session. The Anonymize refund address is recorded before signing,
  so a retry pays the same address instead of a new one each time.
- **A timed-out Anonymize swap lockup can be refunded.** Since 0.4.20 the
  wallet recorded only the txid of the on-chain transaction that funds an
  Anonymize submarine swap, and every refund needs the whole transaction,
  so a lockup whose swap timed out was never refunded. The wallet now
  records the transaction when it funds the swap (from LND, or else
  through Anonymize's own chain client, checked against the txid). Sessions
  that are already stuck this way are refunded by the next refund sweep
  after you update: the transaction is looked up by its txid.
- **Single-provider Anonymize sessions can be created.** When the swap
  providers for the on-chain leg did not answer and you agreed to use one
  provider for both legs, creating the session failed with a server error
  and used up the quote. It now works.
- **Anonymize pinned providers.** `ANONYMIZE_REVERSE_OPERATOR` and the
  `ANONYMIZE_SUBMARINE_OPERATOR_*` pins are ignored (with a log line) when
  the provider does not offer that direction, and the default pick no
  longer falls back to a reverse provider whose limits do not fit the
  amount.
- **A private-channel open that may have gone out is not retried blind.**
  When opening the private channel of an Anonymize session fails without
  proof that no funding transaction was sent, the session moves to
  reconciliation instead of opening a second channel, and that error no
  longer counts toward the repeated-error limit.

## [0.4.21] - 2026-12-12

### Fixed

- **New installs of 0.4.20 did not start.** One of 0.4.20's database
  upgrade steps used a value that, on an empty database, an earlier step
  adds in the same transaction, which PostgreSQL refuses, so the first
  start stopped at the database setup. Existing installs that updated from
  0.4.19 were not affected. A new CI check now builds the database from
  empty on PostgreSQL.

## [0.4.20] - 2026-12-12

### Fixed

- **Startup recovery no longer takes over Anonymize's swaps.** Anonymize
  keeps its Boltz swaps in the wallet's swap table and drives them itself,
  but they stayed at "created" there, so every restart handed them, past and
  in flight, to the wallet's swap processor. That could pay an in-flight
  swap outside Anonymize's payment rules and claim it through the wallet's
  Boltz and your LND. Swaps another feature drives are now marked and left
  alone, and no longer clutter the swap list as permanently "created".
- **Swaps survive Boltz disappearing.** The fallback claim and refund now
  find the lockup transaction on chain when Boltz cannot be asked. A swap
  you already paid is no longer marked failed after about 14 hours of Boltz
  not answering, which used to block the fallback claim; swaps marked failed
  that way can still be claimed, after the wallet checks your Lightning
  payment went through, and a failed attempt at the fallback claim no
  longer blocks the next one. The recovery panel offers the fallback claim
  for them, and for a swap whose lockup Boltz never reported.
- **Anonymize's submarine refund works.** It never had: it sent the refund
  script no lockup transaction, network, operator or key, so a timed-out
  on-chain hop was never refunded. It now refunds cooperatively through the
  session's operator, or after the timeout without it. When the operator
  stops answering altogether, the hop moves to the refund once the timeout
  passes, and a session that was given up on while its funds sat in the
  lockup is refunded once the timeout passes too, unless the operator had
  already paid you. A refund is signed once and that same transaction is
  sent again until it confirms (or until its lockup is spent elsewhere), and
  its output is kept out of ordinary spends like any Anonymize refund.
- **Anonymize's claims stay on Anonymize's own connections.** The claim used the
  wallet's Boltz address and Tor circuit instead of the session's operator,
  and the claim script broadcast it at once, before the hop's checks and
  randomized delay, ignoring `ANONYMIZE_BROADCAST_VIA=self`. The script now
  only signs; the hop broadcasts after its checks, through the operator or
  its own chain connection.
- **An Anonymize claim the operator does not take is still sent.** The
  fallback that broadcasts a claim through Anonymize's own chain connection
  never ran: the session counted as "on chain" as soon as its claim was
  signed. A claim the operator refused or never received stayed unsent while
  the operator already had the payment, and the coins would have gone back
  to the operator at the swap's timeout. The fallback now asks the chain
  whether it knows the claim and sends it if not, retrying every ten
  minutes, whatever state the session is in. The signed claim is also saved
  before the randomized broadcast delay instead of after it, so a restart
  during that delay no longer loses it, and the delay is shortened (or
  skipped) so the claim goes out at least
  `ANONYMIZE_CLAIM_MIN_BLOCKS_LEFT` (12) blocks before the swap's timeout.
- **Claims and refunds pay a current fee rate** instead of a fixed 2 sat/vB.
  Wallet claims and refunds use the wallet's fee estimate, capped so their
  fee stays under 20,000 sats; Anonymize uses the operator's checked claim
  rate and its own estimate for refunds, and its check of the claim allows
  for that fee.
- **Braiins deposits paid from another Lightning wallet are no longer paid
  from yours.** A restart handed the deposit's swap (also one made by
  "regenerate invoice"), waiting for your other wallet to pay it, to the
  wallet's swap processor, which paid it from your node. These swaps are
  still claimed and completed as before.
- Bootstrap, "efficient inbound" and the dashboard's channel plans no longer
  offer a Boltz step while Boltz is not answering; the check only looked at
  whether a URL was configured.
- CI ran on a `main` branch this repository does not have; it now runs on
  `master`, and runs the claim and refund scripts against a real node.

### Security

- **Your preimage waits for a real lockup.** A cooperative claim hands the
  swap service the preimage that settles your Lightning payment. Before
  this, the wallet took the lockup transaction from the swap service on
  its word: a service could report a lockup that pays less than agreed, or
  one that never reached the chain, and be paid for it. Now the wallet's
  own chain backend must show the lockup unspent, at the swap's address,
  for at least the agreed amount, before any cooperative claim. Anonymize
  checks, through its own chain connection and by transaction id only, that
  the lockup pays the agreed amount and that the chain knows it, and it
  requires enough blocks left before the timeout. If the lockup never checks
  out, nothing is revealed and your payment fails back at the timeout. The
  fallback claim no longer runs once the chain shows the lockup already
  spent; a short lockup it still claims, since by then your payment may be
  settled.
- **A swap's timeout is checked when it is created, before the wallet pays
  or funds it.** A reverse swap must leave at least
  `BOLTZ_REVERSE_MIN_TIMEOUT_BLOCKS` (24) blocks to claim in; a submarine
  swap must not lock your funds for more than
  `BOLTZ_SUBMARINE_MAX_TIMEOUT_BLOCKS` (1008). An unknown chain tip refuses
  the swap.

## [0.4.19] - 2026-12-11

### Fixed

- **Boltz claims are no longer reported as failed after they broadcast.** The
  claim script tried to write the transaction to file descriptor 3 after
  broadcasting it. Node always has its own handle on fd 3, so the write failed
  and the script exited with an error even though the claim was on its way.
  The wallet then treated a good claim as failed and lost its txid, the likely
  cause of swaps and bootstrap rounds left waiting on a claim txid. The claim
  output check against your destination address now runs too; it never got
  the chance before. The refund script had the same leftover write, without
  the error exit; it is gone as well.
- **Claims and refunds no longer depend on Boltz alone to reach the network.**
  The txid is computed from the wallet's own transaction instead of taken from
  Boltz's reply, and every Bitcoin claim or refund the wallet makes is also
  broadcast through your own LND. If Boltz is down, rejects it or does not
  answer within 15 seconds, LND's broadcast is the one that counts, and the
  signed transaction is no longer thrown away. Anonymize keeps its claims off
  your node (that would link the two): when Boltz does not take one, its hop
  keeps the signed claim and broadcasts it through its own channel. Liquid
  claims and refunds still go through Boltz only.
- **The unilateral claim and refund now produce valid transactions.** These
  are the fallbacks for when Boltz will not co-sign: claiming with the
  preimage, and refunding after the timeout. Both were broken. The claim
  committed to the wrong internal key, so nodes rejected it ("Witness program
  hash mismatch"), and the refund could not be built at all. Both also changed
  the transaction version after signing it, which made the signature invalid.
  The wallet also never passed the refund Boltz's claim key, which the script
  needs to find the lockup even though Boltz does not co-sign, and the script
  could not use the 32-byte form of that key that older swap records carry.
  A new regtest test runs the claim and refund scripts in both modes, and the
  refund with both key forms, against a real node.
- **The fallback claim is offered when it is safe.** It needs only your
  preimage, so it works before the swap's timeout, while Boltz cannot take the
  coins back. It used to be allowed only after the timeout, when it races
  Boltz's refund. The recovery panel now offers it as the timeout nears.
- The fallback refund finds Boltz's key in the swap script stored when the
  swap was created before asking Boltz, so a Boltz that will not cooperate
  cannot block it with a wrong key.
- **The Liquid fallback claim and refund in Anonymize's Liquid hop** had the
  same internal key mistake, and the Liquid refund was also not given Boltz's
  claim key. Both are fixed. They are checked offline (the spend now commits
  to the lockup output) but not yet against a Liquid node.
- **Anonymize's reverse hop claim** handed back the claim txid where the
  transaction itself was expected, so the hop's transaction checks would
  reject a good claim once the claim script stopped failing first.
- Claims now tell the claim script which network they are on; it assumed
  mainnet, so a claim on testnet, signet or regtest failed.
- The Tor NEWNYM throttle and the fail-open alert throttle no longer skip
  their first run after the host boots.
- **The BOLT 12 gateway's peer address cache could stay empty.**
  A node in the public Lightning graph lists the same address over a
  thousand times, which made its entry larger than the gateway accepts, so
  the gateway refused the whole hourly push of known peer addresses. Without
  that cache the gateway cannot reach a payer it is not already connected to,
  and drops its BOLT 12 invoice reply. Addresses are now deduplicated and
  capped at 16 per node.
- The BOLT 12 gateway logged every HTTP/2 frame of its gRPC server at TRACE
  level, hundreds of lines a second, because a fixed maximum level replaced
  its log filter. It now logs at info (debug for the gateway itself), and
  `RUST_LOG` works again.

### Security

- **Boltz swap terms are now checked in full before funding or paying.** The
  wallet checked only that its own key was in the swap's script and that the
  address matched the script Boltz sent. A dishonest Boltz could choose the
  claim script's payment hash (on a submarine swap, one whose preimage it
  already knows, taking the on-chain funds without paying your invoice) or the
  refund timeout. The wallet now rebuilds the whole script from your payment
  hash, both keys and the agreed timeout, as Boltz's own web app does, and
  refuses anything else. This applies to Bitcoin and Liquid swaps, in the
  wallet and in Anonymize.
- Python: anyio 4.14.2 (critical, GHSA-82r6-8w77-94w6), cryptography 50.0.2,
  dnspython 2.9.2 and Mako 1.4.3.
- Boltz scripts: bitcoinjs-lib 6.1.10 (GHSA-8vv3-6qpc-gpw6), tiny-secp256k1
  2.2.5, ip-address 10.7.7 and valibot 1.6.0. Their lockfile is now committed,
  so every build installs the tested set.
- BOLT 12 gateway: LDK `lightning` 0.2.7 (onion message crash and
  denial-of-service fixes), rustls 0.23.49, rustls-webpki 0.103.17, tokio
  1.54.1, h2 0.4.21 and serde_json 1.0.157. The gateway now builds with
  `--locked`.
- The images run on Node 24 LTS (Node 20 reached end of life in April 2026),
  Python 3.12.16 and Debian 13.8, with every base pinned by digest and the
  Python dependencies installed from `constraints.txt`.

## [0.4.18] - 2026-07-01

### Fixed

- **A recycled bootstrap round no longer wedges the whole run when its claim
  txid wasn't recorded.** A drain reverse swap can reach `completed` (Boltz
  settled, funds recycled on-chain) with no persisted `claim_txid` — the
  claim-broadcast-but-not-committed race (incident 2026-06-16). The bootstrap
  round required the txid to settle, so an otherwise-successful round stalled in
  "recycling (confirming)" indefinitely. The round now settles on `completed`
  regardless of the txid (which is only a mempool-link convenience); the run
  continues to the next round with inbound correctly credited.

## [0.4.17] - 2026-07-01

### Fixed

- **Retrying a failed inbound build now starts a fresh run.** Re-running an
  identical plan previously returned the old, already-failed run instead of
  launching a new one: the execute idempotency check (meant to dedupe browser
  double-submits) matched the plan-token digest against the terminal run. The
  `plan_token_digest` UNIQUE constraint is dropped (migration `051`) and
  idempotency now only folds a re-submission into a **non-terminal** run;
  double-submits and concurrent runs remain prevented by that lookup plus the
  one-active-run guard and execute advisory lock.

### Changed

- Refreshed the local test environment to the pinned dependency floors
  (fastapi, httpx, hypothesis) and updated two stale tests — the onboarding-skip
  storage test (now asserts the 0.4.6 server-side design) and the Boltz claim
  subprocess stub (now stubs `asyncio.create_subprocess_exec`).

## [0.4.16] - 2026-07-01

### Added

- **"Last build stopped" dashboard banner.** A failed inbound build
  (`partial_failure` / `stopped_insufficient`) is surfaced on the summary the
  SPA already polls, with **Retry** (re-opens the planner pre-filled so you
  review a fresh plan and confirm) and **Dismiss** (persisted server-side, so it
  doesn't reappear). Previously a failed build left you on the dashboard with no
  explanation after a refresh.

## [0.4.15] - 2026-07-01

### Fixed

- **Efficient/bootstrap builds no longer fail from the second channel on with
  "reserved wallet balance invalidated".** LND keeps an on-chain anchor reserve
  (~10k sat per channel, capped at 100k) to fee-bump force-closes, and it grows
  as the builder keeps earlier drained channels open. Each round is now sized to
  leave that reserve, and an in-flight round that hits the limit self-heals by
  shrinking its capacity and retrying the same peer instead of cycling the peer
  catalog.

## [0.4.14] - 2026-07-01

### Added

- **Mempool links for every on-chain step of a bootstrap round.** The round card
  now surfaces the drain swap's lockup and claim (recycle) txids as they appear —
  so channel-open, lockup, and recycle each have a live "view in mempool" link
  during their confirmation wait, not just the channel open.

## [0.4.13] - 2026-07-01

### Fixed

- **First-hop-pinned Lightning payments now work.** The bootstrap "recycle"
  drain, the Braiins channel-open drain, circular rebalancing, and Anonymize
  self-pay pinned the outgoing channel with a field recent LND rejects
  (`outgoing_chan_id`), so the payment was never created and the step stalled at
  "Sending over Lightning". Pins now use the repeated `outgoing_chan_ids` field
  and force single-path (LND drops a pin when MPP is enabled).

## [0.4.12] - 2026-07-01

### Added

- **Mempool-explorer link icons on the channel-setup progress views.** Wherever
  a step waits for an on-chain transaction to confirm (Efficient/bootstrap rounds
  and multi-channel opens), the transaction opens in the configured mempool
  explorer. The run-progress poller also re-renders icons each tick.

## [0.4.11] - 2026-07-01

### Fixed

- **Interrupted inbound swaps recover instead of hanging at "Sending over
  Lightning".** A reverse swap interrupted at the pay step (e.g. an app update
  restarting the worker) was stranded in `paying_invoice` with no Lightning
  payment ever sent. The pay step is now re-entrant — it re-sends only when LND
  confirms no payment is live (never double-paying) — and crash recovery routes
  pre-payment swaps back through the pay driver.

## [0.4.10] - 2026-07-01

### Fixed

- **The channel-build progress view survives a page refresh.** Reloading
  mid-build dropped you on the dashboard with no way back to the live progress.
  The in-flight run is surfaced on the wallet summary and restored on load; the
  progress view can be minimized ("Back to dashboard") and reopened via a
  dashboard banner while it runs in the background.

## [0.4.9] - 2026-07-01

### Fixed

- **Automated channel opens wait for the peer to actually connect.** `connect`
  is asynchronous (it returns before the handshake completes), so `open_channel`
  raced ahead and was rejected with "peer … is not online". The
  bootstrap/parallel executors now poll until the peer is connected before
  opening, then fall back to the next peer if it never comes online.

## [0.4.8] - 2026-07-01

### Fixed

- **Automated channel building no longer wedges with "Event loop is closed".**
  The shared LND HTTP client was bound to a Celery tick's event loop and reused
  on the next tick's (closed) loop, permanently stalling a run after the first
  tick. The client is now rebuilt per worker loop (and closed cleanly at tick
  end). A transient "peer not online" on open is also retried on the same peer
  before escalating.

## [0.4.7] - 2026-06-30

### Fixed

- **Onboarding now carries your chosen plan into the connect step.** After
  depositing, the post-deposit screen led with the manual "open a single
  channel" form instead of the plan you picked in the welcome wizard (e.g.
  Receive → Efficient). The chosen plan was saved correctly, but the connect
  screen's "you chose …" cards were gated on a value read only from browser
  storage — with no reactive dependency, that gate evaluated once (at the
  welcome step, before a plan existed) and never re-ran, so the pre-applied plan
  was silently dropped. The plan is now held in reactive state (still persisted
  for reload survival), so the correct card ("build inbound efficiently" for
  Efficient receive, "open your channels" for spend/both/fast-receive) appears
  and the manual form stays a collapsed secondary option.

## [0.4.6] - 2026-06-30

### Fixed

- **Onboarding reliably reappears for a fresh node or a fresh install.** The
  "skip onboarding" preference was previously a browser (`localStorage`) flag,
  which survived an Agent Wallet / LND reinstall and differed per browser — so a
  reinstalled or handed-on node could skip straight to the dashboard. The
  preference is now stored server-side (in the app's database) and scoped to the
  LND node identity, and surfaced on the wallet summary the dashboard already
  polls. A new node (different node identity) or a fresh install (the app's data
  is wiped on uninstall) shows the welcome wizard again, while a deliberate skip
  still sticks for the current node across reloads, browsers, and devices.

### Added

- A small server-side `dashboard_settings` key/value table (created automatically
  by a database migration on upgrade) backing the onboarding-skip flag, with
  `POST /dashboard/api/onboarding/skip` and `/resume` endpoints.

## [0.4.5] - 2026-06-30

### Changed

- **Braiins Deposit is now a 3-card wizard.** The previously dense single-scroll
  form is split into three focused cards — *source* → *amount & address* →
  *review & confirm* — with progress dots and Back/Next, mirroring the onboarding
  wizard. All functionality is retained (source picker with tooltips, the
  advanced open-a-channel option, amount presets, destination address, the
  include-extras choice, the "what happens next" summary, and the full fee
  preview); options just live on the card they belong to, so a non-technical user
  can move through it a step at a time.
- **The "open a single channel manually" section on the post-deposit connect
  screen is now a collapsed accordion** whenever the welcome wizard already
  pre-applied a plan — leading with the recommended path and tucking the manual
  form behind a header. With no pre-applied plan it stays expanded (it's then the
  primary path). Applies to every intent (bootstrap and parallel).

### Fixed

- **Onboarding shows again on a fresh node.** The "skip onboarding" preference
  was stored as a global browser flag, so it survived an Agent Wallet / LND
  reinstall and wrongly sent a brand-new node straight to the dashboard. It's now
  scoped to the LND node's identity, so a fresh node shows the welcome wizard
  again while a deliberate skip still sticks for that node.
- Braiins Deposit review card now explains a disabled "Start" (e.g. the
  channel-open peer is unreachable) instead of greying out with no reason, and
  the amount/address card hints why "Next" is disabled.

## [0.4.4] - 2026-06-30

### Fixed

- **On-chain "Send max" now truly empties the wallet.** It previously sent
  `balance − estimated_fee` as an explicit amount, so when the actual fee came
  in lower than the estimate LND created a change output and left a small
  remainder behind (e.g. ~346 sats). "Send max" now uses LND's native sweep
  (`send_all`) — the entire balance goes to the destination with no change
  output, so nothing is left over. Applies to both the On-chain Send and Cold
  Storage "max", including coin-control (sweeps the selected UTXOs). A normal
  partial send is unchanged.

## [0.4.3] - 2026-06-30

### Removed

- Removed the bootstrap planner's "final push round" option. Its trigger
  condition could never actually be met (a channel large enough to open was
  always large enough to drain by swap, so the push path was unreachable), and
  the underlying behaviour — pushing the leftover to the peer's side of a
  channel — was a sharp, easily-misunderstood trade-off (you'd recover that
  balance only by receiving payments, and forfeit it on an early close). The
  checkbox, request fields, and the unreachable executor branch are gone; the
  loop simply stops and leaves any un-swappable residual on-chain (spendable).

## [0.4.2] - 2026-06-30

### Fixed

- The channel-mix progress view's per-channel status labels used a regex-based
  text transform the dashboard's CSP build can't parse, so they failed to render
  (with a console error) on the "Building inbound" / parallel-open screens. The
  labels render correctly now.

### Changed

- Reworded the onboarding "ready to connect" skip link from the unclear "Prefer
  the regular dashboard?" to "Prefer to set things up yourself?".

## [0.4.1] - 2026-06-30

### Fixed

- **Form inputs now work under the dashboard's Content-Security-Policy.** A number
  of forms — the channel-mix planner, the Send-payment source picker, the
  Rebalance destination picker, BOLT 12 issue/pay, API-key creation, and the
  audit-log filter — used an input-binding pattern the CSP build of the frontend
  framework rejects, so typing into or toggling those fields silently failed
  (with a console error) on CSP deployments. All of these fields update correctly
  now.
- **Onboarding carries your earlier choices into the channel step.** After your
  deposit confirms, the "build inbound efficiently" path now pre-fills the
  receive target you picked in the welcome wizard instead of presenting a blank
  field — no re-entering what you already told it (the parallel/open-channels
  path likewise remembers your chosen capacity).
- The Fund Wallet dialog **closes automatically once your deposit is detected**,
  advancing to the next step instead of leaving you waiting on a now-stale
  address and QR.

### Changed

- The Fund Wallet dialog gained a **"Copy amount (sats)"** control next to the
  suggested deposit, copying the raw number (no separators) so it pastes cleanly
  into a sending wallet's amount field. The suggested-deposit hint now appears
  only once an address (and its QR) has been generated, and hides again on "New
  Address" until the next QR appears.
- The welcome message now notes that Agent Wallet works **on-chain as well as
  over Lightning**, rather than implying Lightning only.

## [0.4.0] - 2026-06-30

### Added

- **Cancel a running channel-mix plan.** The plan-progress view now has a
  **Cancel run** control for both strategies (the parallel open and the
  capital-efficient inbound bootstrap). Cancelling immediately stops the
  wallet from starting any *new* channel opens or swaps and frees you to
  start a fresh plan right away; anything already in flight (a broadcast
  channel open, an in-flight swap) simply finishes on its own — no funds are
  ever stranded. Previously a plan that got stuck waiting on a slow or
  abandoned channel could leave you unable to start a new one at all.
- **Self-healing stuck plans.** A plan that wedges — e.g. on a channel that
  was force-closed mid-run or whose funding tx never confirmed — now resolves
  itself without any action from you. The executor detects a genuinely
  dead/force-closed channel (matched by channel point against LND's pending
  view) and fails just that round/channel; and, as a last-resort backstop, a
  single open/swap wait that runs far past any reasonable confirmation window
  is timed out — so one stuck plan can never pin the wallet indefinitely.

### Changed

- **More resilient channel layout for receive/balanced plans.** Instead of
  one large channel, a plan now opens several smaller (~150k-sat) channels
  across different providers, so a single uncooperative peer can't sink the
  whole plan and liquidity is spread for better routing. Provider selection
  is now weighted-random — favouring cheaper, healthier peers while varying
  per wallet, so installs don't all converge on the same few nodes. The
  on-chain close-cost reserve now grows sub-linearly with channel count
  rather than charging a full reserve per channel.
- Hardened against two overlapping plans starting at once: the
  one-active-plan guard is now atomic, so near-simultaneous requests can't
  both kick off a run.

### Fixed

- **Fast receive now actually seeds inbound.** Choosing the "Fast" receive
  option previously opened a single *outbound* channel with no inbound
  liquidity, defeating the purpose; it now routes through the channel-mix
  planner so the channel is seeded with receivable capacity as intended.
- The "just exploring / light" deposit preset no longer shows a confusing
  "raised to ~150,000" note — the light preset is now sized to open a clean
  ~150k-sat channel, and the floor-adjustment note only appears for a custom
  amount the user typed.

## [0.3.0] - 2026-06-30

### Added

- **Intent-first funding guidance on first launch.** The empty-wallet welcome
  screen is now a short, conversational wizard that helps a new user decide
  *how much* to deposit based on *how* they'll use the node, instead of a bare
  "deposit some bitcoin" prompt. It asks what they want to do (spend / receive /
  both / just exploring) and a rough scale, then recommends a concrete deposit
  amount and strategy — reusing the channel-mix planners so the numbers match
  what the wallet will actually do.
  - **Receive** offers an honest **Efficient vs Fast** choice: *Efficient* uses
    the capital-efficient inbound bootstrap (deposit a fraction, build the rest
    over a few hours by recycling); *Fast* funds the inbound directly up front.
    Each shows its real time and fee cost. Bootstrap is only offered when Boltz
    is reachable.
  - **Spend** is funded as pure outbound (a clean ~1:1 deposit, no swap), and
    **Both** as a balanced channel; *just exploring* suggests a small starter.
  - The recommendation card shows the suggested deposit, a plain-language
    rationale, and a **"Why this amount?"** breakdown (capacity, fees, reserve,
    cushion — or, for bootstrap, rounds/time/fees/residual). Loading and error
    states never dead-end: a failed suggestion falls back to "choose the amount
    myself."
  - The chosen plan is carried through the deposit wait (so the "deposit on the
    way" screen explains what happens next) and pre-applies after funds confirm —
    the connect step leads with the chosen strategy. The **Fund Wallet** dialog
    now shows the suggested amount and encodes it in the address QR (BIP21) so a
    sending wallet pre-fills it.
  - Backed by a new dashboard endpoint that maps intent → deposit recommendation
    over the existing planners.

## [0.2.0] - 2026-06-29

### Added

- **Capital-efficient inbound bootstrap.** A new channel-mix strategy that
  builds a large amount of inbound (receive) liquidity from a small on-chain
  deposit by *recycling* capital: it opens one channel, reverse-swaps that
  channel's balance back on-chain (which leaves the channel able to receive),
  then reuses the returned funds to open the next channel — repeating until it
  reaches your target or the recyclable balance falls below a single channel's
  worth. A modest deposit can accumulate several times its size in inbound,
  bounded only by the cumulative per-round fees and the unspendable channel
  reserve rather than by the total inbound target.
  - **Planner.** A pure, deterministic schedule simulator with two framings —
    "I want to receive ~X" (finds the minimal deposit) and "I have ~X to start"
    (shows the expected inbound) — surfacing the round count, time estimate
    (each round waits for on-chain confirmations, so the loop takes hours),
    total fees, and the capital left as outbound/reserve, all before anything
    happens on-chain. Bootstrap is not offered when Boltz is unreachable.
  - **Executor.** A sequential, settle-aware executor opens one channel at a
    time, sizes the drain from the live channel, pins the reverse swap to that
    channel, and waits for the swap claim to confirm on-chain before recycling
    the returned capital into the next round. It is crash-safe and resumable
    (idempotent on the funding txid and the swap id) and driven by the periodic
    recovery beat, so a multi-hour run survives worker restarts. Failure modes
    are handled conservatively — funds are never destroyed, only delayed or left
    as a usable channel — and the loop stops cleanly with a partial result
    rather than retrying forever; an unreachable peer escalates to the next one
    instead of wedging.
  - **Dashboard.** A "Build inbound efficiently" strategy toggle in the
    channel-mix planner with the full pre-run estimate, live per-round progress
    (inbound built, fees spent, rounds done), a "Stop after this round" control,
    and an onboarding tie-in offering the bootstrap path to new users with a
    small balance.
  - Only one channel-mix run (parallel or bootstrap) executes at a time, so two
    capital-consuming loops can't race the same on-chain UTXO set.

### Fixed

- **Channel-mix (parallel) executor: corrected the LND open-channel call.** The
  parallel channel-mix path invoked `open_channel` with a stale keyword argument
  and read a non-existent result field for the funding txid; both are corrected
  to match the LND service contract, so executor-driven opens and their txid
  audit records work as intended.

## [0.1.3] - 2026-06-29

### Fixed

- **Copy buttons work when the dashboard is served over plain HTTP.** The
  clipboard helpers used `navigator.clipboard`, which the browser only exposes
  in a secure context (HTTPS or localhost). When the dashboard is reached over
  HTTP on a LAN (e.g. an Umbrel install at `http://<device>.local`), it is
  undefined, so every Copy button threw `Cannot read properties of undefined
  (reading 'writeText')` — including "Copy Address" in the fund-wallet wizard.
  Copying now falls back to a hidden-textarea `document.execCommand('copy')`
  when the Clipboard API isn't available, so all copy actions work over HTTP.

## [0.1.2] - 2026-06-28

### Fixed

- **Reverse swaps no longer fail with Boltz "invalid pair hash".** Reverse
  swap creation echoed a `pairHash` back to Boltz; Boltz rejects the request
  (HTTP 400 "invalid pair hash") whenever that hash doesn't match its current
  reverse-pair config, which rotates frequently — so any drift between
  fetching the pair info and creating the swap turned a legitimate swap into a
  hard failure. The submarine-swap path already omitted `pairHash` for this
  exact reason; the reverse path now does the same and lets Boltz price at
  current rates. This had been breaking cold-storage Lightning withdrawals,
  the dashboard's "Open Inbound → To my wallet" flow, channel-mix rebalances,
  and Braiins on-chain deposits funded by opening a channel. Safety is
  unchanged: the returned hold-invoice is still bound to our preimage hash and
  amount before it is paid.
- **Braiins deposits no longer get stuck at "awaiting 1st confirmation" when
  the chain indexer is unavailable.** The send-tx confirmation watch read the
  count only from the Electrum/Mempool indexer; if that was down or lagging
  (e.g. returning 404 for a not-yet-indexed txid), a deposit whose tx had
  actually confirmed would never complete. It now falls back to **LND** (which
  broadcast the tx and tracks its own confirmation count), so completion no
  longer depends on the external indexer. Related hardening:
  - When neither the indexer nor LND can report on the tx, the dialog shows a
    clear "can't reach your chain indexer — funds are safe, will finish
    automatically" message instead of the misleading "awaiting 1st
    confirmation".
  - `broadcast_block_height` falls back to LND's height when the indexer tip is
    unavailable, so the stuck-after-N-blocks warning still works.
  - A Mempool **404** (a not-yet-indexed txid) is treated as a clean
    "not found" rather than a backend failure, so a lagging indexer no longer
    trips the circuit breaker and cascades into the fee endpoints.
- **Chain backends (Electrum + Mempool HTTP) now work from background
  tasks.** Both are process-wide singletons holding event-loop-bound state
  (asyncio `Event`/`Lock`/`Future`s for Electrum; the httpx client for
  Mempool), but Celery runs each task on its own short-lived event loop.
  Reusing the singletons across loops raised `RuntimeError: <Event> is bound
  to a different event loop` (Electrum, every call) and `Event loop is closed`
  (Mempool), which tripped both circuit breakers and made *all* chain reads
  from periodic tasks fail — the underlying cause of the stuck-confirmation
  symptom above. The clients now detect a loop change and rebuild their
  loop-bound state on the current loop (the long-lived web-server loop is
  unaffected, so its persistent Electrum connection is preserved). The
  circuit breaker's half-open probe lock (an `asyncio.Lock`, also a shared
  singleton) is rebound the same way, so a recovery probe from a fresh task
  loop can't wedge the breaker.

### Changed

#### Braiins deposit channel-open peer selection

- **Small channels now try the small-channel catalog, cheapest first, with
  automatic fallback.** When a Braiins on-chain deposit opens a channel to
  fund the swap, the small band previously used a single hardcoded preset.
  It now attempts the vetted small-channel **catalog** peers ordered most
  economic first (by fee-rate ppm, then base fee, with routing health as a
  tiebreaker; marginal-routing peers are excluded from the auto-list). If a
  peer can't be reached or rejects the open — before any funding transaction
  is broadcast — the deposit falls back to the next candidate, and so on. The
  operator-configured preset (Megalithic small-channel node) remains the final
  fallback, so non-mainnet and catalog-disabled deployments are unchanged.
- **Large channels are unchanged** — capacities at or above the proper node's
  minimum still open to the operator-configured main node (Megalithic).

#### Braiins deposit fee breakdown

- **Clarified the "Lightning routing headroom" line with a click-to-open info
  popover.** This figure is a safety reserve (capped at 3%), not a fee that is
  paid out — the actual routing fee is typically a small fraction of it and any
  unused amount stays in the wallet's Lightning balance. A tappable info icon
  (matching the wizard's other glossary popovers) now explains this so the
  reserved amount isn't mistaken for a charge.

#### Tip-the-developer flow

- **Removed a redundant step.** The "Buy the developer a coffee" flow collected
  the amount and comment, then showed a second screen repeating the same amount
  and comment before the final confirm-and-send screen. The amount/comment are
  now carried straight through to the final confirmation (fee tweak + send). If
  the amount falls outside the recipient's min/max (or the recipient pins a
  fixed amount), the recipient card is still shown so it can be adjusted.

## [0.1.1] - 2026-06-28

### Added

#### Small-channel peer discovery
- Public guide [`docs/small-channel-peers.md`](docs/small-channel-peers.md):
  a vetted list of 16 Lightning routing peers confirmed (by empirical
  channel open) to accept ~150,000 sat opens. For each peer: pubkey,
  socket, channel count, capacity, fee structure (median + min/max
  base/ppm), outbound-enable ratio, `min_htlc` / `time_lock_delta` /
  `max_htlc`, geographic location, and a plain-English summary of
  trade-offs. Intended for new operators / small wallets needing
  inbound liquidity without committing to 1M-sat-plus channels.
  Indexed in `docs/README.md`.
- Companion CLI tooling at [`scripts/peer_probe/`](scripts/peer_probe/):
  `recon.py` ranks the LN graph by small-channel-friendliness from a
  local LND's `DescribeGraph` view; `probe.py` walks the resulting
  candidates one at a time, opening a real ~150 k sat channel, and
  records each outcome to a persistent JSON checkpoint so the
  operator can stop / resume across many rounds without losing
  state. Both honour an operator-supplied SKIP set and the new
  routing-health filter (see *Changed* below).
- **Catalog-driven peer picker in the onboarding wizard.** The
  first-channel `ready_to_connect` step offers three modes:
  **Recommended** (auto-selects a ⭐ catalog peer that accepts the
  entered amount), **Pick from list** (a sortable table of all
  eligible peers with fee / channels / capacity / min-open / location
  columns and a per-row details disclosure showing the catalog
  summary), and **A different node** (paste a pubkey or
  `pubkey@host:port`). ⚠️-flagged marginal-routing peers are excluded
  from auto-pick and from the cheapest-only mode but remain visible
  and pickable from the list, where their caveat renders inline.
  Non-mainnet networks and operators who set
  `SMALL_CHANNEL_PEER_CATALOG_ENABLED=false` collapse the wizard to
  the custom-pubkey mode only. Operators can pin their own ⭐ via
  `SMALL_CHANNEL_PEER_RECOMMENDED_DEFAULTS` (comma-separated pubkey
  hex) or supply a JSON overrides file via
  `SMALL_CHANNEL_PEER_OVERRIDES_PATH` to add, replace, or block
  individual entries on top of the bundled catalog. The catalog
  itself is served from `GET /v1/peer-catalog/small-channel`
  (API-key auth) and a session-authed wrapper at
  `/dashboard/api/peer-catalog/small-channel`.
- **Channel-card catalog enrichment.** Each active or pending channel
  whose peer matches the catalog renders an inline ⭐
  (recommended-default) or ⚠️ (marginal-routing caveat) badge next to
  the peer alias, plus an info icon that opens a CSP-safe popover
  showing the peer's summary, fee tier, connectivity tier,
  outbound-enabled ratio, location, and snapshot date. The Channels
  tab header surfaces a one-line `X of your Y channels are with peers
  in our vetted catalog` summary when at least one matches; the
  summary stays hidden when none do, so a wallet whose peers aren't
  in the catalog sees nothing drawn attention to.

#### Channel-mix planner
- **Guided wizard for opening several small channels in one pass.**
  Appears in the onboarding wizard's `ready_to_connect` step alongside
  the single-channel picker when on-chain balance exceeds 400,000 sats
  (the `CHANNEL_PLANNER_AUTOOFFER_FLOOR_SATS` threshold), and from the
  Channels tab via a **Plan multiple channels…** button so wallets
  with existing channels can still run the planner to add capacity.
  The user supplies a target Lightning capacity, a balance shape
  (Send-heavy / Balanced / Receive-heavy / Custom inbound %), a peer
  mix (Recommended diverse / Cheapest fees), and optionally opts in
  to leave room for one more channel later. The planner returns two
  prominent funding numbers: `minimum_sats` (sum of channel capacities
  plus today's open fees at the medium-priority feerate) and
  `recommended_sats` (adds a per-channel close-fee reserve so each
  channel can be cleanly closed at high feerate, plus a fee-spike
  cushion sized against the high-priority feerate so a mempool move
  between deposit and broadcast doesn't strand the open). A *Why the
  buffer?* inline disclosure breaks down each component; a *Send the
  minimum instead* link collapses the headline with a soft warning
  for users who specifically want to fund tight. Peer selection
  always includes at least one ⭐ catalog entry when one fits the
  amount, then fills remaining slots optimising geographic and
  operator diversity at the cheapest fee tier. When both electrs and
  the mempool HTTP backend are unreachable, the planner falls back to
  a 20 sat/vB conservative estimate with an inline warning rather
  than refusing to render.
- **Plan-then-execute endpoints with HMAC plan-token gating.**
  `POST /v1/wallet/channel-mix/plan` runs the planner with the
  caller's inputs and returns `{plan, plan_token}`; the token is an
  HMAC-SHA256 over the canonical-JSON-encoded plan body, keyed from
  `SECRET_KEY` with a domain-separated subkey so it can't collide with
  the audit-chain MAC or the API-key digest. `POST /v1/wallet/channel-mix/execute`
  accepts the original inputs plus the token, re-runs the planner,
  verifies the token against the freshly-computed digest, and either
  persists a `ChannelMixRun` row + enqueues the executor task or
  rejects with `409 plan_stale` and a fresh plan body so the caller
  can re-confirm. Token verification is a re-run + canonical-JSON
  comparison rather than a raw HMAC compare, so a stale plan whose
  execution would now produce different per-channel allocations is
  rejected even if the token decodes cleanly. A SHA-256 digest of the
  token is persisted on the run row with a `UNIQUE` constraint, so a
  re-submitted execute call (browser retry, double-click, transient
  network loss) is mapped to the original run rather than opening
  every channel twice. The session-authed dashboard exposes the same
  surface at `/dashboard/api/channel-mix/{plan,execute,runs/{id}}`.
  Both `plan` and `execute` carry per-IP rate caps (60/minute and
  20/minute respectively) — comfortably above interactive use while
  bounding a runaway loop that could otherwise hammer the mempool fee
  oracle or enqueue executor work without limit.
- **Per-channel atomic executor with crash-resilient state.** The
  Celery executor opens each channel as an independent step — a
  single failed open doesn't strand the others — and follows up with
  a Boltz reverse-swap inbound-seed step on each channel that the
  planner allocated one for. Each open and each open failure writes a
  `channel_mix_open` audit-log row keyed by the executing run id, so
  operator-side audit chain review covers executor-driven channels
  with the same shape it covers hand-driven `/channel/open` calls.
  Two Celery workers racing on the same run id — for example the
  dashboard's initial enqueue plus the periodic recovery task — are
  serialized by a `SELECT ... FOR UPDATE` lock on the
  `channel_mix_runs` row, so only one worker can advance a given run
  per tick and the funding-broadcast race is impossible.
  `GET /v1/wallet/channel-mix/runs/{id}` returns per-channel state
  (`open_state` in `queued` / `opening` / `open_pending` /
  `open_active` / `open_failed`, paired with `seed_state` in `queued`
  / `swapping` / `seeded` / `seed_failed` / `skipped`) plus the
  run-wide rollup (`queued` / `in_progress` / `complete` /
  `partial_failure` / `cancelled`). The dashboard polls every 5 s and
  renders the per-channel progress with inline error strings on
  failed slots. A periodic `recover_channel_mix_runs` Celery-beat
  task runs every 5 minutes to pick up any run left non-terminal
  after a worker crash.

#### Dashboard
- **Reverse-swap lockup transaction surfaced in the UI.** `BoltzSwap.lockup_txid`
  is now persisted the first time we observe a `transaction.mempool` /
  `transaction.confirmed` event from Boltz, and both the Open Inbound
  and Cold Storage panels render a Mempool link plus live confirmation
  count for the lockup TX (alongside the existing claim-TX panel).
  Previously the lockup txid was referenced only during ephemeral
  verification and the user had no visibility into the on-chain step
  while waiting for it to confirm.
- **"Reconnect peer" action on stuck channels.** When a channel is
  inactive because we're still waiting for the peer to send
  `channel_ready` after enough confirmations (standard LND foot-gun
  after a long open), the dashboard channel card now offers a one-tap
  "Reconnect peer" button that disconnects + reconnects the peer via
  the new
  `POST /dashboard/api/channels/{chan_id}/reconnect-peer` endpoint.
  Picks the best clearnet address from the peer's gossiped
  `node_announcement` with clearnet-IPv4 → clearnet-IPv6 → Tor
  fallback. No funds movement; safe to run against an
  already-healthy channel.
- **Three-state channel-status indicator.** Channel cards now
  distinguish **active** (green), **waiting for `channel_ready`**
  (yellow, with the "Reconnect peer" affordance), and **peer offline**
  (grey). Backed by a new `LNDService.list_peer_pubkeys()` helper
  whose result is joined with the active-channels list so the
  dashboard can tell apart the two "inactive but not the same thing"
  states that both surface as `active=False` on LND's channel record.
- **One-tap "use suggested amount" retry on cold-storage rejection.**
  When `POST /dashboard/api/cold-storage/initiate` is rejected for
  `insufficient_balance`, the response now includes
  `available_sats` and `suggested_amount_sats` (the largest
  amount whose `A * (1 + routing_fee_buffer_pct)` fits in
  `available`). The dashboard renders an inline retry button that
  drops the suggested value into the amount field, so users no
  longer need to redo the math by hand.

### Changed

#### BOLT 12
- **Blinded-path `PAYINFO` safety-margin base bumped 1,000 → 1,500 msat**
  (`BOLT12_BLINDED_PATH_PAYINFO_SAFETY_MARGIN_BASE_MSAT`). A multi-hop
  intro audit row on 2026-06-26 showed a ~367 msat extra undisclosed
  deduction, which fit within the prior 1,000 msat floor only with
  zero headroom. Raising the default to 1,500 preserves the same
  flat-headroom property with margin. Per-payment cost: 0.0015 sat
  (negligible). `start.sh` and `.env.example` updated to match.

#### Boltz claim subprocess + DB pool
- **Boltz claim/refund Node.js subprocess calls are now non-blocking.**
  Replaced four blocking `subprocess.run(timeout=…)` sites in
  `BoltzSwapService` — `cooperative_claim`, `unilateral_claim`,
  `cooperative_refund_submarine`, `unilateral_refund_submarine` —
  with `asyncio.create_subprocess_exec` + `proc.communicate`. The
  previous synchronous call froze the entire event loop for up to
  120 s per call, which under sustained load left the async
  SQLAlchemy pool unable to recycle connections (see *Fixed*). The
  10-second keypair-gen subprocess at swap creation is unchanged —
  its blocking window is short and the call doesn't hold a DB
  session.
- **Boltz-recovery classifier soft-pedals fresh failures.** During
  the first 20 minutes after a failed cooperative-claim attempt
  (`CLAIM_RETRY_GRACE_SECONDS = 20 * 60`), the classifier now
  returns a new INFO-severity `claim_retry_in_progress` hint with
  copy "Retrying claim shortly" rather than the WARNING-severity
  `claim_retry_available` "Claim attempt failed; retry available."
  The auto-retry pipeline (Boltz status poll, periodic
  `recover_boltz_swaps`, or external block notification) almost
  always lands the next attempt within this window; previously
  users saw a scary banner during the normal recovery cycle. The
  same retry action stays available throughout — only the copy and
  severity are downgraded.

#### Peer-probe recon filter
- **`recon.py` now excludes non-routing nodes.** New
  `--max-disabled-outbound-ratio` flag (default 0.50) drops nodes
  whose own outbound policy is disabled on more than 50% of their
  channels — catches the "accepts opens but won't actually route"
  pattern (e.g. 1ML.com node ALPHA, 82% disabled outbound, confirmed
  non-routing after a 150 k sat open + three reverse-swap attempts
  hitting `FAILURE_REASON_NO_ROUTE`). Combined with a small
  hardcoded `SKIP_PUBKEYS` set covering known self-rejecting
  nodes (Megalithic main + small-channels), custodial wallets
  (Wallet of Satoshi), and now 1ML.com node ALPHA.

#### Documentation
- README brought current with the code: alembic head bumped
  043 → 047 in the Project Structure listing; test-suite size
  corrected from "~1,400 tests" to "~3,900 tests across 376
  files"; Boltz retry-backoff tiers corrected from
  "10 s → 30 s → 120 s → 300 s" to the actual
  "15 s for the first 10 retries → 60 s for the next 20 → 300 s
  thereafter"; the API Reference admin table no longer lists four
  REST endpoints (`POST /v1/admin/api-keys` and its
  PATCH/DELETE/purge siblings) that have always been
  dashboard-only — API-key mutations stay session-authed and
  CSRF-gated at `/dashboard/api/api-keys[...]`. The Quickstart
  bootstrap-script callout now points subsequent-key creation at
  the dashboard's **⚙ Settings → API Keys** panel.

### Fixed

- **PostgreSQL connection-pool exhaustion under reverse-swap load.**
  The four blocking `subprocess.run(timeout=120)` calls in
  `BoltzSwapService` (see *Changed*) were freezing the event loop
  for up to 120 s per claim, holding open any DB session that
  happened to be checked out by the same coroutine. Under load
  this leaked 30 PostgreSQL connections into `idle in transaction`
  state, exhausting the SQLAlchemy pool (`pool_size=10 +
  max_overflow=20`) and causing the BOLT 12 settlement-subscriber
  poll, `/ready` health probe, and dashboard polls to fail with
  `QueuePool limit of size 10 overflow 20 reached`. Surfaced in
  StartOS as `Node Connectivity: Timed out. Retrying soon…`.
- **Reverse-swap "Max" button no longer fails the server-side check.**
  The dashboard previously auto-filled the Max amount without
  subtracting the 3% Boltz routing-fee buffer, so a fresh Max
  value would be rejected by `/cold-storage/initiate` at confirm
  time. A new `_withBoltzBuffer()` helper now applies the buffer
  client-side using the same constant the server enforces, so the
  numbers stay in sync.
- **Peer-probe state no longer poisoned by our-side failures.**
  `probe.py` now detects "our LND ran out of on-chain"
  (`reserved wallet balance invalidated`, `insufficient funds`)
  and **aborts the run without recording the attempted peer** —
  previously a wallet-OOM mid-batch falsely recorded every
  subsequent peer in the batch as `open_failed`. Transient
  transport errors (`connection refused`, `i/o timeout`, SOCKS
  read timeouts, etc.) are similarly skipped without recording so
  intermittently-flaky candidates stay in the pending queue for
  the next round.
- **Channel status no longer conflates two distinct
  "inactive" states.** LND returns `active=False` for both
  "channel exists on-chain but peer hasn't sent `channel_ready`
  yet" and "channel was active but the peer is now disconnected."
  The dashboard now distinguishes them (see the three-state
  indicator under *Added*), so the operator sees the correct
  remedy (wait / reconnect peer) instead of the same generic
  "inactive" state for both.

### Security

- **PostgreSQL `idle_in_transaction_session_timeout=300000`** (5 min)
  added to the asyncpg `connect_args` as a safety net. Any future
  session that gets abandoned mid-transaction — e.g. by coroutine
  cancellation while a long external await is in progress — will be
  reaped by PostgreSQL rather than sitting in the pool forever.
  Defence-in-depth against the specific bug fixed above and against
  any future similar regression.

## [0.1.0] - 2026-06-23

### Added

#### Dashboard
- Interactive single-page dashboard (Alpine.js + Tailwind CSS + Jinja2)
- Token-based login with session cookie authentication
- Balance overview cards: Total (BTC/sats toggle), On-chain (confirmed + pending), Outbound Lightning, Inbound Lightning
- Live mempool fee estimates bar (Low / Medium / High sat/vB) with error handling
- Collapsible Node Info panel (alias, sync status, channels, peers, block height)
- Five tabbed data views: Channels, Payments, Invoices, On-chain Transactions, Activity (Audit Log)
- Channel list with capacity visualization, remote alias, active/inactive status, and pending channels. Each card shows its last-activity time beside the local balance and offers two per-channel actions: **Rebalance** and **Open Inbound**
- Open Inbound dialog (per channel): frees up room to receive on a chosen channel by moving some of its balance out, with two destinations — **To my wallet** (a channel-pinned Boltz reverse swap into the user's own on-chain wallet, with a one-tap **Generate** button that mints a fresh native-SegWit address, a review step, and guided one-tap recovery if a swap gets stuck) or **Pay a Lightning bill** (pay a BOLT11 / LNURL / Lightning address out through that channel, with an optional max-fee control). Live fee preview with expandable details, an amount **Max** clamped to the channel's spendable balance, a swap progress tracker with the on-chain claim txid (copy + mempool link), and mid-swap refresh resume
- Close Channels dialog: a multi-select picker (search / sort / show-offline) for closing one or more channels at once. Online peers are closed cooperatively (funds back in minutes); offline peers are auto-detected and closed with a clearly-warned force close (funds time-locked until they mature). A review step groups cooperative vs force closes, a destructive confirm gates the action, and per-channel results offer a one-tap "force close instead" when a cooperative close can't reach the peer. Closing channels render in the channel list with plain-language status — cooperative closes show the closing tx + confirmations, force closes show a release countdown — and the On-chain card surfaces funds being released from a force-closed channel
- Fund Wallet dialog: address type selector (Taproot / Native SegWit / Nested SegWit), QR code, click-to-copy
- Send Payment dialog: multi-step flow with invoice paste, input type detection (BOLT11 / LNURL / Lightning Address), decode & review with expiry check, success/failure result with fee and hop details. Advanced routing controls mirror the Rebalance dialog: a `% / sats` fee-limit toggle with a live `≈ N sats max` hint, a configurable send timeout, an optional outgoing-channel pin via a collapsible "Source channel" accordion (search + sort + show-all), and an explicit "Estimate fee" button that probes the route and shows hops + fee + ppm before committing. The LNURL amount input has a Max button clamped to both the recipient's `maxSendable` and (when a source channel is pinned) the source's outbound headroom
- Receive Invoice dialog: amount (or open-amount), memo, expiry selector (10 min / 1 hour / 24 hours), QR code display, click-to-copy
- Open Channel dialog: peer pubkey + host, funding amount, fee rate, push amount, private channel toggle
- Cold Storage dialog with two modes:
  - On-chain: address validation with type detection, fee priority selector with live rates, amount with Send Max, review step with irreversibility warning
  - Lightning (Boltz): non-custodial reverse submarine swaps, fee breakdown, min/max from Boltz pair info, swap progress tracker
- QR code generation for addresses and invoices
- Copy-to-clipboard with visual feedback throughout
- Dark navy theme with neon accent color palette

#### API Key Management & Audit Log
- Settings dropdown in the dashboard header (replaces the bare Logout
  button) with entries for **API Keys**, **Audit Log**, and Logout.
  CSP-safe Alpine component; closes on `Esc` or outside-click.
- Three-tier permission model for API keys — every key carries a
  `scope`: **monitor** (read all state and receive funds — generate
  addresses, create invoices — but never move funds out), **spend**
  (monitor plus pay invoices / keysend / withdraw to cold storage —
  the tier for autonomous agents), or **admin** (full control,
  including channel management and message signing). A `spend` key
  can move funds without the god-mode that opening/closing channels,
  signing, and key management require; a `monitor` key powers a
  receive-only agent (point-of-sale, invoicing, donations) that is
  provably unable to spend. `is_admin` / `can_spend` are derived
  views of the scope; fund-moving endpoints are gated by a dedicated
  `get_spend_key` dependency that accepts `spend` or `admin`.
- API Keys modal: full inventory view with scope pills
  (`monitor` / `spend` / `admin`) and status pills (`active`,
  `expiring` ≤14d, `disabled`, `expired`, `revoked`), filter +
  search, and per-row lifecycle actions — rename (inline), rotate
  (mints replacement at the same scope, soft-deletes the old key
  only after the operator confirms they captured the new plaintext),
  pause/resume, change scope (a three-way selector with an explicit
  confirm modal that requires an extra acknowledgement when
  escalating to admin), revoke (soft delete), and purge (hard
  delete; gated by `AUDIT_LOG_RETENTION_DAYS`).
- Newly minted plaintext keys are shown exactly once with a copy
  button, an unmissable warning, and a "I've saved it" confirmation
  that wipes the secret from component state. The clipboard is
  auto-cleared 60 seconds after copy with a visible countdown
  (best-effort; only blanks when the clipboard still holds the key,
  with a fall-back wipe when `navigator.clipboard.readText()` is
  denied).
- Bootstrap-only callout: when the inventory contains a single
  active admin key, an info banner nudges the operator to mint
  scoped per-agent keys and keep the bootstrap key as a break-glass
  credential.
- Self-protection: the dashboard refuses to revoke / disable /
  demote the only remaining active admin key (UI guards plus a
  service-layer check that runs on every mutation).
- Audit Log modal: cursor-paginated viewer with filters (action
  dropdown, key-name substring, time range presets `1h / 24h / 7d
  / 30d / all`), expandable rows that pretty-print the `details`
  JSON via `textContent` (never `innerHTML`), red left border on
  failed entries, and a **Verify chain** button that walks the
  hash chain and reports the first tampered row.
- API-key *mutation* (create / update / delete / purge) is
  operator-only: it lives exclusively on the dashboard's
  session-authed surface (`/dashboard/api/api-keys`) and is
  deliberately **absent** from the API-key-authed REST router, so no
  API key — of any scope, including admin — can mint, promote, or
  revoke another key. The admin REST surface
  (`/api/v1/admin/api-keys`) keeps only the read-only inventory
  listing.
- `app/services/api_key_service.py` is the single source of
  truth for create / list / update / soft-delete / purge plus the
  audit-log emission that goes with each mutation, so validation,
  self-protection, retention-window gating, and audit emission stay
  byte-identical regardless of caller.
- All dashboard mutations are CSRF-protected, attributed to the
  `DASHBOARD_KEY_ID` sentinel in the audit log with the originating
  IP, and surfaced in `Audit Log → Verify chain` for tamper
  evidence.

#### Sign / Verify Message
- Dashboard "Sign / Verify Message" modal in the On-chain tab with a
  three-step sign flow (form → review → result), a Verify tab with
  paste-and-autofill, and multi-format export (JSON, Sparrow / Bitcoin
  Core 3-line, ASCII armor) for address signatures plus signature-only
  or JSON export for Lightning node-identity signatures.
- Opt-in API endpoints for signing arbitrary messages with the
  base-layer wallet keys (BIP-322 simple for SegWit/Taproot, BIP-137
  for legacy P2PKH/P2SH-P2WPKH) and with the Lightning node identity
  key (zbase32). Verification endpoints are always mounted; sign
  endpoints are gated behind `ENABLE_SIGN_ADDRESS_API` and
  `ENABLE_SIGN_NODE_API` (both default `false`, so disabled routes
  return `404` to probes).
- Per-API-key sliding-window rate limit on sign ops
  (`SIGN_RATE_LIMIT_PER_HOUR`, default 30) backed by Redis and failing
  closed on Redis errors.
- Configurable max message length (`SIGN_MESSAGE_MAX_CHARS`, default
  4096) and audit-record-plaintext toggle (`SIGN_AUDIT_RECORD_MESSAGE`,
  default `false` — only SHA-256 + length recorded).
- Configurable dashboard address autocomplete
  (`SIGN_ADDRESS_AUTOCOMPLETE`: `txn_history` | `wallet_addresses` |
  `off`).

#### BOLT 12
- Pure-Python BOLT 12 codec for offers, invoice requests, and
  invoices: bech32-no-checksum encoding/decoding with `+`-continuation
  support, BigSize-prefixed TLV streams with strict canonical-encoding
  enforcement, and field-level helpers for every spec-defined record.
- Schnorr/BIP-340 signing and verification over the BOLT 12 merkle
  tag-hash tree, including the offer issuer key path and per-invreq
  payer key path, plus a selective-disclosure proof builder
  (`build_proof`) that reveals chosen TLVs while hiding the rest
  behind merkle siblings — signature-range TLVs (types 240..1000) are
  always stripped before proof emission.
- BOLT 12 REST router (`/v1/bolt12/*`, 17 endpoints): decode, import
  offer, list/get/deactivate offers, mint signed offers, set/clear
  default-receive offer, list invoices for an offer, fetch a stored
  invoice, build a disclosure proof, send `invoice_request` and
  persist the signed reply (pay-offer flow), receive-side controls,
  service status, and BIP-353 resolve / zone-record endpoints.
- Inbound `invoice_request` responder that decodes the request,
  resolves the matching offer (issuer-key reuse semantics: lookup by
  decoded offer bytes scoped to the receiving API key), enforces the
  amount/quantity/chain/expiry rules, mints a Schnorr-signed
  `invoice` via LND, persists it under
  `(api_key_id, payment_hash_hex)`, and replies through the supplied
  blinded reply path.
- Idempotent inbound handling: replays of an `invoice_request` with
  the same `invreq_metadata` re-emit the previously minted invoice
  rather than minting a fresh one. Backed by a partial unique index
  on `(api_key_id, invreq_metadata_hex)` for inbound rows
  (Alembic migration `013_bolt12_invreq_metadata_dedup`) and a
  composite unique index on `(api_key_id, payment_hash_hex)`
  (migration `014_bolt12_payment_hash_unique`).
- BIP-353 payment-handle resolver (`user@domain` → `bitcoin:` URI):
  TCP-only DNS via `dns.query.tcp` (no UDP fallback), per-resolver
  DNSSEC-validation probe against `dnssec-failed.org` cached behind a
  thread lock, multi-nameserver failover, strict LDH-ASCII label
  validation, and an RFC1035 zone-record builder for publishing
  handles. Insecure-resolver and DNS-failure errors surface as
  sanitised `502`s; full exceptions land in structured logs only.
- Out-of-process BOLT 12 onion-message gateway (`bolt12-gateway`,
  Rust + LDK) with a gRPC API (`proto/bolt12_gateway.proto`) consumed
  by the orchestrator. The orchestrator caps in-flight requests
  (`BOLT12_MAX_PENDING_REQUESTS`, default 64), drops oversized
  inbound payloads (`BOLT12_MAX_PAYLOAD_BYTES`, default 64 KiB),
  enforces TLV count and value-size caps on every inbound message,
  and tracks per-flow metrics (sent / unmatched / oversized /
  capacity-exceeded / send-failure / responder-rejected /
  responder-error counters).
- Gateway honours LDK's `Event::ConnectionNeeded` in
  `bolt12-gateway/src/runner.rs`: when an outbound onion-message
  reply (typically the invoice reply on a BOLT 12 fetchinvoice
  round-trip) is buffered waiting for a peer we're not yet
  connected to, the onion-event pump dials that peer through
  `sticky_peers::dial_peer` so LDK can flush the buffered message.
  Addresses are resolved in priority order from: the event's
  `addresses` field, a wallet-pushed in-memory address cache, and
  the LDK `NetworkGraph`'s latest signed `node_announcement` (the
  third is empty under the current `IgnoringMessageHandler` config
  but retained for future configurations that consume gossip).
  Each dial is fire-and-forget on a dedicated tokio task so a slow
  TCP handshake never blocks the pump, and the fan-out is bounded
  by a `Semaphore` capped at 32 concurrent dials so a payer that
  varies their reply-path introduction node across many peers
  cannot force unbounded outbound connections. Without this
  handler, an Ocean payout whose reply-path introduction node we
  didn't already peer with timed out at 60 s (2026-06-03 incident).
- Wallet-side address cache for the gateway's `ConnectionNeeded`
  recovery (2026-06-04 incident). The gateway's LDK NetworkGraph
  stays empty under `IgnoringMessageHandler` so the previous
  gossip-only fallback never had addresses to surface. New gRPC
  streaming RPC `SetKnownNodeAddresses` lets the wallet push LND's
  `DescribeGraph` view (top-N by channel count, 5 000 default) to
  the gateway's in-memory cache; the `ConnectionNeeded` handler
  consults the cache before warning. Freshness:
  * **1 h periodic refresh** (`BOLT12_GATEWAY_NODE_ADDRESS_REFRESH_INTERVAL_S`).
    Failure / disconnect backs off to a 60 s retry cadence so the
    cache hydrates within a minute of an api↔gateway reconnect
    instead of the full hour.
  * **24 h per-entry TTL** in `AddressCache::lookup_at` so a peer
    that stops gossiping ages out even if the wallet push side
    falls behind.
  * **10 min negative-cache window** on all-candidate dial
    failures, so a dead pubkey doesn't burn a Tor circuit per
    payment retry.
  * **REPLACE semantics** on push, staged-then-swap on the
    service side so a mid-stream validation error never half-
    clears the existing cache.
  Address list per pubkey preserves `.onion`-first ordering so
  the gateway's SOCKS5-tunnelled dial tries the most-likely-to-
  work address before clearnet fallback.
- Cross-tenant isolation throughout: every BOLT 12 row carries
  `api_key_id` and every query, dedup index, and audit event is
  scoped to the calling key so issuer-key collisions across tenants
  cannot leak invoices or offers.
- Audit hygiene: every state-changing BOLT 12 endpoint emits an
  audit event with redacted detail (no full bolt12 strings, no
  payment hashes in cleartext beyond their own `payment_hash_hex`
  column).
- Configuration knobs: `BOLT12_ENABLE`, `BOLT12_GATEWAY_URL`,
  `BOLT12_REQUEST_TIMEOUT_SECONDS`, `BOLT12_MAX_PENDING_REQUESTS`,
  `BOLT12_MAX_PAYLOAD_BYTES`, `BOLT12_MAX_TLV_COUNT`,
  `BOLT12_MAX_TLV_VALUE_BYTES`, `BOLT12_BIP353_VALIDATE_RESOLVER`,
  and the receive-side toggles for offerless / open-amount
  acceptance.

#### Anonymize (privacy-preserving UTXO + Lightning mixing)
- Full anonymize feature shipped behind `ANONYMIZE_ENABLED=true`. A
  threat-model-driven design with three privacy/capability tiers (see
  [docs/anonymize.md](docs/anonymize.md)):
  - **Lightning sources (moderate tier)**: Lightning-source mixing via Boltz reverse swaps. Per-call
    Tor stream isolation across dedicated SOCKS listeners, amount binning,
    cooperative MuSig2 claim, randomized broadcast jitter, blinded BOLT 11
    ext-lightning deposit invoices, MPP fragmentation with bounded K-fallback,
    destination-reuse hard-block, frozen pipeline policy with schema
    versioning. Tier ceiling: `moderate` (Lightning sources).
  - **On-chain sources + private channels**: `submarine` hop unlocks
    `onchain-self` and `ext-onchain` sources via Boltz submarine swaps; `priv_channel`
    hop opens a throwaway private channel + cooperative close; multi-operator
    pair sampling with response-signature verification; exact-bin coin selection
    + over-padded consolidation; decoy outputs with separate BIP-86 seed;
    refund-UTXO lockdown.
  - **Liquid round-trip (strongest tier)**: Liquid round-trip hop interposes a
    Confidential-Transactions-blinded L-BTC dwell between the two LN legs;
    in-process decoy spending gated by step-up re-auth (BIP-32 chain walk +
    BIP-86 taproot tweak + BIP-340 Schnorr + BIP-341 sighash, pinned against
    published test vectors); BIP-353 destination resolution via DoH-over-Tor;
    BOLT 12 exit hop for BIP-353 handles publishing only `lno=`; per-session
    BOLT 12 offer minting for ext-lightning deposits with optional BIP-353
    handle generation; multi-output sessions split a single source into N
    outputs with independent per-output timing; threshold-signed operator
    registry opt-in.
 admission policy: single-operator on-chain sessions are admitted at
  the `moderate` tier cap (was: hard-refused) with an in-wizard advisory banner.
  Configuring `BOLTZ_SUBMARINE_ONION_URL` and `BOLTZ_REVERSE_ONION_URL` to
  distinct onions suppresses the banner + lifts the cap.
- v1 ships with a curated, signed operator registry at
  `app/services/anonymize/operators.json` covering canonical Boltz + two
  community Boltz-protocol operators (Middle Way + Eldamar, verified live
  2026-05-13). Detached GPG signature at `operators.sig.asc` verifies against
  the in-repo `maintainer.asc` public key + the pinned fingerprint in
  `ANONYMIZE_REGISTRY_RELEASE_KEY_FINGERPRINTS`. Both armored OpenPGP (RSA /
  EdDSA) and raw ed25519 detached signatures are supported; the verifier
  auto-detects format. See [docs/anonymize_operator_diversity.md](docs/anonymize_operator_diversity.md)
  for the maintainer signing ceremony and operator-evaluation runbook.
- `start.sh` install wizard offers two pre-vetted alt-operator picks (Middle
  Way for healthy liquidity, Eldamar for contactability) so users can opt
  into distinct-leg routing at install time; auto-generates all required
  Fernet at-rest encryption keys (`ANONYMIZE_REUSE_DETECTION_KEY_FERNET`,
  `ANONYMIZE_HOP_IDEMPOTENCY_KEY_FERNET`, `ANONYMIZE_QUOTE_TOKEN_HMAC_KEY_FERNET`,
  `ANONYMIZE_QUOTE_CACHE_SIGNING_KEY_FERNET`, `ANONYMIZE_STEPUP_COOKIE_HMAC_KEY_FERNET`,
  `ANONYMIZE_DECOY_SEED_FERNET`, optional `ANONYMIZE_LIQUID_SEED_FERNET`)
  and warns about backup-envelope discipline (separate from the LND seed).
- Dashboard wizard: 3-step quote/review/confirm flow with single-operator
  advisory banner on step 1, deposit-method radio (BOLT 11 / BOLT 12) on
  step 2 for ext-lightning sources, tier-tier cap reason surfaced verbatim
  on step 3, new step 4 renders the deposit primitive (BOLT 11 invoice /
  BOLT 12 offer / BIP-353 handle / on-chain address) with QR + click-to-copy.
- 25 new env knobs covering tier-concurrency caps, retention horizons,
  destination-reuse rate limits, MPP K range, inter-leg delay window, Liquid
  fee-oracle floor/ceiling, BIP-353 DoH endpoint + cache TTL, ext-lightning
  deposit method default, optional `ANONYMIZE_BIP353_DEPOSIT_DOMAIN` for
  per-session deposit handles, operator-registry signing fingerprints, and
  the hard-refusal flags for decoy / refund override spends.
- 1946 anonymize-specific unit tests covering scorer cap stacking, pipeline
  validator, hop bodies (reverse / submarine / priv_channel / liquid /
  bolt12_pay), operator registry signature verification (both GPG and raw
  ed25519), per-session pair sampling, BIP-353 DNS resolver, BOLT 12
  outbound settlement, multi-output orchestration, GC retention passes,
  Tor circuit-rebuild bandwidth limiting, decoy-spend BIP-86/BIP-341
  signing primitives, install-artifact pins (operator onions, fingerprints,
  Fernet generators). Two regtest integration suites exercise the Liquid
  swap-chain end-to-end against a `MockLiquidBackend` and a real Liquid
  mainnet tx fixture.
- Operator runbook in [docs/anonymize.md](docs/anonymize.md) covers Tor
  listener layout, Liquid overlay deployment (`docker-compose.liquid.yml`
  with `elementsd` + `electrs-liquid`), backup-envelope discipline for the
  three separate at-rest seeds, stuck-state triage, threshold-signed
  registry rotation, step-up nonce lockout policy.

#### LNURL-pay & Lightning Address (LUD-01 / LUD-06 / LUD-12 / LUD-16 / LUD-17)
- Dashboard-only send flow for `user@domain.tld` Lightning Addresses
  and bech32 `lnurl1...` strings (also accepts the `lightning:`
  scheme prefix per LUD-17). Two-stage UX: a recipient card
  (image, domain, description, min/max sendable) is shown after
  resolution; the user picks an amount + optional comment; the
  server fetches the BOLT11 from the recipient and feeds it into
  the existing pay confirm panel.
- Server-side LNURL bech32 decoder
  (`app/core/bech32_lnurl.py`) — vendored, no new dependencies,
  capped at 2 KB to prevent DoS via overlong inputs.
- New `LnurlService`
  (`app/services/lnurl_service.py`) handling resolve + invoice
  request with strict validation: SHA-256 metadata binding,
  exact-msat amount match, expiry refusal under 60 s, response-
  body size cap, no HTTP redirects. Cross-host callbacks are
  permitted (LUD-06 only recommends same-origin) so the common
  `.well-known/lnurlp/<name>` redirect pattern that points at a
  third-party callback (Alby, LNbits, Phoenix, etc.) works; the
  callback URL is independently SSRF-validated and Tor-routed
  per its own host.
- SSRF prevention: outbound requests refuse RFC1918, loopback,
  link-local and ULA hosts (toggle: `LNURL_ALLOW_PRIVATE_HOSTS`,
  default false). Plain `http://` rejected for clearnet hosts
  (toggle: `LNURL_ALLOW_HTTP`, default false). `.onion` hosts
  bypass the DNS check and may use HTTP.
- Tor egress: `LNURL_FORCE_TOR` is tri-state (`auto` / `true` /
  `false`, default `auto`). In auto mode the LNURL HTTP client
  routes through `LND_TOR_PROXY` iff `LND_REST_URL` is a `.onion`
  address.
- Two new dashboard routes: `POST /dashboard/api/lnurl/resolve`
  and `POST /dashboard/api/lnurl/invoice`. Both enforce session
  auth + CSRF; the invoice route enforces
  `DASHBOARD_MAX_PAYMENT_SATS` early (before contacting the
  recipient) so a cap-busting amount never burns an invoice.
- Idempotency cache (30 s, configurable via
  `LNURL_INVOICE_CACHE_TTL_SECONDS`, success-only) on
  `(handle, amount_sats, comment)` so an accidental double-click
  on Continue does not mint two invoices.
- Audit log entries for `lnurl_resolve` and
  `lnurl_request_invoice` (comment truncated to 200 chars); no
  raw recipient metadata is stored.
- success_action sanitisation: text capped at 144 chars; URLs
  rendered as non-clickable monospace + copy button (never as
  anchors); AES variants shown as a placeholder. Inline images
  allowed only for `image/png` / `image/jpeg`.
- Configuration knobs: `LNURL_FORCE_TOR`, `LNURL_ALLOW_HTTP`,
  `LNURL_ALLOW_PRIVATE_HOSTS`, `LNURL_MAX_RESPONSE_BYTES`,
  `LNURL_RESOLVE_TIMEOUT_SECONDS`, `LNURL_HANDLE_TTL_SECONDS`,
  `LNURL_INVOICE_CACHE_TTL_SECONDS`. Interactive setup wizard
  (`start.sh`) prompts for the three operationally-relevant toggles
  in its Advanced section.
- User-facing documentation: `docs/lnurl.md`.

#### API
- LND REST API integration (balances, channels, payments, invoices)
- Lightning payment support with configurable safety limits
- `POST /dashboard/api/pay` accepts an optional `outgoing_chan_id`;
  when set, the payment is routed through the streaming
  `/v2/router/send` endpoint (`send_payment_v2`) so the pin is
  honoured. Routing failures (no path / fee-limit too tight)
  surface as a `400` with an actionable message rather than a
  generic upstream error, matching the `/dashboard/api/rebalance`
  pattern
- `POST /dashboard/api/pay/quote`: read-only route probe via
  `QueryRoutes` for BOLT 11 invoices. Refuses open-amount invoices
  (LND limitation), maps "no route" to a `200` + `no_route: true`
  flag for friendly UX, and forwards an optional `outgoing_chan_id`
- On-chain operations (address generation, send, fee estimation)
- Channel management (connect peer, open channel with safety limits)
- Cold storage sweeps via Boltz Exchange reverse submarine swaps
- Boltz swap lifecycle management with Celery background tasks
- Mempool Explorer integration (fees, transactions, addresses, blocks)
- Optional **electrs / Electrum-server backend** as a privacy-preserving
  alternative to mempool.space. Operators point `LND_ELECTRUM_URL` at
  their own electrs instance (Start9-style `tcp://<onion>:50001`,
  `ssl://host:50002`, or LAN `tcp://host:50001`) and the wallet routes
  every fee estimate, transaction lookup, address balance/UTXO query,
  and Boltz timeout poll over a single persistent TCP/SSL connection
  instead of per-call HTTPS to a third party. `CHAIN_BACKEND=auto`
  (default) keeps mempool.space as a transparent fallback when electrs
  is unreachable; `CHAIN_BACKEND=electrum` enforces strict no-fallback
  mode for operators who refuse any third-party traffic. Tor `.onion`
  endpoints route through the existing `LND_TOR_PROXY`. Includes
  pushed chain-tip caching (zero-RPC `current_block_height`),
  scripthash subscriptions, a circuit breaker exposed on
  `/v1/status/services` as `electrum`, and full address-decoder
  support (P2WPKH, P2WSH, P2TR, P2SH, P2PKH on all networks).
- Electrs-driven optional layer (silently degrades when electrs is
  absent or its breaker is open):
  - Independent verification of Boltz lockup transactions against the
    expected lockup address (defence-in-depth, observation-only —
    never blocks claim).
  - Live confirmation count and block height for cold-storage swap
    claim transactions surfaced in API and dashboard responses.
  - Tip-aware Boltz timeout urgency (`current_block_height`,
    `blocks_until_timeout` fields) on swap detail.
  - Push-driven receive notifications: scripthash subscriptions on
    every issued receive address trigger a debounced UTXO reconcile
    on incoming funds (the 5-minute poll remains as a safety net).
  - Live confirmation polling for consolidate and send-onchain
    broadcasts via a dashboard-auth `/dashboard/api/tx/{txid}/confirmations`
    endpoint.
- Admin API key management (create, list, update, soft-delete, hard-purge, audit-log view + verify)
- `/health` liveness and `/ready` readiness endpoints (the latter checks database connectivity)

#### Security
- API key authentication: HMAC-SHA-256 keyed with `SECRET_KEY`, admin/regular roles, optional expiry, soft-delete with retention-gated hard purge
- Zero-downtime `SECRET_KEY` rotation via `SECRET_KEY_PREVIOUS`: bearer tokens verify under the previous digest and are transparently re-hashed on next use, with the prior digest parked in `key_hash_prev` for one cycle
- Field encryption at rest (Fernet) with PBKDF2-HMAC-SHA256 (600,000 iterations) and a per-field 16-byte random salt; legacy fixed-salt ciphertext remains readable for backward compatibility
- Keyed-HMAC-chained audit log (HMAC over previous hash + canonical row payload, keyed from `SECRET_KEY`) with `pg_advisory_xact_lock` to serialize appends, `GET /v1/admin/audit-log/verify` to detect tampering or reordering, and `POST /v1/admin/audit-log/reanchor` (plus a dashboard button) to re-baseline the chain after a database restore or `SECRET_KEY` rotation. The daily retention task (`AUDIT_LOG_RETENTION_DAYS`) verifies the chain first, prunes expired rows and records a truncation anchor, and refuses (raising a security alert) rather than rewriting a chain that does not verify
- Redis-backed Lua-atomic rate limiters (per-payment cap, aggregate spend, velocity, per-API-key sign quota) with `RATE_LIMIT_FAIL_POLICY=closed` as the default so payments cannot bypass spend caps during a Redis outage
- Dashboard hardening: HMAC-signed session cookies with server-side revocation in Redis, CSRF double-submit tokens, optional IP binding (requires `TRUSTED_PROXIES`), 30-minute idle timeout, per-request CSP nonce on every template, and a startup warning if the dashboard is exposed behind a proxy without `TRUSTED_PROXIES`
- SSRF defenses: outbound `LND_MEMPOOL_URL`, alert webhooks, and LND peer-host inputs are checked against private/loopback ranges; `MEMPOOL_ALLOW_INTERNAL=false` by default refuses startup against private mempool targets, and webhook DNS is re-resolved at request time to defeat rebind attacks
- Request body size limit short-circuited before handlers run so oversize uploads cannot exhaust the event loop
- Security headers middleware (X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Cache-Control, optional HSTS) and CORS middleware
- Bitcoin address validation against the configured `BITCOIN_NETWORK` to prevent mainnet/testnet mistakes
- Startup warnings for remote PostgreSQL/Redis hosts without TLS (`DATABASE_REQUIRE_SSL`, `rediss://`)
- Container hardening: `read_only` filesystems, `cap_drop=ALL`, `no-new-privileges`, non-root `appuser` in API and worker containers

#### Tor Robustness (Group A — self-heal wedged circuits)
- **Tor control port exposed** (`127.0.0.1:9100` in the `tor-proxy`
  container) with `HashedControlPassword` auth derived at container
  start from `$TOR_CONTROL_PASSWORD`. Empty value leaves the port
  unauthenticated; the entrypoint shim warns in that case. The same
  password is consumed by the api container for control-protocol
  AUTHENTICATE.
- **Circuit-validating healthcheck** replaces the port-bind probe:
  one SOCKS5 round-trip via 9050 to mempool.space verifies actual
  circuit health. `start_period: 180s` gives Tor time to bootstrap
  on first deploy. Failing the healthcheck 3 × 60 s triggers
  `restart: unless-stopped` — autonomous recovery from wedged
  circuits without operator action..
- **Two-tier circuit breaker** — separate `tor` breaker alongside the
  existing `lnd` breaker. Tor-attributable errors (ProxyError,
  SOCKS handshake failure, TTL expired, etc.) bump the Tor breaker;
  semantic LND errors bump only the LND breaker. Available at
  `/v1/status/services` for diagnosis..
- **NEWNYM watchdog** with escalation tiers:
  - Tier 1 — today's transient-error patches (per-call recovery).
  - Tier 2 — `SIGNAL NEWNYM` after Tor breaker open ≥ 60s. Gated on
    a comprehensive in-flight check (LN HTLCs, Boltz swaps, Braiins
    Deposit sessions, Anonymize sessions, step-up MFA, BOLT12
    invoice requests). Fail-closed on uncertainty.
  - Tier 3 — `SIGNAL HUP` (torrc reload) after NEWNYM didn't recover.
  - Tier 4 — Docker healthcheck-driven container restart.
  - Tier 5 — operator runbook (alarm emitted).
- **Watchdog observability**: in-process state (last tick, last
  NEWNYM, last SIGHUP), hourly heartbeat in the audit log, and
  self-supervision (up to 3 restarts in 5 minutes before staying
  stopped)..
- **`probe_entry_guards()` / `probe_network_liveness()`** — control-
  port diagnostics that surface Tor's own assessment of guard
  reachability + network status..
- **Resource limits on `tor-proxy`** (`256M` memory, `0.5` CPU) —
  defensive baseline against a misbehaving Tor exhausting host
  memory..
- New unified `TOR_CONTROL_PASSWORD` env knob with backward-compat
  resolver: code paths fall back to the legacy
  `ANONYMIZE_TOR_CONTROL_PASSWORD` so existing deployments don't
  break.
- New env knobs: `TOR_NEWNYM_MIN_INTERVAL_S` (default 60),
  `TOR_WATCHDOG_INTERVAL_S` (default 30),
  `TOR_BREAKER_FAILURE_THRESHOLD` (default 5).

#### Tor Robustness (Group B — safety nets + observability)
- Persistent `tor_data` Docker volume mounted at `/var/lib/tor`
  . Tor's consensus cache + entry-guard selections now
  survive container restarts; first-boot bootstrap (~60 s) no
  longer repeats on every redeploy.
- Guard tuning (`NumEntryGuards 3`, `GuardLifetime 6 weeks`,
  `LearnCircuitBuildTimeout 1`, `MaxCircuitDirtiness 600`) to
  recover from the "all current guards excluded by path
  restriction" failure mode.
- `LongLivedPorts` extended to cover 8080 (LND REST) and 9735
  (LN p2p) so HOLD-invoice payments aren't torn down mid-stream
  .
- `SafeLogging 1` scrubs onion addresses + peer fingerprints from
  notice-level Tor logs — operators can paste container logs into
  bug reports without leaking which hidden services we contact
  .
- Tor health surfaces:
  - `GET /v1/status/tor` (admin auth): JSON snapshot for tooling
    .
  - `GET /v1/status/tor/metrics` (admin auth): Prometheus text
    format with `tor_*` and `lnd_breaker_*` gauges. Probes are
    cached for 15 s to keep scrape load off the control port.
  - Dashboard Tor Health modal — settings menu → Tor Health.
    Indicator dot in the menu reflects the Tor breaker state.
- Push-event subscription on the control port: `SETEVENTS WARN ERR
  CIRC HS_DESC GUARD NETWORK_LIVENESS` with bounded reconnect
  backoff. Captures incidents the 30 s watchdog tick would
  miss between polls.
- DataDirectory growth detection: the watchdog `statvfs()`s the
  Tor volume (mounted read-only into `api`) and emits an audit
  warning when usage crosses `TOR_DATA_DIR_WARN_MB` (default 100,
  ).
- Healthcheck consolidated: removed the weaker compose-level
  `nc -z` override so the Dockerfile's circuit-validating
  healthcheck (`curl --socks5-hostname`) is what Docker actually
  runs.
- New env knobs: `TOR_DATA_DIR_WARN_MB` (default 100),
  `TOR_DATA_DIR_MOUNT_PATH` (default `/var/lib/tor`).

#### Tor Robustness (Group C — per-listener depth + log-driven recovery)
- Per-listener SOCKS5 health probe. The watchdog round-robins
  one listener per tick — 8 listeners × 30 s = ~4 min full cycle.
  Results surface in:
  - The dashboard Tor Health modal (per-listener status table).
  - `GET /v1/status/tor` JSON (under ``listeners``).
  - Prometheus: ``tor_listener_ok{name,port}`` and
    ``tor_listener_last_probe_age_seconds{name,port}``.
- Tor log-pattern matching inside the control-port event stream
  . The dispatcher sniffs WARN/ERR payloads for known
  recovery-relevant signatures (``All current guards excluded by
  path restriction``, ``Tried for N seconds to get a connection``)
  and bumps dedicated counters: ``guard_excluded_total`` /
  ``circuit_stuck_total``. Picks up the failure modes that don't
  have a typed CIRC/HS_DESC/GUARD event.
- HS descriptor pre-warming at lifespan startup. The api
  process issues lightweight HEAD requests against every known
  ``.onion`` endpoint (LND REST, Boltz onions, signed operator
  registry) so the first real call doesn't pay the 5-15 s
  HSDir-lookup latency. Bounded by a 10 s whole-batch budget;
  partial results are fine.
- `SIGNAL HUP` reload helper surfaced on the dashboard.
  - `POST /v1/admin/tor/reload` (admin auth).
  - `POST /dashboard/api/tor-reload` (cookie + CSRF).
  - "Reload torrc" button in the Tor Health modal with confirm
    + outcome text.
- Startup exit-relay diversity smoke test. Opens one
  concurrent probe per listener, compares ``circuit-status`` before
  and after, asserts each probe got a distinct circuit. Skipped on
  cold Tor (not failed); soft-fail on probe timeouts; HARD-fail
  (raises) only on observed circuit collision — broken listener
  isolation is a security regression and refusing to serve is the
  correct response. Default is non-blocking (background task);
  ``TOR_DIVERSITY_SMOKE_BLOCKING=true`` makes lifespan wait so
  the failure aborts startup.

#### Tor Robustness (Group D — structural improvements)
- Preventive Tor age rotation via SIGHUP. A new Celery beat
  task ``rotate_tor_age`` fires on ``TOR_ROTATION_INTERVAL_DAYS``
  cadence (default 7) so accumulated guard-state degradation can't
  silently wedge the wallet. In-flight gated: defers when ANY of
  the six in-flight surfaces (LN HTLCs, Boltz swaps, Braiins
  deposits, anonymize sessions, step-up, BOLT 12) is live. Audit-
  logged on both the fire and the deferral.
- ``IsolateSOCKSAuth`` added to every torrc SocksPort. The
  anonymize stack already issued per-call (user, pass) pairs in
  ``anonymize/http.py``; without this directive Tor ignored them
  and the per-session isolation contract collapsed silently.
- Layered torrc for operator overrides. The Dockerfile now
  ships ``/etc/tor/torrc.d/00-default.conf`` (wallet defaults) and
  ``/etc/tor/torrc.d/99-operator.conf`` (empty stub). Operators
  mount their own override file via compose. Tor's
  ``--defaults-torrc`` flag merges them at start; the operator
  file's directives replace matching ones from the defaults. Bad
  syntax in the override → Tor refuses to start, healthcheck
  fails, operator sees the cause in ``docker compose logs``.
- Split-mode Tor: separate ``tor-lnd`` + ``tor-anonymize`` Tor
  processes. Opt-in via a new compose override
  ``docker-compose.tor-split.yml`` — existing deploys keep running
  the single ``tor-proxy`` unchanged. Wedge on one pool's guard
  set no longer affects the other.
  - New role-specific torrcs ``tor-proxy/torrc.lnd`` and
    ``tor-proxy/torrc.anonymize`` selected via ``$TOR_ROLE`` in
    the entrypoint shim.
  - Independent named volumes (``tor_lnd_data``,
    ``tor_anonymize_data``) so consensus cache + guard list stay
    isolated per pool.
  - New ``_TOR_LND_BREAKER`` (registered as ``tor-lnd`` in the
    service-health registry). LND-attributable Tor failures route
    into it when split mode is on; the existing ``_TOR_BREAKER``
    continues to track anonymize-pool failures.
  - Watchdog + event-stream gained a ``pool`` parameter; lifespan
    starts one task per pool in split mode and one task total in
    single mode. Both NEWNYM and SIGHUP signal the correct
    control port for the pool that observed the wedge.
  - Prewarm in split mode fires per-URL through the right proxy
    (LND REST → tor-lnd; everything else → tor-anonymize) so
    descriptor-cache warming applies to the right Tor process.
  - Dashboard Tor Health modal shows both Tor breakers when split
    mode is on; the indicator dot reflects the WORSE of the two
    so either-pool wedges surface in the header.
  - New Prometheus metrics: ``tor_lnd_breaker_state``,
    ``tor_split_mode_enabled``. JSON ``/v1/status/tor`` and
    ``/dashboard/api/tor-status`` gain ``tor_lnd_breaker_*`` and
    ``tor_split_mode_enabled`` fields (zero/false in single mode).
  - New env knobs:
    - ``TOR_SPLIT_MODE`` (default ``false``).
    - ``ANONYMIZE_TOR_SOCKS_HOST`` (default ``tor-proxy``;
      ``tor-anonymize`` in split mode).
    - ``LND_TOR_CONTROL_HOST`` (default empty; ``tor-lnd`` in
      split mode).
    - ``LND_TOR_CONTROL_PORT`` (default ``9100``).
    - ``TOR_ROTATION_INTERVAL_DAYS`` (default ``7``; set ``0`` to
      disable the rotation task).

#### Tor Robustness (Group E — operational polish)
- Operator-supplied Tor explicitly supported. Updated
  `.env.example` documents pointing `LND_TOR_PROXY` at a host
  Tor (`host.docker.internal:9050` / `172.17.0.1:9050`) and
  disabling the bundled service. New startup check
  ([app/services/tor_proxy_reach_check.py](app/services/tor_proxy_reach_check.py))
  issues one SOCKS5 round-trip via the configured proxy at
  lifespan startup; an unreachable proxy logs a clear ERROR
  pointing at the runbook so misconfigured setups surface on
  first boot instead of 30 minutes later in an onion call.
  Non-fatal — clearnet endpoints continue to work.
- DNS-leak / Tor-routing verification at startup. New
  [app/services/tor_dns_leak_check.py](app/services/tor_dns_leak_check.py)
  queries `check.torproject.org/api/ip` through the configured
  SOCKS proxy and checks the JSON `IsTor` field. A confirmed
  leak (`IsTor=false`) is a loud ERROR but does not refuse to
  start — operator decides whether to fix or proceed (dual-
  stack networks can produce ambiguous results). Network
  failures are informational only.
- LND-side HS descriptor freshness check. New
  [app/services/lnd_hs_descriptor_check.py](app/services/lnd_hs_descriptor_check.py)
  issues `HSFETCH` against LND's onion via the wallet's Tor
  control port; reads the resulting `HS_DESC RECEIVED` /
  `FAILED` async event. Runs every 6 h via Celery beat
  (`check_lnd_hs_descriptor_freshness` task). The first
  consecutive failure is silent (HSDir flap is normal); after
  the second the task emits a `lnd_hs_descriptor_stale` audit
  row and surfaces a red "LND HS descriptor" section in the
  Tor Health modal. Read-only diagnostic — only LND can
  republish.
- Operator runbook shipped at
  [docs/operator_tor_runbook.md](docs/operator_tor_runbook.md).
  Nine sections: "Tor unhealthy yellow", "Tor unhealthy red",
  "recurring wedges", "LND HS descriptor stale",
  "info.log keyword catalog", "operator torrc overrides",
  "split-mode migration", "operator-supplied Tor", and a
  "verifying a fix" smoke-test recipe. The startup-check error
  messages reference this doc by section
  anchor, so the runbook has paths for operators landing
  there from their docker logs.

#### Braiins Deposit — dust UTXO prevention
- New send-tx shape: the wallet now broadcasts a single-input
  single-output transaction from the fresh Boltz claim UTXO
  directly to the Braiins destination, absorbing the network fee
  into the output instead of creating a wallet-side change UTXO.
  Eliminates the field-observed dust risk at elevated fees (a
  change UTXO whose value is below the cost-to-spend at current
  fees is operationally lost).
- Shared utility module at
  [app/services/dust_safe_send.py](app/services/dust_safe_send.py)
  with `build_and_broadcast_no_change_send`,
  `project_no_change_send`, `economic_dust_threshold_sats`,
  and `InfeasibleSendError`. Module is feature-agnostic so the
  documented future extension to the Anonymize
  submarine-funding fallback can adopt it without dependency
  inversion.
- DB migration `032_braiins_deposit_dust_prevention.py` adds
  `actual_sent_sats` and `send_infeasible_reason` columns to
  `braiins_deposit_sessions` plus the new `awaiting_fee_reduction`
  enum value. All additive; existing rows are unaffected.
- Dashboard wizard surfaces the arrival range explicitly: the
  "Braiins receives" line shows `X – Y sats` (not a single
  number) when the dust-safe send produces variability, with
  inline copy explaining why. At extreme fees the bin is
  disabled in the preset grid with a tooltip.
- Adaptive bin floor: presets that aren't viable at current
  fees grey out on the wizard's amount-preset grid; the smallest
  viable bin gets a `rec` tag. Per-bin viability is computed
  from per-bin quotes fetched on wizard open.
- Stuck-at-send recovery: when fees spike between Boltz claim
  and broadcast (worst-case scenario), the session enters the
  new `AWAITING_FEE_REDUCTION` state with reason recorded. A
  periodic re-checker promotes back to `FUNDED` when fees fall
  enough that the no-change send arrives at >= bin amount. No
  manual intervention required.
- Session detail surfaces an "absorbed" delta when
  `actual_sent_sats != deposit_amount_sats` (e.g.
  `1,000,000 sat (+847 absorbed)` for a low-fee send that
  routed the buffer into the deposit).
- Cross-feature regression tests pin that **cold storage** and
  the **Anonymize final hop** retain their direct-claim pattern
  (Boltz claims directly to the destination; no wallet-side send
  exists). The dust-safe-send adoption is intentionally limited
  to the path that has the dust risk.
- New env knob `BRAIINS_DEPOSIT_DUST_PREVENTION_ENABLED`
  (default `true`). Set to `false` and restart api + worker to
  fall back to the legacy `send_coins(amount, fee)` path with
  LND-managed change. Feature-flag canary; remove after one
  stable release.
- New env knob `BRAIINS_DEPOSIT_FEE_REDUCTION_RECHECK_S`
  (default `300`). Cadence at which a parked session re-checks
  feasibility against current fees.
- Operator override on parked sessions: the deposit-list row's
  "Broadcast anyway" button hits
  `POST /braiins-deposit/sessions/{id}/retry-send?accept_underpay=true`
  to bypass the dust-prevention floor when the operator decides
  waiting for fees to drop isn't worth the delay. One-way; the
  arrival ends up below the bin amount as hashpower credit at
  Braiins.

#### Infrastructure
- Interactive `start.sh` setup wizard with config generation and launch management
- Docker Compose deployment with PostgreSQL 16, Redis 7, Tor SOCKS5 proxy, Celery worker
- Multi-stage Docker build with non-root container user
- Bundled Tor proxy with auto-detection of `.onion` LND URLs
- Tor SOCKS5 proxy support for LND, Boltz, and Mempool APIs with clearnet fallback
- Alembic database migrations (run automatically before API start in Docker)
- Multi-network support (mainnet, testnet, signet, regtest)
- Structured JSON logging option (`LOG_FORMAT=json`)
- `ENABLE_DOCS` setting to control OpenAPI/Swagger independently of DEBUG
- Persistent HTTP client for Mempool Explorer service
- Comprehensive test suite (unit + integration)
- GitHub Actions CI pipeline (lint, type check, test, dependency audit)
- `py.typed` marker for PEP 561 compliance
- LICENSE (MIT), CODE_OF_CONDUCT.md, CONTRIBUTING.md, SECURITY.md, CHANGELOG.md

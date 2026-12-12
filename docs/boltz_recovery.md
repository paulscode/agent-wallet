# Boltz swap recovery

The wallet uses Boltz swaps to move sats between Lightning and
on-chain Bitcoin (Cold Storage, Anonymize). Most
swaps complete in a few minutes without any operator interaction. This page describes what happens when one
doesn't, and how to get unstuck.

> **Funds-safety bottom line.** A "stuck" swap is almost never a
> funds-loss event. Reverse swaps (Lightning → on-chain) use a hold
> invoice — your Lightning sats are not debited until the on-chain
> claim broadcasts a preimage. If the on-chain leg fails, Boltz
> refunds itself on chain and your Lightning HTLC is cancelled.
> Submarine swaps (on-chain → Lightning) can always be refunded
> back to the wallet after the swap's `timeout_block_height`. The
> recovery surface described here exists to surface those refund
> and retry paths to you when the wallet's automatic loop has
> exhausted its options.

---

## 1. The recovery banner

When the dashboard detects that a swap has stalled, it surfaces a
coloured banner under the swap row (Cold Storage tab or Anonymize
tab, depending on where the swap lives). The banner has four parts:

| Part            | What it means                                                                    |
|-----------------|----------------------------------------------------------------------------------|
| **State**       | One-word description of why the swap is stuck. See §2 for the full list.         |
| **User message**| Plain-language explanation suitable for a non-technical reader.                  |
| **Stuck since** | How long the swap has been in this state, in human terms (e.g. "23 minutes").    |
| **Action button**| A single recommended next step. The button is greyed out if no action is safe yet. |

The banner is *advisory*. The wallet's automatic reconciliation
loop continues to run in the background, so you can usually leave
a stuck swap alone for a few minutes and watch it clear on its own.
Click the action button only if the banner has been showing for
longer than the time horizon the message suggests.

---

## 2. Recovery states

The recovery classifier emits one of these states for every active
swap. The values match the `recovery.state` field in the swap's
API response.

### `clean`

The swap is progressing normally. No banner is shown.

### `in_progress`

The swap is in an intermediate state (paying invoice, awaiting
lockup, claiming) but has been there for less than the
stuck-threshold for that state. No banner; the dashboard shows
normal "in progress" copy.

### `stuck_in_paying_invoice`

The wallet has been trying to pay the Boltz hold invoice for more
than 10 minutes without a definitive success or failure. Usually
caused by a transient routing problem.

- **What you do:** Wait. The wallet retries automatically. If the
  banner persists for more than 30 minutes, contact support.
- **Funds:** Safe — the HTLC is not settled until the on-chain
  preimage is revealed.

### `transient_payment_error`

The `send_payment_sync` call returned a non-definitive error
(network blip, LND timeout). The wallet stays in `paying_invoice`
and the next reconciliation tick will retry.

- **What you do:** Wait. This typically clears within one reconciliation
  cycle.
- **Funds:** Safe.

### `awaiting_lockup_confirmation`

Boltz (reverse) or the wallet (submarine) has broadcast the lockup
transaction and it is sitting in the mempool. With normal fee
markets this clears in a block or two. If the mempool is
congested, the banner may also flag `fee_bump_recommended` (see
§3 below).

- **What you do:** Wait — or, if the banner shows
  `fee_bump_recommended`, click **Bump fee** and pick a higher
  sat/vB target.
- **Funds:** Safe.

### `awaiting_claim` / `claim_retry_available`

The lockup has confirmed but the wallet has not yet broadcast the
claim. The automatic loop retries periodically; if it has been
stuck for more than 30 minutes the banner offers
**Retry cooperative claim**.

- **What you do:** Click **Retry cooperative claim**. If that
  also fails repeatedly, see §4.
- **Funds:** Safe.

### `timeout_warning` / `timeout_imminent` / `timeout_passed`

The on-chain timeout block is approaching or has passed.

- **What you do:**
  - `timeout_warning` (>24h to timeout): no action needed yet.
  - `timeout_imminent` (<24h to timeout): begin investigating; if
    the swap is still in an intermediate state at this point, the
    automatic loop is likely struggling.
  - `timeout_passed`: the cooperative paths no longer work. The
    banner offers **Unilateral refund** (submarine) or
    **Unilateral claim** (reverse). See §4.
- **Funds:** Safe — the refund and claim scripts target your own
  wallet address.

### `awaiting_confirmations`

The claim or refund transaction has been broadcast and the wallet
is waiting for it to confirm. The dashboard shows confirmation
count; the recovery surface only flags this as actionable if
`fee_bump_recommended` is also set (§3).

- **What you do:** Wait — or **Bump fee** if the banner suggests it.
- **Funds:** Safe.

### `refunded`

Boltz reclaimed the on-chain lockup via the timeout-script path.
For reverse swaps this means the on-chain leg never completed and
your Lightning HTLC will be cancelled, and your Lightning sats stay
in your channel balance. For submarine swaps this is the
expected terminal state of the unilateral refund flow.

- **What you do:** Nothing. The banner is purely informational.
- **Funds:** Safe.

### `failed` / `cancelled` / `completed`

Terminal states. No banner is shown (other than the standard swap
row status).

---

## 3. Fee-bumping a stuck mempool transaction

When the wallet's own broadcast (submarine lockup or reverse claim)
has been sitting in the mempool for more than 4 hours without
confirming, the recovery banner adds a `fee_bump_recommended` flag
and shows a **Bump fee** button. Clicking it:

- For a **submarine** lockup, builds an RBF replacement of the
  unconfirmed lockup transaction at the new sat/vB target.
- For a **reverse** claim, builds a CPFP child spending the claim
  output at the new sat/vB target. (The claim itself is already
  in the mempool and not directly replaceable — CPFP is the only
  option for accelerating it.)

Both paths route through LND's wallet fee-bumping RPC, so the
wallet picks the right mechanism automatically. You only choose
the sat/vB target.

**There is no automatic fee-bumping.** Every bump requires you to
press the button. The wallet records each bump in the audit log
with the target rate, the original txid, and the replacement txid.

---

## 4. The recovery actions

The banner's action button maps to one of these recovery actions.
Each is exposed via an admin-authenticated API endpoint and
recorded in the audit log.

| Action ID                | What it does                                                                                                    |
|--------------------------|-----------------------------------------------------------------------------------------------------------------|
| `retry_payment`          | Re-queue the Boltz invoice payment for a swap stuck in `paying_invoice`.                                        |
| `cooperative_claim`      | Re-run the cooperative (Musig2) claim against Boltz for a reverse swap whose lockup has confirmed.              |
| `cooperative_refund`     | Ask Boltz to cooperatively refund a submarine lockup that hasn't been picked up.                                |
| `unilateral_refund`      | Script-path spend of the submarine lockup back to the wallet after `timeout_block_height` has passed.           |
| `unilateral_claim`       | Script-path spend of the reverse lockup to the wallet's claim address (revealing the preimage on-chain).        |
| `bump_fee`               | RBF or CPFP fee-bump of a stuck wallet broadcast — see §3.                                                      |

All buttons require the dashboard's admin gesture (same as
initiating a new swap) before they fire. They are intentionally
not auto-triggered: each one is irreversible on-chain or
fee-bearing.

---

## 5. When the banner says "contact support"

A handful of states fall outside the automated recovery paths. The
banner explicitly says **Contact support** for these:

- `recovery_count` has hit the 200-retry shelf without making
  progress.
- A swap is stuck past `timeout_passed` and the unilateral refund /
  claim has also failed (e.g. operator outage AND a Bitcoin
  reorg).
- `SECRET_KEY` has been lost and
  the wallet cannot decrypt the row's secrets (see the
  [encryption-key backup](./secret_key_backup.md) page for the
  recovery path).

In all of these cases, the swap rows and their on-chain history
remain intact in the database. A support technician can use the
audit log, the operator's swap-id, and the wallet's archived
status history to determine the right manual intervention.

---

## 6. Funds in a swap lockup

The pool deposit feature, removed in 0.5.0, made submarine swaps: the
wallet locked on-chain funds at the swap provider's lockup address. If one
of those was still open when you updated, its funds can still be sitting in
the lockup. The swap's row in the database keeps everything a refund needs.

At startup and every 10 minutes the wallet asks its own chain backend
whether each of these lockup addresses still has an unspent output. For
each one that does, the dashboard shows a yellow banner above the balance
cards: "N sats are in a swap lockup, refundable from block N". A lockup
that is spent (the provider claimed it, or it was refunded) drops out by
itself.

**Refund to wallet** sends the funds to a new address in this wallet:

- If the swap provider answers and co-signs, the refund goes out right
  away (the cooperative refund).
- If it does not, the wallet can refund on its own once the chain reaches
  the block shown on the banner (the script-path refund). Before that
  block the button tells you which block to wait for.

The refund transaction is sent through the provider and through your LND,
the swap is marked refunded, and the funds show in your on-chain balance
once the transaction confirms.

The same from the command line, inside the api container:

```bash
python scripts/recover_submarine_swap.py list
python scripts/recover_submarine_swap.py refund <swap-id>
```

`list` changes nothing; it exits 1 when a lockup holds funds and 2 when
the chain backend could not be asked about every swap.

---

## 7. Related reading

- [Encryption-key backup](./secret_key_backup.md): `SECRET_KEY`
  handling.
- [Boltz integration overview](./boltz.md) — how the wallet talks to
  Boltz under the hood.
- [Anonymize troubleshooting](./anonymize_troubleshooting.md) —
  Anonymize-specific stuck-state diagnostics that don't map neatly
  to the Boltz recovery banner.

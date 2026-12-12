-- SPDX-License-Identifier: MIT
-- A 0.4.21 database, for the seeded migration check in CI (the
-- ``migrations`` job in .github/workflows/ci.yml). Applied after
-- ``alembic upgrade 052_boltz_swap_managed_by`` on an empty database;
-- then ``alembic upgrade head`` runs 053 to 055 against it and
-- tests/migrations/check_seed_0_4_21.py checks the result.
--
-- Rows (boltz_swap_id says what each is):
--   wallet-*      the wallet's own swaps (managed_by NULL)
--   braiins-*     swaps behind Braiins deposits (external_payer, submarine)
--   anon-*        Anonymize swaps, linked from their session by Boltz id in
--                 pipeline_json or by row id in the session's columns
--   anon-orphan   an Anonymize swap no session names

BEGIN;

INSERT INTO api_keys (id, name, key_hash, is_active, scope)
VALUES ('11111111-1111-1111-1111-111111111111', 'seed', repeat('a', 64), true, 'spend');

INSERT INTO boltz_swaps (id, boltz_swap_id, api_key_id, invoice_amount_sats, destination_address, status, recovery_count, managed_by)
VALUES
  ('a0000000-0000-0000-0000-000000000001', 'wallet-completed', '11111111-1111-1111-1111-111111111111', 250000, 'bc1qwalletcompleted', 'completed', 0, NULL),
  ('a0000000-0000-0000-0000-000000000002', 'wallet-created', '11111111-1111-1111-1111-111111111111', 300000, 'bc1qwalletcreated', 'created', 0, NULL),
  ('a0000000-0000-0000-0000-000000000003', 'wallet-paid', '11111111-1111-1111-1111-111111111111', 400000, 'bc1qwalletpaid', 'invoice_paid', 0, NULL),
  ('a0000000-0000-0000-0000-000000000004', 'braiins-extln', '11111111-1111-1111-1111-111111111111', 500000, 'bc1qbraiinsext', 'invoice_paid', 0, 'external_payer'),
  ('a0000000-0000-0000-0000-000000000005', 'braiins-submarine', '11111111-1111-1111-1111-111111111111', 600000, 'bc1qbraiinssub', 'created', 0, 'submarine'),
  ('a0000000-0000-0000-0000-000000000006', 'anon-s1-reverse', '11111111-1111-1111-1111-111111111111', 250000, 'bc1qanon1rev', 'claimed', 0, 'anonymize'),
  ('a0000000-0000-0000-0000-000000000007', 'anon-s1-submarine', '11111111-1111-1111-1111-111111111111', 250000, 'bc1qanon1sub', 'completed', 0, 'anonymize'),
  ('a0000000-0000-0000-0000-000000000008', 'anon-s2-reverse', '11111111-1111-1111-1111-111111111111', 500000, 'bc1qanon2rev', 'invoice_paid', 0, 'anonymize'),
  ('a0000000-0000-0000-0000-000000000009', 'anon-s3-reverse', '11111111-1111-1111-1111-111111111111', 100000, 'bc1qanon3rev', 'completed', 0, 'anonymize'),
  ('a0000000-0000-0000-0000-00000000000a', 'anon-s4-submarine', '11111111-1111-1111-1111-111111111111', 1000000, 'bc1qanon4sub', 'created', 0, 'anonymize'),
  ('a0000000-0000-0000-0000-00000000000b', 'anon-s5-reverse', '11111111-1111-1111-1111-111111111111', 250000, 'bc1qanon5rev', 'completed', 0, 'anonymize'),
  ('a0000000-0000-0000-0000-00000000000c', 'anon-orphan', '11111111-1111-1111-1111-111111111111', 250000, 'bc1qanonorphan', 'failed', 0, 'anonymize');

-- Anonymize sessions. s1: an on-chain session with both operators recorded
-- (Middle Way reverse, Eldamar submarine). s2: the operator only in
-- pipeline_json, the swap linked by the session's column. s3 and s4: from
-- before operators were recorded (no operator for the leg). s5: an empty
-- operator id. s6: waiting in the Liquid step (053 fails it).
INSERT INTO anonymize_session (
  id, status, source_kind, requested_amount_sat, bin_amount_sat, pipeline_json, quote_hmac,
  destination_address_enc, destination_script_type, pipeline_schema_version,
  destination_address_blake2b_keyed, destination_reuse_key_generation,
  reverse_operator_id, submarine_operator_id, reverse_swap_id, submarine_swap_id
)
VALUES
  ('b0000000-0000-0000-0000-000000000001', 'completed', 'onchain-self', 250000, 250000,
   '{"reverse_swap_id": "anon-s1-reverse"}', '\x00', '\x00', 'p2wpkh', 10, '\x01', 0,
   'middleway', 'eldamar', NULL, 'a0000000-0000-0000-0000-000000000007'),
  ('b0000000-0000-0000-0000-000000000002', 'exiting', 'lightning-self', 500000, 500000,
   '{"reverse_operator_id": "eldamar"}', '\x00', '\x00', 'p2wpkh', 10, '\x02', 0,
   NULL, NULL, 'a0000000-0000-0000-0000-000000000008', NULL),
  ('b0000000-0000-0000-0000-000000000003', 'completed', 'lightning-self', 100000, 100000,
   '{"reverse_swap_id": "anon-s3-reverse"}', '\x00', '\x00', 'p2wpkh', 10, '\x03', 0,
   NULL, NULL, NULL, NULL),
  ('b0000000-0000-0000-0000-000000000004', 'funding', 'onchain-self', 1000000, 1000000,
   '{"submarine_swap_id": "anon-s4-submarine"}', '\x00', '\x00', 'p2wpkh', 10, '\x04', 0,
   NULL, NULL, NULL, NULL),
  ('b0000000-0000-0000-0000-000000000005', 'completed', 'lightning-self', 250000, 250000,
   '{"reverse_swap_id": "anon-s5-reverse", "reverse_operator_id": ""}', '\x00', '\x00', 'p2wpkh', 10, '\x05', 0,
   '', NULL, NULL, NULL),
  ('b0000000-0000-0000-0000-000000000006', 'awaiting_liquid_dwell', 'lightning-self', 250000, 250000,
   '{"liquid": true}', '\x00', '\x00', 'p2wpkh', 10, '\x06', 0,
   NULL, NULL, NULL, NULL);

-- Braiins deposits: one finished (paid from another Lightning wallet) and
-- one still open on chain (a submarine swap). 054 drops the table; the
-- swaps stay.
INSERT INTO braiins_deposit_sessions (
  id, api_key_id, deposit_amount_sats, destination_address, status, source_kind,
  boltz_swap_id, submarine_boltz_swap_id, submarine_lockup_address
)
VALUES
  ('c0000000-0000-0000-0000-000000000001', '11111111-1111-1111-1111-111111111111', 500000, 'bc1qbraiinspool1',
   'completed', 'ext_lightning', 'a0000000-0000-0000-0000-000000000004', NULL, NULL),
  ('c0000000-0000-0000-0000-000000000002', '11111111-1111-1111-1111-111111111111', 600000, 'bc1qbraiinspool2',
   'submarine_swapping', 'onchain', NULL, 'a0000000-0000-0000-0000-000000000005', 'bc1plockup');

COMMIT;

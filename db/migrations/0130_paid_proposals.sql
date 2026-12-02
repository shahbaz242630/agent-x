-- LP11 (Phase 5, BR-17; partner S228): two admins mark an UNKNOWN payment
-- paid, once their bank has confirmed in writing that the money left, and
-- they know which of the payment partner's payments it was (ADR-007 §10;
-- Rule Book §1.9, §1.10; the mirror of 0066's mark failed). Agent X can't
-- check either reference an admin types, so one admin proposes and another
-- confirms; the bank check then reads the partner payment named, and the
-- supplier is emailed only once the bank's own word agrees (partner S228).
--
-- transactions.paid_proposals: one admin's proposal to mark a payment paid,
-- with the bank's reference for its written confirmation (`evidence_ref`)
-- and the payment partner's own ID for the payment (`partner_ref`, as
-- 0058's `payment_instruction_ref` holds one). Its own table, not two more
-- columns on 0066's: a sealed row's fields are fixed, and every proposal
-- already made would read as tampered. An authority table (ADR-012 §2), at
-- the transaction's level in the lock order (ADR-006 §6: 10), after its
-- transaction and after its failure proposals. Sealed: the transaction, both
-- references, who proposed it, when, and its status, as 0066's:
--   OPEN       proposed, waiting for a second admin (or, alone, that admin a
--              day on);
--   WITHDRAWN  taken back by an admin, the proposer among them;
--   CONFIRMED  confirmed: the payment moved to SUCCEEDED in the same
--              transaction;
--   ENDED      the bank's answer settled the payment first: closed in the
--              same transaction as that move, every admin told.
-- One OPEN a payment (`one_open_paid_proposal_a_payment`); one OPEN of either
-- kind a payment is the app's rule, checked with the payment read for change,
-- which every proposal is opened under.
--
-- The app adds rows and reads them, and changes only the status and the two
-- signed-state columns; the rest are fixed when it is made
-- (`fixed_at_creation`). The backup role reads everything.
--
-- Notice kinds, to every admin, `aboutId` the payment's transaction:
-- `payment_paid_proposed` (a second admin must confirm), `payment_paid_withdrawn`,
-- `payment_paid_ended`, `payment_marked_paid` and `payment_paid_unconfirmed`
-- (the bank never agreed with the mark within its watch). The outbox keeps 30 days of
-- notices, as each kind before these did (0087). The image before this
-- migration never writes the new table or kinds, so it reads and writes on.

CREATE TABLE transactions.paid_proposals (
  org_id uuid NOT NULL,
  id uuid NOT NULL,
  transaction_id uuid NOT NULL,
  evidence_ref text NOT NULL CHECK (evidence_ref ~ '^[A-Za-z0-9][A-Za-z0-9._/-]{2,63}$'),
  partner_ref text NOT NULL CHECK (partner_ref ~ '^[!-~]{1,128}$'),
  proposed_by uuid NOT NULL,
  status text NOT NULL CHECK (status IN ('OPEN', 'WITHDRAWN', 'CONFIRMED', 'ENDED')),
  created_at timestamptz NOT NULL CHECK (pg_catalog.isfinite(created_at)),
  state_version integer NOT NULL DEFAULT 1,
  state_event_id uuid,
  PRIMARY KEY (org_id, id),
  CONSTRAINT of_a_transaction FOREIGN KEY (org_id, transaction_id) REFERENCES transactions.transactions (org_id, id)
);

CREATE UNIQUE INDEX one_open_paid_proposal_a_payment ON transactions.paid_proposals (org_id, transaction_id)
  WHERE status = 'OPEN';

ALTER TABLE transactions.paid_proposals ENABLE ROW LEVEL SECURITY;
ALTER TABLE transactions.paid_proposals FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON transactions.paid_proposals
  USING (org_id = nullif(pg_catalog.current_setting('app.org_id', true), '')::uuid)
  WITH CHECK (org_id = nullif(pg_catalog.current_setting('app.org_id', true), '')::uuid);

CREATE TRIGGER fixed_at_creation BEFORE UPDATE ON transactions.paid_proposals
  FOR EACH ROW EXECUTE FUNCTION state_rules.guard_fixed(
    'transaction_id', 'evidence_ref', 'partner_ref', 'proposed_by', 'created_at'
  );

CREATE TRIGGER status_guard BEFORE INSERT OR UPDATE ON transactions.paid_proposals
  FOR EACH ROW EXECUTE FUNCTION state_rules.guard_status('OPEN', 'OPEN>WITHDRAWN', 'OPEN>CONFIRMED', 'OPEN>ENDED');

GRANT SELECT, INSERT ON transactions.paid_proposals TO agentx_app;
-- Every sealed column, as the signed state writes them all with the seal when
-- it signs a row (0066 alike); `fixed_at_creation` keeps the rest as made.
GRANT UPDATE (
  transaction_id, evidence_ref, partner_ref, proposed_by, status, created_at, state_version, state_event_id
) ON transactions.paid_proposals TO agentx_app;
GRANT SELECT ON transactions.paid_proposals TO agentx_backup;

ALTER TABLE notifications.outbox DROP CONSTRAINT outbox_kind_check;
ALTER TABLE notifications.outbox
  ADD CONSTRAINT outbox_kind_check
    CHECK (
      kind IN (
        'role_granted',
        'member_rejoined',
        'member_removed',
        'role_removed',
        'contact_added',
        'contact_removed',
        'second_factor_removed',
        'second_factor_added',
        'password_changed',
        'sign_in_email_changed',
        'sign_in_phone_changed',
        'sign_in_blocked',
        'sign_in_restored',
        'factor_reset_link',
        'factor_reset_asked',
        'factor_reset_confirmed',
        'factor_reset_cancelled',
        'factor_reset_expired',
        'factor_reset_completed',
        'supplier_reactivated',
        'supplier_payee_changed',
        'supplier_details_changed',
        'supplier_verified',
        'supplier_suspended',
        'agent_handed_over',
        'agent_handed_to_you',
        'mandate_accepted',
        'mandate_suspended',
        'mandate_resumed',
        'mandate_revoked',
        'mandate_expired',
        'organization_policy_changed',
        'mandate_policy_changed',
        'spend_request_waiting',
        'organization_frozen',
        'organization_unfrozen',
        'audit_log_exported',
        'access_log_export_ready',
        'access_log_export_failed',
        'access_log_exported',
        'handoff_paused',
        'handoff_resumed',
        'spend_request_stopped',
        'supplier_remittance_changed',
        'payment_remittance',
        'payment_remittance_no_email',
        'payment_marked_failed',
        'payment_contradicted',
        'payment_unproven',
        'payment_still_unknown',
        'payment_mark_proposed',
        'payment_mark_withdrawn',
        'payment_mark_ended',
        'payment_bank_lost',
        'factor_reset_by_support',
        'organization_trade_licence_changed',
        'consent_renewal_started',
        'consent_renewal_approved',
        'consent_renewal_refused',
        'payment_unmatched',
        'payment_blocked',
        'payment_paid_proposed',
        'payment_paid_withdrawn',
        'payment_paid_ended',
        'payment_marked_paid',
        'payment_paid_unconfirmed'
      )
    );

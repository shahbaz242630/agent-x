-- Phase 5 slice 5E3 (LP10, BR-13): after a block's day, one payment tries
-- while the rest wait; the hand-off finds whether one handed off since the
-- block, to the same payee or on the same consent, is still under way. And
-- 5D's guard reads the payments in flight on a consent. Both find their rows
-- by these, newest first, never a scan of an organisation's every instruction.
--
-- And the block alerts themselves (`payment.blocked`, sealed), by the payee and
-- the consent they name, so the hand-off reads only those of this payment's
-- payee or consent, never a capped page of the organisation's every block.
--
-- Indexes alone: no row, right or check changes, and the image before this
-- migration reads and writes on.

CREATE INDEX instructions_by_payee ON instructions.instructions (org_id, beneficiary_ref, created_at DESC);
CREATE INDEX instructions_by_consent_made ON instructions.instructions (org_id, account_consent_id, created_at DESC);
CREATE INDEX events_blocked_by_payee ON audit.events (org_id, (details::jsonb ->> 'payeeRef'))
  WHERE action = 'payment.blocked';
CREATE INDEX events_blocked_by_consent ON audit.events (org_id, (details::jsonb ->> 'consentRef'))
  WHERE action = 'payment.blocked';

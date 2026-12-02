-- Phase 5 slice 5E3 (LP10, BR-13): a payment the partner blocked is never
-- handed off again. Before a hand-off, Tx A reads the newest payment the
-- organisation made to the same payee, and on the same consent, to see
-- whether the bank refused it for a block (the partner's own map of its
-- reject code); and 5D's guard reads the payments in flight on a consent.
-- Both find their rows by these, newest first, never a scan of an
-- organisation's every instruction.
--
-- Indexes alone: no row, right or check changes, and the image before this
-- migration reads and writes on.

CREATE INDEX instructions_by_payee ON instructions.instructions (org_id, beneficiary_ref, created_at DESC);
CREATE INDEX instructions_by_consent_made ON instructions.instructions (org_id, account_consent_id, created_at DESC);

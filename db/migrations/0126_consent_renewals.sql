-- Re-approving a bank consent with a new list of suppliers (Phase 5 slice
-- 5B3b; plan F2, P5-5): on a listed consent the bank pays only the payees it
-- approved in it, so a new supplier means a new consent the business approves
-- at its bank. A renewal is Agent X's request for that new consent, started
-- through the partner like a link (0029): one row per attempt, added when the
-- partner gives its session, settled once from the partner's own answer,
-- server to server, never from anything the browser brings back.
--
-- It names the source, the consent in force when it was started (the one the
-- new consent replaces), the member who started it, the partner's page the
-- admin was sent to (a retry of the start answers it again, never asking the
-- partner twice), the suppliers chosen and
-- the partner's references of their payees, as sent: a renewal replaces the
-- whole list. Linked, it names the new consent; the source itself moves to it
-- through its signed state (0029), and the new consent's payees are kept in
-- consent_payees (0124) from the partner's answer, not from this row.
--
-- At most one open renewal a source (`one_open_renewal_a_source`): a second
-- would race the first at the bank. Not sealed, as no check rests on it: a
-- row planted or changed moves no source (only the partner's answer does), and
-- one deleted only lets another renewal start. Rows are never deleted.
--
-- Notice kinds `consent_renewal_started`, `consent_renewal_approved` and
-- `consent_renewal_refused` (`aboutId` the source's ID) tell every admin. The
-- outbox's kind list is checked against every row it holds as it is made, as
-- each notice kind before these (0118, 0125). The image before this migration never
-- writes them, so it reads and writes on.

CREATE TABLE funding_sources.renewals (
  org_id uuid NOT NULL,
  id uuid NOT NULL,
  source_id uuid NOT NULL,
  replaces_consent_id text NOT NULL CHECK (replaces_consent_id ~ '^[!-~]{1,128}$'),
  started_by uuid NOT NULL,
  partner text NOT NULL CHECK (partner ~ '^[a-z][a-z0-9_]{0,31}$'),
  session_ref text NOT NULL CHECK (session_ref ~ '^[!-~]{1,128}$'),
  authorise_url text NOT NULL CHECK (authorise_url ~ '^https://[!-~]+$' AND pg_catalog.char_length(authorise_url) <= 2048),
  supplier_ids uuid[] NOT NULL CHECK (pg_catalog.array_position(supplier_ids, NULL) IS NULL),
  beneficiary_refs text[] NOT NULL CHECK (pg_catalog.array_position(beneficiary_refs, NULL) IS NULL),
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL,
  outcome text CHECK (outcome IN ('linked', 'rejected', 'expired', 'unknown')),
  consent_id text CHECK (consent_id ~ '^[!-~]{1,128}$'),
  settled_at timestamptz,
  PRIMARY KEY (org_id, id),
  FOREIGN KEY (org_id, source_id) REFERENCES funding_sources.sources (org_id, id),
  CONSTRAINT one_payee_a_supplier CHECK (
    pg_catalog.cardinality(supplier_ids) = pg_catalog.cardinality(beneficiary_refs)
    AND pg_catalog.cardinality(supplier_ids) BETWEEN 1 AND 500
  ),
  CONSTRAINT renewal_expires_after_it_was_made CHECK (expires_at > created_at AND pg_catalog.isfinite(expires_at)),
  CONSTRAINT renewal_settled_once_with_its_end CHECK (
    (outcome IS NULL AND settled_at IS NULL AND consent_id IS NULL)
    OR (outcome = 'linked' AND settled_at IS NOT NULL AND consent_id IS NOT NULL)
    OR (outcome IN ('rejected', 'expired', 'unknown') AND settled_at IS NOT NULL AND consent_id IS NULL)
  )
);

-- Settled once (the 5B3b review): the row check holds each row's end to its
-- columns, but the UPDATE right could still rewrite an end or reopen one; so
-- once a renewal has an outcome, no update touches it again. Like the made-once
-- guard (0032): no rights of its own, its search_path pg_catalog alone, and
-- refusing to run as anything but this table's BEFORE UPDATE row trigger.
CREATE FUNCTION funding_sources.guard_renewal_settled_once() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
  IF TG_WHEN <> 'BEFORE' OR TG_LEVEL <> 'ROW' OR TG_OP <> 'UPDATE' OR TG_TABLE_SCHEMA <> 'funding_sources'
     OR TG_TABLE_NAME <> 'renewals' THEN
    RAISE EXCEPTION 'funding_sources.guard_renewal_settled_once must run BEFORE UPDATE, FOR EACH ROW, on funding_sources.renewals'
      USING ERRCODE = 'triggered_action_exception';
  END IF;
  IF OLD.outcome IS NOT NULL THEN
    RAISE EXCEPTION 'a renewal is settled once and never changed after'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'renewal_settled_once';
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER renewal_settled_once BEFORE UPDATE ON funding_sources.renewals
  FOR EACH ROW EXECUTE FUNCTION funding_sources.guard_renewal_settled_once();

CREATE UNIQUE INDEX one_open_renewal_a_source ON funding_sources.renewals (org_id, source_id) WHERE outcome IS NULL;
CREATE INDEX renewals_by_source ON funding_sources.renewals (org_id, source_id, created_at);

ALTER TABLE funding_sources.renewals ENABLE ROW LEVEL SECURITY;
ALTER TABLE funding_sources.renewals FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON funding_sources.renewals
  USING (org_id = nullif(pg_catalog.current_setting('app.org_id', true), '')::uuid)
  WITH CHECK (org_id = nullif(pg_catalog.current_setting('app.org_id', true), '')::uuid);

GRANT SELECT, INSERT ON funding_sources.renewals TO agentx_app;
GRANT UPDATE (outcome, consent_id, settled_at) ON funding_sources.renewals TO agentx_app;
GRANT SELECT ON funding_sources.renewals TO agentx_backup;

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
        'consent_renewal_refused'
      )
    );

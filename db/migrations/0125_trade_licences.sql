-- The organisation's trade licence number (Phase 5 slice 5B3c; plan F6,
-- P5-6): v2.2 of the UAE Open Finance standard carries the payer's trade
-- licence on every payment under a long-lived consent, so the hand-off puts
-- the newest one on each intent it hands to the partner. An admin sets it,
-- confirmed with a passkey, and the setting is recorded on the
-- organisation's audit chain (`organization.trade_licence_set`) and told to
-- every admin by a new notice kind, `organization_trade_licence_changed`
-- (`aboutId` the organisation's ID; the outbox's list below, as 0118 left it
-- plus this one: the image before this migration never writes it).
--
-- Insert-only versions, the newest (by when it was set, then its UUIDv7 ID)
-- standing: a change is a new row, so what was sent on each day can be told
-- (the CI-06 fill-in rule, no columns). The number is kept as the admin
-- entered it: letters, digits, '-' and '/', 1 to 40 characters, starting
-- with a letter or digit, broad enough for each emirate's and each free
-- zone's own form.
--
-- Not sealed, as no check rests on it alone: the bank checks the number
-- against the business it knows and refuses a payment that doesn't match. A
-- row planted can only make the bank refuse; a row deleted sends no number
-- (or an older one), which a bank on v2.2 refuses as well. Neither moves
-- money anywhere it wasn't approved to go. Tied to its organisation.

CREATE TABLE organizations.trade_licences (
  org_id uuid NOT NULL REFERENCES directory.orgs (org_id),
  id uuid NOT NULL,
  licence text NOT NULL CHECK (licence ~ '^[A-Za-z0-9][A-Za-z0-9/-]{0,39}$'),
  set_by uuid NOT NULL,
  set_at timestamptz NOT NULL,
  PRIMARY KEY (org_id, id)
);

ALTER TABLE organizations.trade_licences ENABLE ROW LEVEL SECURITY;
ALTER TABLE organizations.trade_licences FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON organizations.trade_licences
  USING (org_id = nullif(pg_catalog.current_setting('app.org_id', true), '')::uuid)
  WITH CHECK (org_id = nullif(pg_catalog.current_setting('app.org_id', true), '')::uuid);

GRANT SELECT, INSERT ON organizations.trade_licences TO agentx_app;
GRANT SELECT ON organizations.trade_licences TO agentx_backup;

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
        'organization_trade_licence_changed'
      )
    );

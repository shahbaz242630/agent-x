-- The organisation's trade licence number (Phase 5 slice 5B3c; plan F6,
-- P5-6): v2.2 of the UAE Open Finance standard carries the payer's trade
-- licence on every payment under a long-lived consent, so the hand-off puts
-- the newest one on each intent it hands to the partner. An admin sets it,
-- confirmed with a passkey, and the setting is recorded on the
-- organisation's audit chain (`organization.trade_licence_set`).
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

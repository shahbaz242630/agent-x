-- Whom each bank consent lets the business pay (Phase 5 slice 5B; plan F2,
-- P5-5): on the real rail the payees are fixed in the consent (up to 10 on
-- Spare's variable consent, 1 at some banks), unless the bank offers the
-- standard's open consent. One row a consent, kept as the partner first
-- answers with it (a link, a renewal): `open`, or `listed` with the bank's
-- limit and the partner's references of the payees it approved.
--
-- Added once, never changed or deleted by the app (the CI-06 fill-in rule,
-- no columns): a renewal is a new consent, so a new row. Not sealed, as no
-- check rests on it alone: the hand-off reads it to refuse early, with a
-- plain reason, a payment the bank would refuse anyway (the bank holds its
-- consent whatever this table says). A row planted widens nothing the bank
-- allows; a row deleted means no early check, never a payment the bank
-- didn't approve. Tied to its source in its own organisation.

CREATE TABLE funding_sources.consent_payees (
  org_id uuid NOT NULL,
  source_id uuid NOT NULL,
  consent_id text NOT NULL CHECK (consent_id ~ '^[!-~]{1,128}$'),
  kind text NOT NULL CHECK (kind IN ('open', 'listed')),
  payee_limit integer CHECK (payee_limit BETWEEN 1 AND 500),
  beneficiary_refs text[] NOT NULL CHECK (pg_catalog.array_position(beneficiary_refs, NULL) IS NULL),
  partner_changed_at timestamptz NOT NULL,
  PRIMARY KEY (org_id, source_id, consent_id),
  FOREIGN KEY (org_id, source_id) REFERENCES funding_sources.sources (org_id, id),
  CONSTRAINT open_lists_none CHECK (
    (kind = 'open' AND payee_limit IS NULL AND pg_catalog.cardinality(beneficiary_refs) = 0)
    OR (kind = 'listed' AND payee_limit IS NOT NULL AND pg_catalog.cardinality(beneficiary_refs) <= payee_limit)
  )
);

ALTER TABLE funding_sources.consent_payees ENABLE ROW LEVEL SECURITY;
ALTER TABLE funding_sources.consent_payees FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON funding_sources.consent_payees
  USING (org_id = nullif(pg_catalog.current_setting('app.org_id', true), '')::uuid)
  WITH CHECK (org_id = nullif(pg_catalog.current_setting('app.org_id', true), '')::uuid);

GRANT SELECT, INSERT ON funding_sources.consent_payees TO agentx_app;
GRANT SELECT ON funding_sources.consent_payees TO agentx_backup;

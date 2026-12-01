import type { Generated } from 'kysely';

/** The funding_sources schema's tables (db/migrations/0029_funding_sources.sql), as Kysely sees them. */
export interface FundingSourcesTables {
  'funding_sources.links': LinksTable;
  'funding_sources.sources': SourcesTable;
  'funding_sources.consent_payees': ConsentPayeesTable;
}

interface LinksTable {
  org_id: string;
  /** Our link ID: the partner's idempotency key for it. */
  id: string;
  /** The membership of the member who started it. */
  started_by: string;
  partner: string;
  session_ref: string;
  expires_at: Date;
  created_at: Date;
  outcome: string | null;
  source_id: string | null;
  settled_at: Date | null;
}

interface SourcesTable {
  org_id: string;
  id: string;
  link_id: string;
  partner: string;
  external_ref: string;
  status: string;
  availability: string;
  consent_status: string;
  account_consent_id: string;
  replaces_consent_id: string | null;
  consent_expires_at: Date;
  currency: string;
  /** The bank's limits: each null where it set none (0122, slice 5A2). */
  limit_period: string | null;
  /** Minor units: pg gives a bigint back as text. */
  max_payment_minor: string | bigint | null;
  max_period_minor: string | bigint | null;
  max_period_payments: number | null;
  holder_name: string;
  account_type: string;
  hint: string;
  partner_changed_at: Date;
  created_at: Date;
  /** These two are written by the signed state's steps alone (the audit module's record). */
  state_version: Generated<number>;
  state_event_id: Generated<string | null>;
}

/** Whom each bank consent lets the business pay (0124, 5B): one row a consent, added once. */
interface ConsentPayeesTable {
  org_id: string;
  source_id: string;
  consent_id: string;
  kind: 'open' | 'listed';
  payee_limit: number | null;
  beneficiary_refs: string[];
  /** When the partner said the consent last changed, in the answer it was first kept from. */
  partner_changed_at: Date;
}

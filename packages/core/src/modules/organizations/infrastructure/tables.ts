import type { Generated } from 'kysely';

/** The organizations schema's tables (db/migrations/0008_organizations.sql, 0125), as Kysely sees them. */
export interface OrganizationsTables {
  'organizations.organizations': OrganizationsTable;
  'organizations.trade_licences': TradeLicencesTable;
}

interface OrganizationsTable {
  org_id: string;
  /** The organisation's own ID, always its org_id. */
  id: string;
  name: string;
  status: string;
  /** These two are written by the signed state's steps alone (the audit module's record). */
  state_version: Generated<number>;
  state_event_id: Generated<string | null>;
}

/** The organisation's trade licence numbers (0125, 5B3c): insert-only versions, the newest standing. */
interface TradeLicencesTable {
  org_id: string;
  id: string;
  licence: string;
  /** The admin who set it, by user ID. */
  set_by: string;
  set_at: Date;
}

// The organisation's trade licence numbers (0125, Phase 5 slice 5B3c; plan
// F6, P5-6): insert-only versions, the newest standing, read by the hand-off
// for each intent and by the organisation's own read.
//
// Not sealed, as no check rests on it alone (0125): the bank checks the
// number against the business it knows. So a version is believed only as
// far as the bank would: one planted can only make it refuse, one deleted
// sends an older number or none, which a bank on v2.2 refuses too.
import type { Transaction } from 'kysely';

import type { OrganizationsTables } from './tables.ts';

/** A version of the organisation's trade licence number: who set it, and when. */
export interface TradeLicenceVersion {
  readonly id: string;
  readonly licence: string;
  readonly setBy: string;
  readonly setAt: Date;
}

/** Adds a version, in the caller's transaction (withTenant's for the organisation): it stands from now. */
export async function addTradeLicence(
  tx: Transaction<OrganizationsTables>,
  orgId: string,
  { id, licence, setBy, setAt }: TradeLicenceVersion,
): Promise<void> {
  await tx
    .insertInto('organizations.trade_licences')
    .values({ org_id: orgId, id, licence, set_by: setBy, set_at: setAt })
    .execute();
}

/** The organisation's trade licence number standing now, the newest version; null for none set. */
export async function tradeLicenceOf(
  tx: Transaction<OrganizationsTables>,
  orgId: string,
): Promise<TradeLicenceVersion | null> {
  const row = await tx
    .selectFrom('organizations.trade_licences')
    .select(['id', 'licence', 'set_by', 'set_at'])
    .where('org_id', '=', orgId)
    // Newest by when it was set; two set in the same instant by their UUIDv7 IDs, which order as they were made.
    .orderBy('set_at', 'desc')
    .orderBy('id', 'desc')
    .limit(1)
    .executeTakeFirst();
  return row === undefined ? null : { id: row.id, licence: row.licence, setBy: row.set_by, setAt: row.set_at };
}

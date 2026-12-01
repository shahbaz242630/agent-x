// Whom each bank consent lets the business pay (Phase 5 slice 5B, 0124):
// kept as the partner first answers with the consent (a link, a renewal),
// one row a consent, never changed. A renewal is a new consent, so a new row.
//
// Not sealed, as no check rests on it alone: the hand-off reads it to refuse
// early, with a plain reason, a payment the bank would refuse anyway (5B3).
// So a row is believed only as far as it narrows: one that can't be read
// back as consent terms is no row (no early check), never an open consent
// made up, and a payee it doesn't list is refused here and by the bank alike.
import type { Transaction } from 'kysely';

import type { ConsentPayees, FundingSourceState } from '../../providers/index.ts';
import type { FundingSourcesTables } from './tables.ts';

/** A consent, by its source and the partner's ID for it, in an organisation. */
export interface ConsentKey {
  readonly orgId: string;
  readonly sourceId: string;
  readonly consentId: string;
}

/**
 * Keeps whom the consent lets the business pay, in the caller's transaction:
 * once, the first answer's; the same consent again keeps what it holds (a
 * consent's payees never change at the bank; a change is a new consent).
 * Gives whether a later answer for a consent kept already names other payees
 * than the kept row (the 5B2 review: a bank adding a payee to an approved
 * consent under the same ID, Spare CNS-1, still open), for the caller to log:
 * the kept row stands, so the early check may hold back what the bank now
 * allows, which costs a wait, never money.
 */
export async function keepConsentPayees(
  tx: Transaction<FundingSourcesTables>,
  key: ConsentKey,
  { payees, statusChangedAt }: Pick<FundingSourceState, 'payees' | 'statusChangedAt'>,
): Promise<{ readonly differs: boolean }> {
  const added = await tx
    .insertInto('funding_sources.consent_payees')
    .values({
      org_id: key.orgId,
      source_id: key.sourceId,
      consent_id: key.consentId,
      kind: payees.kind,
      payee_limit: payees.kind === 'listed' ? payees.limit : null,
      beneficiary_refs: payees.kind === 'listed' ? [...payees.beneficiaryRefs] : [],
      partner_changed_at: statusChangedAt,
    })
    .onConflict((conflict) => conflict.columns(['org_id', 'source_id', 'consent_id']).doNothing())
    .executeTakeFirst();
  if (added.numInsertedOrUpdatedRows === 1n) return { differs: false };
  return { differs: !samePayees(await consentPayeesOf(tx, key), payees) };
}

/** Whether a kept consent's payees are an answer's: the same kind, and listed, the same limit and references in any order. */
const samePayees = (kept: ConsentPayees | null, answered: ConsentPayees): boolean => {
  if (kept?.kind !== answered.kind) return false;
  if (kept.kind === 'open' || answered.kind === 'open') return true;
  const sorted = (refs: readonly string[]) => [...refs].sort().join(' ');
  return kept.limit === answered.limit && sorted(kept.beneficiaryRefs) === sorted(answered.beneficiaryRefs);
};

/** Whom the consent lets the business pay, as kept; null for none kept (no early check: the bank still decides). */
export async function consentPayeesOf(
  tx: Transaction<FundingSourcesTables>,
  { orgId, sourceId, consentId }: ConsentKey,
): Promise<ConsentPayees | null> {
  const row = await tx
    .selectFrom('funding_sources.consent_payees')
    .select(['kind', 'payee_limit', 'beneficiary_refs'])
    .where('org_id', '=', orgId)
    .where('source_id', '=', sourceId)
    .where('consent_id', '=', consentId)
    .executeTakeFirst();
  return row === undefined ? null : payeesFrom(row);
}

/**
 * A kept row as consent terms: open, or listed with its limit; null for a
 * listed row with no limit, which 0124's check never lets in (no early
 * check, never an open consent made up).
 */
export function payeesFrom(row: {
  readonly kind: 'open' | 'listed';
  readonly payee_limit: number | null;
  readonly beneficiary_refs: readonly string[];
}): ConsentPayees | null {
  if (row.kind === 'open') return { kind: 'open' };
  return row.payee_limit === null
    ? null
    : { kind: 'listed', limit: row.payee_limit, beneficiaryRefs: [...row.beneficiary_refs] };
}

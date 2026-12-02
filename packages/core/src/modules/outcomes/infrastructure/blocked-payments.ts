// The payments whose sealed block alert names a payee or a consent (Phase 5
// slice 5E3, LP10, BR-13): the alert the bank check and the hand-off seal when
// the bank refuses a payment for a block (apps/api payment-alerts.ts), its
// details naming the block, and the payee and consent the payment was handed
// off with by the partner's opaque references. Found by their details alone,
// unverified, by 0129's indexes: a candidate list, never a decision. The
// hand-off believes only what SignedStates.historyOf then verifies of them.
import { sql, type Transaction } from 'kysely';

import type { AuditTables } from '../../audit/index.ts';
import { PAYMENT_ALERT_SUBJECT } from './contradiction.ts';

/** The action a block's sealed alert is kept under. */
export const BLOCKED_ACTION = 'payment.blocked';

/**
 * The payments whose block alert names this payee or this consent, for a block that holds (any but a compliance one,
 * which is about its own payment alone).
 */
export async function blockedPaymentsOf(
  tx: Transaction<AuditTables>,
  orgId: string,
  { payeeRef, consentRef }: { readonly payeeRef: string; readonly consentRef: string },
): Promise<readonly string[]> {
  const rows = await tx
    .selectFrom('audit.events')
    .select('subject_id')
    .distinct()
    .where('org_id', '=', orgId)
    .where('subject_type', '=', PAYMENT_ALERT_SUBJECT)
    .where('action', '=', BLOCKED_ACTION)
    .where(sql<string>`(details::jsonb ->> 'block')`, '<>', 'regulatory_block')
    .where((row) =>
      row.or([
        row(sql<string>`(details::jsonb ->> 'payeeRef')`, '=', payeeRef),
        row(sql<string>`(details::jsonb ->> 'consentRef')`, '=', consentRef),
      ]),
    )
    .execute();
  return rows.map(({ subject_id }) => subject_id);
}

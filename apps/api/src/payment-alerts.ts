// A payment the bank left unclear, told to its organisation (Phase 4
// gate; partner decision 37b, S143): the bank went back on its word about a
// settled payment, or refused one after its word was read (`contradicted`);
// rejected one with no proof the money stayed (`rejected_unproven`); or left
// one unresolved past a day (`still_unknown`); or says it can't find one
// handed to it, past UNKNOWN_AFTER_MS (`bank_lost`, 0071, partner S170); or
// more than one payment at the bank could be it, its answer lost on a partner
// with no idempotency key (`unmatched`, 0127, Phase 5 slice 5D); or the
// partner's payment two admins marked it paid by isn't this one at the bank
// (`ref_mismatch`, LP11: emailed as the bank going back on the payment), or
// its word from before two admins marked it paid still says otherwise
// (`paid_contradicted`, LP11, emailed alike), or the bank never agreed
// with that mark as its watch nears its end (`paid_unconfirmed`, LP11). Each is kept
// in the organisation's audit log and every admin is emailed (0065, 0071,
// 0127), in the caller's transaction: the one that read the bank's word, so
// the alert commits with it. About the payment's transaction by a subject of
// its own, never its signed state. The last three are said on every check while they last, so each
// is told once a payment; the others are told as the bank first says them, by
// their callers.
import { type AuditTables, createAuditTrail } from '@agentx/core/modules/audit';
import type { NoticeKind, NotificationsTables, Outbox } from '@agentx/core/modules/notifications';
import { PAYMENT_ALERT_SUBJECT } from '@agentx/core/modules/outcomes';
import type { IdGenerator } from '@agentx/core/shared-kernel';
import type { DatabaseTransaction } from '@agentx/platform/db';
import type { KeyProvider } from '@agentx/platform/keys';

export type PaymentAlertTables = AuditTables & NotificationsTables;

/** What the bank left unclear about the payment (its admins follow it up with their bank, decision 38). */
export type PaymentAlert =
  | 'contradicted'
  | 'rejected_unproven'
  | 'still_unknown'
  | 'bank_lost'
  | 'unmatched'
  | 'blocked'
  | 'ref_mismatch'
  | 'paid_contradicted'
  | 'paid_unconfirmed';

/** The email each alert sends its admins. */
const KIND_OF = {
  contradicted: 'payment_contradicted',
  rejected_unproven: 'payment_unproven',
  still_unknown: 'payment_still_unknown',
  bank_lost: 'payment_bank_lost',
  unmatched: 'payment_unmatched',
  blocked: 'payment_blocked',
  ref_mismatch: 'payment_contradicted',
  paid_contradicted: 'payment_contradicted',
  paid_unconfirmed: 'payment_paid_unconfirmed',
} as const satisfies Record<PaymentAlert, NoticeKind>;

/** The alerts a check raises again each time it runs: told once a payment, by the audit entry they leave. */
const ONCE_A_PAYMENT: ReadonlySet<PaymentAlert> = new Set([
  'still_unknown',
  'bank_lost',
  'unmatched',
  'blocked',
  'ref_mismatch',
  'paid_contradicted',
  'paid_unconfirmed',
]);

/**
 * A block's facts as its sealed alert keeps them (5E3, LP10): the block, and the payee and consent the payment was
 * handed off with, by the partner's opaque references (keys named so the audit rule reads them as references, which
 * grant nothing alone). The hand-off reads these sealed events to send nothing more to a payee, or from an account,
 * the bank blocked (handoff.ts, blockedBy).
 */
export const blockDetails = (
  block: string,
  { beneficiaryRef, accountConsentId }: { readonly beneficiaryRef: string; readonly accountConsentId: string },
): Record<string, string> => ({ block, payeeRef: beneficiaryRef, consentRef: accountConsentId });

/** The alert's own subject: the payment's transaction, never its signed state. The exception list reads it (payment-reads.ts). */
const SUBJECT_TYPE = PAYMENT_ALERT_SUBJECT;

/** The API, as the actor of the alert's event. */
const ACTOR = { type: 'system', id: 'api' } as const;

/**
 * Keeps the alert in the organisation's audit log and queues its email to
 * every admin, in `tx`; `still_unknown`, `bank_lost` and `unmatched` once a payment (false if told before).
 */
export async function alertAdmins(
  tx: DatabaseTransaction<PaymentAlertTables>,
  { keys, ids, outbox }: { readonly keys: KeyProvider; readonly ids: IdGenerator; readonly outbox: Outbox },
  {
    orgId,
    transactionId,
    alert,
    details = {},
  }: {
    readonly orgId: string;
    readonly transactionId: string;
    readonly alert: PaymentAlert;
    readonly details?: Record<string, string>;
  },
): Promise<boolean> {
  const action = `payment.${alert}`;
  if (ONCE_A_PAYMENT.has(alert)) {
    const told = await tx
      .selectFrom('audit.events')
      .select('seq')
      .where('org_id', '=', orgId)
      .where('subject_type', '=', SUBJECT_TYPE)
      .where('subject_id', '=', transactionId)
      .where('action', '=', action)
      .limit(1)
      .executeTakeFirst();
    if (told !== undefined) return false;
  }
  await createAuditTrail({ keys, ids }).record(tx, orgId, {
    actor: ACTOR,
    action,
    subject: { type: SUBJECT_TYPE, id: transactionId, version: 1 },
    details,
  });
  await outbox.add(tx, [
    {
      orgId,
      recipientUserId: null,
      kind: KIND_OF[alert],
      membershipId: null,
      role: null,
      aboutId: transactionId,
    },
  ]);
  return true;
}

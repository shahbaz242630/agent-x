// An UNKNOWN payment marked failed by the customer's admins, once the bank has
// confirmed in writing that it never accepted it (ADR-007 §10; partner
// decision 38, S144, replacing decision 35's "our team only": a payment's
// follow-up is between the customer and their bank); or marked paid, once the
// bank has confirmed in writing that the money left, naming which of the
// payment partner's payments it was (LP11, Phase 5, BR-17). The bank check
// (E1a) leaves a payment UNKNOWN when the bank's answer proves nothing either
// way, or when more than one payment at the partner could be it (5D); this is
// how one leaves it without the bank's own status query. The route, its
// step-up and its confirm are the API's (`payment-marks.ts`).
//
// In the caller's transaction, under withSignedStates for the organisation,
// once it has read the payment for change (10) and found it markable (UNKNOWN
// is checked again here, never left to the caller alone): its
// request's holdings locked (11, `lockPayment`); `transaction.fail` or
// `transaction.succeed` on its chain (12, the admin its actor, naming the
// bank's evidence reference and the step-up and statement confirmed; a paid
// mark keeps the partner's reference as the payment's own, which the bank
// check reads it by from then on); its holdings settled (`settlePayment`:
// given back on a failure, spent on a payment; a paid mark's remittance email
// to the supplier held until the bank's own word agrees, partner S228); and a
// notice to every admin (0064, 0130). The bank check keeps checking it for 7
// days from the mark, so the bank saying otherwise is said (E1a's
// contradiction).
import type { DatabaseTransaction } from '@agentx/platform/db';

import type { AuditTables, SignedStates } from '../../audit/index.ts';
import type { InstructionsTables } from '../../instructions/index.ts';
import type { LimitReservationsTables } from '../../limit-reservations/index.ts';
import type { NotificationsTables, Outbox } from '../../notifications/index.ts';
import type { SpendRequestsTables } from '../../spend-requests/index.ts';
import { moveTransaction, type ProviderFacts, type TransactionsTables } from '../../transactions/index.ts';
import { lockPayment, NO_FACTS, settlePayment } from './payment-outcome.ts';

/** Every table the change reaches: the payment, its holdings, the chain and the admins' notice. */
export type MarkFailedTables = AuditTables &
  NotificationsTables &
  TransactionsTables &
  InstructionsTables &
  LimitReservationsTables &
  SpendRequestsTables;

/** How long after its hand-off a payment may be marked failed or paid: past the bank's longest time to settle one. */
export const MARK_FAILED_AFTER_MS = 24 * 60 * 60_000;

/** A payment to mark, read for change and found UNKNOWN past MARK_FAILED_AFTER_MS by the caller. */
export interface MarkFailed {
  readonly orgId: string;
  readonly transactionId: string;
  readonly userId: string;
  /** The bank's evidence reference, the step-up's evidence and the statement confirmed: kept on the move's event. */
  readonly details: Readonly<Record<string, string>> & { readonly evidenceRef: string };
  readonly at: Date;
}

/** A payment to mark paid: as one to mark failed, with the partner's own ID for the payment (LP11). */
export interface MarkPaid extends MarkFailed {
  readonly partnerRef: string;
}

/** What each mark calls the payment, in its errors. */
const MARKED_AS = { FAILED: 'failed', SUCCEEDED: 'paid' } as const;

/** The mark, its move and what the payment's facts become. */
async function markPayment(
  tx: DatabaseTransaction<MarkFailedTables>,
  states: SignedStates,
  outbox: Outbox,
  { orgId, transactionId, userId, details, at }: MarkFailed,
  mark: { readonly status: 'FAILED' | 'SUCCEEDED'; readonly facts: ProviderFacts },
): Promise<void> {
  const key = { orgId, id: transactionId };
  const locked = await lockPayment(tx, states, key);
  // Its caller found it UNKNOWN; checked again here, under the lock, as the machine lets one under way move too.
  const { status, paymentInstructionRef } = locked.transaction;
  if (status !== 'UNKNOWN') {
    throw new Error(`Only an UNKNOWN payment is marked ${MARKED_AS[mark.status]}, not ${status}: ${transactionId}`);
  }
  // A payment that holds the partner's reference is marked paid only by that one: its caller refuses any other.
  const named = mark.facts.paymentInstructionRef;
  if (named !== null && paymentInstructionRef !== null && named !== paymentInstructionRef) {
    throw new Error(`A payment is marked paid only by the partner's reference it holds: ${transactionId}`);
  }
  // Verified and locked for change just now, and UNKNOWN, so the machine moves it.
  await moveTransaction(tx, states, key, mark.status === 'FAILED' ? 'fail' : 'succeed', mark.facts, {
    actor: { type: 'user', id: userId },
    details: { via: 'admin', ...details },
  });
  await settlePayment(tx, states, outbox, {
    orgId,
    requestId: locked.instruction.spendRequestId,
    transactionId,
    status: mark.status,
    at,
    // The proposal this confirms: its caller moves it CONFIRMED, never ended.
    openProposal: null,
    // Partner S228: the supplier is never told it was paid on the admins' word alone.
    byHand: true,
  });
  await outbox.add(tx, [
    {
      orgId,
      recipientUserId: null,
      kind: mark.status === 'FAILED' ? 'payment_marked_failed' : 'payment_marked_paid',
      membershipId: null,
      role: null,
      aboutId: transactionId,
    },
  ]);
}

/** Moves the payment UNKNOWN → FAILED, gives its holdings back and tells every admin, in `tx`. */
export const markFailed = (
  tx: DatabaseTransaction<MarkFailedTables>,
  states: SignedStates,
  outbox: Outbox,
  marked: MarkFailed,
): Promise<void> => markPayment(tx, states, outbox, marked, { status: 'FAILED', facts: NO_FACTS });

/**
 * Moves the payment UNKNOWN → SUCCEEDED, its facts naming the partner's payment (so the bank check reads that one
 * from then on), spends its holdings and tells every admin, in `tx`; its supplier's email held (partner S228).
 */
export const markPaid = (
  tx: DatabaseTransaction<MarkFailedTables>,
  states: SignedStates,
  outbox: Outbox,
  { partnerRef, ...marked }: MarkPaid,
): Promise<void> =>
  markPayment(tx, states, outbox, marked, {
    status: 'SUCCEEDED',
    facts: { ...NO_FACTS, paymentInstructionRef: partnerRef },
  });

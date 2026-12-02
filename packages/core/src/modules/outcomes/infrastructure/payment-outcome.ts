// What a payment's move does beyond itself (Phase 4 C3, C2b), in the
// transaction that moved it, once its holdings are locked (ADR-006 §6: the
// transaction read for change, 10; its holdings, 11; the move, 12): what its
// request holds settled as it now stands (the outcomes module); on
// SUCCEEDED, its supplier's remittance email queued (partner decision 34a),
// except on two admins' mark (LP11, partner S228: held until the bank's own
// word agrees, `queueRemittance`); and, out of UNKNOWN, an admin's open
// proposal to mark it failed (0066, gate H10) or paid (0130, LP11) ended,
// every admin told (locked at 10 by `lockPayment`).
// Every move of a payment goes through here (Tx B, the sweep, the bank check
// and an admin marking one failed, E1a, E1c), so neither is ever left
// out, each after `lockPayment`. The email's setting and address are read as it
// is sent (`remittances.ts`), never here: they sit at level 6, above the
// locks already held.
import type { DatabaseTransaction } from '@agentx/platform/db';

import type { AuditTables, AuditTrail, SignedStates } from '../../audit/index.ts';
import { instructionOf, type InstructionsTables } from '../../instructions/index.ts';
import type { LimitReservationsTables } from '../../limit-reservations/index.ts';
import type { Notice, NotificationsTables, Outbox } from '../../notifications/index.ts';
import { type PaymentExecution, paymentStateOf } from '../../providers/index.ts';
import type { SpendRequestsTables } from '../../spend-requests/index.ts';
import {
  type FailureProposalRecord,
  markedPaid,
  moveProposal,
  openMarkOf,
  type ProviderFacts,
  proposalTableOf,
  type TransactionEvent,
  transactionOf,
  type TransactionsTables,
  type TransactionStatus,
} from '../../transactions/index.ts';
import { lockHoldingsOf, settleHoldings } from './outcomes.ts';

type PaymentOutcomeTables = LimitReservationsTables & SpendRequestsTables & AuditTables & NotificationsTables;

/** The partner's answer as a transaction's facts (PRD §6.2), its own words kept. */
export const factsOf = (execution: PaymentExecution): ProviderFacts => ({
  providerStatus: execution.providerStatus,
  paymentInstructionRef: execution.paymentInstructionRef,
  rejectCode: execution.rejectCode,
  providerChangedAt: execution.statusChangedAt,
});

/** The move after SUBMITTED that the rail's state now asks for (rail map §4). */
export const AFTER_SUBMITTED: Readonly<Record<ReturnType<typeof paymentStateOf>, TransactionEvent>> = {
  PROCESSING: 'processing',
  SUCCEEDED: 'succeed',
  FAILED: 'fail',
  UNKNOWN: 'lose_track',
};

/** An answer with no facts of the partner's: a move alone. */
export const NO_FACTS: ProviderFacts = {
  providerStatus: null,
  paymentInstructionRef: null,
  rejectCode: null,
  providerChangedAt: null,
};

/**
 * The transaction and its instruction, both verified, and an admin's open
 * proposal to mark it failed (0066, gate H10) or paid (0130, LP11), if any, as
 * `lockPayment` read them.
 */
export type LockedPayment = Readonly<{
  transaction: Extract<Awaited<ReturnType<typeof transactionOf>>, { outcome: 'found' }>['transaction'];
  instruction: Extract<Awaited<ReturnType<typeof instructionOf>>, { outcome: 'found' }>['instruction'];
  openProposal: FailureProposalRecord | null;
  /** Whether two admins marked it paid (LP11), read at 10 as the proposal is. */
  paidMark: boolean;
  /** When its signed state last moved (the database's time, as the bank check's watch counts from it). */
  movedAt: Date;
}>;

/**
 * Whether the bank's answer is about this payment: its organisation, our
 * instruction, its amount and currency (SEC-PTR-09). One that isn't is never
 * read as the payment's word, by the hand-off's Tx B or the bank check.
 */
export const answerAbout = (
  execution: PaymentExecution,
  orgId: string,
  { instruction }: { readonly instruction: Pick<LockedPayment['instruction'], 'id' | 'amountMinor' | 'currency'> },
): boolean =>
  execution.organizationId.toLowerCase() === orgId.toLowerCase() &&
  execution.instructionId.toLowerCase() === instruction.id &&
  execution.amountMinor === instruction.amountMinor &&
  execution.currency === instruction.currency;

/**
 * A move's details: a `fail` on the bank's word with no reject code takes the
 * bank's own reference as its evidence (ADR-007 §9), as the move's proof rule
 * asks; any other, the path alone.
 */
export const moveDetails = (
  event: TransactionEvent,
  facts: ProviderFacts,
  via: string,
  instructionId: string,
): Readonly<Record<string, string>> =>
  event === 'fail' && facts.rejectCode === null
    ? { via, evidenceRef: `bank_status:${facts.paymentInstructionRef ?? instructionId}` }
    : { via };

/**
 * The transaction read for change (10), then its request's reservation and
 * claim locked (11), before a move takes the head (12; ADR-006 §6); throws for
 * a transaction that can't be believed (its alarm raised), or one not its
 * request's. With no request named (an admin's mark, by the payment's ID), its
 * signed instruction's.
 */
export async function lockPayment(
  tx: DatabaseTransaction<PaymentOutcomeTables & InstructionsTables & TransactionsTables>,
  states: SignedStates,
  key: { readonly orgId: string; readonly id: string },
  requestId?: string,
  /** False where the move to come can only keep capacity held (to UNKNOWN): its month total not locked (GM-1a). */
  givesBack = true,
): Promise<LockedPayment> {
  const read = await transactionOf(tx, states, key, 'change');
  if (read.outcome !== 'found') throw new Error(`A handed-off transaction can't be believed: ${key.id}`);
  const instruction = await instructionOf(tx, states, { orgId: key.orgId, id: read.transaction.instructionId });
  if (
    instruction.outcome !== 'found' ||
    (requestId !== undefined && instruction.instruction.spendRequestId !== requestId.toLowerCase())
  ) {
    throw new Error(`A handed-off transaction's instruction can't be believed: ${key.id}`);
  }
  // An admin's open proposal to mark it failed or paid, at its transaction's level (10), before the holdings (11).
  const proposal = await openMarkOf(tx, states, { orgId: key.orgId, transactionId: read.transaction.id }, 'change');
  if (proposal.outcome === 'tampered')
    throw new Error(`A handed-off transaction's proposal can't be believed: ${key.id}`);
  // Two admins' paid mark (LP11), at the same level, before the holdings and the head: a paid payment alone has one.
  const paid =
    read.transaction.status === 'SUCCEEDED' ? await markedPaid(tx, states, key) : ({ outcome: 'none' } as const);
  if (paid.outcome === 'tampered') throw new Error(`A payment's paid mark can't be believed: ${key.id}`);
  await lockHoldingsOf(tx, states, {
    orgId: key.orgId,
    requestId: requestId ?? instruction.instruction.spendRequestId,
    givesBack,
  });
  return {
    transaction: read.transaction,
    instruction: instruction.instruction,
    openProposal: proposal.outcome === 'found' ? proposal.proposal : null,
    paidMark: paid.outcome === 'marked',
    movedAt: read.state.recordedAt,
  };
}

/** The payment just moved, and when; and the proposal `lockPayment` found open, which a move out of UNKNOWN ends. */
export interface PaymentMoved {
  readonly orgId: string;
  readonly requestId: string;
  readonly transactionId: string;
  readonly status: TransactionStatus;
  readonly at: Date;
  /** Null for none, and for the move that confirms it (two admins' mark, which moves the proposal itself). */
  readonly openProposal: FailureProposalRecord | null;
  /**
   * Two admins marked it paid (LP11): its supplier's remittance email held, never queued on their word alone
   * (partner S228); the bank check queues it once the bank's own word agrees (`queueRemittance`).
   */
  readonly byHand?: boolean;
}

/** The supplier's remittance email for the payment, to the supplier itself (0062). */
const remittanceOf = (orgId: string, transactionId: string): Notice => ({
  orgId,
  recipientUserId: null,
  kind: 'payment_remittance',
  membershipId: null,
  role: null,
  aboutId: transactionId,
});

/**
 * Settles what the payment's request holds as it now stands, and queues its
 * remittance once it SUCCEEDED: at most once a payment, as its machine
 * reaches SUCCEEDED once and the outbox holds one remittance a transaction
 * (0062). A caller must never move a payment to SUCCEEDED twice (E1's
 * partner events included): the second remittance would be refused, and the
 * move with it.
 */
export async function settlePayment(
  tx: DatabaseTransaction<PaymentOutcomeTables & TransactionsTables>,
  states: SignedStates,
  outbox: Outbox,
  { orgId, requestId, transactionId, status, at, openProposal, byHand = false }: PaymentMoved,
): Promise<void> {
  await settleHoldings(tx, states, { orgId, requestId, status, at });
  // The bank's answer came first (partner S145): an admin's proposal to mark it failed or paid ends with the move,
  // all told.
  const ended = openProposal !== null && status !== 'UNKNOWN' ? openProposal : null;
  if (ended !== null) {
    await moveProposal(
      tx,
      states,
      { orgId, id: ended.id },
      'end',
      { actor: { type: 'system', id: 'api' }, details: { status } },
      proposalTableOf(ended.marks),
    );
  }
  // The notices last: each one's record takes the chain head's lock, which comes after the proposal's (S206 V4).
  await outbox.add(tx, [
    ...(status === 'SUCCEEDED' && !byHand ? [remittanceOf(orgId, transactionId)] : []),
    ...(ended === null ? [] : [endedOf(orgId, ended.marks, transactionId)]),
  ]);
}

/** What a payment's remittance is recorded about, by the payment's ID (remittances.ts, a request's evidence). */
export const REMITTANCE_SUBJECT = 'payment_remittance';

/** The sealed event that releases a paid mark's held remittance email (LP11): its record, kept for good. */
export const REMITTANCE_RELEASED = 'payment.remittance_released';

/**
 * Queues a payment's remittance email to its supplier, once, where two admins marked it paid (LP11) and the bank's
 * own word on it now agrees (partner S228), in the bank check's transaction, with the payment read for change. Its
 * release is recorded as a sealed event about the payment in the same transaction, the record every later read
 * takes (the outbox forgets a notice 30 days on); 0062's `one_remittance_a_payment` stays the second guard.
 */
export async function queueRemittance(
  tx: DatabaseTransaction<PaymentOutcomeTables & TransactionsTables>,
  { outbox, trail }: { readonly outbox: Outbox; readonly trail: AuditTrail },
  { orgId, transactionId }: { readonly orgId: string; readonly transactionId: string },
): Promise<boolean> {
  if (await remittanceReleased(tx, { orgId, transactionId })) return false;
  await trail.record(tx, orgId, {
    actor: { type: 'system', id: 'api' },
    action: REMITTANCE_RELEASED,
    subject: { type: REMITTANCE_SUBJECT, id: transactionId, version: 1 },
    details: {},
  });
  await outbox.add(tx, [remittanceOf(orgId, transactionId)]);
  return true;
}

/**
 * Whether a paid mark's held remittance email was released (LP11): its sealed `payment.remittance_released` event,
 * found by the events' subject index. Never the outbox row, which is swept 30 days after it is sent.
 */
export async function remittanceReleased(
  tx: DatabaseTransaction<AuditTables>,
  { orgId, transactionId }: { readonly orgId: string; readonly transactionId: string },
): Promise<boolean> {
  const released = await tx
    .selectFrom('audit.events')
    .select('seq')
    .where('org_id', '=', orgId)
    .where('subject_type', '=', REMITTANCE_SUBJECT)
    .where('subject_id', '=', transactionId)
    // Kept on purpose (mutation pass, LP11): the sender's own events under this subject come only after a release
    // today, so the action is redundant now, and no other remittance event should ever stand for the release.
    .where('action', '=', REMITTANCE_RELEASED)
    .executeTakeFirst();
  return released !== undefined;
}

/** Every admin told that the bank's answer ended a proposal to mark the payment failed (0066) or paid (0130). */
const endedOf = (orgId: string, marks: FailureProposalRecord['marks'], transactionId: string): Notice => ({
  orgId,
  recipientUserId: null,
  kind: marks === 'FAILED' ? 'payment_mark_ended' : 'payment_paid_ended',
  membershipId: null,
  role: null,
  aboutId: transactionId,
});

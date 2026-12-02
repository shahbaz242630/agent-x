// An admin's proposal to mark an UNKNOWN payment failed (0066; Phase 4 gate
// H10) or paid (0130; LP11, Phase 5): authority tables read and moved
// through the audit module's signed states, each status by its machine
// (domain/failure-proposal.ts). Locked at its transaction's level (ADR-006
// §6: 10), after its transaction: the failure proposal, then the paid one.
// Both are the same but for the paid one's partner reference, so each step
// here takes the table it works on.
//
// - `proposeMark` (`proposeFailure` for 0066's): born OPEN with the bank's
//   reference (and, to mark one paid, the partner's ID for the payment) and
//   its proposer, and signed (`failure_proposal.made`, `paid_proposal.made`);
//   a second OPEN one of a kind for the payment is refused by its table's
//   unique index, so callers read first.
// - `openProposalOf`: the payment's OPEN proposal of a kind, if any, through
//   its signed state; `openMarkOf`, of either kind (at most one is ever open:
//   each is opened with the payment read for change, after reading both);
//   `proposalOf`, one by its ID.
// - `moveProposal`: withdrawn, confirmed or ended, from the state verified for change.
import type { SignedStateTable, StatusTable } from '@agentx/platform/db';
import { sql, type Transaction } from 'kysely';

import type {
  AuditActor,
  AuditDetails,
  AuditTables,
  RecordedState,
  SignedStates,
  TamperSign,
} from '../../audit/index.ts';
import {
  FAILURE_PROPOSAL,
  type FailureProposalEvent,
  type FailureProposalStatus,
  PAID_PROPOSAL,
} from '../domain/failure-proposal.ts';
import { movedAsRead } from '../../../shared-kernel/index.ts';
import type { TransactionsTables } from './tables.ts';

type ProposalTableShape = SignedStateTable &
  StatusTable<FailureProposalStatus, FailureProposalEvent> & {
    readonly fixedAtCreation: readonly string[];
    readonly liveStatuses: readonly string[];
  };

/** A failure proposal's row, as the signed state reads, records and moves it. */
export const FAILURE_PROPOSALS = {
  table: 'transactions.failure_proposals',
  subject: 'failure_proposal',
  fields: [
    { column: 'transaction_id', type: 'uuid' },
    { column: 'evidence_ref', type: 'text' },
    { column: 'proposed_by', type: 'uuid' },
    { column: 'status', type: 'text' },
    { column: 'created_at', type: 'timestamptz' },
  ],
  rules: FAILURE_PROPOSAL,
  // Its payment, its reference, its proposer and when, fixed when it is made: 0066's `fixed_at_creation`.
  fixedAtCreation: ['transaction_id', 'evidence_ref', 'proposed_by', 'created_at'],
  // Clearing the integrity hold checks those that can still free a payment.
  liveStatuses: ['OPEN'],
} as const satisfies ProposalTableShape;

/** A paid proposal's row (0130, LP11): a failure proposal's, with the partner's own ID for the payment. */
export const PAID_PROPOSALS = {
  table: 'transactions.paid_proposals',
  subject: 'paid_proposal',
  fields: [
    { column: 'transaction_id', type: 'uuid' },
    { column: 'evidence_ref', type: 'text' },
    { column: 'partner_ref', type: 'text' },
    { column: 'proposed_by', type: 'uuid' },
    { column: 'status', type: 'text' },
    { column: 'created_at', type: 'timestamptz' },
  ],
  rules: PAID_PROPOSAL,
  // 0130's `fixed_at_creation`.
  fixedAtCreation: ['transaction_id', 'evidence_ref', 'partner_ref', 'proposed_by', 'created_at'],
  // Clearing the integrity hold checks those that can still settle a payment.
  liveStatuses: ['OPEN'],
} as const satisfies ProposalTableShape;

/** Either proposal table. */
export type ProposalTable = typeof FAILURE_PROPOSALS | typeof PAID_PROPOSALS;

/** What confirming a proposal moves its payment to: FAILED (0066) or SUCCEEDED (0130). */
type Marks = 'FAILED' | 'SUCCEEDED';

/** What a proposal of the table's kind marks its payment. */
const marksOf = (table: ProposalTable): Marks => (table === PAID_PROPOSALS ? 'SUCCEEDED' : 'FAILED');

type ProposalsTransaction = Transaction<TransactionsTables & AuditTables>;

/** A proposal as its signed state holds it, of either kind. */
export interface FailureProposalRecord {
  readonly id: string;
  readonly transactionId: string;
  /** What its confirmation moves the payment to: FAILED (0066) or SUCCEEDED (0130). */
  readonly marks: Marks;
  readonly evidenceRef: string;
  /** The payment partner's own ID for the payment, on a proposal to mark it paid; null on a failure proposal. */
  readonly partnerRef: string | null;
  readonly proposedBy: string;
  readonly status: FailureProposalStatus;
  readonly createdAt: Date;
}

/** The payment's OPEN proposal: none, verified (with its state, for a step-up's binding), or tampered with. */
export type OpenProposal =
  | { readonly outcome: 'none' }
  | {
      readonly outcome: 'found';
      readonly proposal: FailureProposalRecord;
      readonly state: { readonly eventId: string };
    }
  | { readonly outcome: 'tampered'; readonly sign: TamperSign };

/** The table a proposal of this kind is kept in. */
export const proposalTableOf = (marks: Marks): ProposalTable =>
  marks === 'FAILED' ? FAILURE_PROPOSALS : PAID_PROPOSALS;

/**
 * Opens the proposal, OPEN, and signs it, in the caller's transaction (withSignedStates'), after its transaction (10).
 * A paid proposal must name the partner's payment; a failure proposal never does.
 */
export async function proposeMark(
  tx: ProposalsTransaction,
  states: SignedStates,
  table: ProposalTable,
  proposal: {
    readonly orgId: string;
    readonly id: string;
    readonly transactionId: string;
    readonly evidenceRef: string;
    readonly partnerRef: string | null;
    readonly proposedBy: string;
    readonly createdAt: Date;
  },
  change: { readonly actor: AuditActor; readonly details: AuditDetails },
): Promise<RecordedState> {
  const { orgId, id, transactionId, evidenceRef, partnerRef, proposedBy, createdAt } = proposal;
  if ((table === PAID_PROPOSALS) !== (partnerRef !== null)) {
    throw new RangeError(`A ${table.subject} names the partner's payment only to mark it paid`);
  }
  const fields = {
    transaction_id: transactionId,
    evidence_ref: evidenceRef,
    proposed_by: proposedBy,
    status: table.rules.initial,
    created_at: createdAt,
  };
  if (partnerRef === null) {
    await tx
      // eslint-disable-next-line agentx/authority-tables-through-signed-state -- a new row, a plain insert, signed by record('new') just below
      .insertInto(FAILURE_PROPOSALS.table)
      .values({ org_id: orgId, id, ...fields })
      .execute();
  } else {
    await tx
      // eslint-disable-next-line agentx/authority-tables-through-signed-state -- a new row, a plain insert, signed by record('new') just below
      .insertInto(PAID_PROPOSALS.table)
      .values({ org_id: orgId, id, ...fields, partner_ref: partnerRef })
      .execute();
  }
  return states.record(
    tx,
    table,
    { orgId, id },
    'new',
    partnerRef === null ? fields : { ...fields, partner_ref: partnerRef },
    { actor: change.actor, action: `${table.subject}.made`, details: { ...change.details, transactionId } },
  );
}

/** Opens a proposal to mark the payment failed (0066): `proposeMark` on its table. */
export const proposeFailure = (
  tx: ProposalsTransaction,
  states: SignedStates,
  proposal: Omit<Parameters<typeof proposeMark>[3], 'partnerRef'>,
  change: Parameters<typeof proposeMark>[4],
): Promise<RecordedState> => proposeMark(tx, states, FAILURE_PROPOSALS, { ...proposal, partnerRef: null }, change);

/**
 * The payment's OPEN proposal of a kind, read through its signed state and locked as `lock` asks, in the caller's
 * transaction, after the payment itself (10). Found by the open index, then verified: a row whose seal fails is
 * tampered.
 */
export async function openProposalOf(
  tx: ProposalsTransaction,
  states: SignedStates,
  key: { readonly orgId: string; readonly transactionId: string },
  lock: 'share' | 'change',
  table: ProposalTable = FAILURE_PROPOSALS,
): Promise<OpenProposal> {
  const row = await tx
    // eslint-disable-next-line agentx/authority-tables-through-signed-state -- finds the ID alone; the row is read through its signed state just below
    .selectFrom(table.table as typeof FAILURE_PROPOSALS.table) // Both tables have these columns alike.
    .select('id')
    .where('org_id', '=', key.orgId)
    .where('transaction_id', '=', key.transactionId)
    .where('status', '=', 'OPEN')
    .executeTakeFirst();
  if (row === undefined) return { outcome: 'none' };
  const read = await proposalOf(tx, states, { orgId: key.orgId, id: row.id }, lock, table);
  // Found OPEN before its lock: one closed by the write this read waited behind is no longer the open one (Shannon p6
  // MISC-08: a second withdrawal's answer is NO_FAILURE_PROPOSAL, never left to its step-up's hash).
  if (read.outcome === 'found' && read.proposal.status !== 'OPEN') return { outcome: 'none' };
  // Found by its ID a moment ago, and never deleted (0066's, 0130's grants): one gone since (deleted past the app as
  // this read waited on its lock) is a tamper sign, its alarm raised and the organisation held.
  if (read.outcome !== 'missing') return read;
  states.mismatch(table.subject, { orgId: key.orgId, id: row.id });
  return { outcome: 'tampered', sign: 'deleted' };
}

/**
 * The payment's OPEN proposal of either kind, each read as `openProposalOf` reads it, in their lock order. Each is
 * opened with the payment read for change after both were read, so two open at once is past the app: it throws.
 */
export async function openMarkOf(
  tx: ProposalsTransaction,
  states: SignedStates,
  key: { readonly orgId: string; readonly transactionId: string },
  lock: 'share' | 'change',
): Promise<OpenProposal> {
  const failed = await openProposalOf(tx, states, key, lock, FAILURE_PROPOSALS);
  if (failed.outcome === 'tampered') return failed;
  const paid = await openProposalOf(tx, states, key, lock, PAID_PROPOSALS);
  if (failed.outcome === 'found' && paid.outcome !== 'none') {
    throw new Error(`A payment has a proposal of each kind open: ${key.transactionId}`);
  }
  return failed.outcome === 'found' ? failed : paid;
}

/** Whether two admins marked a payment paid (LP11), or a mark that can't be believed. */
export type MarkedPaid =
  { readonly outcome: 'none' } | { readonly outcome: 'marked' } | { readonly outcome: 'tampered' };

/**
 * Whether two admins marked the payment paid (LP11): its CONFIRMED paid proposal, read through its signed state. At
 * most one is ever confirmed: the payment left UNKNOWN with it. A row whose seal fails, or a payment whose own sealed
 * move says an admin marked it paid (`transaction.succeed` via admin) with no confirmed proposal left (deleted past
 * the app), is tampered: its alarm raised, never a quiet "not marked".
 */
export async function markedPaid(
  tx: ProposalsTransaction,
  states: SignedStates,
  key: { readonly orgId: string; readonly id: string },
): Promise<MarkedPaid> {
  const row = await tx
    // eslint-disable-next-line agentx/authority-tables-through-signed-state -- finds the ID alone; the row is read through its signed state just below
    .selectFrom(PAID_PROPOSALS.table)
    .select('id')
    .where('org_id', '=', key.orgId)
    .where('transaction_id', '=', key.id)
    .where('status', '=', 'CONFIRMED')
    .executeTakeFirst();
  if (row === undefined) {
    const byAdmin = await tx
      .selectFrom('audit.events')
      .select('seq')
      .where('org_id', '=', key.orgId)
      .where('subject_type', '=', 'transaction')
      .where('subject_id', '=', key.id)
      .where('action', '=', 'transaction.succeed')
      .where(sql<boolean>`details::jsonb ->> 'via' = 'admin'`)
      .executeTakeFirst();
    if (byAdmin === undefined) return { outcome: 'none' };
    states.mismatch(PAID_PROPOSALS.subject, key);
    return { outcome: 'tampered' };
  }
  const read = await proposalOf(tx, states, { orgId: key.orgId, id: row.id }, 'share', PAID_PROPOSALS);
  // The sealed status as well as the row's: a second check kept on purpose, the seal making it redundant today
  // (mutation pass, LP11), so the email never rests on a row alone.
  if (read.outcome === 'found' && read.proposal.status === 'CONFIRMED') {
    return { outcome: 'marked' };
  }
  return { outcome: 'tampered' };
}

/** A proposal by its ID, read through its signed state and locked as `lock` asks: found, missing or tampered with. */
export async function proposalOf(
  tx: ProposalsTransaction,
  states: SignedStates,
  key: { readonly orgId: string; readonly id: string },
  lock: 'share' | 'change',
  table: ProposalTable = FAILURE_PROPOSALS,
): Promise<Exclude<OpenProposal, { outcome: 'none' }> | { readonly outcome: 'missing' }> {
  const state = await states.verifiedState(tx, table, key, lock);
  if (state.outcome !== 'verified') return state;
  const { fields } = state;
  const proposal: FailureProposalRecord = {
    id: key.id.toLowerCase(),
    transactionId: String(fields.get('transaction_id')),
    marks: marksOf(table),
    evidenceRef: String(fields.get('evidence_ref')),
    // A failure proposal has no such field: null, as one to mark it paid never is.
    partnerRef: fields.get('partner_ref') ?? null,
    proposedBy: String(fields.get('proposed_by')),
    status: fields.get('status') as FailureProposalStatus,
    createdAt: new Date(String(fields.get('created_at'))),
  };
  return { outcome: 'found', proposal, state: { eventId: state.eventId } };
}

/** Each move's action, as the organisation's log names it. */
const MOVED_AS = { withdraw: 'withdrawn', confirm: 'confirmed', end: 'ended' } as const satisfies Record<
  FailureProposalEvent,
  string
>;

/**
 * Withdraws, confirms or ends the proposal, verified for change in this transaction, in the table of its kind; throws
 * if its machine refuses.
 */
export async function moveProposal(
  tx: ProposalsTransaction,
  states: SignedStates,
  key: { readonly orgId: string; readonly id: string },
  event: FailureProposalEvent,
  change: { readonly actor: AuditActor; readonly details: AuditDetails },
  table: ProposalTable = FAILURE_PROPOSALS,
): Promise<void> {
  const moved = await states.changeStatus(tx, table, key, event, {
    actor: change.actor,
    action: `${table.subject}.${MOVED_AS[event]}`,
    details: change.details,
  });
  // Read OPEN for change by its caller under this lock: anything but a change is something past the app.
  movedAsRead(moved, "An OPEN proposal didn't move");
}

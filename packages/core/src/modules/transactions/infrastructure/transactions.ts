// A handed-off request's transaction (0058; PRD §3 `Transaction`, §4.3;
// ADR-007 §7–§13; Phase 4 B3): the single source of truth for its outcome, an
// authority table read and moved through the audit module's signed states,
// its status by its machine (domain/transaction.ts), the partner's own words
// for it beside, signed too (PRD §6.2).
//
// - `openTransaction`: born SUBMISSION_PENDING with its instruction, in the
//   hand-off's Tx A, and signed (`transaction.opened`).
// - `transactionOf`: read through its signed state.
// - `moveTransaction`: the partner's facts as it gave them (its status, its
//   reference, a reject code, when it says the status changed), merged over
//   those kept (a fact it didn't give now keeps the one it gave before, so a
//   timeout never clears the partner's reference), recorded first where any
//   differ, then the status moved by its machine, both from the state
//   verified for change (Tx B, ADR-007 §9; events and lookups, E1). A move
//   its machine refuses still keeps the facts: the partner's answer is
//   evidence whoever won (ADR-007 §9). A move to FAILED needs proof: a reject
//   code, or the evidence reference a person attached (ADR-007 §9–§10).
// - `noteTransactionFacts`: the facts alone, no move (a second "under way").

import type { SignedStateTable, StatusTable } from '@agentx/platform/db';
import { sql, type Transaction } from 'kysely';

import type {
  AuditActor,
  AuditDetails,
  AuditTables,
  RecordedState,
  SignedStates,
  TamperSign,
  VerifiedState,
} from '../../audit/index.ts';
import { INSTRUCTIONS } from '../../instructions/index.ts';
import { TRANSACTION, type TransactionEvent, type TransactionStatus } from '../domain/transaction.ts';
import type { PaymentsTables, TransactionsTables } from './tables.ts';

/** A transaction's row, as the signed state reads, records and moves it. */
export const TRANSACTIONS = {
  table: 'transactions.transactions',
  subject: 'transaction',
  fields: [
    { column: 'instruction_id', type: 'uuid' },
    { column: 'status', type: 'text' },
    { column: 'provider_status', type: 'text' },
    { column: 'payment_instruction_ref', type: 'text' },
    { column: 'reject_code', type: 'text' },
    { column: 'provider_changed_at', type: 'timestamptz' },
    { column: 'created_at', type: 'timestamptz' },
  ],
  rules: TRANSACTION,
  // Its instruction and when it was opened, fixed when it is made: 0058's `fixed_at_creation` refuses any change after.
  fixedAtCreation: ['instruction_id', 'created_at'],
  // Clearing the integrity hold checks those not settled, every one; a paid one (SUCCEEDED, only ever reversed, and
  // read again then) among the newest, or else by the history batches, as an ended request (4D2e Stage F, decision 5).
  liveStatuses: ['SUBMISSION_PENDING', 'SUBMITTED', 'PROCESSING', 'UNKNOWN'],
} as const satisfies SignedStateTable &
  StatusTable<TransactionStatus, TransactionEvent> & {
    readonly fixedAtCreation: readonly string[];
    readonly liveStatuses: readonly string[];
  };

/** A transaction on the transactions and the audit tables, withSignedStates' for its organisation. */
export type TransactionsTransaction = Transaction<TransactionsTables & AuditTables>;

/** The partner's own words for the payment (PRD §6.2), each as it gave it, or null where it gave none. */
export interface ProviderFacts {
  readonly providerStatus: string | null;
  readonly paymentInstructionRef: string | null;
  readonly rejectCode: string | null;
  /** When the partner says the status changed (`regulatedEventTimestamp`). */
  readonly providerChangedAt: Date | null;
}

/** A transaction as its signed state holds it. */
export interface TransactionRecord extends ProviderFacts {
  readonly id: string;
  readonly instructionId: string;
  readonly status: TransactionStatus;
  readonly createdAt: Date;
}

/** The transaction, verified (with its state, to change it from); none; or tampered with (its alarm raised). */
export type TransactionCheck =
  | { readonly outcome: 'found'; readonly transaction: TransactionRecord; readonly state: VerifiedState }
  | { readonly outcome: 'missing' }
  | { readonly outcome: 'tampered'; readonly sign: TamperSign };

/** A signed change's actor and evidence. */
export interface TransactionChange {
  readonly actor: AuditActor;
  readonly details: AuditDetails;
}

/**
 * Opens the instruction's transaction, SUBMISSION_PENDING, and signs it, in
 * the caller's transaction (withSignedStates'), after its instruction (both at
 * ADR-006 §6 level 10), its event recorded at the head's place, last.
 */
export async function openTransaction(
  tx: TransactionsTransaction,
  states: SignedStates,
  {
    orgId,
    id,
    instructionId,
    createdAt,
  }: {
    readonly orgId: string;
    readonly id: string;
    readonly instructionId: string;
    readonly createdAt: Date;
  },
  change: TransactionChange,
): Promise<RecordedState> {
  await tx
    // eslint-disable-next-line agentx/authority-tables-through-signed-state -- a new row, a plain insert, signed by record('new') just below
    .insertInto(TRANSACTIONS.table)
    .values({ org_id: orgId, id, instruction_id: instructionId, status: TRANSACTION.initial, created_at: createdAt })
    .execute();
  return states.record(
    tx,
    TRANSACTIONS,
    { orgId, id },
    'new',
    {
      instruction_id: instructionId,
      status: TRANSACTION.initial,
      provider_status: null,
      payment_instruction_ref: null,
      reject_code: null,
      provider_changed_at: null,
      created_at: createdAt,
    },
    { actor: change.actor, action: 'transaction.opened', details: { ...change.details, instructionId } },
  );
}

/**
 * The record a verified state holds: every field is the table's own (a map of
 * them all, each its text or null), held to its kind by 0058's checks and the
 * status guard, and the seal to what was written.
 */
export function transactionFrom(id: string, fields: ReadonlyMap<string, string | null>): TransactionRecord {
  const nullable = (column: string) => fields.get(column) as string | null;
  const changedAt = nullable('provider_changed_at');
  return {
    id,
    instructionId: String(fields.get('instruction_id')),
    status: fields.get('status') as TransactionStatus,
    providerStatus: nullable('provider_status'),
    paymentInstructionRef: nullable('payment_instruction_ref'),
    rejectCode: nullable('reject_code'),
    providerChangedAt: changedAt === null ? null : new Date(changedAt),
    createdAt: new Date(String(fields.get('created_at'))),
  };
}

/** The transaction, read through its signed state, locked as `lock` asks, in the caller's transaction. */
export async function transactionOf(
  tx: TransactionsTransaction,
  states: SignedStates,
  key: { readonly orgId: string; readonly id: string },
  lock: 'share' | 'change',
): Promise<TransactionCheck> {
  const state = await states.verifiedState(tx, TRANSACTIONS, key, lock);
  if (state.outcome !== 'verified') return state;
  return { outcome: 'found', transaction: transactionFrom(key.id.toLowerCase(), state.fields), state };
}

/** What a move came to: moved, refused by the machine (its facts still noted), or the row tampered with or gone. */
export type TransactionMoved =
  | { readonly outcome: 'moved'; readonly from: TransactionStatus; readonly to: TransactionStatus }
  | { readonly outcome: 'refused'; readonly from: TransactionStatus }
  | { readonly outcome: 'missing' }
  | { readonly outcome: 'tampered'; readonly sign: TamperSign };

/**
 * The facts given merged over those kept: one the partner didn't give now
 * keeps the one it gave before, and a status older than the one kept (a late
 * answer after a newer lookup, E1a) never replaces it: the newer word stands.
 */
const merged = (kept: ProviderFacts, given: ProviderFacts): ProviderFacts => {
  const older =
    given.providerChangedAt !== null &&
    kept.providerChangedAt !== null &&
    given.providerChangedAt.getTime() < kept.providerChangedAt.getTime();
  const status = older ? kept : given;
  return {
    providerStatus: status.providerStatus ?? kept.providerStatus,
    paymentInstructionRef: given.paymentInstructionRef ?? kept.paymentInstructionRef,
    rejectCode: status.rejectCode ?? kept.rejectCode,
    providerChangedAt: status.providerChangedAt ?? kept.providerChangedAt,
  };
};

/** The facts as the row writes them, each column its text or null. */
const factsSet = ({ providerStatus, paymentInstructionRef, rejectCode, providerChangedAt }: ProviderFacts) => ({
  provider_status: providerStatus,
  payment_instruction_ref: paymentInstructionRef,
  reject_code: rejectCode,
  provider_changed_at: providerChangedAt,
});

const sameFacts = (record: ProviderFacts, facts: ProviderFacts): boolean =>
  record.providerStatus === facts.providerStatus &&
  record.paymentInstructionRef === facts.paymentInstructionRef &&
  record.rejectCode === facts.rejectCode &&
  record.providerChangedAt?.getTime() === facts.providerChangedAt?.getTime();

/**
 * Moves the transaction by `event` with the partner's `facts`, in the
 * caller's transaction (withSignedStates'), its row read for change here: the
 * facts recorded first where they differ (`transaction.provider_noted`), then
 * the status by its machine (`transaction.<event>`). An event its machine
 * doesn't allow from where it is changes nothing (`refused`): the caller
 * decides what that means (a webhook late, or a reconciliation exception).
 */
export async function moveTransaction(
  tx: TransactionsTransaction,
  states: SignedStates,
  key: { readonly orgId: string; readonly id: string },
  event: TransactionEvent,
  facts: ProviderFacts,
  change: TransactionChange,
): Promise<TransactionMoved> {
  if (event === 'fail' && facts.rejectCode === null && typeof change.details.evidenceRef !== 'string') {
    throw new RangeError('A transaction fails only with proof: a reject code, or an evidence reference');
  }
  const read = await transactionOf(tx, states, key, 'change');
  if (read.outcome !== 'found') return read;
  const from = read.transaction.status;
  await noted(tx, states, key, read, facts, change);
  if (!TRANSACTION.transition(from, event).ok) return { outcome: 'refused', from };
  const moved = await states.changeStatus(tx, TRANSACTIONS, key, event, {
    actor: change.actor,
    action: `transaction.${event}`,
    details: change.details,
  });
  if (moved.outcome !== 'changed') {
    // Verified and locked for change, and the machine allows the move: anything else is something past the app.
    throw new Error(`A transaction verified for change didn't move: ${key.id} (${moved.outcome})`);
  }
  return { outcome: 'moved', from: moved.from, to: moved.to };
}

/** The facts merged over those kept, recorded from the state read for change, where any differ. */
async function noted(
  tx: TransactionsTransaction,
  states: SignedStates,
  key: { readonly orgId: string; readonly id: string },
  read: Extract<TransactionCheck, { outcome: 'found' }>,
  facts: ProviderFacts,
  change: TransactionChange,
): Promise<void> {
  const next = merged(read.transaction, facts);
  if (sameFacts(read.transaction, next)) return;
  await states.record(tx, TRANSACTIONS, key, read.state, factsSet(next), {
    actor: change.actor,
    action: 'transaction.provider_noted',
    details: change.details,
  });
}

/**
 * The partner's facts alone, no move (a second report that it is under way,
 * a lookup's newer time), merged and recorded where any differ, in the
 * caller's transaction (withSignedStates'): `noted`, or as the row stands.
 */
export async function noteTransactionFacts(
  tx: TransactionsTransaction,
  states: SignedStates,
  key: { readonly orgId: string; readonly id: string },
  facts: ProviderFacts,
  change: TransactionChange,
): Promise<
  | { readonly outcome: 'noted' }
  | { readonly outcome: 'missing' }
  | { readonly outcome: 'tampered'; readonly sign: TamperSign }
> {
  const read = await transactionOf(tx, states, key, 'change');
  if (read.outcome !== 'found') return read;
  await noted(tx, states, key, read, facts, change);
  return { outcome: 'noted' };
}

/**
 * A handed-off request's payment, as its signed instruction and transaction
 * hold it, with the transaction's ID and the signed event its state was
 * believed by (the moment it was read at: a spend request's evidence, C2); or
 * either tampered with (its alarm raised).
 */
export type PaymentCheck =
  | {
      readonly outcome: 'found';
      readonly status: TransactionStatus;
      /** The partner's reject code as its signed state keeps it, or null: whose block, the partner's map says (5E3). */
      readonly rejectCode: string | null;
      readonly transactionId: string;
      readonly eventId: string;
    }
  | { readonly outcome: 'tampered' };

/** A payment found whole, as its transaction's signed state holds it. */
const foundPayment = (
  transactionId: string,
  fields: Parameters<typeof transactionFrom>[1],
  eventId: string,
): PaymentCheck => {
  const { status, rejectCode } = transactionFrom(transactionId, fields);
  return { outcome: 'found', status, rejectCode, transactionId: transactionId.toLowerCase(), eventId };
};

/**
 * The payments of the requests named (at most 500), by request ID in lower
 * case, each through its instruction's and its transaction's signed states
 * (`share`, level 10), in two reads and one look-up: a request with neither
 * isn't in the map; one with an instruction but no transaction, or either
 * changed past the app (its request or its instruction swapped), is
 * `tampered`. For the holdings check (C3): what its reservation and claim
 * must be follows from the payment.
 */
export async function paymentsOfRequests(
  tx: Transaction<PaymentsTables & AuditTables>,
  states: SignedStates,
  orgId: string,
  requestIds: readonly string[],
): Promise<ReadonlyMap<string, PaymentCheck>> {
  if (requestIds.length === 0) return new Map();
  const rows = await tx
    // eslint-disable-next-line agentx/authority-tables-through-signed-state -- their IDs alone, each then read through its signed state
    .selectFrom(`${INSTRUCTIONS.table} as i`)
    // eslint-disable-next-line agentx/authority-tables-through-signed-state -- the same: its ID alone, then its signed state
    .leftJoin(`${TRANSACTIONS.table} as t`, (join) =>
      join.onRef('t.org_id', '=', 'i.org_id').onRef('t.instruction_id', '=', 'i.id'),
    )
    .select(['i.spend_request_id as requestId', 'i.id as instructionId', 't.id as transactionId'])
    .where('i.org_id', '=', orgId)
    .where('i.spend_request_id', 'in', requestIds)
    .execute();
  const instructions = await states.verifiedStates(
    tx,
    INSTRUCTIONS,
    orgId,
    rows.map(({ instructionId }) => instructionId),
  );
  const transactions = await states.verifiedStates(
    tx,
    TRANSACTIONS,
    orgId,
    rows.flatMap(({ transactionId }) => (transactionId === null ? [] : [transactionId])),
  );
  const payments = new Map<string, PaymentCheck>();
  for (const { requestId, instructionId, transactionId } of rows) {
    const instruction = instructions.get(instructionId.toLowerCase());
    const transaction = transactionId === null ? undefined : transactions.get(transactionId.toLowerCase());
    const whole =
      instruction?.outcome === 'verified' &&
      instruction.fields.get('spend_request_id')?.toLowerCase() === requestId.toLowerCase() &&
      transaction?.outcome === 'verified' &&
      transaction.fields.get('instruction_id')?.toLowerCase() === instructionId.toLowerCase();
    payments.set(
      requestId.toLowerCase(),
      whole && transactionId !== null
        ? foundPayment(transactionId, transaction.fields, transaction.eventId)
        : { outcome: 'tampered' },
    );
  }
  return payments;
}

/**
 * Whether the organisation has a payment in flight on this consent to the same payee for the same amount (Phase 5 slice
 * 5D, plan P5-3): one SUBMISSION_PENDING, or UNKNOWN with the partner's reference never learned. The hand-off sends no
 * payment alike while one stands, for a partner with no idempotency key: a lost answer is found by matching payee,
 * amount and day, and only a payment alike could be mistaken for it. Any other on the consent goes (partner S227: one
 * lost answer must not hold up a business's other payments). The adapter's own ambiguity rule stays the safety if this
 * is ever bypassed (two that could be it are a person's, never a guess). One found is in flight whatever its signed state says
 * (verified, the same; tampered with, fail safe), so it is held to it, locked `share`, for the alarm alone. Found by
 * `transactions_under_way` (0063) and the instruction's key: no index of its own.
 */
export async function consentInFlight(
  tx: Transaction<PaymentsTables & AuditTables>,
  states: SignedStates,
  orgId: string,
  alike: { readonly consentId: string; readonly beneficiaryRef: string; readonly amountMinor: bigint },
): Promise<boolean> {
  const found = await tx
    // eslint-disable-next-line agentx/authority-tables-through-signed-state -- its ID alone, then read through its signed state
    .selectFrom(`${TRANSACTIONS.table} as t`)
    // eslint-disable-next-line agentx/authority-tables-through-signed-state -- the same: its consent alone to choose it
    .innerJoin(`${INSTRUCTIONS.table} as i`, (join) =>
      join.onRef('i.org_id', '=', 't.org_id').onRef('i.id', '=', 't.instruction_id'),
    )
    .select('t.id')
    .where('t.org_id', '=', orgId)
    .where('i.account_consent_id', '=', alike.consentId)
    .where('i.beneficiary_ref', '=', alike.beneficiaryRef)
    .where('i.amount_minor', '=', alike.amountMinor.toString())
    .where((row) =>
      row.or([
        row('t.status', '=', 'SUBMISSION_PENDING'),
        row.and([row('t.status', '=', 'UNKNOWN'), row('t.payment_instruction_ref', 'is', null)]),
      ]),
    )
    .limit(1)
    .executeTakeFirst();
  if (found === undefined) return false;
  await states.verifiedStates(tx, TRANSACTIONS, orgId, [found.id]);
  return true;
}

/** How many payments since the last one paid a block read takes: past it, the read says so and the caller holds. */
export const MOST_SINCE_PAID = 50;

/** One of the organisation's payments since its last one paid, as its signed state holds it. */
export interface SincePaid {
  readonly status: TransactionStatus;
  readonly rejectCode: string | null;
  /** When its newest signed event was sealed (Postgres's clock): for a refusal, when Agent X recorded it, never the bank's time. */
  readonly recordedAt: Date;
  /** When it was handed off. */
  readonly createdAt: Date;
}

/**
 * The organisation's payments to this payee, or on this consent, handed off after the newest one there paid (all, if
 * none paid), oldest first, each read through its signed state (Phase 5 slice 5E3, LP10, BR-13): what the hand-off's
 * block check reads, so a payment still at the bank, or a newer refusal for another reason, never hides a block (only a
 * payment paid since says it is over). `too_many` past MOST_SINCE_PAID: the caller holds rather than guess. Found by
 * 0129's indexes. One changed past the app raises its alarm and throws (the hand-off leaves the request for its next run).
 */
export async function paymentsSincePaid(
  tx: Transaction<PaymentsTables & AuditTables>,
  states: SignedStates,
  orgId: string,
  to: { readonly beneficiaryRef: string } | { readonly consentId: string },
): Promise<readonly SincePaid[] | 'too_many'> {
  const [column, value] =
    'beneficiaryRef' in to
      ? (['i.beneficiary_ref', to.beneficiaryRef] as const)
      : (['i.account_consent_id', to.consentId] as const);
  const paid = await tx
    // eslint-disable-next-line agentx/authority-tables-through-signed-state -- a time alone, to start from; each row since is read through its signed state
    .selectFrom(`${INSTRUCTIONS.table} as i`)
    // eslint-disable-next-line agentx/authority-tables-through-signed-state -- the same: its status to choose it
    .innerJoin(`${TRANSACTIONS.table} as t`, (join) =>
      join.onRef('t.org_id', '=', 'i.org_id').onRef('t.instruction_id', '=', 'i.id'),
    )
    .select('i.created_at')
    .where('i.org_id', '=', orgId)
    .where(column, '=', value)
    .where('t.status', '=', 'SUCCEEDED')
    .orderBy('i.created_at', 'desc')
    .limit(1)
    .executeTakeFirst();
  const since = await tx
    // eslint-disable-next-line agentx/authority-tables-through-signed-state -- their IDs alone, each then read through its signed state
    .selectFrom(`${INSTRUCTIONS.table} as i`)
    // eslint-disable-next-line agentx/authority-tables-through-signed-state -- the same: the ID alone
    .innerJoin(`${TRANSACTIONS.table} as t`, (join) =>
      join.onRef('t.org_id', '=', 'i.org_id').onRef('t.instruction_id', '=', 'i.id'),
    )
    .select('t.id')
    .where('i.org_id', '=', orgId)
    .where(column, '=', value)
    .$if(paid !== undefined, (query) => query.where('i.created_at', '>', paid?.created_at ?? new Date(0)))
    .orderBy('i.created_at', 'asc')
    .orderBy('i.id', 'asc')
    .limit(MOST_SINCE_PAID + 1)
    .execute();
  if (since.length > MOST_SINCE_PAID) return 'too_many';
  const checks = await states.verifiedStates(
    tx,
    TRANSACTIONS,
    orgId,
    since.map(({ id }) => id),
  );
  return since.map(({ id }) => {
    const check = checks.get(id.toLowerCase());
    if (check?.outcome !== 'verified') throw new Error(`A payment's signed state can't be believed: ${id}`);
    const { status, rejectCode, createdAt } = transactionFrom(id, check.fields);
    return { status, rejectCode, recordedAt: check.recordedAt, createdAt };
  });
}

/**
 * Now, if the organisation has a transaction in one of these statuses; no row if not. Not run: a statement for a
 * caller's trip. Whether one stands alone, for choosing when to look: each is read through its signed state before it moves.
 */
export const transactionDueNow = (
  tx: Transaction<TransactionsTables>,
  orgId: string,
  statuses: readonly TransactionStatus[],
) =>
  tx
    // eslint-disable-next-line agentx/authority-tables-through-signed-state -- whether one stands alone, as above
    .selectFrom(TRANSACTIONS.table)
    .select(sql<Date>`pg_catalog.now()`.as('due'))
    .where('org_id', '=', orgId)
    .where('status', 'in', statuses)
    .limit(1);

/** When the oldest transaction in this status has stood `afterMs`, or null where none is. Not run, and for the same use. */
export const transactionDueAfter = (
  tx: Transaction<TransactionsTables>,
  orgId: string,
  status: TransactionStatus,
  afterMs: number,
) =>
  tx
    // eslint-disable-next-line agentx/authority-tables-through-signed-state -- a time alone, as above
    .selectFrom(TRANSACTIONS.table)
    .select(
      sql<Date | null>`pg_catalog.min(created_at) + pg_catalog.make_interval(secs => ${afterMs / 1000})`.as('due'),
    )
    .where('org_id', '=', orgId)
    .where('status', '=', status);

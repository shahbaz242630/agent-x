// The bank's word on each payment under way (Phase 4 E1a; ADR-007 §10–§13;
// rail map §4; SEC-PTR-02, -09): the API's job, on a timer of its own, asks
// the bank how each handed-off payment stands (`getExecution`, the lookup by
// our instruction ID) and moves its transaction to match. The bank's status
// query is its word: a message from it (E1b) only makes this check sooner, so
// messages early, late, twice or missed change nothing. Nothing is ever sent
// to the bank again (ADR-007 §10).
//
// Each run takes the partner's messages waiting in the inbox (E1b), and checks
// the payments each names, ahead of their turn; a message is taken once the bank
// answered for each, tried at most 5 runs. Beside them, never behind, it takes
// the organisations' transactions still under way (SUBMISSION_PENDING past its
// answer's time, SUBMITTED, PROCESSING, UNKNOWN) in turns (fair-lanes.ts, 4D2e
// Stage F: up to 8 calls at once, 2 of them the messages', 2 an organisation and
// 1 more for a message, slots of its own beside the hand-off's), each organisation's
// oldest first, a page at a time: one under 15 minutes old every visit, one under
// a day old every 5 minutes (the real partner's rate limits); every 30 minutes,
// every UNKNOWN of any age, then the rest under way with those paid or failed in
// the last 7 days, each with its own part of the budget, the UNKNOWNs' larger.
// Each is by the organisation's own last whole turn of it, and its first turn of
// each after a start comes at once (4D2e D7): a run takes only the organisations
// whose marks are due (org-work.ts), so no run number could stand for them all.
// A turn cut short stays due, its place kept, and its organisation's mark is left
// as it stands so the next run takes it first; UNKNOWNs due past their time are
// said. None is asked twice in a run. The bank is asked outside any
// database transaction; then one transaction a payment, in ADR-006 §6's lock order, as Tx B (`lockPayment`:
// the transaction for change, 10; its holdings, 11; the move, the head, 12),
// and every move settled by `settlePayment` (its holdings; on SUCCEEDED, the
// supplier's remittance email).
//
// What the bank says (rail map §4, `paymentStateOf`): under way → PROCESSING;
// the creditor credited → SUCCEEDED; Rejected with its proof of no debit →
// FAILED; Rejected without it → UNKNOWN and a reconciliation alert; not found
// proves nothing (left as it is, ADR-007 §11); more than one payment at the
// bank that could be this one (5D, plan P5-3: a partner with no idempotency key
// lost its answer) → UNKNOWN, never guessed, and its admins told once
// (`unmatched`) to settle it with their bank; an answer that can't be read or
// isn't about this payment → UNKNOWN and an alert, never success (SEC-PTR-09);
// the bank unreachable → asked again next time (3 in a row end that
// organisation's turn, not the run: one hung organisation can't keep the bank's
// answer from another). Every answer tells the hand-off's breaker
// (rail-health.ts), these lookups being what lets it open again, so they must
// reach everyone. A run starts new work for 30 s, and a stop waits for calls under
// way only 15 s. One SUBMISSION_PENDING (its run died before Tx B)
// takes both steps in one transaction, each in its history (ADR-007 §13). A
// move its machine doesn't allow (an UNKNOWN said to be under way) keeps the
// bank's facts alone. A payment already settled that the bank now contradicts
// (credited, then Rejected) stays as it is, the facts kept, and an alert raised
// (rail map §4): a paid or failed one (two admins' mark among them, H10) is
// checked every 30th run for 7 days from its last move (gate H3). A paid one
// is asked about by the partner's reference it keeps (LP11: the one two admins
// marked it paid by, where they did), so the adapter reads that payment, and
// says `ref_mismatch` where it isn't this one: its admins are told once
// (`ref_mismatch`), the payment left as marked. Two admins' paid mark held its
// supplier's remittance email (partner S228): the bank's own word that it is
// paid queues it, once (`queueRemittance`). An answer
// older than the word kept is one already read, and changes nothing. An
// UNKNOWN unresolved past a day is said each time it is checked, for
// reconciliation (E1c). A contradiction, a rejection without proof and an
// UNKNOWN past a day are each also kept in the organisation's audit log and
// emailed to its admins (decision 37b, `alertAdmins`), the first two as the
// bank first says them, the last once.
//
// A run never throws: each failure is logged, naming the organisation and
// transaction, and the run goes on to the next. Its heartbeat is read by
// /health (ADR-013).
//
// A check that changed nothing, neither our status nor the bank's, has no line of
// its own: a run's `payment_check.run_unchanged` counts them, a bank's not-found
// apart (4D2e Stage F). The count is a run's, not an exact tally: a check still
// applying after a run gave up at a stop can miss it, or land in the next run's.
// A not-found on a payment the bank has spoken of keeps its line, its word having
// changed; one handed off past UNKNOWN_AFTER_MS is said at warn on each check that
// finds it so, the payment staying waiting, and its admins are emailed once
// (`bank_lost`, partner S170): following it up is the user's with their bank,
// decision 38.
import {
  type AuditTables,
  createAuditTrail,
  type SignedStates,
  type SignedStatesServices,
  withSignedStates,
} from '@agentx/core/modules/audit';
import type { InstructionsTables } from '@agentx/core/modules/instructions';
import type { NotificationsTables, Outbox } from '@agentx/core/modules/notifications';
import {
  AFTER_SUBMITTED,
  answerAbout,
  contradicts,
  factsOf,
  lockPayment,
  moveDetails,
  NO_FACTS,
  queueRemittance,
  remittanceReleased,
  settlePayment,
} from '@agentx/core/modules/outcomes';
import {
  MOST_TRIES,
  type Nudge,
  type ProviderEvents,
  type ProviderEventsTables,
} from '@agentx/core/modules/provider-events';
import {
  type ExecutionLookup,
  type PaymentExecution,
  type PaymentState,
  type FinancialRailAdapter,
  paymentStateOf,
  RailUnavailable,
} from '@agentx/core/modules/providers';
import {
  isSettled,
  moveTransaction,
  noteTransactionFacts,
  type ProviderFacts,
  TRANSACTIONS,
  type TransactionEvent,
  transactionOf,
  type TransactionsTables,
  type TransactionStatus,
} from '@agentx/core/modules/transactions';
import type { Clock, IdGenerator } from '@agentx/core/shared-kernel';
import type { Database, DatabaseTransaction } from '@agentx/platform/db';
import type { KeyProvider } from '@agentx/platform/keys';
import type { Logger } from '@agentx/platform/observability';

import { finishedWithinStop } from './background.ts';
import { createFairLanes, type FairLanes, type Gate, type LaneStep } from './fair-lanes.ts';
import {
  HEARTBEAT_STALE_MS,
  PARTNER_CALL_TIMEOUT_MS,
  PartnerTimedOut,
  RUN_BUDGET_MS,
  STOP_WAIT_MS,
  UNKNOWN_AFTER_MS,
  withinTime,
} from './handoff.ts';
import { alertAdmins, blockDetails, type PaymentAlert } from './payment-alerts.ts';
import type { RailHealth } from './rail-health.ts';
import type { VoidTables } from './request-voids.ts';

/** How often the payments under way are checked, once the last run has ended. */
export const PAYMENT_CHECKS_EVERY_MS = 60_000;

/** How many of an organisation's payments are read at once: the run then takes the next page after them. */
const CHECK_PAGE = 50;

/** A payment younger than this is checked every run; older ones less often (the partner's rate limits). */
const FRESH_MS = 15 * 60_000;

const DAY_MS = 24 * 60 * 60_000;

/**
 * How often an organisation's payments up to a day old are checked past their first 15 minutes, and how often its
 * older ones, its UNKNOWNs and those watched: by its own last check (4D2e D7), not by the run's number, so a run that
 * takes only some organisations never leaves one out of a slower check. 5 and 30 runs' worth, as before.
 */
const DAY_TIER_EVERY_MS = 5 * PAYMENT_CHECKS_EVERY_MS;
const LAP_EVERY_MS = 30 * PAYMENT_CHECKS_EVERY_MS;

/** How long a SUBMISSION_PENDING one is left to its own Tx B: past the partner's call, so its answer isn't on its way. */
const ANSWER_DUE_MS = 60_000;

/**
 * How long a paid one is still checked (every ALL_EVERY runs), so the bank
 * rejecting it after its credit is seen (rail map §4). Until the partner's
 * answer to STA-4 says how late a status can change.
 */
const PAID_WATCH_MS = 7 * DAY_MS;

/** How long an UNKNOWN payment may stay unresolved before each check says so (reconciliation). */
const STILL_UNKNOWN_MS = DAY_MS;

/** The statuses a payment is checked in: its outcome can still move. */
const UNDER_WAY = ['SUBMISSION_PENDING', 'SUBMITTED', 'PROCESSING', 'UNKNOWN'] as const;

/**
 * The settled ones still watched for PAID_WATCH_MS from their last move: paid,
 * or failed (two admins' mark among them, H10: a week from the mark, gate H3).
 */
const WATCHED = ['SUCCEEDED', 'FAILED'] as const;

type DueTx = DatabaseTransaction<TransactionsTables & AuditTables>;

/** The organisation's payments under way made since `since` (any age where none): their IDs, not run. */
const underWaySince = (tx: DueTx, orgId: string, since: Date | undefined) =>
  tx
    // eslint-disable-next-line agentx/authority-tables-through-signed-state -- whether one stands alone, for choosing when to look
    .selectFrom(TRANSACTIONS.table)
    .select('id')
    .where('org_id', '=', orgId)
    .where('status', 'in', UNDER_WAY)
    .where((eb) => (since === undefined ? eb.lit(true) : eb('created_at', '>=', since)));

/**
 * The organisation's payments paid or failed whose last move was since `since`: from those events, each to the
 * payment whose newest it is (0048's index, then the key), so the read is a week's events, never every payment the
 * organisation has made.
 */
const watchedSince = (tx: DueTx, orgId: string, since: Date) =>
  tx
    .selectFrom('audit.events as e')
    // eslint-disable-next-line agentx/authority-tables-through-signed-state -- whether one stands alone, for choosing when to look
    .innerJoin(`${TRANSACTIONS.table} as t`, (join) =>
      join.onRef('t.org_id', '=', 'e.org_id').onRef('t.id', '=', 'e.subject_id').onRef('t.state_event_id', '=', 'e.id'),
    )
    .select('t.id')
    .where('e.org_id', '=', orgId)
    .where('e.recorded_at', '>=', since)
    .where('e.subject_type', '=', TRANSACTIONS.subject)
    .where('t.status', 'in', WATCHED);

/**
 * When the checks next have work in an organisation, counted from `now` (the job's clock), not run: now for a payment
 * under 15 minutes old; DAY_TIER_EVERY_MS on for one under a day; LAP_EVERY_MS on for an older one, an UNKNOWN past a
 * day, or one paid or failed within PAID_WATCH_MS; null for none. Each is when its check is next needed once this
 * visit has made it, so a mark's time carries each organisation's own cadence. Every payment watched was born under way
 * and marked then, so its mark stands from there for as long as this says.
 */
export const paymentCheckDue = (tx: DueTx, orgId: string, now: Date) =>
  tx.selectNoFrom((eb) => {
    const at = (ms: number) => eb.cast<Date>(eb.val(new Date(now.getTime() + ms)), 'timestamptz');
    return eb
      .case()
      .when(eb.exists(underWaySince(tx, orgId, new Date(now.getTime() - FRESH_MS))))
      .then(at(0))
      .when(eb.exists(underWaySince(tx, orgId, new Date(now.getTime() - DAY_MS))))
      .then(at(DAY_TIER_EVERY_MS))
      .when(
        eb.or([
          eb.exists(underWaySince(tx, orgId, undefined)),
          eb.exists(watchedSince(tx, orgId, new Date(now.getTime() - PAID_WATCH_MS))),
        ]),
      )
      .then(at(LAP_EVERY_MS))
      .else(null)
      .end()
      .as('due');
  });

/** How many of the partner's messages a run takes, oldest first: the rest wait for the next. */
const NUDGES_A_RUN = 100;

/** How many unanswered calls in a row end an organisation's turn: each would wait its time limit. */
const UNREACHED_IN_A_ROW = 3;

/** How many calls to the bank at once, across every organisation and in each: slots of their own, beside the hand-off's. */
const CHECK_LIMITS = { total: 8, perOrganisation: 2 } as const;

/** How the run's budget is parted: the regular turns, then each slower check. A message's pass has the whole of it, beside them. */
const REGULAR_SHARE = 1 / 2;
const UNKNOWN_LAP_SHARE = 1 / 3;
const WATCH_LAP_SHARE = 1 / 6;

/** How long an organisation's UNKNOWNs may stay due, their turns cut short, before it is said: by then the next is due. */
const UNKNOWN_BEHIND_MS = LAP_EVERY_MS;

/** The API, as the check's actor in the signed events. */
const ACTOR = { type: 'system', id: 'api' } as const;

type CheckTables = VoidTables & InstructionsTables & TransactionsTables & NotificationsTables & ProviderEventsTables;

/** A payment under way as listed, by its rows, unverified: each read through its signed state before it moves. */
interface Listed {
  readonly id: string;
  readonly instructionId: string;
  /** Its request's ID through its instruction; none where that is gone (the transaction then can't be believed). */
  readonly requestId: string | null;
  /** Its status as listed, and a paid one's partner reference as its signed state keeps it (`refsVerified`, LP11). */
  readonly status: string;
  readonly partnerRef: string | null;
}

/**
 * The listed rows, each paid one's partner reference read through its signed state in the listing's own transaction
 * (LP11): the one it keeps, two admins' mark's where they marked it, which the bank is then asked by. Any other row
 * keeps none, and a paid one that doesn't verify (its alarm raised) none either: a reference written past the app
 * never reaches the partner, whose adapter may claim a payment by it.
 */
async function refsVerified(
  tx: DatabaseTransaction<TransactionsTables & AuditTables>,
  states: SignedStates,
  orgId: string,
  rows: readonly Listed[],
): Promise<Listed[]> {
  const verified: Listed[] = [];
  for (const row of rows) {
    let partnerRef: string | null = null;
    if (row.status === 'SUCCEEDED' && row.partnerRef !== null) {
      const read = await transactionOf(tx, states, { orgId, id: row.id }, 'share');
      if (read.outcome === 'found' && read.transaction.status === 'SUCCEEDED') {
        partnerRef = read.transaction.paymentInstructionRef;
      }
    }
    verified.push({ ...row, partnerRef });
  }
  return verified;
}

/**
 * How long after a paid payment's last move (the mark, or the bank's word noted since) a bank that never agreed with
 * two admins' mark is told to its admins: a day before its watch (PAID_WATCH_MS, from the same move) ends.
 */
const PAID_UNCONFIRMED_MS = 6 * DAY_MS;

/** A listed payment's columns, as both lists read them. */
const LISTED_COLUMNS = [
  't.id as id',
  't.instruction_id as instructionId',
  'i.spend_request_id as requestId',
  't.status as status',
  't.payment_instruction_ref as partnerRef',
] as const;

/** What the bank said, as the check reads it. */
type Word = ExecutionLookup | { readonly kind: 'unavailable' } | { readonly kind: 'unreadable' };

/** Which payments a sweep checks: those in `statuses` made since `since` (all where none), and the paid ones or not. */
interface Due {
  readonly statuses: readonly TransactionStatus[];
  readonly since: Date | undefined;
  readonly watchPaid: boolean;
}

/** What a check of one payment came to. */
type CheckOutcome = 'checked' | 'unreached' | 'failed';

/** A run's own count: the bank's unanswered calls, in all and each organisation's in a row, and the payments checked once. */
interface Run {
  unreached: number;
  /** How many organisations' turns ended on UNREACHED_IN_A_ROW. */
  endedTurns: number;
  /** How many payments the bank's word left as they were: counted once a run, as most are at volume (4D2e Stage F). */
  unchanged: number;
  /** As `unchanged`, where its word was that it can't find the payment. */
  notFound: number;
  readonly inRow: Map<string, number>;
  readonly checks: Map<string, Promise<CheckOutcome>>;
  readonly unreadable: Set<string>;
}

const newRun = (): Run => ({
  unreached: 0,
  endedTurns: 0,
  unchanged: 0,
  notFound: 0,
  inRow: new Map(),
  checks: new Map(),
  unreadable: new Set(),
});

/** A kind of check of an organisation's payments, each organisation's turn due by its own last whole one. */
interface Tier {
  readonly sweep: string;
  readonly lanes: FairLanes;
  /** How long after an organisation's last whole turn its next is due. */
  readonly everyMs: number;
  /** How long one may stay due, its turns cut short, before it is said; none for the regular turns. */
  readonly behindAfterMs: number | undefined;
  /** When each organisation's next turn is due, by this process's clock: one not here yet is due now. */
  readonly next: Map<string, number>;
  /** Those whose turn read payments since their last whole one: the turn is theirs to keep to. */
  readonly seen: Set<string>;
  /** Those whose last whole turn read payments: their next turn is one their mark must not pass. */
  readonly busy: Set<string>;
  said: boolean;
}

/** Where a check found the payment, and left it. */
interface Checked {
  readonly from: TransactionStatus;
  readonly to: TransactionStatus;
  /** The bank's status, where this check is the first to read it; else null. */
  readonly newBankStatus: string | null;
  /** The bank's last status, where it now says it can't find the payment; else null. */
  readonly bankLost: string | null;
}

/** Whether a check left all as it was, so its count says enough. */
const nothingNew = ({ from, to, newBankStatus, bankLost }: Checked): boolean =>
  from === to && newBankStatus === null && bankLost === null;

/** Whether the bank not finding this one by now is worth saying: handed to it, and past when its answer was due. */
const lostTooLong = (status: TransactionStatus, createdAt: Date, now: Date): boolean =>
  (status === 'SUBMITTED' || status === 'PROCESSING') && now.getTime() - createdAt.getTime() > UNKNOWN_AFTER_MS;

export interface PaymentChecks {
  /** Checks each organisation's payments under way that are due, a page at a time, until the signal is aborted. Never throws. */
  run(signal?: AbortSignal): Promise<void>;
  /** Whether a run has beaten within HEARTBEAT_STALE_MS: /health's check (ADR-013). */
  beating(): boolean;
}

export function createPaymentChecks({
  list,
  unfinished,
  nextTurn,
  database,
  rail,
  outbox,
  keys,
  ids,
  clock,
  logger,
  events,
  health,
  databaseGate,
  page = CHECK_PAGE,
  callTimeoutMs = PARTNER_CALL_TIMEOUT_MS,
  limits = CHECK_LIMITS,
  runBudgetMs = RUN_BUDGET_MS,
  stopWaitMs = STOP_WAIT_MS,
}: {
  /** The organisations to look in: those marked due (org-work.ts), which job-list.ts passes. */
  readonly list: () => Promise<readonly string[]>;
  /** Told each organisation whose turn a run cut short: its mark is settled due now, so the next run takes it (org-work.ts). */
  readonly unfinished?: (orgId: string) => void;
  /**
   * Told, for each organisation it took whole, the soonest of its slower turns now pending: its mark is settled no
   * later, so a cadence its rows read as longer never pushes a turn already counted past its time.
   */
  readonly nextTurn?: (orgId: string, at: Date) => void;
  readonly database: Database<CheckTables>;
  readonly rail: FinancialRailAdapter;
  /** Where a payment that SUCCEEDED queues its supplier's remittance email (`settlePayment`). */
  readonly outbox: Outbox;
  readonly keys: KeyProvider;
  readonly ids: IdGenerator;
  readonly clock: Clock;
  readonly logger: Logger;
  /** The partner's messages taken in (E1b): each names payments this checks first, ahead of their turn; none where there is no inbox. */
  readonly events?: ProviderEvents;
  /** The bank breaker it shares with the hand-off: every lookup that answers is told it, as the only way to reopen it. */
  readonly health: RailHealth;
  /** The hand-off's own: their transactions together stay within it (`handoffDatabaseGate`). */
  readonly databaseGate: Gate;
  /** How many of an organisation's payments are read at once (CHECK_PAGE unless a test names fewer). */
  readonly page?: number;
  /** How long the bank has to answer (PARTNER_CALL_TIMEOUT_MS unless a test names less). */
  readonly callTimeoutMs?: number;
  /** How many calls at once (CHECK_LIMITS unless a test names fewer). */
  readonly limits?: { readonly total: number; readonly perOrganisation: number };
  /** How long a run starts new work for (RUN_BUDGET_MS unless a test names less). */
  readonly runBudgetMs?: number;
  /** How long a stop waits for calls under way (STOP_WAIT_MS unless a test names less). */
  readonly stopWaitMs?: number;
}): PaymentChecks {
  // Refused at start: an answer still on its way to its Tx B must never be read as the bank's silence.
  if (ANSWER_DUE_MS <= callTimeoutMs) {
    throw new RangeError("A payment's answer must be due after the bank's call may take");
  }
  const services = (log: Logger): SignedStatesServices => ({ keys, ids, logger: log });
  // As the hand-off's: its first beat is its start, then only a run that reads its organisations beats.
  let beat = clock.now().getTime();
  // A quarter of the calls the messages': enough to go on, never all of them.
  const nudgeSlots = Math.max(1, Math.floor(limits.total / 4));
  // The run under way's, as the lanes' work needs them; runs never overlap.
  let run = newRun();
  let spent: () => boolean = () => false;
  let gaveUpWaiting = false;
  const beatNow = (): void => {
    beat = clock.now().getTime();
  };

  /** A page of the organisation's due payments (`Due`), after `after`, by ID. */
  const underWay = (
    orgId: string,
    after: string | undefined,
    { statuses, since, watchPaid }: Due,
    log: Logger,
  ): Promise<Listed[]> =>
    withSignedStates(database, orgId, services(log), async (tx, states) => {
      const answerDue = new Date(clock.now().getTime() - ANSWER_DUE_MS);
      const rows = await tx
        // eslint-disable-next-line agentx/authority-tables-through-signed-state -- IDs alone, each read through its signed state before it moves
        .selectFrom(`${TRANSACTIONS.table} as t`)
        // eslint-disable-next-line agentx/authority-tables-through-signed-state -- its request's ID alone, read again through its signed instruction before anything moves
        .leftJoin('instructions.instructions as i', (join) =>
          join.onRef('i.org_id', '=', 't.org_id').onRef('i.id', '=', 't.instruction_id'),
        )
        // When it last moved (its signed state's newest event, Postgres's clock): a watch runs from there (gate H3).
        .leftJoin('audit.events as e', (join) =>
          join.onRef('e.org_id', '=', 't.org_id').onRef('e.id', '=', 't.state_event_id'),
        )
        .select(LISTED_COLUMNS)
        .where('t.org_id', '=', orgId)
        .where((where) =>
          where.or([
            where.and([
              where('t.status', 'in', statuses),
              // One still waiting for its own answer is its Tx B's (or the hand-off's sweep's) until the answer is due.
              where.or([where('t.status', '!=', 'SUBMISSION_PENDING'), where('t.created_at', '<=', answerDue)]),
              since === undefined ? where.lit(true) : where('t.created_at', '>=', since),
            ]),
            // Paid and failed ones too, every ALL_EVERY runs, for PAID_WATCH_MS: the bank going back on one is said (rail map §4).
            watchPaid
              ? where.and([
                  where('t.status', 'in', WATCHED),
                  where('e.recorded_at', '>=', new Date(clock.now().getTime() - PAID_WATCH_MS)),
                ])
              : where.lit(false),
          ]),
        )
        .where((where) => (after === undefined ? where.lit(true) : where('t.id', '>', after)))
        .orderBy('t.id')
        .limit(page)
        .execute();
      return refsVerified(tx, states, orgId, rows);
    });

  /**
   * The payments a partner's message names, by their rows, unverified (each
   * then read through its signed state): its instruction's, whatever its
   * status (one settled may be contradicted, rail map §4); or a consent's,
   * a page of those under way or settled (paid or failed) in PAID_WATCH_MS.
   */
  const namedBy = (nudge: Nudge, log: Logger): Promise<Listed[]> =>
    withSignedStates(database, nudge.orgId, services(log), async (tx, states) => {
      const paidSince = new Date(clock.now().getTime() - PAID_WATCH_MS);
      const { reference } = nudge;
      const rows = await tx
        // eslint-disable-next-line agentx/authority-tables-through-signed-state -- IDs alone, each read through its signed state before it moves
        .selectFrom(`${TRANSACTIONS.table} as t`)
        // eslint-disable-next-line agentx/authority-tables-through-signed-state -- its request's ID and consent alone, read again through its signed instruction before anything moves
        .innerJoin('instructions.instructions as i', (join) =>
          join.onRef('i.org_id', '=', 't.org_id').onRef('i.id', '=', 't.instruction_id'),
        )
        // When it last moved (its signed state's newest event, Postgres's clock): a watch runs from there (gate H3).
        .leftJoin('audit.events as e', (join) =>
          join.onRef('e.org_id', '=', 't.org_id').onRef('e.id', '=', 't.state_event_id'),
        )
        .select(LISTED_COLUMNS)
        .where('t.org_id', '=', nudge.orgId)
        .where((where) =>
          reference.kind === 'instruction'
            ? where('i.id', '=', reference.instructionId)
            : where.and([
                where('i.account_consent_id', '=', reference.consentId),
                where.or([
                  where('t.status', 'in', UNDER_WAY),
                  where.and([where('t.status', 'in', WATCHED), where('e.recorded_at', '>=', paidSince)]),
                ]),
              ]),
        )
        .orderBy('t.id')
        .limit(page)
        .execute();
      return refsVerified(tx, states, nudge.orgId, rows);
    });

  /** The bank's unanswered call counted against its organisation; `end_turn` once UNREACHED_IN_A_ROW went unanswered. */
  const stepOf = (orgId: string, checked: CheckOutcome): LaneStep => {
    const inRow = checked === 'unreached' ? (run.inRow.get(orgId) ?? 0) + 1 : 0;
    run.inRow.set(orgId, inRow);
    if (inRow < UNREACHED_IN_A_ROW) return 'next';
    run.endedTurns += 1;
    return 'end_turn';
  };

  /**
   * One message's payments checked with the bank now, ahead of their turn, then
   * the message taken once the bank answered for its own payments and each was
   * recorded; else tried again next run, up to MOST_TRIES: then left to the
   * regular check, so it never holds up the messages behind it.
   */
  const checkOneNudge = async (nudge: Nudge, inbox: ProviderEvents): Promise<LaneStep> => {
    const { orgId } = nudge;
    const log = logger.child({ orgId });
    try {
      const tries = await databaseGate.run(orgId, () => inbox.tried(database, nudge.id));
      let answered = true;
      const named = await databaseGate.run(orgId, () => namedBy(nudge, log));
      for (const payment of named) {
        if (spent()) return 'end_turn';
        const fresh = !run.checks.has(payment.id);
        const checked = await checkOnce(orgId, payment, log);
        answered &&= checked === 'checked';
        if (fresh && stepOf(orgId, checked) === 'end_turn') return 'end_turn';
      }
      if (answered) await databaseGate.run(orgId, () => inbox.taken(database, nudge.id));
      else if (tries >= MOST_TRIES) log.warn('payment_check.nudge_given_up', { messageId: nudge.id });
    } catch (error) {
      log.error('payment_check.nudge_failed', { err: error });
    }
    return 'next';
  };

  /** The partner's messages waiting in the inbox, in turns by organisation. A list of this run's own: no place to keep. */
  const checkNudged = async (): Promise<void> => {
    if (events === undefined) return;
    let nudges: Nudge[];
    try {
      nudges = await events.waiting(database, NUDGES_A_RUN);
    } catch (error) {
      logger.error('payment_check.nudge_failed', { err: error });
      return;
    }
    const lanes = createFairLanes<Nudge>({
      total: nudgeSlots,
      limitOf: () => 1,
      thrown: laneThrown,
      // Past the most a run takes, so each lane's one read is its last.
      page: NUDGES_A_RUN + 1,
      idOf: ({ id }) => id,
      read: (orgId) => Promise.resolve(nudges.filter((nudge) => nudge.orgId === orgId)),
      work: (_orgId, nudge) => checkOneNudge(nudge, events),
    });
    await lanes.run([...new Set(nudges.map(({ orgId }) => orgId))], spent);
  };

  /** The bank's word on the payment, within its time: unreachable is asked again; anything else it can't give is unreadable. */
  const wordOf = async (orgId: string, listed: Listed, log: Logger): Promise<Word> => {
    const partnerRef = listed.partnerRef ?? undefined;
    // Begun before the call, so one under way at a trip proves nothing since it.
    const answered = health.lookupBegun(orgId);
    try {
      const word = await withinTime(
        rail.getExecution({ organizationId: orgId, instructionId: listed.instructionId, partnerRef }),
        callTimeoutMs,
      );
      answered();
      return word;
    } catch (error) {
      if (error instanceof RailUnavailable || error instanceof PartnerTimedOut) return { kind: 'unavailable' };
      log.error('payment_check.unreadable', { transactionId: listed.id, err: error });
      return { kind: 'unreadable' };
    }
  };

  /** The bank's word applied to one payment, in the lock order above: where it was, and is. Throws for one that can't be believed. */
  const applied = (orgId: string, listed: Listed, word: Exclude<Word, { kind: 'unavailable' }>, log: Logger) =>
    withSignedStates(database, orgId, services(log), async (tx, states): Promise<Checked> => {
      const key = { orgId, id: listed.id };
      // Read for change through its signed state: the instruction the bank was asked about (its row's) is the signed
      // one, as a row changed past the app reads as tampered. One with no instruction is refused before any lock.
      const locked = await lockPayment(tx, states, key, listed.requestId ?? '');
      const { transaction } = locked;
      const from = transaction.status;
      /** What the bank's word raised for the organisation's admins (decision 37b), told once it is applied. */
      const alerts: { readonly alert: PaymentAlert; readonly details: Record<string, string> }[] = [];
      let newBankStatus: string | null = null;
      let bankLost: string | null = null;

      /** The status it moved to, or null where its machine refused the move (its facts still kept). */
      const move = async (event: TransactionEvent, facts: ProviderFacts, via: string) => {
        const details = moveDetails(event, facts, via, listed.instructionId);
        const moved = await moveTransaction(tx, states, key, event, facts, { actor: ACTOR, details });
        // Read for change under this lock: anything but a move or a refusal is something past the app.
        if (moved.outcome !== 'moved' && moved.outcome !== 'refused') {
          throw new Error(`A payment didn't move by ${event}: ${moved.outcome}`);
        }
        return moved.outcome === 'moved' ? moved.to : null;
      };

      /** Not found proves nothing: left as it is, said where it has gone on too long. */
      const notFound = (): TransactionStatus => {
        bankLost = transaction.providerStatus;
        if (lostTooLong(from, transaction.createdAt, clock.now())) {
          log.warn('payment_check.not_found_long', { transactionId: listed.id });
          // Its admins told once a payment (`alertAdmins`), to take it to their bank (partner S170).
          alerts.push({ alert: 'bank_lost', details: { bank: transaction.providerStatus ?? 'none' } });
        }
        return from;
      };

      /** Never success on an answer that can't be read (SEC-PTR-09): UNKNOWN, its money held. */
      const unreadable = async (): Promise<TransactionStatus> => {
        if (word.kind === 'found') {
          log.error('payment_check.unreadable', { transactionId: listed.id, why: 'not_this_payment' });
        }
        return (await move('lose_track', NO_FACTS, 'bank_unreadable')) ?? from;
      };

      /**
       * More than one payment at the bank could be this one (5D, plan P5-3): never guessed. UNKNOWN, its money held, and
       * its admins told once a payment to settle it with their bank.
       */
      const unmatched = async (candidates: number): Promise<TransactionStatus> => {
        // A settled one (paid, or two admins' failed mark) stays as it is: its admins have nothing to settle.
        if (isSettled(from)) return from;
        alerts.push({ alert: 'unmatched', details: { candidates: String(candidates) } });
        return (await move('lose_track', NO_FACTS, 'bank_unmatched')) ?? from;
      };

      /**
       * The partner's payment this settled one keeps isn't the one the bank now answers with (LP11: the one two admins
       * named, or a reference swapped since): left as it is, its kept facts untouched, its admins told once. One not
       * settled (the signed state reads otherwise than its row did) is left as it is.
       */
      const notTheNamed = (): TransactionStatus => {
        if (!isSettled(from)) return from;
        log.error('payment_check.ref_mismatch', {
          transactionId: listed.id,
          partnerRef: transaction.paymentInstructionRef,
        });
        alerts.push({ alert: 'ref_mismatch', details: { status: from } });
        return from;
      };

      /** What its admins are told of a word the bank says of a payment settled already, by `alert` where it contradicts. */
      const toldOfSettled = (
        found: PaymentExecution,
        state: PaymentState,
        alert: 'contradicted' | 'paid_contradicted',
      ): void => {
        if (contradicts(from, state)) {
          log.error('payment_check.contradicts', {
            transactionId: listed.id,
            status: from,
            bank: found.providerStatus,
          });
          alerts.push({ alert, details: { status: from, bank: found.providerStatus } });
        }
        // A block found on one settled already (two admins' failed mark among them) is sealed all the same: the
        // hand-off reads it to send nothing more to that payee or from that account (5E3, BR-13).
        const block = rail.blockOf(found.rejectCode);
        if (block !== null) alerts.push({ alert: 'blocked', details: blockDetails(block, locked.instruction) });
      };

      /** What its admins are told of a word the bank first says of a payment not settled. */
      const toldAsNew = (found: PaymentExecution, state: PaymentState): void => {
        // Refused for a block, by the partner's own map (5E3, LP10).
        const block = rail.blockOf(found.rejectCode);
        if (block !== null) alerts.push({ alert: 'blocked', details: blockDetails(block, locked.instruction) });
        // Rejected with no proof the money stayed: reconciliation's (rail map §4).
        if (state === 'UNKNOWN') {
          log.error('payment_check.rejected_unproven', { transactionId: listed.id });
          alerts.push({ alert: 'rejected_unproven', details: { bank: found.providerStatus } });
        }
      };

      /**
       * What the bank's word on a payment settled already tells its admins, and its supplier. Two admins marked it paid
       * (LP11, read by `lockPayment` at 10): the word is weighed against the mark on every check, not only as it
       * changes, and told once a payment (`paid_contradicted`, never `contradicted` as well); the supplier's email held
       * by the mark (partner S228) goes once the bank's own word says paid.
       */
      const heardOnSettled = async (found: PaymentExecution, state: PaymentState, newly: boolean): Promise<void> => {
        const byHand = locked.paidMark;
        if (byHand) toldOfSettled(found, state, 'paid_contradicted');
        else if (newly) toldOfSettled(found, state, 'contradicted');
        if (byHand && state === 'SUCCEEDED') {
          const trail = createAuditTrail({ keys, ids });
          await queueRemittance(tx, { outbox, trail }, { orgId, transactionId: listed.id });
        }
      };

      /** Whether the bank answers with another partner payment than the one this settled payment keeps (LP11). */
      const swapped = (found: PaymentExecution): boolean =>
        isSettled(from) &&
        transaction.paymentInstructionRef !== null &&
        found.paymentInstructionRef !== transaction.paymentInstructionRef;

      /** Where the bank's word takes it. */
      const movedBy = async (): Promise<TransactionStatus> => {
        if (word.kind === 'not_found') return notFound();
        if (word.kind === 'ambiguous') return unmatched(word.candidates);
        if (word.kind === 'ref_mismatch') return notTheNamed();
        const found = word.kind === 'found' && answerAbout(word.execution, orgId, locked) ? word.execution : undefined;
        if (found === undefined) return unreadable();
        if (swapped(found)) return notTheNamed();
        // Older than the word kept (another check's newer answer won the lock): already read, nothing new.
        if (transaction.providerChangedAt !== null && found.statusChangedAt < transaction.providerChangedAt)
          return from;
        const facts = factsOf(found);
        const state = paymentStateOf(found);
        // Said once, as the bank first says it: a check that finds it as it was says nothing more.
        const newly = found.providerStatus !== transaction.providerStatus;
        if (newly) newBankStatus = found.providerStatus;
        if (isSettled(from)) {
          await noteTransactionFacts(tx, states, key, facts, { actor: ACTOR, details: { via: 'bank_check' } });
          await heardOnSettled(found, state, newly);
          return from;
        }
        if (newly) toldAsNew(found, state);
        // Its run died before Tx B: both steps here, each in its history (ADR-007 §13).
        const submitted = from === 'SUBMISSION_PENDING' ? await move('submitted', facts, 'bank_check') : null;
        return (await move(AFTER_SUBMITTED[state], facts, 'bank_check')) ?? submitted ?? from;
      };

      const to = await movedBy();
      if (to !== from) {
        await settlePayment(tx, states, outbox, {
          orgId,
          requestId: locked.instruction.spendRequestId,
          transactionId: listed.id,
          status: to,
          at: clock.now(),
          openProposal: locked.openProposal,
        });
      }
      // Two admins marked it paid and the bank hasn't agreed, its watch nearly over: its admins told once (LP11).
      if (
        to === 'SUCCEEDED' &&
        locked.paidMark &&
        clock.now().getTime() - locked.movedAt.getTime() > PAID_UNCONFIRMED_MS &&
        !(await remittanceReleased(tx, { orgId, transactionId: listed.id }))
      ) {
        alerts.push({ alert: 'paid_unconfirmed', details: {} });
      }
      if (to === 'UNKNOWN' && clock.now().getTime() - transaction.createdAt.getTime() > STILL_UNKNOWN_MS) {
        log.warn('payment_check.still_unknown', { transactionId: listed.id });
        alerts.push({ alert: 'still_unknown', details: {} });
      }
      for (const { alert, details } of alerts) {
        const told = await alertAdmins(tx, { keys, ids, outbox }, { orgId, transactionId: listed.id, alert, details });
        // Said as its admins are first told, not on every check after (the answer stays the same until a person acts).
        if (told && alert === 'unmatched')
          log.error('payment_check.unmatched', { transactionId: listed.id, ...details });
        if (told && alert === 'paid_unconfirmed')
          log.warn('payment_check.paid_unconfirmed', { transactionId: listed.id });
      }
      return { from, to, newBankStatus, bankLost };
    });

  /** One payment checked with the bank, its outcome logged. */
  const check = async (orgId: string, listed: Listed, log: Logger): Promise<CheckOutcome> => {
    beatNow();
    const word = await wordOf(orgId, listed, log);
    if (word.kind === 'unavailable') return 'unreached';
    // The run gave up waiting for this call at a stop: its move would meet a closing pool, and the next check makes it.
    if (gaveUpWaiting) return 'unreached';
    try {
      const checked = await databaseGate.run(orgId, () => applied(orgId, listed, word, log));
      if (nothingNew(checked)) {
        run[word.kind === 'not_found' ? 'notFound' : 'unchanged'] += 1;
      } else log.info('payment_check.checked', { transactionId: listed.id, answer: word.kind, ...checked });
      return 'checked';
    } catch (error) {
      log.error('payment_check.failed', { transactionId: listed.id, err: error });
      return 'failed';
    }
  };

  /** One payment checked, once a run however many messages name it: each waits on the one check, and counts its answer. */
  const checkOnce = (orgId: string, payment: Listed, log: Logger): Promise<CheckOutcome> => {
    const under = run.checks.get(payment.id);
    if (under !== undefined) return under;
    const checking = check(orgId, payment, log).then((checked) => {
      if (checked === 'unreached') run.unreached += 1;
      return checked;
    });
    run.checks.set(payment.id, checking);
    return checking;
  };

  /** A page of the organisation's due payments, or null where it couldn't be read (said; its turn ends). */
  const laneRead = async (orgId: string, after: string | undefined, due: Due): Promise<Listed[] | null> => {
    // Said once a run, however many sweeps come to it.
    if (run.unreadable.has(orgId)) return null;
    const log = logger.child({ orgId });
    try {
      return await databaseGate.run(orgId, () => underWay(orgId, after, due, log));
    } catch (error) {
      run.unreadable.add(orgId);
      log.error('payment_check.list_failed', { err: error });
      return null;
    }
  };

  const laneThrown = (orgId: string, error: unknown): void => {
    logger.child({ orgId }).error('payment_check.failed', { err: error });
  };

  /** One payment's turn; an organisation already gone unanswered this run is asked no more, whichever sweep found it so. */
  const payment = async (orgId: string, listed: Listed): Promise<LaneStep> => {
    if ((run.inRow.get(orgId) ?? 0) >= UNREACHED_IN_A_ROW) return 'end_turn';
    // Asked already this run, by a message or another sweep: no new call, so nothing to count.
    if (run.checks.has(listed.id)) return 'next';
    return stepOf(orgId, await checkOnce(orgId, listed, logger.child({ orgId })));
  };

  /** The lanes of a kind of check, noting in `seen` each organisation a read found payments for. */
  const lanesOf = (dueNow: () => Due, seen: Set<string>): FairLanes =>
    createFairLanes<Listed>({
      total: Math.max(1, limits.total - nudgeSlots),
      limitOf: () => limits.perOrganisation,
      thrown: laneThrown,
      page,
      idOf: ({ id }) => id,
      read: async (orgId, after) => {
        const listed = await laneRead(orgId, after, dueNow());
        if (listed !== null && listed.length > 0) seen.add(orgId);
        return listed;
      },
      work: payment,
    });

  const since = (ms: number) => new Date(clock.now().getTime() - ms);
  // A place kept for each kind of check, so one cut short goes on where it left off at its next.

  const tierOf = (sweep: string, due: () => Due, everyMs: number, behindAfterMs?: number): Tier => {
    const seen = new Set<string>();
    return {
      sweep,
      lanes: lanesOf(due, seen),
      everyMs,
      behindAfterMs,
      next: new Map(),
      seen,
      busy: new Set(),
      said: false,
    };
  };
  const fresh = tierOf('fresh', () => ({ statuses: UNDER_WAY, since: since(FRESH_MS), watchPaid: false }), 0);
  const day = tierOf('day', () => ({ statuses: UNDER_WAY, since: since(DAY_MS), watchPaid: false }), DAY_TIER_EVERY_MS);
  // The UNKNOWNs a check of their own, ahead of the watch: at volume the watch may never end its turn, and these must.
  const slower: readonly (readonly [Tier, number])[] = [
    [
      tierOf(
        'unknown',
        () => ({ statuses: ['UNKNOWN'], since: undefined, watchPaid: false }),
        LAP_EVERY_MS,
        UNKNOWN_BEHIND_MS,
      ),
      UNKNOWN_LAP_SHARE,
    ],
    [
      tierOf(
        'watched',
        () => ({ statuses: UNDER_WAY.filter((status) => status !== 'UNKNOWN'), since: undefined, watchPaid: true }),
        LAP_EVERY_MS,
        PAID_WATCH_MS,
      ),
      WATCH_LAP_SHARE,
    ],
  ];

  /** A part of the run's budget, from now: a sweep that spends its own leaves the next its turn. */
  const partOfBudget = (share: number, signal: AbortSignal | undefined): (() => boolean) => {
    const ends = clock.now().getTime() + runBudgetMs * share;
    return () => signal?.aborted === true || clock.now().getTime() >= ends;
  };

  /**
   * The organisations whose turn of the tier is due at `now`; one seen for the first time is due from now. One listed
   * early (its mark read by Postgres's clock, ahead of this one) has its turn left for now, and its mark is settled
   * back to that turn (`nextTurn`), never a period on.
   */
  const dueIn = (tier: Tier, orgs: readonly string[], now: number): string[] =>
    orgs.filter((orgId) => {
      if (!tier.next.has(orgId)) tier.next.set(orgId, now);
      return (tier.next.get(orgId) ?? now) <= now;
    });

  /**
   * The tier's turns for these organisations: one whose turn was whole (or ended on the bank, or a failure, tried
   * again at its next) is next due a tier's time on; one cut short stays due, and is said once it has been past its
   * time. Those cut short come back.
   */
  const turns = async (tier: Tier, orgs: readonly string[], stopped: () => boolean, now: number) => {
    const outcomes = await tier.lanes.run(orgs, stopped);
    const cut = orgs.filter((orgId) => outcomes.get(orgId) === 'cut');
    for (const orgId of orgs) {
      if (outcomes.get(orgId) === 'cut') continue;
      tier.next.set(orgId, now + tier.everyMs);
      // Whole: whether it read any payments decides whether its next turn bounds its mark.
      if (tier.seen.delete(orgId)) tier.busy.add(orgId);
      else tier.busy.delete(orgId);
    }
    if (tier.behindAfterMs === undefined) return cut;
    const behindAfterMs = tier.behindAfterMs;
    const behind = cut.filter((orgId) => now - (tier.next.get(orgId) ?? now) >= behindAfterMs).length;
    if (behind > 0 && !tier.said) logger.warn('payment_check.lap_behind', { sweep: tier.sweep, organisations: behind });
    tier.said = behind > 0;
    return cut;
  };

  /**
   * Each tier's times kept only for organisations seen within the last two slower turns: one gone quiet has no mark,
   * and if one comes back, its turns are due at once. So the times held grow with the organisations at work, not with
   * every one ever seen.
   */
  const forgetIdle = (orgs: readonly string[], now: number): void => {
    const listed = new Set(orgs);
    for (const tier of [fresh, day, ...slower.map(([each]) => each)]) {
      for (const [orgId, next] of tier.next) {
        if (listed.has(orgId) || next >= now - 2 * LAP_EVERY_MS) continue;
        tier.next.delete(orgId);
        tier.seen.delete(orgId);
        tier.busy.delete(orgId);
      }
    }
  };

  /**
   * The soonest of an organisation's pending turns: each slower kind's always, as a mark's own time moves on with
   * every settle another kind drives and nothing else would hold one due; the day's only where its last whole turn read
   * payments (once it reads none, the payments it had are past a day or fresh, and fresh ones are visited every run).
   * At most a visit more each 30 minutes for an organisation with work. None for one never taken.
   */
  const soonestTurn = (orgId: string): number | undefined => {
    const pending = [...(day.busy.has(orgId) ? [day] : []), ...slower.map(([each]) => each)]
      .map(({ next }) => next.get(orgId))
      .filter((at) => at !== undefined);
    return pending.length === 0 ? undefined : Math.min(...pending);
  };

  /** The regular turns, a day's for those due theirs; then each slower check due, each with its part of the budget. */
  const sweeps = async (orgs: readonly string[], signal: AbortSignal | undefined): Promise<void> => {
    const now = clock.now().getTime();
    const regular = partOfBudget(REGULAR_SHARE, signal);
    const days = dueIn(day, orgs, now);
    const daysSet = new Set(days);
    const cut = [
      ...(await turns(day, days, regular, now)),
      ...(await turns(
        fresh,
        orgs.filter((orgId) => !daysSet.has(orgId)),
        regular,
        now,
      )),
    ];
    for (const [tier, share] of slower)
      cut.push(...(await turns(tier, dueIn(tier, orgs, now), partOfBudget(share, signal), now)));
    // One cut short is due now, so the time given for it goes unread.
    for (const orgId of new Set(cut)) unfinished?.(orgId);
    for (const orgId of orgs) {
      const soonest = soonestTurn(orgId);
      if (soonest !== undefined) nextTurn?.(orgId, new Date(soonest));
    }
    forgetIdle(orgs, now);
  };

  return {
    async run(signal) {
      let orgs: readonly string[];
      try {
        orgs = await list();
      } catch (error) {
        logger.error('payment_check.run_failed', { err: error });
        return;
      }
      beatNow();
      run = newRun();
      spent = partOfBudget(1, signal);
      gaveUpWaiting = false;
      // Side by side: a hung lookup under a message must never spend the regular turns' budget.
      const finished = await finishedWithinStop(Promise.all([checkNudged(), sweeps(orgs, signal)]), signal, stopWaitMs);
      gaveUpWaiting = finished === undefined;
      beatNow();
      if (run.unchanged + run.notFound > 0) {
        logger.info('payment_check.run_unchanged', { unchanged: run.unchanged, notFound: run.notFound });
      }
      // Once a run, not once a payment: the bank down is one thing to say.
      if (run.unreached > 0) {
        logger.warn('payment_check.bank_unavailable', { unreached: run.unreached, stopped: run.endedTurns > 0 });
      }
    },
    beating: () => clock.now().getTime() - beat <= HEARTBEAT_STALE_MS,
  };
}

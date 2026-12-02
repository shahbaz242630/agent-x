// LP11 (Phase 5, BR-17; partner S228): two admins mark an UNKNOWN payment
// paid, once their bank has confirmed in writing that the money left, naming
// the payment partner's own ID for the payment, through the use cases the
// routes call, on the real migrated schema as the app role. The same steps as
// mark failed (mark-failed.db.test.ts holds their every refusal, shared):
// - One admin proposes, with both references and a passkey: OPEN, signed as
//   theirs (`paid_proposal.made`), every admin told; the payment as it was.
// - A second admin confirms: SUCCEEDED, its money spent, `transaction.succeed`
//   naming the references and both admins, the partner's reference kept as the
//   payment's own; every admin told. Its supplier is NOT emailed (partner
//   S228): the bank check queues that once the bank's own word says paid, once.
// - The bank check asks the partner about the payment it names: the bank
//   saying otherwise is said (`contradicted`), and a partner payment that isn't
//   this one is said once (`ref_mismatch`), the payment left as marked.
// - One proposal of either kind open a payment; a payment holding the
//   partner's reference is marked paid by that one alone (PARTNER_REF_MISMATCH).
// - The bank's answer settling it first ends the open paid proposal, all told.
// Spare's claim of the named debit, freeing a look-alike, is the adapter's
// (spare-lost-answers.test.ts); the routes' answers are payments.test.ts.
import { withSignedStates } from '@agentx/core/modules/audit';
import { createStepUpChallenges, createSessions, ESTABLISHED_DAYS } from '@agentx/core/modules/identity';
import { createOutbox } from '@agentx/core/modules/notifications';
import { MARK_FAILED_AFTER_MS, markPaid } from '@agentx/core/modules/outcomes';
import { changeHandoffPause, createPlatformChain } from '@agentx/core/modules/platform-controls';
import type { ExecutionLookup, PartnerExecutionRef } from '@agentx/core/modules/providers';
import {
  FAILURE_PROPOSALS,
  noteTransactionFacts,
  PAID_PROPOSALS,
  proposeMark,
  TRANSACTIONS,
} from '@agentx/core/modules/transactions';
import { DAY_MS } from '@agentx/core/shared-kernel';
import { createDatabase, type Database, withTenant } from '@agentx/platform/db';
import {
  createTestDatabase,
  FixedClock,
  LogCapture,
  SequentialIds,
  tamperAsOwner,
  type TestDatabase,
  testLogger,
  waitUntilQueued,
} from '@agentx/testing';
import { afterAll, beforeAll, beforeEach, describe, expect, inject, it } from 'vitest';

import { createHandoff, handoffDatabaseGate } from './handoff.ts';
import { ALLOWED, handoffWorld, type HandoffWorldTables, HOLDS_AFTER } from './handoff-world.helper.test.ts';
import { createMandateRegistry, type MandateRegistry } from './mandate-registry.ts';
import { askedFor, keys, type Member, PASSKEY, refused, type World } from './mandate-world.helper.test.ts';
import { createPaymentChecks } from './payment-checks.ts';
import { createPaymentReads } from './payment-reads.ts';
import {
  createPaymentMarks,
  LONE_ADMIN_WAIT_MS,
  MARK_PAID_CONFIRMED,
  MARK_PAID_STATEMENT_VERSION,
  PAID_APPROVE_CONFIRM_OPERATION,
  PAID_APPROVE_OPERATION,
  PAID_PROPOSE_CONFIRM_OPERATION,
  PAID_PROPOSE_OPERATION,
  PAID_WITHDRAW_CONFIRM_OPERATION,
  PAID_WITHDRAW_OPERATION,
  type PaymentMarks,
  PROPOSE_CONFIRM_OPERATION,
  PROPOSE_OPERATION,
} from './payment-marks.ts';
import { createRailHealth } from './rail-health.ts';
import { createSpendRequestDecisions, type SpendRequestDecisions } from './spend-request-decisions.ts';
import { createSpendRequestEvidence } from './spend-request-evidence.ts';
import { spendWorld } from './spend-world.helper.test.ts';

const server = inject('postgres');
let database: TestDatabase;
let app: Database<HandoffWorldTables>;
let operator: Database<HandoffWorldTables>;

const ids = new SequentialIds(0xe1d0_0000_0000);
const chain = createPlatformChain({ keys, ids: new SequentialIds(0xe1d1_0000_0000) });
const CORRELATION = '0199a0f0-0000-7000-8000-0000000000e2';
const APP_CODE = ['pwd', 'otp', 'mfa'] as const;
const EVIDENCE = 'BANK-PAID-77311';
const PAUSER = { type: 'system', id: 'operator' } as const;

let clock: FixedClock;
let capture: LogCapture;
let registry: MandateRegistry;
let decisions: SpendRequestDecisions;
let paidMarks: PaymentMarks;
let failedMarks: PaymentMarks;

const shared = spendWorld({
  app: () => app,
  clock: () => clock,
  ids,
  name: 'mark-paid',
  registry: () => registry,
  decisions: () => decisions,
});
const { ask, holdingsOf, member, keyed, stepUp, quiet } = shared;
const { ready, paymentOf } = handoffWorld({
  app: () => app,
  clock: () => clock,
  ids,
  registry: () => registry,
  shared,
});

const lines = (event: string) => capture.lines().filter((line) => line.event === event);

/** A step of the fake's payment: settled at the debtor a minute on, its answer final after two (B2). */
const STEP = 60_000;
/** The fils that make the fake reject it with no proof the money stayed: UNKNOWN, its reference known. */
const REJECTED_UNPROVEN = 4n;
/** The fils that lose the hand-off's answer, the bank crediting it after two steps: UNKNOWN, no reference known. */
const ANSWER_LOST = 2n;
/** How long a member must have been one to be a second person (ADR-012 §1), and a step past it. */
const ESTABLISHED_MS = ESTABLISHED_DAYS * DAY_MS + 1;

const services = (w: World) => ({
  list: () => Promise.resolve([w.org]),
  database: app,
  outbox: createOutbox({ ids, clock, keys }),
  rail: w.rail,
  keys,
  ids,
  clock,
  logger: testLogger(capture),
  health: createRailHealth({ clock, logger: testLogger(capture) }),
  databaseGate: handoffDatabaseGate(6),
});

const transactionOf = async (w: World, requestId: string) => {
  const payment = await paymentOf(w, requestId);
  if (typeof payment.transaction !== 'object') throw new Error(`no transaction: ${String(payment.transaction)}`);
  return payment.transaction;
};

/** The fake's own ID for an instruction's first payment (fake-payments.ts): what a bank would show for it. */
const fakeRefOf = async (w: World, requestId: string) => {
  const { transaction } = await paymentOf(w, requestId);
  if (typeof transaction !== 'object') throw new Error('no transaction');
  return `fake-payment-${transaction.instructionId}-1`;
};

/** A payment of the world handed off with these fils, two steps on, checked or not. */
async function handedOff(fils: bigint, { checked = true } = {}) {
  const { w, acting } = await ready();
  const request = await ask(acting, w, { amount: ALLOWED(fils) });
  await createHandoff(services(w)).run();
  clock.advanceBy(2 * STEP);
  if (checked) await createPaymentChecks(services(w)).run();
  return { w, acting, request, transaction: await transactionOf(w, request.id) };
}

async function signedInAgain(who: Member): Promise<Member> {
  const sessions = createSessions({
    ids,
    clock,
    timeouts: { idleSeconds: 1800, absoluteSeconds: 43_200 },
    keys,
    logger: testLogger(),
  });
  const { sessionId } = await sessions.open(app, who.userId, {
    idpSessionId: 'V1_9',
    authTime: clock.now(),
    amr: [...PASSKEY],
  });
  return { ...who, sessionId };
}

/**
 * An UNKNOWN payment past the day, and two of its organisation's admins, established, signed in now; with `andAnother`,
 * a second world's UNKNOWN payment handed off beside it, before the clock moves on (a request approved two weeks back
 * is past the 7-day horizon, never handed off: AT13d).
 */
async function markable(fils = REJECTED_UNPROVEN, { andAnother = false } = {}) {
  const handed = await handedOff(fils, { checked: fils === REJECTED_UNPROVEN });
  const other = andAnother ? await handedOff(fils, { checked: fils === REJECTED_UNPROVEN }) : undefined;
  const first = await member(handed.w.org, 'admin');
  const second = await member(handed.w.org, 'admin');
  const otherAdmin = other === undefined ? undefined : await member(other.w.org, 'admin');
  clock.advanceBy(ESTABLISHED_MS);
  return {
    ...handed,
    other,
    otherAdmin: otherAdmin === undefined ? undefined : await signedInAgain(otherAdmin),
    first: await signedInAgain(first),
    second: await signedInAgain(second),
  };
}

/** An UNKNOWN payment past the day with its world's lone admin: the fake still answers about it (days, not weeks). */
async function loneMarkable(fils: bigint) {
  const handed = await handedOff(fils, { checked: fils === REJECTED_UNPROVEN });
  clock.advanceBy(MARK_FAILED_AFTER_MS);
  return handed;
}

const proposing = (who: Member, paymentId: string, partnerRef: string, evidenceRef = EVIDENCE) =>
  paidMarks.propose(who, keyed(who, PAID_PROPOSE_OPERATION), paymentId, { evidenceRef, partnerRef }, CORRELATION);
const confirmingProposal = (
  who: Member,
  paymentId: string,
  challengeId: string,
  partnerRef: string,
  evidenceRef = EVIDENCE,
) =>
  paidMarks.confirmProposal(
    who,
    keyed(who, PAID_PROPOSE_CONFIRM_OPERATION),
    paymentId,
    { evidenceRef, partnerRef, stepUpChallengeId: challengeId },
    CORRELATION,
  );
const approving = (who: Member, paymentId: string) =>
  paidMarks.approve(who, keyed(who, PAID_APPROVE_OPERATION), paymentId, CORRELATION);
const confirmingApproval = (who: Member, paymentId: string, challengeId: string) =>
  paidMarks.confirmApproval(who, keyed(who, PAID_APPROVE_CONFIRM_OPERATION), paymentId, challengeId, CORRELATION);
const withdrawing = (who: Member, paymentId: string) =>
  paidMarks.withdraw(who, keyed(who, PAID_WITHDRAW_OPERATION), paymentId, CORRELATION);
const confirmingWithdrawal = (who: Member, paymentId: string, challengeId: string) =>
  paidMarks.confirmWithdrawal(who, keyed(who, PAID_WITHDRAW_CONFIRM_OPERATION), paymentId, challengeId, CORRELATION);

async function proposed(who: Member, paymentId: string, partnerRef: string, amr?: readonly string[]) {
  const challengeId = askedFor(await proposing(who, paymentId, partnerRef));
  await stepUp(who, challengeId, amr);
  return confirmingProposal(who, paymentId, challengeId, partnerRef);
}

async function approved(who: Member, paymentId: string, amr?: readonly string[]) {
  const challengeId = askedFor(await approving(who, paymentId));
  await stepUp(who, challengeId, amr);
  return confirmingApproval(who, paymentId, challengeId);
}

/** Marked paid by the lone admin, a day after proposing. */
async function markedAlone(w: World, paymentId: string, partnerRef: string) {
  await proposed(await signedInAgain(w.admin), paymentId, partnerRef);
  clock.advanceBy(LONE_ADMIN_WAIT_MS + 1);
  return approved(await signedInAgain(w.admin), paymentId);
}

/** A failure proposal, as mark-failed's routes make it. */
async function proposedFailed(who: Member, paymentId: string) {
  const challengeId = askedFor(
    await failedMarks.propose(who, keyed(who, PROPOSE_OPERATION), paymentId, { evidenceRef: EVIDENCE }, CORRELATION),
  );
  await stepUp(who, challengeId);
  return failedMarks.confirmProposal(
    who,
    keyed(who, PROPOSE_CONFIRM_OPERATION),
    paymentId,
    { evidenceRef: EVIDENCE, stepUpChallengeId: challengeId },
    CORRELATION,
  );
}

const movesOf = (w: World, transactionId: string) => shared.eventsAbout(w.org, transactionId, TRANSACTIONS.subject);

/** The organisation's paid proposals' events, oldest first. */
const proposalEventsOf = (w: World) =>
  withTenant(app, w.org, async (tx) =>
    (
      await tx
        .selectFrom('audit.events')
        .select(['action', 'actor_id', 'details'])
        .where('subject_type', '=', PAID_PROPOSALS.subject)
        .orderBy('seq')
        .execute()
    ).map(({ action, actor_id, details }) => ({
      action,
      actorId: actor_id,
      details: JSON.parse(details) as Record<string, unknown>,
    })),
  );

/** The world's notices about payments marked paid, its supplier's remittance and its alerts, by kind, oldest first. */
const noticesOf = (w: World) =>
  withTenant(app, w.org, async (tx) =>
    (
      await tx
        // A global table (0021): the world's own organisation's notices alone.
        .selectFrom('notifications.outbox')
        .select(['kind', 'about_id'])
        .where('org_id', '=', w.org)
        .where('kind', 'in', [
          'payment_paid_proposed',
          'payment_paid_withdrawn',
          'payment_paid_ended',
          'payment_marked_paid',
          'payment_remittance',
          'payment_contradicted',
          'payment_mark_proposed',
        ])
        .orderBy('id')
        .execute()
    ).map(({ kind }) => kind),
  );

/** The organisation's payment alerts' actions, oldest first. */
const alertsOf = (w: World) =>
  withTenant(app, w.org, async (tx) =>
    (
      await tx
        .selectFrom('audit.events')
        .select('action')
        .where('subject_type', '=', 'payment_alert')
        .orderBy('seq')
        .execute()
    ).map(({ action }) => action),
  );

const proposalIdOf = (answer: Awaited<ReturnType<PaymentMarks['confirmProposal']>>): string => {
  if (answer.outcome !== 'proposed') throw new Error(`not proposed: ${JSON.stringify(answer)}`);
  return answer.proposal.id;
};

beforeAll(async () => {
  database = await createTestDatabase(server, { schema: 'migrated' });
  app = createDatabase<HandoffWorldTables>({ ...database.connection('app'), maxConnections: 6 }, testLogger());
  operator = createDatabase<HandoffWorldTables>(
    { ...database.connection('operator'), maxConnections: 2 },
    testLogger(),
  );
  // Born paused (ADR-014 §4): resumed for these tests, as the operator would.
  await operator
    .transaction()
    .execute((tx) =>
      changeHandoffPause(
        tx,
        { chain, keys, logger: testLogger() },
        { paused: false, reason: 'TEST-LP11', actor: PAUSER, release: 'r-test', run: null },
      ),
    );
});

afterAll(async () => {
  await app.destroy();
  await operator.destroy();
  await database.drop();
});

beforeEach(() => {
  // The audit chain seals each event's time by the database's clock, so the tests start from now.
  clock = new FixedClock(new Date());
  capture = new LogCapture();
  const logger = testLogger(capture);
  registry = createMandateRegistry({ database: app, keys, ids, clock, logger });
  decisions = createSpendRequestDecisions({
    database: app,
    outbox: createOutbox({ ids, clock, keys }),
    keys,
    ids,
    clock,
    logger,
  });
  const deps = {
    database: app,
    keys,
    ids,
    clock,
    challenges: createStepUpChallenges({ ids, clock, keys, logger: testLogger() }),
    outbox: createOutbox({ ids, clock, keys }),
    logger,
  };
  paidMarks = createPaymentMarks({ ...deps, mark: 'paid' });
  failedMarks = createPaymentMarks(deps);
});

describe('LP11 one admin proposes marking a payment paid, a second confirms (BR-17; partner S228)', () => {
  it('a second admin confirms: SUCCEEDED, its money spent, the partner’s reference kept, its supplier not emailed', async () => {
    const { w, request, transaction, first, second } = await markable();
    const partnerRef = await fakeRefOf(w, request.id);
    const proposal = proposalIdOf(await proposed(first, transaction.id, partnerRef));
    expect(await transactionOf(w, request.id)).toMatchObject({ status: 'UNKNOWN' });

    const asked = await approving(second, transaction.id);
    expect(asked).toMatchObject({
      outcome: 'asked',
      proposal: { id: proposal, marks: 'SUCCEEDED', evidenceRef: EVIDENCE, partnerRef, proposedBy: first.userId },
    });
    await stepUp(second, askedFor(asked));
    expect(await confirmingApproval(second, transaction.id, askedFor(asked))).toEqual({
      outcome: 'marked',
      paymentId: transaction.id,
    });

    expect(await transactionOf(w, request.id)).toMatchObject({
      status: 'SUCCEEDED',
      paymentInstructionRef: partnerRef,
    });
    expect(await holdingsOf(w, request.id)).toEqual(HOLDS_AFTER.SUCCEEDED);
    expect((await movesOf(w, transaction.id)).at(-1)).toMatchObject({
      action: 'transaction.succeed',
      actorType: 'user',
      details: {
        via: 'admin',
        evidenceRef: EVIDENCE,
        proposalId: proposal,
        proposedBy: first.userId,
        confirmed: MARK_PAID_CONFIRMED,
        statementVersion: String(MARK_PAID_STATEMENT_VERSION),
        statusFrom: 'UNKNOWN',
      },
    });
    expect((await proposalEventsOf(w)).map(({ action, actorId }) => ({ action, actorId }))).toEqual([
      { action: 'paid_proposal.made', actorId: first.userId },
      { action: 'paid_proposal.confirmed', actorId: second.userId },
    ]);
    // Partner S228: the supplier isn't told on the admins' word alone.
    expect(await noticesOf(w)).toEqual(['payment_paid_proposed', 'payment_marked_paid']);
  });

  it('refuses another partner reference where the payment holds one: PARTNER_REF_MISMATCH, nothing made', async () => {
    const { w, request, transaction, first } = await markable();
    expect(transaction.paymentInstructionRef).toBe(await fakeRefOf(w, request.id));

    expect(await proposing(first, transaction.id, 'another-payment-1')).toEqual(refused(409, 'PARTNER_REF_MISMATCH'));
    expect(await proposalEventsOf(w)).toEqual([]);
  });

  it('keeps one proposal of either kind open a payment: each refuses the other, FAILURE_PROPOSAL_OPEN', async () => {
    const { w, request, transaction, first, second, other, otherAdmin } = await markable(REJECTED_UNPROVEN, {
      andAnother: true,
    });
    if (other === undefined || otherAdmin === undefined) throw new Error('no other payment');
    const partnerRef = await fakeRefOf(w, request.id);
    await proposedFailed(first, transaction.id);

    expect(await proposing(second, transaction.id, partnerRef)).toEqual(refused(409, 'FAILURE_PROPOSAL_OPEN'));
    // The paid steps see no paid proposal open: none to confirm.
    expect(await approving(second, transaction.id)).toEqual(refused(409, 'NO_FAILURE_PROPOSAL'));

    await proposed(otherAdmin, other.transaction.id, await fakeRefOf(other.w, other.request.id));
    const askFailed = await failedMarks.propose(
      otherAdmin,
      keyed(otherAdmin, PROPOSE_OPERATION),
      other.transaction.id,
      { evidenceRef: EVIDENCE },
      CORRELATION,
    );
    expect(askFailed).toEqual(refused(409, 'FAILURE_PROPOSAL_OPEN'));
  });

  it('is withdrawn by any admin, every admin told, the payment as it was', async () => {
    const { w, request, transaction, first, second } = await markable();
    await proposed(first, transaction.id, await fakeRefOf(w, request.id));
    const challengeId = askedFor(await withdrawing(second, transaction.id));
    await stepUp(second, challengeId);

    expect(await confirmingWithdrawal(second, transaction.id, challengeId)).toMatchObject({
      outcome: 'withdrawn',
      proposal: { marks: 'SUCCEEDED', status: 'WITHDRAWN' },
    });
    expect(await transactionOf(w, request.id)).toMatchObject({ status: 'UNKNOWN' });
    expect(await holdingsOf(w, request.id)).toEqual(HOLDS_AFTER.UNKNOWN);
    expect(await noticesOf(w)).toEqual(['payment_paid_proposed', 'payment_paid_withdrawn']);
    expect(await withdrawing(first, transaction.id)).toEqual(refused(409, 'NO_FAILURE_PROPOSAL'));
  });

  it('refuses the proposer’s own confirm while another admin is active: FAILURE_PROPOSAL_YOURS', async () => {
    const { w, request, transaction, first } = await markable();
    await proposed(first, transaction.id, await fakeRefOf(w, request.id));
    expect(await approving(first, transaction.id)).toEqual(refused(403, 'FAILURE_PROPOSAL_YOURS'));
  });

  it('lets a lone admin confirm their own proposal a day after making it, never before', async () => {
    const lone = await loneMarkable(ANSWER_LOST);
    const ref = await fakeRefOf(lone.w, lone.request.id);
    await proposed(await signedInAgain(lone.w.admin), lone.transaction.id, ref);
    clock.advanceBy(LONE_ADMIN_WAIT_MS);
    const early = await signedInAgain(lone.w.admin);
    expect(await approving(early, lone.transaction.id)).toEqual(refused(409, 'FAILURE_PROPOSAL_TOO_RECENT'));
    clock.advanceBy(1);
    expect(await approved(await signedInAgain(lone.w.admin), lone.transaction.id)).toMatchObject({
      outcome: 'marked',
    });
  });
});

describe('LP11 the bank check after a paid mark (partner S228: the supplier emailed only on the bank’s own word)', () => {
  it('queues the supplier’s email once the bank’s own word says paid, and only once', async () => {
    const { w, request, transaction } = await loneMarkable(ANSWER_LOST);
    await markedAlone(w, transaction.id, await fakeRefOf(w, request.id));
    expect(await noticesOf(w)).not.toContain('payment_remittance');

    await createPaymentChecks(services(w)).run();
    await createPaymentChecks(services(w)).run();

    expect(await transactionOf(w, request.id)).toMatchObject({
      status: 'SUCCEEDED',
      providerStatus: 'AcceptedCreditSettlementCompleted',
    });
    expect((await noticesOf(w)).filter((kind) => kind === 'payment_remittance')).toHaveLength(1);
    // The second check found it queued, and queued none: never one refused by the index, its check failed.
    expect(lines('payment_check.failed')).toEqual([]);
    expect(await alertsOf(w)).toEqual([]);
  });

  it('says once that the bank’s word, kept from before the mark, says otherwise, and never emails the supplier', async () => {
    const { w, request, transaction } = await loneMarkable(REJECTED_UNPROVEN);
    expect(transaction).toMatchObject({ status: 'UNKNOWN', providerStatus: 'Rejected' });
    await markedAlone(w, transaction.id, await fakeRefOf(w, request.id));

    await createPaymentChecks(services(w)).run();
    await createPaymentChecks(services(w)).run();

    expect(await transactionOf(w, request.id)).toMatchObject({ status: 'SUCCEEDED' });
    expect(lines('payment_check.contradicts')).toEqual([
      expect.objectContaining({ transactionId: transaction.id, status: 'SUCCEEDED', bank: 'Rejected' }),
      expect.objectContaining({ transactionId: transaction.id, status: 'SUCCEEDED', bank: 'Rejected' }),
    ]);
    // Rejected without proof when the bank first said it, before the mark; the mark weighed against it once.
    expect(await alertsOf(w)).toEqual(['payment.rejected_unproven', 'payment.paid_contradicted']);
    expect(await noticesOf(w)).toEqual(['payment_paid_proposed', 'payment_marked_paid', 'payment_contradicted']);
  });

  it('says once that the partner’s payment the admins named isn’t this one, and emails no supplier', async () => {
    const { w, request, transaction } = await loneMarkable(ANSWER_LOST);
    await markedAlone(w, transaction.id, 'not-this-payment-1');

    await createPaymentChecks(services(w)).run();
    await createPaymentChecks(services(w)).run();

    expect(await transactionOf(w, request.id)).toMatchObject({
      status: 'SUCCEEDED',
      paymentInstructionRef: 'not-this-payment-1',
    });
    expect(await alertsOf(w)).toEqual(['payment.ref_mismatch']);
    expect(lines('payment_check.ref_mismatch')).toHaveLength(2);
    expect(await noticesOf(w)).toEqual(['payment_paid_proposed', 'payment_marked_paid', 'payment_contradicted']);
  });

  it('ends an open paid proposal when the bank’s answer settles the payment first, every admin told', async () => {
    const { w, request, transaction, first, second } = await markable(ANSWER_LOST);
    expect(transaction).toMatchObject({ status: 'UNKNOWN' });
    await proposed(first, transaction.id, await fakeRefOf(w, request.id));
    const challengeId = askedFor(await approving(second, transaction.id));
    await stepUp(second, challengeId);
    await createPaymentChecks(services(w)).run();

    expect(await confirmingApproval(second, transaction.id, challengeId)).toEqual(refused(409, 'PAYMENT_NOT_UNKNOWN'));
    expect(await transactionOf(w, request.id)).toMatchObject({ status: 'SUCCEEDED' });
    expect((await proposalEventsOf(w)).map(({ action, actorId }) => ({ action, actorId }))).toEqual([
      { action: 'paid_proposal.made', actorId: first.userId },
      { action: 'paid_proposal.ended', actorId: 'api' },
    ]);
    // Settled by the bank's own word: its supplier emailed as any payment the bank paid.
    expect(await noticesOf(w)).toEqual(['payment_paid_proposed', 'payment_remittance', 'payment_paid_ended']);
  });
});

describe('LP11 step-ups, refused, changing nothing', () => {
  it('SEC-HA-02 LP11 a step-up signed in with an app code: STEP_UP_FAILED, to propose and to confirm', async () => {
    const { w, request, transaction, first, second } = await markable();
    const partnerRef = await fakeRefOf(w, request.id);

    expect(await proposed(first, transaction.id, partnerRef, APP_CODE)).toEqual(refused(403, 'STEP_UP_FAILED'));
    await proposed(first, transaction.id, partnerRef);
    expect(await approved(second, transaction.id, APP_CODE)).toEqual(refused(403, 'STEP_UP_FAILED'));
    expect(await transactionOf(w, request.id)).toMatchObject({ status: 'UNKNOWN' });
    expect(await holdingsOf(w, request.id)).toEqual(HOLDS_AFTER.UNKNOWN);
  });

  it('SEC-HA-02 LP11 a step-up asked for another payment, reference or partner reference: STEP_UP_FAILED', async () => {
    const { w, request, transaction, first, other } = await markable(ANSWER_LOST, { andAnother: true });
    if (other === undefined) throw new Error('no other payment');
    const partnerRef = await fakeRefOf(w, request.id);
    const challengeId = askedFor(await proposing(first, transaction.id, partnerRef));
    await stepUp(first, challengeId);

    expect(await confirmingProposal(first, transaction.id, challengeId, partnerRef, 'BANK-PAID-00000')).toEqual(
      refused(403, 'STEP_UP_FAILED'),
    );
    expect(await confirmingProposal(first, transaction.id, challengeId, 'another-payment-2')).toEqual(
      refused(403, 'STEP_UP_FAILED'),
    );
    // Another organisation's payment, for this admin: none of theirs, before the step-up is ever read.
    expect(await confirmingProposal(first, other.transaction.id, challengeId, partnerRef)).toEqual(
      refused(404, 'NOT_FOUND'),
    );
    expect(await proposalEventsOf(w)).toEqual([]);
  });

  it('SEC-HA-02 LP11 a withdrawal confirmed with an app code: STEP_UP_FAILED, still open', async () => {
    const { w, request, transaction, first, second } = await markable();
    await proposed(first, transaction.id, await fakeRefOf(w, request.id));
    const challengeId = askedFor(await withdrawing(second, transaction.id));
    await stepUp(second, challengeId, APP_CODE);

    expect(await confirmingWithdrawal(second, transaction.id, challengeId)).toEqual(refused(403, 'STEP_UP_FAILED'));
    expect((await proposalEventsOf(w)).map(({ action }) => action)).toEqual(['paid_proposal.made']);
  });
});

describe('LP11 guards no caller is left to alone', () => {
  it('core’s proposeMark refuses a paid proposal with no partner reference, and a failure proposal with one', async () => {
    const { w, transaction } = await loneMarkable(REJECTED_UNPROVEN);
    const made = (table: typeof FAILURE_PROPOSALS | typeof PAID_PROPOSALS, partnerRef: string | null) =>
      withSignedStates(app, w.org, quiet(), (tx, states) =>
        proposeMark(
          tx,
          states,
          table,
          {
            orgId: w.org,
            id: ids.next(),
            transactionId: transaction.id,
            evidenceRef: EVIDENCE,
            partnerRef,
            proposedBy: w.admin.userId,
            createdAt: clock.now(),
          },
          { actor: { type: 'user', id: w.admin.userId }, details: {} },
        ),
      );

    await expect(made(PAID_PROPOSALS, null)).rejects.toThrow(RangeError);
    await expect(made(FAILURE_PROPOSALS, 'spare-tx-1')).rejects.toThrow(RangeError);
    expect(await proposalEventsOf(w)).toEqual([]);
  });

  it('core’s markPaid throws for a partner reference other than the one the payment holds, changing nothing', async () => {
    const { w, request, transaction } = await loneMarkable(REJECTED_UNPROVEN);
    expect(transaction.paymentInstructionRef).toBe(await fakeRefOf(w, request.id));

    await expect(
      withSignedStates(app, w.org, quiet(), (tx, states) =>
        markPaid(tx, states, createOutbox({ ids, clock, keys }), {
          orgId: w.org,
          transactionId: transaction.id,
          userId: w.admin.userId,
          details: { evidenceRef: EVIDENCE },
          partnerRef: 'another-payment-3',
          at: clock.now(),
        }),
      ),
    ).rejects.toThrow("A payment is marked paid only by the partner's reference it holds");
    expect(await transactionOf(w, request.id)).toMatchObject({ status: 'UNKNOWN' });
  });

  it('refuses, before anything is read, a paid mark with no partner reference, or a failed one with one', async () => {
    const { transaction, first } = await markable();

    await expect(
      paidMarks.propose(
        first,
        keyed(first, PAID_PROPOSE_OPERATION),
        transaction.id,
        { evidenceRef: EVIDENCE },
        CORRELATION,
      ),
    ).rejects.toThrow(RangeError);
    await expect(
      failedMarks.propose(
        first,
        keyed(first, PROPOSE_OPERATION),
        transaction.id,
        { evidenceRef: EVIDENCE, partnerRef: 'spare-tx-1' },
        CORRELATION,
      ),
    ).rejects.toThrow(RangeError);
  });

  it('leaves a payment not paid as it is when the partner answers ref_mismatch: no alert, no move', async () => {
    const { w, request, transaction } = await loneMarkable(REJECTED_UNPROVEN);
    const rail = { ...w.rail, getExecution: () => Promise.resolve({ kind: 'ref_mismatch' } as const) };

    await createPaymentChecks({ ...services(w), rail }).run();

    expect(await transactionOf(w, request.id)).toMatchObject({ status: transaction.status });
    expect(lines('payment_check.ref_mismatch')).toEqual([]);
    expect(await alertsOf(w)).not.toContain('payment.ref_mismatch');
  });
});

describe('LP11 a paid proposal in the request’s evidence (BR-16)', () => {
  it('carries the open paid proposal, and its events beside the payment’s', async () => {
    const { w, request, transaction, first } = await markable();
    const proposal = proposalIdOf(await proposed(first, transaction.id, await fakeRefOf(w, request.id)));
    const evidence = createSpendRequestEvidence({
      database: app,
      keys,
      ids,
      clock,
      logger: testLogger(),
      directory: undefined,
    });

    const read = await evidence.read(w.org, request.id, CORRELATION);

    if (read.outcome !== 'read') throw new Error(`not read: ${JSON.stringify(read)}`);
    expect(read.evidence.payment).toMatchObject({ reconciliation: { openProposalId: proposal } });
    expect(read.evidence.events.map(({ action }) => action)).toContain('paid_proposal.made');
  });
});

describe('LP11 review fix round (PR #837)', () => {
  /** The world's rail, its lookups answered by `answer` from the real one's, each asked reference kept. */
  const railAnswering = (w: World, answer: (real: ExecutionLookup, ref: PartnerExecutionRef) => ExecutionLookup) => {
    const asked: (string | undefined)[] = [];
    const rail = {
      ...w.rail,
      getExecution: async (ref: PartnerExecutionRef) => {
        asked.push(ref.partnerRef);
        return answer(await w.rail.getExecution(ref), ref);
      },
    };
    return { rail, asked };
  };

  /** A lone admin's payment, lost on the way back and marked paid by its own reference, the bank's credit not yet read. */
  async function markedLost() {
    const handed = await loneMarkable(ANSWER_LOST);
    const partnerRef = await fakeRefOf(handed.w, handed.request.id);
    await markedAlone(handed.w, handed.transaction.id, partnerRef);
    return { ...handed, partnerRef };
  }

  const notices = (w: World, kind: string) =>
    withTenant(
      app,
      w.org,
      async (tx) =>
        (
          await tx
            .selectFrom('notifications.outbox')
            .select('id')
            .where('org_id', '=', w.org)
            .where('kind', '=', kind)
            .execute()
        ).length,
    );

  const exceptions = async (w: World) => {
    const page = await createPaymentReads({ database: app, keys, ids, logger: testLogger() }).list(
      w.org,
      { after: null, limit: 50 },
      'exceptions',
      CORRELATION,
    );
    if (page.outcome === 'refused') throw new Error('exceptions refused');
    return page.payments.map(({ payment }) => payment.transaction.id);
  };

  it('ADR-006 §6: reads the paid mark (10) before the head (12), so a check noting new facts never waits on it holding the head', async () => {
    const { w, request } = await markedLost();
    const holder = await database.connect('owner');
    let checking: Promise<unknown> | undefined;
    try {
      await holder.query("select pg_catalog.set_config('app.org_id', $1, false)", [w.org]);
      await holder.query('begin');
      await holder.query('select id from transactions.paid_proposals where org_id = $1 for update', [w.org]);
      checking = createPaymentChecks(services(w)).run();
      await waitUntilQueued(database.as('admin'), 1);
      // The check waits at the mark holding nothing of the head: the organisation's head is free.
      const looker = await database.connect('owner');
      try {
        await looker.query("select pg_catalog.set_config('app.org_id', $1, false)", [w.org]);
        await expect(
          looker.query('select org_id from audit.heads where org_id = $1 for update nowait', [w.org]),
        ).resolves.toHaveLength(1);
      } finally {
        await looker.end();
      }
      await holder.query('commit');
    } finally {
      await holder.end();
    }
    await checking;

    // The bank's new facts noted on the paid payment, and its supplier's held email queued.
    expect(await transactionOf(w, request.id)).toMatchObject({
      status: 'SUCCEEDED',
      providerStatus: 'AcceptedCreditSettlementCompleted',
    });
    expect(await notices(w, 'payment_remittance')).toBe(1);
  });

  it('emails its admins once when the bank first goes back on a paid mark after it: paid_contradicted alone', async () => {
    const { w, transaction } = await markedLost();
    const { rail } = railAnswering(w, (real) =>
      real.kind === 'found'
        ? {
            kind: 'found',
            execution: {
              ...real.execution,
              providerStatus: 'Rejected',
              state: 'FAILED',
              noDebitProven: false,
              statusChangedAt: clock.now(),
            },
          }
        : real,
    );

    await createPaymentChecks({ ...services(w), rail }).run();
    await createPaymentChecks({ ...services(w), rail }).run();

    expect(await alertsOf(w)).toEqual(['payment.paid_contradicted']);
    expect(await notices(w, 'payment_contradicted')).toBe(1);
    expect(await notices(w, 'payment_remittance')).toBe(0);
    expect(await exceptions(w)).toContain(transaction.id);
  });

  it('refuses the approve, ask and confirm, when the payment holds another partner reference since: PARTNER_REF_MISMATCH', async () => {
    const { w, transaction, first, second } = await markable(ANSWER_LOST);
    expect(transaction.paymentInstructionRef).toBeNull();
    await proposed(first, transaction.id, 'named-by-admins-1');
    const challengeId = askedFor(await approving(second, transaction.id));
    await stepUp(second, challengeId);
    // The bank check notes a partner reference on the UNKNOWN payment in between.
    await withSignedStates(app, w.org, quiet(), (tx, states) =>
      noteTransactionFacts(
        tx,
        states,
        { orgId: w.org, id: transaction.id },
        {
          providerStatus: 'Pending',
          paymentInstructionRef: 'held-by-bank-1',
          rejectCode: null,
          providerChangedAt: clock.now(),
        },
        { actor: { type: 'system', id: 'api' }, details: { via: 'bank_check' } },
      ),
    );

    expect(await confirmingApproval(second, transaction.id, challengeId)).toEqual(refused(409, 'PARTNER_REF_MISMATCH'));
    expect(await approving(second, transaction.id)).toEqual(refused(409, 'PARTNER_REF_MISMATCH'));
    expect((await proposalEventsOf(w)).map(({ action }) => action)).toEqual(['paid_proposal.made']);
  });

  it('SEC-PTR-09 never sends the partner a reference written past the app: a row that doesn’t verify names none', async () => {
    const { w, transaction } = await markedLost();
    const owner = await tamperAsOwner(database, TRANSACTIONS, w.org);
    try {
      await owner.setColumn(transaction.id, 'payment_instruction_ref', 'forged-by-owner-1');
    } finally {
      await owner.end();
    }
    const { rail, asked } = railAnswering(w, (real) => real);

    await createPaymentChecks({ ...services(w), rail }).run();

    expect(asked).not.toContain('forged-by-owner-1');
    expect(asked).toEqual([undefined]);
  });

  it('leaves a settled payment as it is when the bank answers with another partner payment: no facts, no email, told once', async () => {
    const { w, request, transaction, partnerRef } = await markedLost();
    const { rail } = railAnswering(w, (real) =>
      real.kind === 'found'
        ? { kind: 'found', execution: { ...real.execution, paymentInstructionRef: 'swapped-1' } }
        : real,
    );

    await createPaymentChecks({ ...services(w), rail }).run();
    await createPaymentChecks({ ...services(w), rail }).run();

    expect(await transactionOf(w, request.id)).toMatchObject({
      status: 'SUCCEEDED',
      paymentInstructionRef: partnerRef,
    });
    expect(await notices(w, 'payment_remittance')).toBe(0);
    expect(await alertsOf(w)).toEqual(['payment.ref_mismatch']);
    expect(await exceptions(w)).toContain(transaction.id);
  });

  it('tells its admins once when the bank never agrees with a paid mark as its watch nears its end, and shows the email held', async () => {
    const { w, request, transaction } = await markedLost();
    const { rail } = railAnswering(w, () => ({ kind: 'not_found' }));
    const reads = createPaymentReads({ database: app, keys, ids, logger: testLogger() });

    await createPaymentChecks({ ...services(w), rail }).run();
    expect(await alertsOf(w)).toEqual([]);
    // Six and a half days past its last move as the database sealed it (this clock is two days ahead of it by the mark).
    clock.advanceBy(4.5 * DAY_MS);
    await createPaymentChecks({ ...services(w), rail }).run();
    await createPaymentChecks({ ...services(w), rail }).run();

    expect(await alertsOf(w)).toEqual(['payment.paid_unconfirmed']);
    expect(await notices(w, 'payment_paid_unconfirmed')).toBe(1);
    expect(lines('payment_check.paid_unconfirmed')).toHaveLength(1);
    expect(await exceptions(w)).toContain(transaction.id);
    expect(await reads.show(w.org, transaction.id, CORRELATION)).toMatchObject({ remittanceHeld: true });
    expect(await transactionOf(w, request.id)).toMatchObject({ status: 'SUCCEEDED' });

    // The bank agrees at last: the supplier emailed, and the payment leaves the exception list.
    await createPaymentChecks(services(w)).run();
    expect(await notices(w, 'payment_remittance')).toBe(1);
    expect(await exceptions(w)).not.toContain(transaction.id);
  });

  it('stays released once the outbox has swept the email: not held, off the exception list, never queued again', async () => {
    const { w, transaction } = await markedLost();
    const { rail } = railAnswering(w, () => ({ kind: 'not_found' }));
    const reads = createPaymentReads({ database: app, keys, ids, logger: testLogger() });
    // Six and a half days past its last move as sealed, the bank silent: told, and on the exception list.
    clock.advanceBy(4.5 * DAY_MS);
    await createPaymentChecks({ ...services(w), rail }).run();
    expect(await exceptions(w)).toContain(transaction.id);
    // The bank agrees: the email released, as sealed.
    await createPaymentChecks(services(w)).run();
    expect(await notices(w, 'payment_remittance')).toBe(1);
    // The outbox's sweep takes the sent email 30 days on (outbox.ts): its row gone.
    const sweeper = await database.connect('owner');
    try {
      await sweeper.query("delete from notifications.outbox where kind = 'payment_remittance' and about_id = $1", [
        transaction.id,
      ]);
    } finally {
      await sweeper.end();
    }

    await createPaymentChecks(services(w)).run();

    expect(await notices(w, 'payment_remittance')).toBe(0);
    expect(await reads.show(w.org, transaction.id, CORRELATION)).toMatchObject({ remittanceHeld: false });
    expect(await exceptions(w)).not.toContain(transaction.id);
    const released = await withTenant(app, w.org, (tx) =>
      tx.selectFrom('audit.events').select('id').where('action', '=', 'payment.remittance_released').execute(),
    );
    expect(released).toHaveLength(1);
  });

  it('shows no held email once the bank agreed and the supplier was emailed', async () => {
    const { w, transaction } = await markedLost();
    const reads = createPaymentReads({ database: app, keys, ids, logger: testLogger() });
    expect(await reads.show(w.org, transaction.id, CORRELATION)).toMatchObject({ remittanceHeld: true });

    await createPaymentChecks(services(w)).run();

    expect(await reads.show(w.org, transaction.id, CORRELATION)).toMatchObject({ remittanceHeld: false });
    expect(await exceptions(w)).not.toContain(transaction.id);
    // Its watch nearly over, the bank having agreed: nothing to tell.
    clock.advanceBy(4.5 * DAY_MS);
    await createPaymentChecks(services(w)).run();
    expect(await alertsOf(w)).toEqual([]);
  });

  it('raises the alarm for a payment an admin marked paid whose confirmed proposal is gone past the app', async () => {
    const { w, request, transaction } = await markedLost();
    const owner = await tamperAsOwner(database, PAID_PROPOSALS, w.org);
    try {
      await owner.query('delete from transactions.paid_proposals where org_id = $1 and transaction_id = $2', [
        w.org,
        transaction.id,
      ]);
    } finally {
      await owner.end();
    }

    await createPaymentChecks(services(w)).run();

    const holds = await withTenant(app, w.org, (tx) =>
      tx.selectFrom('audit.events').select('id').where('action', '=', 'integrity_hold.set').execute(),
    );
    expect(holds).toHaveLength(1);
    expect(await notices(w, 'payment_remittance')).toBe(0);
    // Nothing applied on a mark that can't be believed: the bank's word not noted, the check failed.
    expect(await transactionOf(w, request.id)).toMatchObject({ status: 'SUCCEEDED', providerStatus: null });
    expect(lines('payment_check.failed')).toHaveLength(1);
  });
});

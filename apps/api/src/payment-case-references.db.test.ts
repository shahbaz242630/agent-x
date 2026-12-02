// Phase 5 slice 5E2 (LP9, BR-17): an admin adds the payment partner's case
// reference for a refund or dispute, through the use case the route calls, on
// the real migrated schema as the app role. It is kept as a sealed event about
// the payment, and read back on the payment's history and details and in its
// spend request's evidence; at most 20 a payment; any status; only an admin;
// another organisation's payment, or none, NOT_FOUND; a payment that can't be
// believed INTEGRITY_FAILED. Its key answers its own replay. The route's
// answers are payment-case-references.test.ts.
import { createAuditTrail, type SignedStates, withSignedStates } from '@agentx/core/modules/audit';
import { createOutbox } from '@agentx/core/modules/notifications';
import { PAYMENT_ALERT_SUBJECT } from '@agentx/core/modules/outcomes';
import { changeHandoffPause, createPlatformChain } from '@agentx/core/modules/platform-controls';
import { uaeBlockOf } from '@agentx/core/modules/providers';
import { TRANSACTIONS } from '@agentx/core/modules/transactions';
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
import { ALLOWED, handoffWorld, type HandoffWorldTables } from './handoff-world.helper.test.ts';
import { createMandateRegistry, type MandateRegistry } from './mandate-registry.ts';
import { keys, type Member, refused, type World } from './mandate-world.helper.test.ts';
import {
  CASE_REFERENCE_ACTION,
  CASE_REFERENCE_OPERATION,
  caseReferencesOf,
  createPaymentCaseReferences,
  MOST_CASE_REFERENCES,
  type PaymentCaseReferences,
} from './payment-case-references.ts';
import { createPaymentReads, type PaymentReads } from './payment-reads.ts';
import { createRailHealth } from './rail-health.ts';
import { createSpendRequestDecisions, type SpendRequestDecisions } from './spend-request-decisions.ts';
import { createSpendRequestEvidence } from './spend-request-evidence.ts';
import { spendWorld } from './spend-world.helper.test.ts';

const server = inject('postgres');
let database: TestDatabase;
let app: Database<HandoffWorldTables>;
let operator: Database<HandoffWorldTables>;

const ids = new SequentialIds(0x5e20_0000_0000);
const chain = createPlatformChain({ keys, ids: new SequentialIds(0x5e21_0000_0000) });
const CORRELATION = '0199a0f0-0000-7000-8000-0000000005e2';
const CASE = 'SPARE-DSP/2026-0042';
const PAUSER = { type: 'system', id: 'operator' } as const;

let clock: FixedClock;
let registry: MandateRegistry;
let decisions: SpendRequestDecisions;
let cases: PaymentCaseReferences;
let reads: PaymentReads;

const shared = spendWorld({
  app: () => app,
  clock: () => clock,
  ids,
  name: 'case-references',
  registry: () => registry,
  decisions: () => decisions,
});
const { ask, member, keyed } = shared;
const { ready, paymentOf } = handoffWorld({
  app: () => app,
  clock: () => clock,
  ids,
  registry: () => registry,
  shared,
});

const handoffOf = (w: World) =>
  createHandoff({
    list: () => Promise.resolve([w.org]),
    database: app,
    outbox: createOutbox({ ids, clock, keys }),
    rail: w.rail,
    keys,
    ids,
    clock,
    logger: testLogger(),
    health: createRailHealth({ clock, logger: testLogger() }),
    databaseGate: handoffDatabaseGate(6),
  });

/** A payment of the world handed off, and an admin of its organisation. */
async function handedOff() {
  const { w, acting } = await ready();
  const request = await ask(acting, w, { amount: ALLOWED() });
  await handoffOf(w).run();
  const payment = await paymentOf(w, request.id);
  if (typeof payment.transaction !== 'object') throw new Error('no transaction');
  return { w, request, transactionId: payment.transaction.id, admin: await member(w.org, 'admin') };
}

let keyCount = 0;
const adding = (who: Member, paymentId: string, caseRef = CASE, key?: string) => {
  keyCount += 1;
  return cases.add(
    who,
    keyed(who, CASE_REFERENCE_OPERATION, key ?? `case-${String(keyCount)}`),
    paymentId,
    caseRef,
    CORRELATION,
  );
};

/** The payment's case-reference events, oldest first, with their actor and details. */
const eventsOf = (w: World, transactionId: string) =>
  withTenant(app, w.org, async (tx) =>
    (
      await tx
        .selectFrom('audit.events')
        .select(['action', 'actor_id', 'details'])
        .where('subject_type', '=', PAYMENT_ALERT_SUBJECT)
        .where('subject_id', '=', transactionId)
        .where('action', '=', CASE_REFERENCE_ACTION)
        .orderBy('seq')
        .execute()
    ).map(({ actor_id, details }) => ({ actorId: actor_id, details: JSON.parse(details) as Record<string, unknown> })),
  );

beforeAll(async () => {
  database = await createTestDatabase(server, { schema: 'migrated' });
  app = createDatabase<HandoffWorldTables>({ ...database.connection('app'), maxConnections: 6 }, testLogger());
  operator = createDatabase<HandoffWorldTables>(
    { ...database.connection('operator'), maxConnections: 2 },
    testLogger(),
  );
  await operator
    .transaction()
    .execute((tx) =>
      changeHandoffPause(
        tx,
        { chain, keys, logger: testLogger() },
        { paused: false, reason: 'TEST-5E2', actor: PAUSER, release: 'r-test', run: null },
      ),
    );
});

afterAll(async () => {
  await app.destroy();
  await operator.destroy();
  await database.drop();
});

beforeEach(() => {
  clock = new FixedClock(new Date());
  const logger = testLogger(new LogCapture());
  registry = createMandateRegistry({ database: app, keys, ids, clock, logger });
  decisions = createSpendRequestDecisions({
    database: app,
    outbox: createOutbox({ ids, clock, keys }),
    keys,
    ids,
    clock,
    logger,
  });
  cases = createPaymentCaseReferences({ database: app, keys, ids, logger });
  reads = createPaymentReads({ database: app, keys, ids, logger, blockOf: uaeBlockOf });
});

describe("an admin adds the payment partner's case reference to a payment (5E2, LP9)", () => {
  it('keeps it as a sealed event about the payment, shown on its details, its history and its evidence', async () => {
    const { w, request, transactionId, admin } = await handedOff();

    expect(await adding(admin, transactionId)).toEqual({ outcome: 'added', paymentId: transactionId, caseRef: CASE });
    expect(await adding(admin, transactionId, 'LEAN-REF-77')).toMatchObject({ outcome: 'added' });

    expect(await eventsOf(w, transactionId)).toEqual([
      { actorId: admin.userId, details: { caseRef: CASE } },
      { actorId: admin.userId, details: { caseRef: 'LEAN-REF-77' } },
    ]);
    const found = await reads.show(w.org, transactionId, CORRELATION);
    if (found.outcome !== 'found') throw new Error('not found');
    expect(found.caseRefs).toEqual([CASE, 'LEAN-REF-77']);
    expect(found.timeline.filter(({ what }) => what === CASE_REFERENCE_ACTION)).toEqual([
      expect.objectContaining({ caseRef: CASE, by: { type: 'user', id: admin.userId } }),
      expect.objectContaining({ caseRef: 'LEAN-REF-77' }),
    ]);
    const evidence = await createSpendRequestEvidence({
      database: app,
      keys,
      ids,
      clock,
      logger: testLogger(),
      directory: undefined,
    }).read(w.org, request.id, CORRELATION);
    if (evidence.outcome !== 'read') throw new Error('not read');
    expect(evidence.evidence.payment?.reconciliation.caseRefs).toEqual([CASE, 'LEAN-REF-77']);
  });

  it('shows none on a payment with none', async () => {
    const { w, transactionId } = await handedOff();

    const found = await reads.show(w.org, transactionId, CORRELATION);

    expect(found).toMatchObject({ outcome: 'found', caseRefs: [] });
  });

  it('keeps at most 20 a payment: the next CASE_REFERENCES_FULL, nothing kept', async () => {
    const { w, transactionId, admin } = await handedOff();
    for (let at = 0; at < MOST_CASE_REFERENCES; at += 1) {
      expect(await adding(admin, transactionId, `CASE-${String(at).padStart(3, '0')}`)).toMatchObject({
        outcome: 'added',
      });
    }

    expect(await adding(admin, transactionId, 'CASE-ONE-TOO-MANY')).toEqual(refused(409, 'CASE_REFERENCES_FULL'));
    expect(await eventsOf(w, transactionId)).toHaveLength(MOST_CASE_REFERENCES);
  });

  it('holds the cap however many come at once: two for the last place queue at the head, the second counts the first', async () => {
    const { w, transactionId, admin } = await handedOff();
    for (let at = 0; at < MOST_CASE_REFERENCES - 1; at += 1) {
      await adding(admin, transactionId, `CASE-${String(at).padStart(3, '0')}`);
    }
    // The head held elsewhere, so both reach it before either commits: forced, never left to chance (S51).
    const holder = await database.connect('owner');
    await holder.query("select pg_catalog.set_config('app.org_id', $1, false)", [w.org]);
    await holder.query('begin');
    await holder.query('select org_id from audit.heads where org_id = $1 for update', [w.org]);
    const both = Promise.all([
      adding(admin, transactionId, 'CASE-LAST-A', 'key-a'),
      adding(admin, transactionId, 'CASE-LAST-B', 'key-b'),
    ]);
    await waitUntilQueued(database.as('admin'), 2);
    await holder.query('commit');
    await holder.end();

    const answers = await both;
    expect(answers.filter((one) => 'outcome' in one && one.outcome === 'added')).toHaveLength(1);
    expect(answers).toContainEqual(refused(409, 'CASE_REFERENCES_FULL'));
    expect(await eventsOf(w, transactionId)).toHaveLength(MOST_CASE_REFERENCES);
  });

  it('reads only text case references, and refuses to count a history that can’t be believed', async () => {
    const { w, transactionId } = await handedOff();
    await withTenant(app, w.org, (tx) =>
      createAuditTrail({ keys, ids }).record(tx, w.org, {
        actor: { type: 'system', id: 'api' },
        action: CASE_REFERENCE_ACTION,
        subject: { type: PAYMENT_ALERT_SUBJECT, id: transactionId, version: 1 },
        details: { caseRef: 7 },
      }),
    );
    const tampered = { historyOf: () => Promise.resolve({ outcome: 'tampered' }) } as unknown as SignedStates;

    expect(
      await withSignedStates(app, w.org, { keys, ids, logger: testLogger() }, (tx, states) =>
        caseReferencesOf(tx, states, w.org, transactionId),
      ),
    ).toEqual([]);
    expect(await caseReferencesOf(null as never, tampered, w.org, transactionId)).toBe('tampered');
  });

  it('answers its key’s replay as the first, keeping one', async () => {
    const { w, transactionId, admin } = await handedOff();

    const first = await adding(admin, transactionId, CASE, 'same-key');
    const again = await adding(admin, transactionId, CASE, 'same-key');

    expect(again).toEqual(first);
    expect(await eventsOf(w, transactionId)).toHaveLength(1);
  });

  it('refuses anyone but an admin, and a payment not of the organisation or none: nothing kept', async () => {
    const { w, transactionId } = await handedOff();
    const other = await handedOff();
    for (const role of ['approver', 'developer', 'viewer'] as const) {
      expect(await adding(await member(w.org, role), transactionId)).toEqual(refused(403, 'FORBIDDEN'));
    }

    expect(await adding(other.admin, transactionId)).toEqual(refused(404, 'NOT_FOUND'));
    expect(await adding(other.admin, '0199a0f0-0000-7000-8000-00000000dead')).toEqual(refused(404, 'NOT_FOUND'));
    expect(await eventsOf(w, transactionId)).toEqual([]);
  });

  it('refuses a payment whose record can’t be believed: INTEGRITY_FAILED, nothing kept', async () => {
    const { w, transactionId, admin } = await handedOff();
    const owner = await tamperAsOwner(database, TRANSACTIONS, w.org);
    try {
      await owner.stripSeals(transactionId);
    } finally {
      await owner.end();
    }

    expect(await adding(admin, transactionId)).toEqual(refused(503, 'INTEGRITY_FAILED'));
    expect(await eventsOf(w, transactionId)).toEqual([]);
  });
});

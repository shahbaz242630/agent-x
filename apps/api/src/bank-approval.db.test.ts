// Phase 5 slice 5B3c (plan F2, P5-5; BR-13, BR-14): the agent and the team
// are told a request waits for the business's bank to approve its supplier,
// against Postgres on the migrated schema as the app role. A request still
// headed to the bank, under a listed consent (0124) that doesn't name its
// supplier's payee, carries PAYEE_NEEDS_BANK_APPROVAL on its decision, the
// decision's replay, the agent's read and the team's read in full; its
// decision and reasons stay as sealed, and the notice goes once the business
// approves a consent naming the payee, with nothing sealed changed. A consent
// naming it, an open one, none kept, and a request ended say nothing. The
// routes' answers are spend-requests.test.ts, spend-request-reads.test.ts and
// mcp.test.ts; the hand-off's own wait is handoff.db.test.ts.
import { withSignedStates } from '@agentx/core/modules/audit';
import { createOutbox } from '@agentx/core/modules/notifications';
import { requestOf } from '@agentx/core/modules/spend-requests';
import { createDatabase, type Database } from '@agentx/platform/db';
import {
  createTestDatabase,
  FixedClock,
  LogCapture,
  SequentialIds,
  type TestDatabase,
  testLogger,
} from '@agentx/testing';
import { afterAll, beforeAll, beforeEach, describe, expect, inject, it } from 'vitest';

import { bankApprovalIn } from './bank-approval.ts';
import { ALLOWED, handoffWorld, type HandoffWorldTables, payeeRefOf, SMALL } from './handoff-world.helper.test.ts';
import { createMandateRegistry, type MandateRegistry } from './mandate-registry.ts';
import { AED, keys, type World } from './mandate-world.helper.test.ts';
import { createSpendRequestDecisions, type SpendRequestDecisions } from './spend-request-decisions.ts';
import { createSpendRequestReads, type SpendRequestReads } from './spend-request-reads.ts';
import { spendWorld } from './spend-world.helper.test.ts';

const server = inject('postgres');
let database: TestDatabase;
let app: Database<HandoffWorldTables>;

const ids = new SequentialIds(0x5b3c_0000_0000);
const CORRELATION = '0199a0f0-0000-7000-8000-000000005b3c';
const WAITS = ['PAYEE_NEEDS_BANK_APPROVAL'];
/** A consent the business approved at its bank listing another payee alone. */
const OTHERS_ONLY = { kind: 'listed', limit: 10, beneficiaryRefs: ['fake-beneficiary-other'] } as const;

let clock: FixedClock;
let registry: MandateRegistry;
let decisions: SpendRequestDecisions;
let reads: SpendRequestReads;
let capture: LogCapture;

const shared = spendWorld({
  app: () => app,
  clock: () => clock,
  ids,
  name: 'bank-approval',
  registry: () => registry,
  decisions: () => decisions,
});
const { ask, decide, quiet } = shared;
const { ready, consentNow } = handoffWorld({
  app: () => app,
  clock: () => clock,
  ids,
  registry: () => registry,
  shared,
});

/** What each answer about the request says of the bank: its decision's, the agent's read and the team's. */
async function noticesOf(w: World, agentId: string, requestId: string) {
  const own = await reads.ofAgent(w.org, agentId, requestId, CORRELATION);
  const shown = await reads.show(w.org, requestId, CORRELATION);
  if (own.outcome !== 'found' || shown.outcome !== 'found') throw new Error('the request was not found');
  return { own: own.notices, shown: shown.notices };
}

/** The request's sealed record as its signed state holds it. */
const sealedOf = (w: World, id: string) =>
  withSignedStates(app, w.org, quiet(), async (tx, states) => {
    const read = await requestOf(tx, states, { orgId: w.org, id });
    if (read.outcome !== 'found') throw new Error(`not found: ${read.outcome}`);
    return { status: read.request.status, decision: read.request.decision, reasons: read.request.reasons };
  });

beforeAll(async () => {
  database = await createTestDatabase(server, { schema: 'migrated' });
  app = createDatabase<HandoffWorldTables>({ ...database.connection('app'), maxConnections: 4 }, testLogger());
});

afterAll(async () => {
  await app.destroy();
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
  reads = createSpendRequestReads({ database: app, keys, ids, logger });
});

describe('a request whose supplier the business’s bank has yet to approve says so (5B3c; BR-13, BR-14)', () => {
  it('tells the agent at its decision, on its replay and on every read, its decision as sealed; gone once approved', async () => {
    const { w, acting } = await ready();
    await consentNow(w, 'fake-consent-listed-others', OTHERS_ONLY);

    const decided = await decide(acting, w, { amount: ALLOWED(), orderReference: 'INV-5B3C' }, 'bank-approval-once');
    const replayed = await decide(acting, w, { amount: ALLOWED(), orderReference: 'INV-5B3C' }, 'bank-approval-once');

    expect(decided).toMatchObject({ outcome: 'decided', request: { status: 'APPROVED' }, notices: WAITS });
    if (decided.outcome !== 'decided') throw new Error('not decided');
    expect(replayed).toMatchObject({ outcome: 'decided', request: { id: decided.request.id }, notices: WAITS });
    expect(await noticesOf(w, acting.agentId, decided.request.id)).toEqual({ own: WAITS, shown: WAITS });
    // A wait, not a denial: the decision and its reasons stay as sealed, with no notice written into them.
    const sealed = await sealedOf(w, decided.request.id);
    expect(sealed).toEqual({ status: 'APPROVED', decision: 'ALLOW', reasons: [] });

    // The business approves a consent naming the payee: the notice goes, nothing sealed changed.
    await consentNow(w, 'fake-consent-listed-named', {
      kind: 'listed',
      limit: 2,
      beneficiaryRefs: [payeeRefOf(w), 'fake-beneficiary-other'],
    });
    expect(await noticesOf(w, acting.agentId, decided.request.id)).toEqual({ own: [], shown: [] });
    expect(await sealedOf(w, decided.request.id)).toEqual(sealed);
  });

  it('tells it of one waiting for a person too: approved, it would wait for the bank', async () => {
    const { w, acting } = await ready();
    await consentNow(w, 'fake-consent-listed-person', OTHERS_ONLY);

    const waiting = await decide(acting, w, { amount: AED(150_000n) });

    expect(waiting).toMatchObject({ request: { status: 'APPROVAL_REQUIRED' }, notices: WAITS });
  });

  it('says nothing under an open consent, or with none kept: the hand-off makes no early check then', async () => {
    const { w, acting } = await ready();
    await consentNow(w, 'fake-consent-open', { kind: 'open' });
    const open = await decide(acting, w, { amount: ALLOWED() });
    expect(open).toMatchObject({ request: { status: 'APPROVED' }, notices: [] });

    await consentNow(w, 'fake-consent-listed-gone', OTHERS_ONLY);
    await database
      .as('admin')
      .query(
        "delete from funding_sources.consent_payees where org_id = $1 and consent_id = 'fake-consent-listed-gone'",
        [w.org],
      );
    const request = await ask(acting, w, { amount: ALLOWED() });
    expect(await noticesOf(w, acting.agentId, request.id)).toEqual({ own: [], shown: [] });
  });

  it('says nothing of a request ended: denied for a supplier the organisation doesn’t have', async () => {
    const { w, acting } = await ready();
    await consentNow(w, 'fake-consent-listed-denied', OTHERS_ONLY);

    const denied = await decide(acting, w, { supplierId: ids.next() });

    expect(denied).toMatchObject({ request: { status: 'DENIED' }, notices: [] });
  });

  it('says nothing of a request ended for the very supplier the bank has yet to approve: a duplicate order denied', async () => {
    const { w, acting } = await ready();
    await consentNow(w, 'fake-consent-listed-duplicate', OTHERS_ONLY);
    const first = await decide(acting, w, { amount: ALLOWED(), orderReference: 'INV-5B3C-TWICE' });

    const again = await decide(acting, w, { amount: ALLOWED(), orderReference: 'INV-5B3C-TWICE' });

    expect(first).toMatchObject({ request: { status: 'APPROVED' }, notices: WAITS });
    expect(again).toMatchObject({ request: { status: 'DENIED' }, notices: [] });
    if (again.outcome !== 'decided') throw new Error('not decided');
    expect(await noticesOf(w, acting.agentId, again.request.id)).toEqual({ own: [], shown: [] });
  });
});

describe('a decision under a listed consent: its notice read after it commits, never in the supplier’s lock (4D2d)', () => {
  /** The trips the latest decision made, in all and from the supplier's lock to its commit. */
  const tripsOfLast = () => {
    const line = capture
      .lines()
      .filter(({ event }) => event === 'spend_request.decided')
      .at(-1);
    return { trips: line?.trips, inLock: (line?.trips as number) - (line?.supplierLockTrip as number) + 1 };
  };

  it('opens one transaction under an open consent; under a listed one the same trips inside the lock, then reads its notice', async () => {
    const { w, acting } = await ready();
    let opened = 0;
    // The same pool, each transaction it opens counted (as spend-request-decisions.db.test.ts's 4D2d P4).
    const counted = new Proxy(app, {
      get: (target, name): unknown => {
        if (name === 'transaction') opened += 1;
        const value = Reflect.get(target, name, target) as unknown;
        return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value;
      },
    });
    decisions = createSpendRequestDecisions({
      database: counted,
      outbox: createOutbox({ ids, clock, keys }),
      keys,
      ids,
      clock,
      logger: testLogger(capture),
    });
    /** A decision of SMALL, with the transactions it opened and its trips. */
    const decided = async () => {
      const before = opened;
      const answer = await decide(acting, w, { amount: SMALL() });
      return { answer, transactions: opened - before, trips: tripsOfLast() };
    };
    await consentNow(w, 'fake-consent-open-trips', { kind: 'open' });
    await decided();
    const open = await decided();

    await consentNow(w, 'fake-consent-listed-trips', OTHERS_ONLY);
    const listed = await decided();

    // Under an open consent: its one transaction, and no notice read.
    expect(open).toMatchObject({ answer: { notices: [] }, transactions: 1 });
    // Under a listed one: the same trips, in all and inside the supplier's lock, then its notice read after, timed.
    expect(listed).toMatchObject({ answer: { request: { status: 'APPROVED' }, notices: WAITS }, transactions: 2 });
    expect(listed.trips).toEqual(open.trips);
    expect(capture.lines().filter(({ event }) => event === 'spend_request.notices_read')).toEqual([
      expect.objectContaining({ level: 'info', durationMs: expect.any(Number) as unknown }),
    ]);
  });
});

describe('the notice read alone (bankApprovalIn)', () => {
  const noticeIn = (w: World, request: { supplierId: string; fundingSourceId: string }) =>
    withSignedStates(app, w.org, quiet(), (tx, states) =>
      bankApprovalIn(tx, states, w.org, { id: ids.next(), status: 'APPROVED', ...request }),
    );

  it('says nothing for a source or supplier not found, or a supplier with no payee yet (it waits for one first)', async () => {
    const { w } = await ready();
    await consentNow(w, 'fake-consent-listed-alone', OTHERS_ONLY);
    const [first = '', second = ''] = w.suppliers;

    expect(await noticeIn(w, { supplierId: first, fundingSourceId: w.source })).toEqual(WAITS);
    expect(await noticeIn(w, { supplierId: first, fundingSourceId: ids.next() })).toEqual([]);
    expect(await noticeIn(w, { supplierId: ids.next(), fundingSourceId: w.source })).toEqual([]);
    expect(await noticeIn(w, { supplierId: second, fundingSourceId: w.source })).toEqual([]);
  });
});

// Phase 4 B4: the hand-off, on the real migrated schema as the app role
// (PRD §5.3, §6, §11; ADR-007 §6–§10, §14; BR-11–BR-14; partner decisions
// 1–3, S135; PL-46). An approved request is handed to the world's own fake
// partner once, after its authority is checked again: HANDED_OFF, one signed
// instruction naming the payee of the supplier's verified version in force,
// one transaction moved by the partner's answer (each of the fake's fils
// outcomes, decision 5), its holdings still held. A second run, or two at
// once, makes nothing more (SEC-DP-01). Paused by the platform, held for
// integrity, a stop chosen to pause, a frozen organisation or a payee not yet
// registered: it waits, then goes once the way is clear (SEC-AV-01). A stop
// chosen to cancel, or the payee changed, denies it now with its holdings
// freed (payee substitution, SEC-PAY-01); its key ended at once since its
// approval denies it (`AGENT_KEY_ENDED`, SEC-AG-12/13). A cancel holding the
// request is waited for, and wins (SEC-DP-12); a pause taken during Tx A is
// waited for, and holds it. Once handed off it is never voided (the in-flight
// rule). Failures are logged and the run goes on: the partner's unexpected
// error (UNKNOWN, never resent), an answer that can't be recorded (its
// transaction changed past the app: never logged as handed off), a request
// that can't be believed, a list that can't be read. Phase 4 D1 (PL-38):
// random batches handed off by runs racing each other, some runs dying
// before their answer is recorded, a sweep between: whatever order they go
// in, each request is sent once, makes one instruction and one transaction,
// and one left waiting is marked UNKNOWN, never sent again. Phase 4 C3:
// what it holds follows its payment (spent, blocked while unknown, given back
// after a proven failure), refused past the app (0060) and alarmed by the
// holdings check where it gets past.
import { AGENT_KEYS, AGENTS } from '@agentx/core/modules/agents';
import { checkStatesWith, createAuditTrail, holdOrganisation, withSignedStates } from '@agentx/core/modules/audit';
import { INSTRUCTIONS } from '@agentx/core/modules/instructions';
import { MANDATE_VERSIONS } from '@agentx/core/modules/mandates';
import { createOutbox } from '@agentx/core/modules/notifications';
import { addTradeLicence, ORGANIZATIONS } from '@agentx/core/modules/organizations';
import { changeHandoffPause, createPlatformChain } from '@agentx/core/modules/platform-controls';
import { type FakeRail, type PaymentExecution, RailUnavailable, uaeBlockOf } from '@agentx/core/modules/providers';
import {
  APPROVAL_HORIZON_MS,
  approveRequest,
  cancelRequest,
  expireRequest,
  requestOf,
  SPEND_REQUESTS,
  voidPendingOf,
  voidRequest,
} from '@agentx/core/modules/spend-requests';
import {
  REMITTANCE_SETTINGS,
  remittanceOf,
  setRemittance,
  SUPPLIER_VERSIONS,
  supplierOf,
  SUPPLIERS,
} from '@agentx/core/modules/suppliers';
import { lockHoldingsOf, settleHoldings } from '@agentx/core/modules/outcomes';
import { DEFAULT_TIME_ZONE, periodOf } from '@agentx/core/shared-kernel';
import {
  consentInFlight,
  moveTransaction,
  noteTransactionFacts,
  type ProviderFacts,
  type TransactionEvent,
  TRANSACTIONS,
  transactionOf,
} from '@agentx/core/modules/transactions';
import {
  type Anchor,
  type AnchorLog,
  type AnchorStore,
  type Chain,
  CHAIN_START,
  createAnchorLog,
  createDigestLog,
  type DigestLog,
  createMemoryAnchorStore,
  signAnchor,
} from '@agentx/platform/audit-chain';
import { createDatabase, type Database, TenantContextError, withTenant } from '@agentx/platform/db';
import {
  createTestDatabase,
  FixedClock,
  LogCapture,
  type SavedRow,
  SequentialIds,
  tamperAsOwner,
  type TestClient,
  type TestDatabase,
  testLogger,
  waitUntilQueued,
  within,
  createFakeWriteOnceStore,
  type FakeWriteOnceStore,
} from '@agentx/testing';
import fc from 'fast-check';
import { afterAll, beforeAll, beforeEach, describe, expect, inject, it, vi } from 'vitest';

import { createAnchorCheck } from './anchor-check.ts';
import type { Gate } from './fair-lanes.ts';
import { BLOCK_HOLD_MS, createHandoff, HEARTBEAT_STALE_MS, QUEUE_STALE_MS, handoffDatabaseGate } from './handoff.ts';
import {
  ALLOWED,
  handoffWorld,
  type HandoffWorldTables,
  HOLDS_AFTER,
  payeeRefOf,
  SMALL,
} from './handoff-world.helper.test.ts';
import { heartbeatChecks } from './health.ts';
import { createHoldingsCheck } from './holdings-check.ts';
import { createMandateRegistry, type MandateRegistry } from './mandate-registry.ts';
import { AED, keys, OPERATOR, type World } from './mandate-world.helper.test.ts';
import { alertAdmins, blockDetails } from './payment-alerts.ts';
import { createRailHealth } from './rail-health.ts';
import { createRemittances } from './remittances.ts';
import { authorityOf, createRequestVoids } from './request-voids.ts';
import { createSpendRequestDecisions, type SpendRequestDecisions } from './spend-request-decisions.ts';
import { spendWorld } from './spend-world.helper.test.ts';
import { choiceDetails, SUSPENDS } from './suspensions.ts';

type Tables = HandoffWorldTables;

const server = inject('postgres');
let database: TestDatabase;
let app: Database<Tables>;
/** The operator's own role (PL-57), the one that moves the hand-off pause. */
let operator: Database<Tables>;

const ids = new SequentialIds(0xb4a0_0000_0000);
const chain = createPlatformChain({ keys, ids: new SequentialIds(0xb4b0_0000_0000) });

let clock: FixedClock;
const HOUR = 3_600_000;
let capture: LogCapture;
let registry: MandateRegistry;
let decisions: SpendRequestDecisions;

const shared = spendWorld({
  app: () => app,
  clock: () => clock,
  ids,
  name: 'handoff',
  registry: () => registry,
  decisions: () => decisions,
});
const { quiet, ask, statusOf, holdingsOf, spentOf, signed, moved, STOPS, mandateIdOf } = shared;
const { ready, paymentOf, alertsOf, consentNow } = handoffWorld({
  app: () => app,
  clock: () => clock,
  ids,
  registry: () => registry,
  shared,
});

const lines = (event: string) => capture.lines().filter((line) => line.event === event);

/** The requests the world's admins were told were stopped before the bank (B4b, 0059), by their IDs. */
const stoppedToldOf = (w: World) =>
  withTenant(app, w.org, async (tx) =>
    (
      await tx
        // A global table (0021): the world's own organisation's notices alone.
        .selectFrom('notifications.outbox')
        .select('about_id')
        .where('org_id', '=', w.org)
        .where('kind', '=', 'spend_request_stopped')
        .where('recipient_user_id', 'is', null)
        .orderBy('id')
        .execute()
    ).map(({ about_id }) => about_id),
  );

/** How Tx A is given its anchors (H11): the store, and what anchors a chain it finds none for. */
type Anchoring = NonNullable<Parameters<typeof createHandoff>[0]['anchoring']>;

/** The job over the world alone, paying through `rail` (the world's own fake unless given), comparing anchors if given. */
const handoffOf = (w: World, rail: FakeRail = w.rail, list = () => Promise.resolve([w.org]), anchoring?: Anchoring) =>
  createHandoff({
    ...(anchoring === undefined ? {} : { anchoring }),
    list,
    database: app,
    outbox: createOutbox({ ids, clock, keys }),
    rail,
    keys,
    ids,
    clock,
    logger: testLogger(capture),
    health: createRailHealth({ clock, logger: testLogger(capture) }),
    databaseGate: handoffDatabaseGate(6),
  });

/** The platform's hand-off pause moved in the caller's transaction, as the operator's command moves it (B1). */
const pauseIn = (tx: Parameters<typeof changeHandoffPause>[0], paused: boolean) =>
  changeHandoffPause(
    tx,
    { chain, keys, logger: testLogger() },
    { paused, reason: 'TEST-B4', actor: { type: 'system', id: 'operator' }, release: 'r-test', run: null },
  );

/** The platform's hand-off pause moved, in a transaction of its own. */
const pauseMoved = (paused: boolean) => operator.transaction().execute((tx) => pauseIn(tx, paused));

/** The world's rail, every submission counted. */
function counted(w: World): { rail: FakeRail; submitted: () => number } {
  let submitted = 0;
  return {
    rail: {
      ...w.rail,
      submitApprovedIntent: (intent) => {
        submitted += 1;
        return w.rail.submitApprovedIntent(intent);
      },
    },
    submitted: () => submitted,
  };
}

beforeAll(async () => {
  database = await createTestDatabase(server, { schema: 'migrated' });
  app = createDatabase<Tables>({ ...database.connection('app'), maxConnections: 6 }, testLogger());
  operator = createDatabase<Tables>({ ...database.connection('operator'), maxConnections: 2 }, testLogger());
  // Born paused (ADR-014 §4): resumed for these tests, as the operator would once B4 is live.
  await pauseMoved(false);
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
});

describe('an approved request handed to the partner once (B4)', () => {
  it('hands it off: HANDED_OFF, one instruction with the verified payee, its transaction moved, its holdings held', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED(), orderReference: 'INV-B4-1' });
    expect(request.status).toBe('APPROVED');

    await handoffOf(w).run();

    expect(await statusOf(w, request.id)).toBe('HANDED_OFF');
    expect(await holdingsOf(w, request.id)).toEqual({ reservation: 'HELD', released: false });
    const payment = await paymentOf(w, request.id);
    expect(payment).toMatchObject({
      instruction: {
        spendRequestId: request.id,
        route: 'push',
        routeReason: 'mandate_source_push_rail',
        fundingSourceId: w.source,
        partner: 'fake',
        partnerLegalEntityId: 'FAKE-NOT-REGULATED',
        accountConsentId: w.state.accountConsentId,
        beneficiaryRef: payeeRefOf(w),
        amountMinor: 50_000n,
        currency: 'AED',
      },
      transactions: 1,
      // Pending at the partner at once (rail map §4).
      transaction: { status: 'PROCESSING', providerStatus: 'Pending', rejectCode: null },
    });
    const events = await shared.eventsAbout(w.org, request.id, SPEND_REQUESTS.subject);
    expect(events.slice(-2).map((event) => [event.action, event.actorType])).toEqual([
      ['spend_request.made_ready', 'system'],
      ['spend_request.handed_off', 'system'],
    ]);
    expect(lines('handoff.handed_off')).toEqual([
      expect.objectContaining({ requestId: request.id, answer: 'accepted' }),
    ]);
  });

  it.each([
    ['declined (.01): FAILED with the rail’s code', 1n, { status: 'FAILED', rejectCode: 'AANI.AM04' }],
    ['the answer lost (.02): UNKNOWN, never resent', 2n, { status: 'UNKNOWN', rejectCode: null }],
    ['the rail’s 409 (.03): UNKNOWN, never resent', 3n, { status: 'UNKNOWN', rejectCode: null }],
    ['rejected after the debit (.04): under way at first', 4n, { status: 'PROCESSING', rejectCode: null }],
  ] as const)(
    'SEC-DP-02 records the fake’s answer, run again making nothing more: %s',
    async (_name, fils, transaction) => {
      const { w, acting } = await ready();
      const request = await ask(acting, w, { amount: ALLOWED(fils) });
      const { rail, submitted } = counted(w);

      await handoffOf(w, rail).run();
      await handoffOf(w, rail).run();

      expect(await statusOf(w, request.id)).toBe('HANDED_OFF');
      expect(await paymentOf(w, request.id)).toMatchObject({ transactions: 1, transaction });
      // Once, whatever it answered: an answer not known is never resent (ADR-007 §10).
      expect(submitted()).toBe(1);
      // Its holdings follow its payment (C3): released only after a proven refusal, blocked while unknown.
      expect(await holdingsOf(w, request.id)).toEqual(HOLDS_AFTER[transaction.status]);
    },
  );

  it('makes one instruction and calls the partner once, though two runs reach the request at once (forced, SEC-DP-01)', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const { rail, submitted } = counted(w);
    const { promise: held, resolve: holding } = Promise.withResolvers<undefined>();
    const { promise: gate, resolve: open } = Promise.withResolvers<undefined>();
    // The request (level 8) held, so both runs' Tx A queue on it, then go as one lets go.
    const holder = signed(w, async (tx) => {
      await tx
        .selectFrom('spend_requests.requests')
        .select('id')
        .where('id', '=', request.id)
        .forNoKeyUpdate()
        .execute();
      holding(undefined);
      await gate;
    });
    await held;
    const runs = within(20_000, Promise.all([handoffOf(w, rail).run(), handoffOf(w, rail).run()]), 'the runs');
    await waitUntilQueued(database.as('admin'), 2);
    open(undefined);
    await holder;
    await runs;

    expect(await statusOf(w, request.id)).toBe('HANDED_OFF');
    expect(await paymentOf(w, request.id)).toMatchObject({ transactions: 1 });
    expect(submitted()).toBe(1);
    expect(lines('handoff.failed')).toEqual([]);
  });

  it('takes one left INSTRUCTION_READY by anything else, so it is never stranded', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const key = { orgId: w.org, id: request.id };
    await signed(w, async (tx, states) => {
      await requestOf(tx, states, key, 'change');
      await states.changeStatus(tx, SPEND_REQUESTS, key, 'make_ready', {
        actor: OPERATOR,
        action: 'spend_request.made_ready',
        details: {},
      });
    });
    expect(await statusOf(w, request.id)).toBe('INSTRUCTION_READY');

    await handoffOf(w).run();

    expect(await statusOf(w, request.id)).toBe('HANDED_OFF');
    const events = await shared.eventsAbout(w.org, request.id, SPEND_REQUESTS.subject);
    expect(events.filter(({ action }) => action === 'spend_request.made_ready')).toHaveLength(1);
  });

  it('pages past requests left waiting, so a younger one still goes in the same run', async () => {
    const { w, acting } = await ready();
    // Older, to the supplier with no payee yet: it waits.
    const stuck = await ask(acting, w, { amount: ALLOWED(), supplierId: w.suppliers[1] ?? '' });
    const younger = await ask(acting, w, { amount: ALLOWED() });

    await createHandoff({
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
      page: 1,
    }).run();

    expect(await statusOf(w, stuck.id)).toBe('APPROVED');
    expect(await statusOf(w, younger.id)).toBe('HANDED_OFF');
  });

  it('leaves a request waiting for approval, and every one not approved, alone', async () => {
    const { w, acting } = await ready();
    const waiting = await ask(acting, w);
    expect(waiting.status).toBe('APPROVAL_REQUIRED');

    await handoffOf(w).run();

    expect(await statusOf(w, waiting.id)).toBe('APPROVAL_REQUIRED');
    expect(await paymentOf(w, waiting.id)).toEqual({ instruction: 'missing' });
  });

  it('stops between requests once the signal is aborted', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const stopping = new AbortController();
    stopping.abort();

    await handoffOf(w).run(stopping.signal);

    expect(await statusOf(w, request.id)).toBe('APPROVED');
  });

  it('puts the organisation’s trade licence standing then on the intent, or none when none is set (5B3c, P5-6)', async () => {
    const { w, acting } = await ready();
    const sent: (string | null | undefined)[] = [];
    const rail: FakeRail = {
      ...w.rail,
      submitApprovedIntent: (intent) => {
        sent.push(intent.payerTradeLicence);
        return w.rail.submitApprovedIntent(intent);
      },
    };
    const job = handoffOf(w, rail);
    const licence = (text: string, minutes: number) =>
      withTenant(app, w.org, (tx) =>
        addTradeLicence(tx, w.org, {
          id: ids.next(),
          licence: text,
          setBy: w.admin.userId,
          setAt: new Date(clock.now().getTime() + minutes * 60_000),
        }),
      );

    await ask(acting, w, { amount: SMALL() });
    await job.run();
    await licence('CN-1234567', 0);
    await licence('CN-7654321', 1);
    await ask(acting, w, { amount: SMALL() });
    await job.run();

    // The newest version, as the bank receives it (the fake keeps it on its payment: fake-payments.test.ts).
    expect(sent).toEqual([null, 'CN-7654321']);
  });
});

describe('the way not clear: the request waits, then goes once (SEC-AV-01, ADR-007 §14)', () => {
  it('waits, never sent, for a payee its listed consent doesn’t name; goes once the bank approves one that does (5B)', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    await consentNow(w, 'fake-consent-listed-others', {
      kind: 'listed',
      limit: 10,
      beneficiaryRefs: ['fake-beneficiary-other'],
    });
    const { rail, submitted } = counted(w);
    const job = handoffOf(w, rail);

    await job.run();
    await job.run();

    expect(await statusOf(w, request.id)).toBe('APPROVED');
    expect(await paymentOf(w, request.id)).toEqual({ instruction: 'missing' });
    expect(submitted()).toBe(0);
    // Said once while it waits (gate H5), and no one told: waiting is no stop.
    expect(lines('handoff.waiting')).toEqual([
      expect.objectContaining({ requestId: request.id, why: 'bank_approval' }),
    ]);
    // Its money kept while it waits: reserved, never released.
    expect(await holdingsOf(w, request.id)).toEqual({ reservation: 'HELD', released: false });
    expect(await stoppedToldOf(w)).toEqual([]);

    // The business approves a consent that covers it (here open, as some banks offer): it goes, once.
    await consentNow(w, 'fake-consent-open', { kind: 'open' });
    await job.run();
    expect(await statusOf(w, request.id)).toBe('HANDED_OFF');
    expect(submitted()).toBe(1);
  });

  /** Past a block's day, as the hold reads it: from when the refusal was sealed (Postgres's clock), a little after the test's start. */
  const PAST_THE_HOLD = BLOCK_HOLD_MS + 60_000;

  /** A rail whose first hand-off the bank refuses with this code, the rest as the fake answers them (5E3). */
  function refusedFirst(w: World, code: string): { rail: FakeRail; submitted: () => number } {
    let submitted = 0;
    return {
      rail: {
        ...w.rail,
        submitApprovedIntent: (intent) => {
          submitted += 1;
          return submitted === 1 ? Promise.resolve({ kind: 'refused', code }) : w.rail.submitApprovedIntent(intent);
        },
      },
      submitted: () => submitted,
    };
  }

  it('never hands off to a payee the bank blocked: the next to it waits, never sent, its money held (5E3, BR-13)', async () => {
    const { w, acting } = await ready();
    const { rail, submitted } = refusedFirst(w, 'AANI.AC07');
    const job = handoffOf(w, rail);
    const first = await ask(acting, w, { amount: SMALL() });
    await job.run();
    expect(await paymentOf(w, first.id)).toMatchObject({ transaction: { status: 'FAILED', rejectCode: 'AANI.AC07' } });

    const second = await ask(acting, w, { amount: SMALL(7n) });
    await job.run();
    clock.advanceBy(BLOCK_HOLD_MS * 2);
    await job.run();

    // Not a hold that runs out: it waits for the supplier's new details (a new payee reference has no refusal).
    expect(await statusOf(w, second.id)).toBe('APPROVED');
    expect(submitted()).toBe(1);
    expect(lines('handoff.waiting')).toEqual([expect.objectContaining({ requestId: second.id, why: 'payee_blocked' })]);
    expect(await holdingsOf(w, second.id)).toEqual({ reservation: 'HELD', released: false });
  });

  it.each([
    ['the business’s own account', 'Consent.AccountTemporarilyBlocked', 'payer_blocked'],
    ['an account the bank didn’t say whose', 'AANI.AC06', 'payee_blocked'],
  ])('holds a day after the bank blocked %s, then lets one try (5E3, BR-13)', async (_, code, why) => {
    const { w, acting } = await ready();
    const { rail, submitted } = refusedFirst(w, code);
    const job = handoffOf(w, rail);
    await ask(acting, w, { amount: SMALL() });
    await job.run();
    const second = await ask(acting, w, { amount: SMALL(7n) });

    await job.run();
    expect(await statusOf(w, second.id)).toBe('APPROVED');
    expect(lines('handoff.waiting')).toEqual([expect.objectContaining({ requestId: second.id, why })]);

    clock.advanceBy(PAST_THE_HOLD);
    await job.run();
    expect(await statusOf(w, second.id)).toBe('HANDED_OFF');
    expect(submitted()).toBe(2);
  });

  /**
   * The bank's later word on a payment whose answer was lost, as the bank check records it: rejected with this code,
   * kept beside its UNKNOWN, and its block sealed for its admins (payment-checks.ts).
   */
  const rejectedLater = async (w: World, requestId: string, rejectCode: string) => {
    const id = await transactionIdOf(w, requestId);
    const payment = await paymentOf(w, requestId);
    if (!('transaction' in payment) || typeof payment.instruction === 'string') throw new Error('no payment');
    const block = uaeBlockOf(rejectCode);
    await withSignedStates(app, w.org, quiet(), async (tx, states) => {
      await noteTransactionFacts(
        tx,
        states,
        { orgId: w.org, id },
        { providerStatus: 'Rejected', paymentInstructionRef: null, rejectCode, providerChangedAt: null },
        { actor: { type: 'system', id: 'api' }, details: { via: 'test' } },
      );
      if (block === null) return;
      await alertAdmins(
        tx,
        { keys, ids, outbox: createOutbox({ ids, clock, keys }) },
        { orgId: w.org, transactionId: id, alert: 'blocked', details: blockDetails(block, payment.instruction) },
      );
    });
  };

  /** A rail whose first hand-off's answer is lost (UNKNOWN), its second refused with this code if any, the rest the fake's. */
  function lostThen(w: World, second?: string): { rail: FakeRail; submitted: () => number } {
    let submitted = 0;
    return {
      rail: {
        ...w.rail,
        submitApprovedIntent: (intent) => {
          submitted += 1;
          if (submitted === 1) return Promise.reject(new RailUnavailable());
          if (submitted === 2 && second !== undefined) return Promise.resolve({ kind: 'refused', code: second });
          return w.rail.submitApprovedIntent(intent);
        },
      },
      submitted: () => submitted,
    };
  }

  it.each([
    ['a payment to it still at the bank', undefined],
    ['a newer refusal for another reason', 'AANI.AM04'],
  ])('never lets %s hide a payee block the bank gave an older one (5E3, BR-13)', async (_, second) => {
    const { w, acting } = await ready();
    const { rail, submitted } = lostThen(w, second);
    const job = handoffOf(w, rail);
    const older = await ask(acting, w, { amount: SMALL() });
    await job.run();
    await ask(acting, w, { amount: SMALL(7n) });
    await job.run();
    expect(submitted()).toBe(2);
    // The bank check finds the older one's word at last: refused, the supplier's account closed.
    await rejectedLater(w, older.id, 'AANI.AC07');

    const third = await ask(acting, w, { amount: SMALL(9n) });
    await job.run();

    expect(await statusOf(w, third.id)).toBe('APPROVED');
    expect(submitted()).toBe(2);
    expect(lines('handoff.waiting')).toEqual([expect.objectContaining({ requestId: third.id, why: 'payee_blocked' })]);
  });

  it('never counts a lost answer from before the block as the one trying: the day over, one goes (5E3, BR-13)', async () => {
    const { w, acting } = await ready();
    const { rail, submitted } = lostThen(w, 'Consent.AccountTemporarilyBlocked');
    const job = handoffOf(w, rail);
    const lost = await ask(acting, w, { amount: SMALL() });
    await job.run();
    await ask(acting, w, { amount: SMALL(7n) });
    await job.run();
    expect(await paymentOf(w, lost.id)).toMatchObject({ transaction: { status: 'UNKNOWN', rejectCode: null } });
    const third = await ask(acting, w, { amount: SMALL(9n) });
    await job.run();
    expect(await statusOf(w, third.id)).toBe('APPROVED');

    clock.advanceBy(PAST_THE_HOLD);
    await job.run();

    expect(await statusOf(w, third.id)).toBe('HANDED_OFF');
    expect(submitted()).toBe(3);
  });

  it('lets one try once the day is over, the rest waiting while it is under way (5E3, BR-13)', async () => {
    const { w, acting } = await ready();
    const { rail, submitted } = refusedFirst(w, 'Consent.AccountTemporarilyBlocked');
    const job = handoffOf(w, rail);
    await ask(acting, w, { amount: SMALL() });
    await job.run();
    const waiting = [await ask(acting, w, { amount: SMALL(7n) }), await ask(acting, w, { amount: SMALL(9n) })];
    await job.run();
    expect(submitted()).toBe(1);

    clock.advanceBy(PAST_THE_HOLD);
    await job.run();
    await job.run();

    const statuses = await Promise.all(waiting.map(({ id }) => statusOf(w, id)));
    expect(statuses.toSorted()).toEqual(['APPROVED', 'HANDED_OFF']);
    expect(submitted()).toBe(2);
  });

  it.each([
    ['a compliance check, about that one payment', 'AANI.ScreeningRejected'],
    ['a plain failure', 'AANI.AM04'],
  ])('holds nothing after a refusal for %s (5E3)', async (_, code) => {
    const { w, acting } = await ready();
    const { rail, submitted } = refusedFirst(w, code);
    const job = handoffOf(w, rail);
    await ask(acting, w, { amount: SMALL() });
    await job.run();
    const second = await ask(acting, w, { amount: SMALL(7n) });

    await job.run();

    expect(await statusOf(w, second.id)).toBe('HANDED_OFF');
    expect(submitted()).toBe(2);
  });

  /** A rail with no idempotency key (5D, Spare's), whose first hand-off's answer is lost: UNKNOWN, no partner reference. */
  function keyless(w: World, idempotentSubmission = false): { rail: FakeRail; submitted: () => number } {
    let submitted = 0;
    return {
      rail: {
        ...w.rail,
        capabilities: async () => ({ ...(await w.rail.capabilities()), idempotentSubmission }),
        submitApprovedIntent: (intent) => {
          submitted += 1;
          return submitted === 1 ? Promise.reject(new RailUnavailable()) : w.rail.submitApprovedIntent(intent);
        },
      },
      submitted: () => submitted,
    };
  }

  it('waits, never sent, while an earlier payment alike on its consent has no known answer, on a rail with no key (5D, P5-3)', async () => {
    const { w, acting } = await ready();
    const { rail, submitted } = keyless(w);
    const job = handoffOf(w, rail);
    const first = await ask(acting, w, { amount: SMALL() });
    await job.run();
    const lost = await paymentOf(w, first.id);
    expect(lost).toMatchObject({ transaction: { status: 'UNKNOWN', paymentInstructionRef: null } });

    const second = await ask(acting, w, { amount: SMALL() });
    await job.run();
    await job.run();

    expect(await statusOf(w, second.id)).toBe('APPROVED');
    expect(await paymentOf(w, second.id)).toEqual({ instruction: 'missing' });
    expect(submitted()).toBe(1);
    expect(lines('handoff.waiting')).toEqual([
      expect.objectContaining({ requestId: second.id, why: 'alike_in_flight' }),
    ]);
    expect(await holdingsOf(w, second.id)).toEqual({ reservation: 'HELD', released: false });

    // The bank check finds the first (its reference learned, still UNKNOWN): no longer in flight, the second goes, once.
    const transactionId = (lost as { transaction: { id: string } }).transaction.id;
    await withSignedStates(app, w.org, quiet(), (tx, states) =>
      noteTransactionFacts(
        tx,
        states,
        { orgId: w.org, id: transactionId },
        { providerStatus: 'Pending', paymentInstructionRef: 'PI-FOUND-1', rejectCode: null, providerChangedAt: null },
        { actor: { type: 'system', id: 'api' }, details: { via: 'test' } },
      ),
    );
    await job.run();
    expect(await statusOf(w, second.id)).toBe('HANDED_OFF');
    expect(submitted()).toBe(2);
  });

  it('goes beside an unknown one on its consent for another amount: only a payment alike could be mistaken for it (5D, partner S227)', async () => {
    const { w, acting } = await ready();
    const { rail, submitted } = keyless(w);
    const job = handoffOf(w, rail);
    const first = await ask(acting, w, { amount: SMALL() });
    await job.run();
    expect(await paymentOf(w, first.id)).toMatchObject({
      transaction: { status: 'UNKNOWN', paymentInstructionRef: null },
    });

    const other = await ask(acting, w, { amount: SMALL(1n) });
    await job.run();

    expect(await statusOf(w, other.id)).toBe('HANDED_OFF');
    expect(submitted()).toBe(2);
    expect(lines('handoff.waiting')).toEqual([]);
  });

  it('counts a payment in flight on its consent while its answer is unknown, and only one alike (5D, consentInFlight)', async () => {
    const { w, acting } = await ready();
    const answer = Promise.withResolvers<Awaited<ReturnType<FakeRail['submitApprovedIntent']>>>();
    let consent = '';
    let payee = '';
    const rail: FakeRail = {
      ...w.rail,
      submitApprovedIntent: (intent) => {
        consent = intent.accountConsentId;
        payee = intent.beneficiaryRef;
        return answer.promise;
      },
    };
    const inFlight = (consentId: string, beneficiaryRef = payee, amountMinor = SMALL().minor) =>
      withSignedStates(app, w.org, quiet(), (tx, states) =>
        consentInFlight(tx, states, w.org, { consentId, beneficiaryRef, amountMinor }),
      );
    const first = await ask(acting, w, { amount: SMALL() });
    const run = handoffOf(w, rail).run();
    await vi.waitFor(() => {
      expect(consent).not.toBe('');
    });

    // Sent, its answer not back: SUBMISSION_PENDING, on its consent alone.
    expect(await inFlight(consent)).toBe(true);
    expect(await inFlight('another-consent')).toBe(false);
    expect(await inFlight(consent, 'another-payee')).toBe(false);
    expect(await inFlight(consent, payee, SMALL(1n).minor)).toBe(false);

    // Refused with proof nothing was made (FAILED): settled, no longer in flight.
    answer.resolve({ kind: 'refused', code: 'AANI.AC04' });
    await run;
    expect(await paymentOf(w, first.id)).toMatchObject({ transaction: { status: 'FAILED' } });
    expect(await inFlight(consent)).toBe(false);

    // Accepted (under way, the partner's reference learned): not in flight either.
    const second = await ask(acting, w, { amount: SMALL() });
    await handoffOf(w).run();
    expect(await paymentOf(w, second.id)).toMatchObject({ transaction: { status: 'PROCESSING' } });
    expect(await inFlight(consent)).toBe(false);
  });

  it('goes beside an unknown one on its consent where the rail takes our key: no wait, no lock (5D)', async () => {
    const { w, acting } = await ready();
    const { rail, submitted } = keyless(w, true);
    const job = handoffOf(w, rail);
    const first = await ask(acting, w, { amount: SMALL() });
    await job.run();
    const second = await ask(acting, w, { amount: SMALL() });
    await job.run();

    expect(await paymentOf(w, first.id)).toMatchObject({ transaction: { status: 'UNKNOWN' } });
    expect(await statusOf(w, second.id)).toBe('HANDED_OFF');
    expect(submitted()).toBe(2);
    expect(lines('handoff.waiting')).toEqual([]);
  });

  it('goes for a payee its listed consent names: the guard narrows to the list, never to every listed consent (5B)', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const [named] = await database
      .as('admin')
      .query<{ beneficiary_ref: string }>(
        'select beneficiary_ref from suppliers.supplier_versions where org_id = $1 and beneficiary_ref is not null',
        [w.org],
      );
    if (named === undefined) throw new Error('the world has no payee');
    await consentNow(w, 'fake-consent-listed-named', {
      kind: 'listed',
      limit: 2,
      beneficiaryRefs: [named.beneficiary_ref, 'fake-beneficiary-other'],
    });
    const { rail, submitted } = counted(w);

    await handoffOf(w, rail).run();

    expect(await statusOf(w, request.id)).toBe('HANDED_OFF');
    expect(submitted()).toBe(1);
  });

  it('is voided at the approval horizon while it waits for the bank, its money given back (AT13d, 5B)', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    await consentNow(w, 'fake-consent-listed-never', {
      kind: 'listed',
      limit: 1,
      beneficiaryRefs: ['fake-beneficiary-other'],
    });
    const { rail, submitted } = counted(w);
    const job = handoffOf(w, rail);
    await job.run();
    expect(await statusOf(w, request.id)).toBe('APPROVED');

    clock.advanceBy(APPROVAL_HORIZON_MS + 60 * 60_000);
    await job.run();

    expect(await statusOf(w, request.id)).toBe('DENIED');
    expect(await holdingsOf(w, request.id)).toEqual({ reservation: 'RELEASED', released: true });
    expect(submitted()).toBe(0);
  });

  it('goes with no early check when no consent payees are kept, a row deleted past the app included: the bank decides (5B)', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    await consentNow(w, 'fake-consent-listed-gone', {
      kind: 'listed',
      limit: 1,
      beneficiaryRefs: ['fake-beneficiary-other'],
    });
    await database
      .as('admin')
      .query(
        "delete from funding_sources.consent_payees where org_id = $1 and consent_id = 'fake-consent-listed-gone'",
        [w.org],
      );
    const { rail, submitted } = counted(w);

    await handoffOf(w, rail).run();

    // Sent: the fake bank holds its consent (it was never told of the listed one here), as a real bank would refuse.
    expect(await statusOf(w, request.id)).toBe('HANDED_OFF');
    expect(submitted()).toBe(1);
  });

  it('SEC-AV-02 waits while the platform is paused, no request read; goes on resume, re-checked', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const job = handoffOf(w);
    await pauseMoved(true);
    try {
      await job.run();
      await job.run();
      expect(await statusOf(w, request.id)).toBe('APPROVED');
      // Read once a run, said once while it holds: no request read, none said waiting (gate H5).
      expect(lines('handoff.held')).toEqual([expect.objectContaining({ why: 'pause_paused' })]);
      expect(lines('handoff.waiting')).toEqual([]);
      // Waiting is no stop: no one is told.
      expect(await stoppedToldOf(w)).toEqual([]);
    } finally {
      await pauseMoved(false);
    }

    await job.run();

    expect(await statusOf(w, request.id)).toBe('HANDED_OFF');
    expect(lines('handoff.running')).toEqual([expect.objectContaining({ why: 'none' })]);
  });

  it('hands nothing off while the pause can’t be read, says so in plain words, and goes once it can (gate H5)', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    // The run's first transaction is its read of the pause: that one fails.
    let first = true;
    const unreadable = new Proxy(app, {
      get(target, name, receiver) {
        if (name === 'transaction' && first) {
          first = false;
          return () => {
            throw new Error('the pause is unreadable');
          };
        }
        const value: unknown = Reflect.get(target, name, receiver);
        return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value;
      },
    });
    const job = createHandoff({
      list: () => Promise.resolve([w.org]),
      database: unreadable,
      outbox: createOutbox({ ids, clock, keys }),
      rail: w.rail,
      keys,
      ids,
      clock,
      logger: testLogger(capture),
      health: createRailHealth({ clock, logger: testLogger(capture) }),
      databaseGate: handoffDatabaseGate(6),
    });

    await job.run();
    expect(await statusOf(w, request.id)).toBe('APPROVED');
    expect(lines('handoff.pause_unread')).toHaveLength(1);
    expect(lines('handoff.held')).toEqual([expect.objectContaining({ why: 'pause_unread' })]);

    await job.run();
    expect(await statusOf(w, request.id)).toBe('HANDED_OFF');
  });

  it('waits for a pause being taken as the run starts, at its first read of the pause, and holds the request (forced)', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const { promise: held, resolve: holding } = Promise.withResolvers<undefined>();
    const { promise: gate, resolve: open } = Promise.withResolvers<undefined>();
    // The operator's pause holds the row (level 1) until it commits.
    const pausing = operator.transaction().execute(async (tx) => {
      await pauseIn(tx, true);
      holding(undefined);
      await gate;
    });
    await held;
    try {
      const running = within(20_000, handoffOf(w).run(), 'the run');
      await waitUntilQueued(database.as('admin'), 1);
      open(undefined);
      await pausing;
      await running;

      expect(await statusOf(w, request.id)).toBe('APPROVED');
      expect(await paymentOf(w, request.id)).toEqual({ instruction: 'missing' });
    } finally {
      open(undefined);
      await pausing;
      await pauseMoved(false);
    }
  });

  /**
   * The run's first read saw nothing held; then, as the run lists its organisations, `stop` takes its change in a
   * transaction held open, so only Tx A's own locked read can see it. Tx A must queue behind it (FOR SHARE), and once it
   * commits, leave the request waiting with `why`: a plain read would see the row as it was and pay.
   */
  async function stoppedInsideTxA(
    take: (w: World, hold: (change: () => Promise<unknown>) => Promise<void>) => Promise<unknown>,
    why: string,
  ) {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const { rail, submitted } = counted(w);
    const { promise: held, resolve: holding } = Promise.withResolvers<undefined>();
    const { promise: gate, resolve: open } = Promise.withResolvers<undefined>();
    let stopping: Promise<unknown> | undefined;
    const hold = async (change: () => Promise<unknown>) => {
      await change();
      holding(undefined);
      await gate;
    };
    const list = async () => {
      // Once: the run's sweep lists again, and a second stop would only be refused.
      stopping ??= take(w, hold);
      await held;
      return [w.org];
    };
    try {
      const running = within(20_000, handoffOf(w, rail, list).run(), 'the run');
      await held;
      await waitUntilQueued(database.as('admin'), 1);
      open(undefined);
      await stopping;
      await running;

      expect(await statusOf(w, request.id)).toBe('APPROVED');
      expect(await paymentOf(w, request.id)).toEqual({ instruction: 'missing' });
      expect(submitted()).toBe(0);
      // Past the run's first read (nothing held there), so it was Tx A that saw it.
      expect(lines('handoff.held')).toEqual([]);
      expect(lines('handoff.waiting')).toEqual([expect.objectContaining({ requestId: request.id, why })]);
    } finally {
      open(undefined);
      await stopping;
    }
  }

  it('SEC-AV-02 waits for a pause taken once the run is past its first read, queued in Tx A, and holds the request (forced)', async () => {
    try {
      await stoppedInsideTxA(
        (_w, hold) => operator.transaction().execute((tx) => hold(() => pauseIn(tx, true))),
        'pause_paused',
      );
    } finally {
      await pauseMoved(false);
    }
  });

  it('SEC-AV-01 waits for a freeze taken once the run is past its first read, queued on the organisation in Tx A (forced)', async () => {
    await stoppedInsideTxA(
      (w, hold) =>
        signed(w, (tx, states) =>
          hold(() =>
            states.changeStatus(tx, ORGANIZATIONS, { orgId: w.org, id: w.org }, 'freeze', {
              actor: OPERATOR,
              action: SUSPENDS.organization.action,
              details: choiceDetails('pause'),
            }),
          ),
        ),
      'organization',
    );
  });

  it('holds at its own Tx A a request reached after a pause taken mid-run, ending the organisation’s turn', async () => {
    const { w, acting } = await ready();
    const first = await ask(acting, w, { amount: SMALL() });
    const second = await ask(acting, w, { amount: SMALL() });
    // The run read the pause as running at its start: taken as the first is at the bank, only Tx A can see it.
    const rail: FakeRail = {
      ...w.rail,
      submitApprovedIntent: async (intent) => {
        await pauseMoved(true);
        return w.rail.submitApprovedIntent(intent);
      },
    };
    try {
      await createHandoff({
        list: () => Promise.resolve([w.org]),
        database: app,
        outbox: createOutbox({ ids, clock, keys }),
        rail,
        keys,
        ids,
        clock,
        logger: testLogger(capture),
        health: createRailHealth({ clock, logger: testLogger(capture) }),
        databaseGate: handoffDatabaseGate(6),
        limits: { total: 1, perOrganisation: 1 },
      }).run();
    } finally {
      await pauseMoved(false);
    }

    expect(await statusOf(w, first.id)).toBe('HANDED_OFF');
    expect(await statusOf(w, second.id)).toBe('APPROVED');
    expect(lines('handoff.waiting')).toEqual([expect.objectContaining({ requestId: second.id, why: 'pause_paused' })]);
  });

  it('waits on a hold left waiting by any process, a forged row included, with nothing in the log: never a payment', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    await database
      .as('app')
      .query(
        "insert into directory.holds_waiting (org_id, subject_type, object_id, reason) values ($1, 'agent', $2, 'seal')",
        [w.org, w.org],
      );

    await handoffOf(w).run();

    expect(await statusOf(w, request.id)).toBe('APPROVED');
    expect(lines('handoff.waiting')).toEqual([
      expect.objectContaining({ requestId: request.id, why: 'hold_tampered' }),
    ]);
    expect(await paymentOf(w, request.id)).toEqual({ instruction: 'missing' });
  });

  it('waits while the organisation is on its integrity hold', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    await holdOrganisation(app, w.org, quiet(), 'test');

    await handoffOf(w).run();

    expect(await statusOf(w, request.id)).toBe('APPROVED');
    expect(lines('handoff.waiting')).toEqual([expect.objectContaining({ requestId: request.id, why: 'hold_held' })]);
    expect(await paymentOf(w, request.id)).toEqual({ instruction: 'missing' });
  });

  it.each([
    ['the organisation frozen', 'organization', 'organization'],
    ['the agent suspended', 'agent', 'agent'],
    ['the mandate suspended', 'mandate', 'mandate'],
    ['the supplier suspended', 'supplier', 'supplier'],
  ] as const)('waits while %s chosen to pause, and goes once lifted', async (_name, which, why) => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const mandateId = await mandateIdOf(w);
    await moved(w, mandateId, which, 'pause');
    const job = handoffOf(w);

    await job.run();
    await job.run();
    expect(await statusOf(w, request.id)).toBe('APPROVED');
    // Said once a reason, not every run it still waits (gate H5).
    expect(lines('handoff.waiting')).toEqual([expect.objectContaining({ requestId: request.id, why })]);

    await moved(w, mandateId, which, 'resume');
    await job.run();
    expect(await statusOf(w, request.id)).toBe('HANDED_OFF');
  });

  it('waits while the source is suspended by the partner', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    await STOPS['the source suspended by the partner'](w);

    await handoffOf(w).run();

    expect(await statusOf(w, request.id)).toBe('APPROVED');
    expect(lines('handoff.waiting')).toEqual([expect.objectContaining({ requestId: request.id, why: 'source' })]);
  });

  it('says a waiting request again when what it waits for changes, and once it waits again after a hold (gate H5)', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const mandateId = await mandateIdOf(w);
    const job = handoffOf(w);
    await moved(w, mandateId, 'agent', 'pause');
    await job.run();
    await moved(w, mandateId, 'organization', 'pause');
    await job.run();
    await job.run();

    expect(lines('handoff.waiting').map(({ why }) => why)).toEqual(['agent', 'organization,agent']);

    // Held a run by the platform: its reason kept, never said again for it.
    await pauseMoved(true);
    try {
      await job.run();
    } finally {
      await pauseMoved(false);
    }
    await job.run();
    expect(lines('handoff.waiting')).toHaveLength(2);
    expect(await statusOf(w, request.id)).toBe('APPROVED');
  });

  it('waits for a supplier with no payee registered yet', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED(), supplierId: w.suppliers[1] ?? '' });

    await handoffOf(w).run();

    expect(await statusOf(w, request.id)).toBe('APPROVED');
    expect(lines('handoff.waiting')).toEqual([expect.objectContaining({ requestId: request.id, why: 'payee' })]);
  });
});

describe('authority withdrawn since the approval: denied now, its holdings freed (decision 3, PL-46)', () => {
  it.each([
    ['the mandate superseded', 'MANDATE_NOT_IN_FORCE'],
    ['the agent suspended', 'AGENT_SUSPENDED'],
    // Payee substitution (SEC-PAY-01): its details changed after the approval, never paid on the old decision.
    ['the supplier’s details changed', 'SUPPLIER_NOT_VERIFIED,SUPPLIER_CHANGED'],
  ] as const)('SEC-AG-12 denies it once %s', async (what, causes) => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    await STOPS[what](w, await mandateIdOf(w));
    const { rail, submitted } = counted(w);

    await handoffOf(w, rail).run();

    expect(await statusOf(w, request.id)).toBe('DENIED');
    expect(await holdingsOf(w, request.id)).toEqual({ reservation: 'RELEASED', released: true });
    expect(await paymentOf(w, request.id)).toEqual({ instruction: 'missing' });
    expect(submitted()).toBe(0);
    expect(lines('handoff.denied')).toEqual([expect.objectContaining({ requestId: request.id, causes })]);
    // Approved, then stopped before the bank: the admins told, with the denial (decision 3, B4b).
    expect(await stoppedToldOf(w)).toEqual([request.id]);
  });

  it('SEC-AG-12 denies it once its mandate’s version in force has reached its end, before the expiry job has run (6F1 G3)', async () => {
    const endsAt = new Date(clock.now().getTime() + HOUR);
    const { w, acting } = await ready({ endsAt });
    const request = await ask(acting, w, { amount: ALLOWED() });
    expect(request.status).toBe('APPROVED');
    // The term over, the mandate still ACTIVE: the expiry job (every 5 minutes) hasn't reached it.
    clock.advanceBy(HOUR);
    const { rail, submitted } = counted(w);

    await handoffOf(w, rail).run();

    expect(await statusOf(w, request.id)).toBe('DENIED');
    expect(await holdingsOf(w, request.id)).toEqual({ reservation: 'RELEASED', released: true });
    expect(await paymentOf(w, request.id)).toEqual({ instruction: 'missing' });
    expect(submitted()).toBe(0);
    expect(lines('handoff.denied')).toEqual([
      expect.objectContaining({ requestId: request.id, causes: 'MANDATE_NOT_IN_FORCE' }),
    ]);
    expect(await stoppedToldOf(w)).toEqual([request.id]);
  });

  it.each([
    ['ends later: its end not yet reached', 2 * HOUR],
    ['has no end', null],
  ] as const)('hands off one whose mandate’s version in force %s (6F1 G3)', async (_what, after) => {
    const endsAt = after === null ? null : new Date(clock.now().getTime() + after);
    const { w, acting } = await ready({ endsAt });
    const request = await ask(acting, w, { amount: ALLOWED() });
    clock.advanceBy(HOUR);
    const { rail, submitted } = counted(w);

    await handoffOf(w, rail).run();

    expect(await statusOf(w, request.id)).toBe('HANDED_OFF');
    expect(submitted()).toBe(1);
  });

  it('SEC-AG-12 denies it once its agent key was ended at once (AGENT_KEY_ENDED)', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    await signed(w, (tx, states) =>
      states.changeStatus(tx, AGENT_KEYS, { orgId: w.org, id: acting.keyId }, 'revoke', {
        actor: OPERATOR,
        action: 'agent_key.revoked',
        details: { reason: 'test' },
      }),
    );

    await handoffOf(w).run();

    expect(await statusOf(w, request.id)).toBe('DENIED');
    expect(await holdingsOf(w, request.id)).toEqual({ reservation: 'RELEASED', released: true });
    expect(await paymentOf(w, request.id)).toEqual({ instruction: 'missing' });
    const events = await shared.eventsAbout(w.org, request.id, SPEND_REQUESTS.subject);
    expect(events.at(-1)).toMatchObject({
      action: 'spend_request.voided',
      actorType: 'system',
      details: { statusTo: 'DENIED', causes: 'AGENT_KEY_ENDED' },
    });
    expect(await stoppedToldOf(w)).toEqual([request.id]);
  });

  it('waits for a cancel holding the request, and the cancel wins (forced, SEC-DP-12)', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const { promise: held, resolve: holding } = Promise.withResolvers<undefined>();
    const { promise: gate, resolve: open } = Promise.withResolvers<undefined>();
    // As the agent's cancel would: the request (level 8) held, then ended.
    const cancelling = signed(w, async (tx, states) => {
      await tx
        .selectFrom('spend_requests.requests')
        .select('id')
        .where('id', '=', request.id)
        .forNoKeyUpdate()
        .execute();
      holding(undefined);
      await gate;
      return cancelRequest(
        tx,
        states,
        keys,
        { orgId: w.org, id: request.id },
        { kind: 'user', userId: ids.next() },
        clock.now(),
      );
    });
    await held;
    const running = within(20_000, handoffOf(w).run(), 'the run');
    await waitUntilQueued(database.as('admin'), 1);
    open(undefined);

    expect(await cancelling).toMatchObject({ outcome: 'ended' });
    await running;
    expect(await statusOf(w, request.id)).toBe('CANCELLED');
    expect(await paymentOf(w, request.id)).toEqual({ instruction: 'missing' });
    expect(lines('handoff.failed')).toEqual([]);
  });
});

describe('an approval older than the horizon: denied at the hand-off, its holdings freed (AT13d, partner S208)', () => {
  /**
   * The approval is sealed by the database's clock now; the app's clock is moved on, as days passing would: the age
   * Tx A weighs is the app's now against the sealed time, never a row's column. The app's clock started before the
   * request was made (beforeEach), so past the horizon by a few minutes to spare.
   */
  const PAST_THE_HORIZON = APPROVAL_HORIZON_MS + 5 * 60_000;

  const lapsed = (w: World, requestId: string, submitted: () => number) =>
    Promise.all([statusOf(w, requestId), holdingsOf(w, requestId), paymentOf(w, requestId), stoppedToldOf(w)]).then(
      ([status, holdings, payment, told]) => {
        expect(status).toBe('DENIED');
        expect(holdings).toEqual({ reservation: 'RELEASED', released: true });
        expect(payment).toEqual({ instruction: 'missing' });
        expect(submitted()).toBe(0);
        expect(told).toEqual([requestId]);
        expect(lines('handoff.denied')).toEqual([expect.objectContaining({ requestId, causes: 'APPROVAL_LAPSED' })]);
      },
    );

  /** The owner's own statement on the requests' table, its guards off: an editable column moved past the app. */
  async function createdMoved(w: World, requestId: string, by: string) {
    const owner = await tamperAsOwner(database, SPEND_REQUESTS, w.org);
    try {
      await owner.query('alter table spend_requests.requests disable trigger user');
      await owner.query('update spend_requests.requests set created_at = now() + $2::interval where id = $1', [
        requestId,
        by,
      ]);
      await owner.query('alter table spend_requests.requests enable trigger user');
    } finally {
      await owner.end();
    }
  }

  it('denies one the policy approved at its decision seven days ago: no call, holdings freed, admins told', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    expect(request.status).toBe('APPROVED');
    clock.advanceBy(PAST_THE_HORIZON);
    const { rail, submitted } = counted(w);

    await handoffOf(w, rail).run();

    await lapsed(w, request.id, submitted);
    const events = await shared.eventsAbout(w.org, request.id, SPEND_REQUESTS.subject);
    expect(events.at(-1)).toMatchObject({
      action: 'spend_request.voided',
      actorType: 'system',
      details: { statusTo: 'DENIED', causes: 'APPROVAL_LAPSED' },
    });
  });

  it('denies one a person approved seven days ago, the same', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: AED(150_000n) });
    expect(await statusOf(w, request.id)).toBe('APPROVAL_REQUIRED');
    await signed(w, async (tx, states) => {
      await requestOf(tx, states, { orgId: w.org, id: request.id }, 'change');
      return approveRequest(tx, states, keys, { orgId: w.org, id: request.id }, { userId: w.admin.userId, stepUp: {} });
    });
    clock.advanceBy(APPROVAL_HORIZON_MS + HOUR);
    const { rail, submitted } = counted(w);

    await handoffOf(w, rail).run();

    await lapsed(w, request.id, submitted);
  });

  it('hands off one approved six days ago: the positive control', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    clock.advanceBy(6 * 24 * HOUR);
    const { rail, submitted } = counted(w);

    await handoffOf(w, rail).run();

    expect(await statusOf(w, request.id)).toBe('HANDED_OFF');
    expect(submitted()).toBe(1);
    expect(await stoppedToldOf(w)).toEqual([]);
  });

  it('rests on the sealed approval alone: the row forward-dated by the owner is still denied', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    // Made to look made a moment before the app's clock to come.
    await createdMoved(w, request.id, '7 days');
    clock.advanceBy(PAST_THE_HORIZON);
    const { rail, submitted } = counted(w);

    await handoffOf(w, rail).run();

    await lapsed(w, request.id, submitted);
  });

  it('rests on the sealed approval alone: the row backdated by the owner still hands off within the horizon', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    await createdMoved(w, request.id, '-30 days');
    clock.advanceBy(6 * 24 * HOUR);

    await handoffOf(w).run();

    expect(await statusOf(w, request.id)).toBe('HANDED_OFF');
  });

  it('the request voids job denies one past the horizon too, so it never sits', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    clock.advanceBy(PAST_THE_HORIZON);
    await createRequestVoids({
      list: () => Promise.resolve([w.org]),
      database: app,
      keys,
      ids,
      clock,
      logger: testLogger(capture),
    }).run();

    expect(await statusOf(w, request.id)).toBe('DENIED');
    expect(await holdingsOf(w, request.id)).toEqual({ reservation: 'RELEASED', released: true });
    const events = await shared.eventsAbout(w.org, request.id, SPEND_REQUESTS.subject);
    expect(events.at(-1)).toMatchObject({ action: 'spend_request.voided', details: { causes: 'APPROVAL_LAPSED' } });
  });

  it('the request voids job leaves one within the horizon standing: the positive control', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    clock.advanceBy(APPROVAL_HORIZON_MS - HOUR);
    await createRequestVoids({
      list: () => Promise.resolve([w.org]),
      database: app,
      keys,
      ids,
      clock,
      logger: testLogger(capture),
    }).run();

    expect(await statusOf(w, request.id)).toBe('APPROVED');
  });

  /** Past what the digest remembers of a request (the horizon and its day's margin): its facts forgotten. */
  const PAST_THE_DIGEST = APPROVAL_HORIZON_MS + 24 * HOUR + 5 * 60_000;

  /** How many times the organisation's payee windows were given capacity back. */
  const windowsReleased = (w: World) =>
    withTenant(
      app,
      w.org,
      async (tx) =>
        (
          await tx
            .selectFrom('audit.events')
            .select('id')
            .where('subject_type', '=', 'payee_window')
            .where('action', '=', 'payee_window.released')
            .execute()
        ).length,
    );

  /**
   * The request ended by a person (its capacity given back once), then that end taken back by the owner past what the
   * digest remembers: the end's events deleted, its row put back as it was before.
   */
  async function endTakenBack(w: World, requestId: string) {
    const owner = await tamperAsOwner(database, SPEND_REQUESTS, w.org);
    try {
      const saved = await owner.saveRow(requestId);
      await signed(w, (tx, states) =>
        cancelRequest(
          tx,
          states,
          keys,
          { orgId: w.org, id: requestId },
          { kind: 'user', userId: w.admin.userId },
          clock.now(),
        ),
      );
      await owner.query('delete from audit.events where org_id = $1 and subject_id = $2 and action = $3', [
        w.org,
        requestId,
        'spend_request.cancelled',
      ]);
      await owner.withoutStatusGuard(() => owner.restoreRow(saved));
    } finally {
      await owner.end();
    }
  }

  it('an approved request’s end taken back past the digest: voided, no call, its capacity never given back twice', async () => {
    // A month's cap of AED 1,000, AED 600 of it paid: what the double give-back would open.
    const { w, acting } = await ready({ perOrderLimit: AED(100_000n), monthlyLimit: AED(100_000n) });
    const paid = await ask(acting, w, { amount: AED(60_000n) });
    await handoffOf(w).run();
    expect(await statusOf(w, paid.id)).toBe('HANDED_OFF');
    const request = await ask(acting, w, { amount: AED(30_000n), orderReference: 'INV-TAKEN-BACK' });
    expect(request.status).toBe('APPROVED');
    await endTakenBack(w, request.id);
    expect(await statusOf(w, request.id)).toBe('APPROVED');
    const [spent, windows] = [await spentOf(w, acting), await windowsReleased(w)];
    const paidMonth = periodOf(clock.now(), DEFAULT_TIME_ZONE).month;
    clock.advanceBy(PAST_THE_DIGEST);
    const { rail, submitted } = counted(w);

    await handoffOf(w, rail).run();

    expect(await statusOf(w, request.id)).toBe('DENIED');
    expect(submitted()).toBe(0);
    expect(lines('handoff.denied')).toEqual([
      expect.objectContaining({ requestId: request.id, causes: 'APPROVAL_LAPSED' }),
    ]);
    // Its own reservation released; the month total and the payee windows untouched.
    expect(await holdingsOf(w, request.id)).toMatchObject({ reservation: 'RELEASED', released: true });
    expect(await spentOf(w, acting)).toBe(spent);
    expect(await windowsReleased(w)).toBe(windows);
    expect(lines('spend_request.capacity_kept')).toEqual([
      expect.objectContaining({ level: 'warn', requestId: request.id }),
    ]);
    // A new request needing the capacity given back twice (600 paid, 500 more) still meets the cap, while it falls in
    // the paid one's month. The test's clock starts at today's date (the database seals by its own clock), so in the
    // month's last eight days or so the move lands in the next month, whose cap is fresh: there the month held above
    // is the proof (S211: this check failed from 22 Nov, 20:00 UTC).
    const next = await ask(acting, w, { amount: AED(50_000n), orderReference: 'INV-NEXT' });
    const sameMonth = periodOf(clock.now(), DEFAULT_TIME_ZONE).month === paidMonth;
    expect(next.status === 'APPROVED').toBe(!sameMonth);
    expect(next.reasons.includes('MANDATE_MONTHLY_LIMIT')).toBe(sameMonth);
  });

  it('a waiting request’s end taken back past the digest: expired, its capacity never given back twice', async () => {
    const { w, acting } = await ready({ approvalThreshold: AED(50_000n) });
    const request = await ask(acting, w, { amount: AED(60_000n) });
    expect(request.status).toBe('APPROVAL_REQUIRED');
    await endTakenBack(w, request.id);
    const [spent, windows] = [await spentOf(w, acting), await windowsReleased(w)];
    clock.advanceBy(PAST_THE_DIGEST);

    const ended = await withSignedStates(app, w.org, { ...quiet(), logger: testLogger(capture) }, (tx, states) =>
      expireRequest(tx, states, keys, { orgId: w.org, id: request.id }, clock.now()),
    );

    expect(ended).toMatchObject({ outcome: 'ended' });
    expect(await statusOf(w, request.id)).toBe('EXPIRED');
    expect(await spentOf(w, acting)).toBe(spent);
    expect(await windowsReleased(w)).toBe(windows);
    expect(lines('spend_request.capacity_kept')).toEqual([expect.objectContaining({ requestId: request.id })]);
  });

  /** The holdings check over the world, as the job runs it: each page's line, and every integrity alarm said. */
  const holdingsCheckedNow = async (w: World) => {
    await createHoldingsCheck({
      list: () => Promise.resolve([w.org]),
      database: app,
      keys,
      ids,
      logger: testLogger(capture),
    }).run();
    return { passed: lines('holdings_check.passed'), alarms: lines('audit.integrity_failed') };
  };

  /**
   * What the books must say once a request ended late, with no tampering: its reservation HELD, its order kept (its
   * claim open, its slots held: TR-2, partner S209, fail safe), all level.
   */
  const booksLevel = async (w: World, requestId: string) => {
    expect(await holdingsOf(w, requestId)).toEqual({ reservation: 'HELD', released: false });
    const { passed, alarms } = await holdingsCheckedNow(w);
    expect(passed).toEqual([
      expect.objectContaining({
        mismatched: 0,
        tampered: 0,
        totalsMismatched: 0,
        windowsMismatched: 0,
        slotsMismatched: 0,
        slotsMissing: 0,
      }),
    ]);
    expect(alarms).toEqual([]);
    const ending = (await shared.eventsAbout(w.org, requestId, SPEND_REQUESTS.subject)).at(-1);
    expect(ending).toMatchObject({ details: { capacityKept: true, keptAmountMinor: '60000' } });
  };

  it.each([
    ['voided by the hand-off (its approval lapsed)', 'void'],
    ['expired', 'expire'],
  ] as const)(
    'one simply %s late, untouched: capacity kept, its reservation HELD, the holdings check level, no alarm',
    async (_what, how) => {
      const { w, acting } = await ready(how === 'void' ? {} : { approvalThreshold: AED(50_000n) });
      const request = await ask(acting, w, { amount: AED(60_000n) });
      const spent = await spentOf(w, acting);
      clock.advanceBy(PAST_THE_DIGEST);
      if (how === 'void') await handoffOf(w).run();
      else {
        await withSignedStates(app, w.org, { ...quiet(), logger: testLogger(capture) }, (tx, states) =>
          expireRequest(tx, states, keys, { orgId: w.org, id: request.id }, clock.now()),
        );
      }

      expect(await statusOf(w, request.id)).toBe(how === 'void' ? 'DENIED' : 'EXPIRED');
      expect(await spentOf(w, acting)).toBe(spent);
      await booksLevel(w, request.id);
    },
  );

  it('a brake’s batch ending one late, untouched: the books level too', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: AED(60_000n) });
    clock.advanceBy(PAST_THE_DIGEST);
    await withSignedStates(app, w.org, { ...quiet(), logger: testLogger(capture) }, (tx, states) =>
      voidPendingOf(tx, states, keys, w.org, { agentId: w.agent }, 'AGENT_SUSPENDED', clock.now()),
    );
    expect(await statusOf(w, request.id)).toBe('DENIED');
    await booksLevel(w, request.id);
  });

  it('a kept reservation moved past the app is still the alarm: it must hold as its decision sealed', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: AED(60_000n) });
    clock.advanceBy(PAST_THE_DIGEST);
    await handoffOf(w).run();
    const owner = await tamperAsOwner(database, SPEND_REQUESTS, w.org);
    try {
      await owner.query('alter table limit_reservations.reservations disable trigger user');
      await owner.query(
        "update limit_reservations.reservations set reserved_at = reserved_at - interval '1 second' where request_id = $1",
        [request.id],
      );
      await owner.query('alter table limit_reservations.reservations enable trigger user');
    } finally {
      await owner.end();
    }

    const { passed, alarms } = await holdingsCheckedNow(w);

    expect(passed).toEqual([expect.objectContaining({ mismatched: 1 })]);
    expect(alarms).toContainEqual(expect.objectContaining({ reason: 'holding', subjectType: 'spend_request' }));
  });

  it('the negative control: an ended request still holding a reservation its signed ending never kept is the alarm', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: AED(60_000n) });
    await signed(w, (tx, states) =>
      cancelRequest(
        tx,
        states,
        keys,
        { orgId: w.org, id: request.id },
        { kind: 'user', userId: w.admin.userId },
        clock.now(),
      ),
    );
    const owner = await tamperAsOwner(database, SPEND_REQUESTS, w.org);
    try {
      await owner.query('alter table limit_reservations.reservations disable trigger user');
      await owner.query(
        "update limit_reservations.reservations set state = 'HELD', settled_at = null where request_id = $1",
        [request.id],
      );
      await owner.query('alter table limit_reservations.reservations enable trigger user');
    } finally {
      await owner.end();
    }

    const { passed, alarms } = await holdingsCheckedNow(w);

    expect(passed).toEqual([expect.objectContaining({ mismatched: 1 })]);
    expect(alarms).toContainEqual(expect.objectContaining({ reason: 'holding', subjectType: 'spend_request' }));
  });

  it('a brake’s batch voids one taken back past the digest the same: its capacity never given back twice', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: AED(60_000n) });
    await endTakenBack(w, request.id);
    const [spent, windows] = [await spentOf(w, acting), await windowsReleased(w)];
    clock.advanceBy(PAST_THE_DIGEST);

    const voided = await withSignedStates(app, w.org, { ...quiet(), logger: testLogger(capture) }, (tx, states) =>
      voidPendingOf(tx, states, keys, w.org, { agentId: w.agent }, 'AGENT_SUSPENDED', clock.now()),
    );

    expect(voided).toBe(1);
    expect(await statusOf(w, request.id)).toBe('DENIED');
    expect(await spentOf(w, acting)).toBe(spent);
    expect(await windowsReleased(w)).toBe(windows);
    expect(lines('spend_request.capacity_kept')).toEqual([expect.objectContaining({ requestId: request.id })]);
  });

  it.each([
    ['voided by the hand-off', 'void'],
    ['expired', 'expire'],
  ] as const)(
    'the positive control: one %s within what the digest remembers gives its capacity back',
    async (_what, how) => {
      const { w, acting } = await ready(how === 'void' ? {} : { approvalThreshold: AED(50_000n) });
      const request = await ask(acting, w, { amount: AED(60_000n) });
      const [spent, windows] = [await spentOf(w, acting), await windowsReleased(w)];
      if (how === 'void') {
        await moved(w, await mandateIdOf(w), 'agent', 'cancel');
        await handoffOf(w).run();
      } else {
        clock.advanceBy(73 * HOUR);
        await signed(w, (tx, states) => expireRequest(tx, states, keys, { orgId: w.org, id: request.id }, clock.now()));
      }

      expect(await statusOf(w, request.id)).toBe(how === 'void' ? 'DENIED' : 'EXPIRED');
      expect(await spentOf(w, acting)).toBe(spent - 60_000n);
      expect(await windowsReleased(w)).toBeGreaterThan(windows);
      expect(lines('spend_request.capacity_kept')).toEqual([]);
    },
  );

  it.each([
    ['paused past the horizon, then unfrozen: denied, never standing again', 8 * 24 * HOUR, 'DENIED'],
    ['paused and unfrozen within it: it stands and hands off (the positive control)', 5 * 24 * HOUR, 'HANDED_OFF'],
  ] as const)('counts the time a freeze held it (the horizon is absolute): %s', async (_what, frozenFor, status) => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const mandateId = await mandateIdOf(w);
    await moved(w, mandateId, 'organization', 'pause');
    clock.advanceBy(frozenFor);
    await moved(w, mandateId, 'organization', 'resume');
    const { rail, submitted } = counted(w);

    await handoffOf(w, rail).run();

    expect(await statusOf(w, request.id)).toBe(status);
    expect(submitted()).toBe(status === 'DENIED' ? 0 : 1);
    if (status === 'DENIED') {
      expect(lines('handoff.denied')).toEqual([
        expect.objectContaining({ requestId: request.id, causes: 'APPROVAL_LAPSED' }),
      ]);
    }
  });
});

describe('handed off, tracked to its outcome, never voided (the in-flight rule)', () => {
  it('leaves a handed-off request as it is when its mandate is stopped after', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    await handoffOf(w).run();
    await moved(w, await mandateIdOf(w), 'mandate', 'cancel');

    await createRequestVoids({
      list: () => Promise.resolve([w.org]),
      database: app,
      keys,
      ids,
      clock,
      logger: testLogger(capture),
    }).run();
    await handoffOf(w).run();

    expect(await statusOf(w, request.id)).toBe('HANDED_OFF');
    expect(await holdingsOf(w, request.id)).toEqual({ reservation: 'HELD', released: false });
    expect(await paymentOf(w, request.id)).toMatchObject({ transactions: 1 });
  });

  it('SEC-AG-13 tracks a payment whose agent key was revoked after its hand-off, its money still held', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const { rail, submitted } = counted(w);
    await handoffOf(w, rail).run();
    await signed(w, (tx, states) =>
      states.changeStatus(tx, AGENT_KEYS, { orgId: w.org, id: acting.keyId }, 'revoke', {
        actor: OPERATOR,
        action: 'agent_key.revoked',
        details: { reason: 'test' },
      }),
    );

    await createRequestVoids({
      list: () => Promise.resolve([w.org]),
      database: app,
      keys,
      ids,
      clock,
      logger: testLogger(capture),
    }).run();
    await handoffOf(w, rail).run();

    expect(await statusOf(w, request.id)).toBe('HANDED_OFF');
    expect(await holdingsOf(w, request.id)).toEqual(HOLDS_AFTER.PROCESSING);
    expect(await paymentOf(w, request.id)).toMatchObject({ transactions: 1, transaction: { status: 'PROCESSING' } });
    expect(submitted()).toBe(1);
    // Tracked to its outcome all the same: the bank's word settles it.
    await settledBy(w, request.id, 'succeed', { providerStatus: 'AcceptedCreditSettlementCompleted' });
    expect(await holdingsOf(w, request.id)).toEqual(HOLDS_AFTER.SUCCEEDED);
  });
});

describe('the hand-off’s own failures and walls (SEC-DP-03, SEC-DP-04, SEC-TEN-09, SEC-PAY-02, decision 3)', () => {
  /** Whether the request is handed off, read past the walls (the hand-off's own transaction is still open). */
  const handedOff = async (requestId: string) =>
    (
      await database
        .as('admin')
        .query<{ status: string }>('select status from spend_requests.requests where id = $1', [requestId])
    )[0]?.status === 'HANDED_OFF';

  /** The world's database, but the transaction that hands `requestId` off commits, then reports its connection lost. */
  const commitUnclear = (requestId: string) => {
    let lost = false;
    const wrapped = (builder: object): object =>
      new Proxy(builder, {
        get(target, name, receiver) {
          const value: unknown = Reflect.get(target, name, receiver);
          if (typeof value !== 'function') return value;
          const bound = (value as (...args: unknown[]) => unknown).bind(target);
          if (name === 'execute') {
            return async (...args: unknown[]) => {
              const done = await bound(...args);
              if (!lost && (await handedOff(requestId))) {
                lost = true;
                throw new Error('the connection was lost at commit');
              }
              return done;
            };
          }
          return (...args: unknown[]) => {
            const made = bound(...args);
            return typeof made === 'object' && made !== null ? wrapped(made) : made;
          };
        },
      });
    return new Proxy(app, {
      get(target, name, receiver) {
        const value: unknown = Reflect.get(target, name, receiver);
        if (typeof value !== 'function') return value;
        if (name !== 'transaction') return (value as (...args: unknown[]) => unknown).bind(target);
        return () => wrapped((value as () => object).call(target));
      },
    });
  };

  /** The hand-off over the world alone, through `database`, its wait for an answer a minute. */
  const minuteJob = (w: World, rail: FakeRail, database: typeof app) =>
    createHandoff({
      list: () => Promise.resolve([w.org]),
      database,
      outbox: createOutbox({ ids, clock, keys }),
      rail,
      keys,
      ids,
      clock,
      logger: testLogger(capture),
      health: createRailHealth({ clock, logger: testLogger(capture) }),
      databaseGate: handoffDatabaseGate(6),
      unknownAfterMs: 60_000,
    });

  it('SEC-DP-04 SEC-DP-03 calls no partner when Tx A’s commit is unclear; left waiting, it is UNKNOWN past its wait, never a second', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const { rail, submitted } = counted(w);

    await minuteJob(w, rail, commitUnclear(request.id)).run();

    expect(submitted()).toBe(0);
    expect(lines('handoff.failed')).toEqual([expect.objectContaining({ requestId: request.id })]);
    // Tx A had committed: handed off, its transaction waiting for an answer that never comes.
    expect(await statusOf(w, request.id)).toBe('HANDED_OFF');
    expect(await paymentOf(w, request.id)).toMatchObject({
      transactions: 1,
      transaction: { status: 'SUBMISSION_PENDING' },
    });

    clock.advanceBy(60_001);
    await minuteJob(w, rail, app).run();

    expect(await paymentOf(w, request.id)).toMatchObject({ transactions: 1, transaction: { status: 'UNKNOWN' } });
    expect(submitted()).toBe(0);
  });

  it('SEC-TEN-09 hands off each organisation’s requests under its own organisation alone', async () => {
    const first = await ready();
    const second = await ready();
    const mine = await ask(first.acting, first.w, { amount: ALLOWED() });
    const theirs = await ask(second.acting, second.w, { amount: ALLOWED() });

    // One partner for both, each organisation's intent reaching its own world's fake, where its consent is.
    const routed: FakeRail = {
      ...first.w.rail,
      submitApprovedIntent: (intent) =>
        (intent.organizationId === second.w.org ? second.w.rail : first.w.rail).submitApprovedIntent(intent),
    };
    await handoffOf(first.w, routed, () => Promise.resolve([first.w.org, second.w.org])).run();

    for (const [w, request] of [
      [first.w, mine],
      [second.w, theirs],
    ] as const) {
      expect(await statusOf(w, request.id)).toBe('HANDED_OFF');
      // Read under the organisation's own wall, to its own payee.
      expect(await paymentOf(w, request.id)).toMatchObject({
        transactions: 1,
        instruction: { beneficiaryRef: payeeRefOf(w) },
        transaction: { status: 'PROCESSING' },
      });
    }
  });

  it('SEC-TEN-09 refuses a request its page names under the wrong organisation: nothing moved, no call, said; it goes under its own', async () => {
    const first = await ready();
    const second = await ready();
    const theirs = await ask(second.acting, second.w, { amount: ALLOWED() });
    const { rail, submitted } = counted(second.w);
    const inner = handoffDatabaseGate(6);
    let misnamed = false;
    // The first organisation's page read, once, answers with the second's request: its Tx A runs walled to the first.
    const gate: Gate = {
      run: async <T>(key: string, work: () => Promise<T>, ahead?: boolean): Promise<T> => {
        const done = await inner.run(key, work, ahead);
        if (misnamed || key !== first.w.org || !Array.isArray(done)) return done;
        misnamed = true;
        return [theirs.id] as T;
      },
    };

    await createHandoff({
      list: () => Promise.resolve([first.w.org]),
      database: app,
      outbox: createOutbox({ ids, clock, keys }),
      rail,
      keys,
      ids,
      clock,
      logger: testLogger(capture),
      health: createRailHealth({ clock, logger: testLogger(capture) }),
      databaseGate: gate,
    }).run();

    expect(misnamed).toBe(true);
    expect(submitted()).toBe(0);
    expect(await statusOf(second.w, theirs.id)).toBe('APPROVED');
    expect(await paymentOf(second.w, theirs.id)).toEqual({ instruction: 'missing' });
    expect(lines('handoff.failed')).toEqual([expect.objectContaining({ orgId: first.w.org, requestId: theirs.id })]);

    // The positive control: under its own organisation it goes, once.
    await handoffOf(second.w, rail).run();
    expect(await statusOf(second.w, theirs.id)).toBe('HANDED_OFF');
    expect(submitted()).toBe(1);
  });

  describe('SEC-TEN-09: the voids and expiry jobs’ step for one request, named under the wrong organisation', () => {
    /** Each job's own step for one request, in a transaction walled to `wall`: as request-voids.ts and request-expiry.ts run it. */
    const STEPS = {
      void: (wall: string, key: { readonly orgId: string; readonly id: string }) =>
        withSignedStates(app, wall, { ...quiet(), logger: testLogger(capture) }, async (tx, states) =>
          voidRequest(tx, states, keys, key, await authorityOf(tx, states, key, clock.now()), clock.now()),
        ),
      expire: (wall: string, key: { readonly orgId: string; readonly id: string }) =>
        withSignedStates(app, wall, { ...quiet(), logger: testLogger(capture) }, (tx, states) =>
          expireRequest(tx, states, keys, key, clock.now()),
        ),
    };

    /** Two organisations; the second's request due to end by the job: its agent stopped to cancel, or its wait run out. */
    async function due(job: keyof typeof STEPS) {
      const first = await ready();
      const second = await ready();
      const theirs = await ask(second.acting, second.w, { amount: job === 'void' ? ALLOWED() : AED(150_000n) });
      if (job === 'void') await moved(second.w, await mandateIdOf(second.w), 'agent', 'cancel');
      else clock.advanceBy(72 * HOUR + HOUR);
      return { first, second, theirs, status: job === 'void' ? 'APPROVED' : 'APPROVAL_REQUIRED' };
    }

    it.each(['void', 'expire'] as const)(
      '%s: its ID under the first organisation’s own name and wall finds nothing, so nothing ends',
      async (job) => {
        const { first, second, theirs, status } = await due(job);

        const step = STEPS[job](first.w.org, { orgId: first.w.org, id: theirs.id });
        // The void job's read throws (its run logs it); expiry reads it as not found.
        if (job === 'void') await expect(step).rejects.toThrow('no result');
        else await expect(step).resolves.toMatchObject({ outcome: 'missing' });

        expect(await statusOf(second.w, theirs.id)).toBe(status);
        expect(await holdingsOf(second.w, theirs.id)).toEqual({ reservation: 'HELD', released: false });
        // The positive control: under its own organisation the same step ends it.
        await expect(STEPS[job](second.w.org, { orgId: second.w.org, id: theirs.id })).resolves.toMatchObject({
          outcome: job === 'void' ? 'voided' : 'ended',
        });
      },
    );

    it.each(['void', 'expire'] as const)(
      '%s: the right organisation named under another’s wall is refused, nothing ended',
      async (job) => {
        const { first, second, theirs, status } = await due(job);

        // The void's first read is a row behind the wall (row security hides it); expiry's signed read checks the wall.
        await expect(STEPS[job](first.w.org, { orgId: second.w.org, id: theirs.id })).rejects.toThrow(
          job === 'void' ? 'no result' : TenantContextError,
        );

        expect(await statusOf(second.w, theirs.id)).toBe(status);
      },
    );
  });

  it('SEC-PAY-02 denies at the hand-off a request a person approved, its supplier’s details changed since', async () => {
    const { w, acting } = await ready();
    // Over the approval threshold: it waits for a person, then one approves it.
    const request = await ask(acting, w, { amount: AED(150_000n) });
    expect(await statusOf(w, request.id)).toBe('APPROVAL_REQUIRED');
    await signed(w, async (tx, states) => {
      await requestOf(tx, states, { orgId: w.org, id: request.id }, 'change');
      return approveRequest(tx, states, keys, { orgId: w.org, id: request.id }, { userId: w.admin.userId, stepUp: {} });
    });
    expect(await statusOf(w, request.id)).toBe('APPROVED');
    await STOPS['the supplier’s details changed'](w);
    const { rail, submitted } = counted(w);

    await handoffOf(w, rail).run();

    expect(await statusOf(w, request.id)).toBe('DENIED');
    expect(submitted()).toBe(0);
    expect(lines('handoff.denied')).toEqual([
      expect.objectContaining({ requestId: request.id, causes: 'SUPPLIER_NOT_VERIFIED,SUPPLIER_CHANGED' }),
    ]);
  });

  it.each([
    ['the agent suspended', 'agent', 'AGENT_SUSPENDED'],
    ['the mandate suspended', 'mandate', 'MANDATE_NOT_IN_FORCE'],
  ] as const)(
    'denies at the hand-off one whose stop, %s, was chosen to cancel (decision 3)',
    async (_name, which, causes) => {
      const { w, acting } = await ready();
      const request = await ask(acting, w, { amount: ALLOWED() });
      await moved(w, await mandateIdOf(w), which, 'cancel');
      const { rail, submitted } = counted(w);

      await handoffOf(w, rail).run();

      expect(await statusOf(w, request.id)).toBe('DENIED');
      expect(submitted()).toBe(0);
      expect(lines('handoff.denied')).toEqual([expect.objectContaining({ requestId: request.id, causes })]);
      expect(await stoppedToldOf(w)).toEqual([request.id]);
    },
  );
});

/** An answer with nothing more to say than its move. */
const NO_ANSWER_FACTS = {
  providerStatus: null,
  paymentInstructionRef: null,
  rejectCode: null,
  providerChangedAt: null,
};

describe('an answer that never comes: UNKNOWN, never resent (B5; ADR-007 §8, §10)', () => {
  interface Limits {
    callTimeoutMs: number;
    unknownAfterMs: number;
    page?: number;
  }

  /** The job with the given time limits, paying through `rail`. */
  const timed = (w: World, rail: FakeRail, limits: Limits) =>
    createHandoff({
      list: () => Promise.resolve([w.org]),
      database: app,
      outbox: createOutbox({ ids, clock, keys }),
      rail,
      keys,
      ids,
      clock,
      logger: testLogger(capture),
      health: createRailHealth({ clock, logger: testLogger(capture) }),
      databaseGate: handoffDatabaseGate(6),
      ...limits,
    });

  /**
   * The request handed off by a run whose partner answers only when the test
   * lets it: its transaction left SUBMISSION_PENDING, as a run that died
   * between Tx A and Tx B would leave it. `answered` lets the answer come.
   */
  async function leftWaiting(w: World, requestId: string, limits: Limits) {
    const { promise: answer, resolve } = Promise.withResolvers<undefined>();
    const slow: FakeRail = {
      ...w.rail,
      submitApprovedIntent: async (intent) => {
        await answer;
        return w.rail.submitApprovedIntent(intent);
      },
    };
    const first = timed(w, slow, limits).run();
    await expect
      .poll(async () => (await paymentOf(w, requestId)).transaction)
      .toMatchObject({ status: 'SUBMISSION_PENDING' });
    return {
      answered: async () => {
        resolve(undefined);
        await first;
      },
    };
  }

  it('SEC-AV-05 marks UNKNOWN a transaction left waiting past its wait, never one within it; the late answer kept as facts', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    // The call's limit runs on real time, the wait on the test's clock: the answer is held back well within both.
    const limits = { callTimeoutMs: 20_000, unknownAfterMs: 60_000 };
    const { answered } = await leftWaiting(w, request.id, limits);

    // Within its wait: left be.
    await timed(w, w.rail, limits).run();
    expect(await paymentOf(w, request.id)).toMatchObject({ transaction: { status: 'SUBMISSION_PENDING' } });
    expect(lines('handoff.marked_unknown')).toEqual([]);

    // Past it: UNKNOWN, said in plain words, never sent again.
    clock.advanceBy(60_001);
    await timed(w, w.rail, limits).run();
    expect(await paymentOf(w, request.id)).toMatchObject({ transaction: { status: 'UNKNOWN' } });
    expect(lines('handoff.marked_unknown')).toHaveLength(1);

    // The answer comes after all: kept as the transaction's facts, never a move, and not an error.
    await answered();
    expect(await paymentOf(w, request.id)).toMatchObject({
      transaction: { status: 'UNKNOWN', providerStatus: 'Pending' },
    });
    expect(lines('handoff.handed_off')).toEqual([
      expect.objectContaining({ requestId: request.id, answer: 'accepted', recorded: 'late' }),
    ]);
    expect(lines('handoff.answer_unrecorded')).toEqual([]);
  });

  it('settles FAILED a refusal that comes once the transaction was marked UNKNOWN: its code the proof (ADR-007 §11)', async () => {
    const { w, acting } = await ready();
    // .01 fils: the fake declines it.
    const request = await ask(acting, w, { amount: ALLOWED(1n) });
    const limits = { callTimeoutMs: 20_000, unknownAfterMs: 60_000 };
    const { answered } = await leftWaiting(w, request.id, limits);
    clock.advanceBy(60_001);
    await timed(w, w.rail, limits).run();
    expect(await paymentOf(w, request.id)).toMatchObject({ transaction: { status: 'UNKNOWN' } });

    await answered();
    expect(await paymentOf(w, request.id)).toMatchObject({
      transaction: { status: 'FAILED', rejectCode: 'AANI.AM04' },
    });
    expect(lines('handoff.handed_off')).toEqual([
      expect.objectContaining({ requestId: request.id, answer: 'refused', recorded: 'recorded' }),
    ]);
  });

  it('sweeps once a minute, not every run: few database calls', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const limits = { callTimeoutMs: 20_000, unknownAfterMs: 30_000 };
    const { answered } = await leftWaiting(w, request.id, limits);
    const job = timed(w, w.rail, limits);
    await job.run();

    // Past its wait, but the job swept under a minute ago: left for its next sweep.
    clock.advanceBy(30_001);
    await job.run();
    expect(await paymentOf(w, request.id)).toMatchObject({ transaction: { status: 'SUBMISSION_PENDING' } });

    clock.advanceBy(30_000);
    await job.run();
    expect(await paymentOf(w, request.id)).toMatchObject({ transaction: { status: 'UNKNOWN' } });
    await answered();
  });

  it('leaves be a transaction its answer moved after the sweep listed it (forced)', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const limits = { callTimeoutMs: 20_000, unknownAfterMs: 60_000 };
    const { answered } = await leftWaiting(w, request.id, limits);
    const waiting = await paymentOf(w, request.id);
    const key = { orgId: w.org, id: typeof waiting.transaction === 'object' ? waiting.transaction.id : '' };
    clock.advanceBy(60_001);
    const { promise: held, resolve: holding } = Promise.withResolvers<undefined>();
    const { promise: gate, resolve: open } = Promise.withResolvers<undefined>();
    // The transaction (level 10) held by an answer being recorded: the sweep lists it, then queues on it.
    const answering = withSignedStates(app, w.org, quiet(), async (tx, states) => {
      await transactionOf(tx, states, key, 'change');
      holding(undefined);
      await gate;
      await moveTransaction(tx, states, key, 'submitted', NO_ANSWER_FACTS, {
        actor: { type: 'system', id: 'api' },
        details: { via: 'test' },
      });
    });
    await held;
    const sweeping = within(20_000, timed(w, w.rail, limits).run(), 'the sweep');
    await waitUntilQueued(database.as('admin'), 1);
    open(undefined);
    await answering;
    await sweeping;

    // SUBMITTED may lose track too: only the sweep's own check leaves the answer be.
    expect(await paymentOf(w, request.id)).toMatchObject({ transaction: { status: 'SUBMITTED' } });
    expect(lines('handoff.marked_unknown')).toEqual([]);
    expect(lines('handoff.sweep_failed')).toEqual([]);
    await answered();
  });

  it('sweeps every page of those left waiting, not only the first (gate H5)', async () => {
    const { w, acting } = await ready();
    const first = await ask(acting, w, { amount: SMALL() });
    const second = await ask(acting, w, { amount: SMALL() });
    const limits = { callTimeoutMs: 20_000, unknownAfterMs: 60_000 };
    const one = await leftWaiting(w, first.id, limits);
    const other = await leftWaiting(w, second.id, limits);
    clock.advanceBy(60_001);

    await timed(w, w.rail, { ...limits, page: 1 }).run();

    for (const request of [first, second]) {
      expect(await paymentOf(w, request.id)).toMatchObject({ transaction: { status: 'UNKNOWN' } });
    }
    await one.answered();
    await other.answered();
  });

  it('sweeps nothing once stopped, so the process stops promptly', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const limits = { callTimeoutMs: 20_000, unknownAfterMs: 60_000 };
    const { answered } = await leftWaiting(w, request.id, limits);
    clock.advanceBy(60_001);
    const stopping = new AbortController();
    stopping.abort();

    await timed(w, w.rail, limits).run(stopping.signal);
    expect(await paymentOf(w, request.id)).toMatchObject({ transaction: { status: 'SUBMISSION_PENDING' } });

    await timed(w, w.rail, limits).run();
    expect(await paymentOf(w, request.id)).toMatchObject({ transaction: { status: 'UNKNOWN' } });
    await answered();
  });

  it('SEC-DP-05 gives the partner its time limit: no answer by then is UNKNOWN, said in plain words, never resent', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    let submitted = 0;
    const silent: FakeRail = {
      ...w.rail,
      submitApprovedIntent: () => {
        submitted += 1;
        return new Promise(() => undefined);
      },
    };
    const job = timed(w, silent, { callTimeoutMs: 50, unknownAfterMs: 60_000 });

    await job.run();

    expect(await paymentOf(w, request.id)).toMatchObject({ transaction: { status: 'UNKNOWN' } });
    expect(lines('handoff.partner_timeout')).toEqual([expect.objectContaining({ requestId: request.id })]);
    expect(lines('handoff.partner_failed')).toEqual([]);

    // Run again, the time limit long past: the partner still got exactly one submission.
    clock.advanceBy(60_001);
    await job.run();

    expect(submitted).toBe(1);
    expect(await paymentOf(w, request.id)).toMatchObject({ transactions: 1, transaction: { status: 'UNKNOWN' } });
    expect(lines('handoff.partner_timeout')).toHaveLength(1);
  });

  it('refuses to start with a wait no longer than the partner’s time limit (ADR-007 §10)', async () => {
    const { w } = await ready();

    expect(() => timed(w, w.rail, { callTimeoutMs: 60_000, unknownAfterMs: 60_000 })).toThrow(RangeError);
    expect(() => timed(w, w.rail, { callTimeoutMs: 60_000, unknownAfterMs: 60_001 })).not.toThrow();
  });

  it('beats from its start and with each run, for /health; past its limit with no run, it reads as stopped (ADR-013)', async () => {
    const { w } = await ready();
    const handoff = handoffOf(w);
    expect(handoff.beating()).toBe(true);
    clock.advanceBy(HEARTBEAT_STALE_MS + 1);
    expect(handoff.beating()).toBe(false);

    await handoff.run();
    expect(handoff.beating()).toBe(true);

    clock.advanceBy(HEARTBEAT_STALE_MS);
    expect(handoff.beating()).toBe(true);
    clock.advanceBy(1);
    expect(handoff.beating()).toBe(false);
  });

  it('gives /health its heartbeat, and nothing where there is no hand-off', async () => {
    const { w } = await ready();
    const handoff = handoffOf(w);
    await handoff.run();

    const [check, ...rest] = heartbeatChecks({ handoff });
    expect(check?.name).toBe('handoff_heartbeat');
    expect(rest).toEqual([]);
    expect(await check?.check()).toBe(true);
    clock.advanceBy(HEARTBEAT_STALE_MS + 1);
    expect(await check?.check()).toBe(false);
    expect(heartbeatChecks({ handoff: undefined })).toEqual([]);
  });

  it('never beats for a run that can’t read its organisations: one failing every time reads as stopped', async () => {
    const { w } = await ready();
    const failing = handoffOf(w, w.rail, () => Promise.reject(new Error('directory down')));
    clock.advanceBy(HEARTBEAT_STALE_MS + 1);

    await failing.run();

    expect(failing.beating()).toBe(false);
  });
});

describe('approved requests left standing, said for the queue-age alert (gate H8)', () => {
  /**
   * The world's database, the `failing`-th transaction of each run rolled back by an error before its work, as a
   * bug or a lost database would; a run starts the count again as it lists its organisations.
   */
  const failingInEachRun = (failing: number) => {
    const run = { opened: 0 };
    const database = new Proxy(app, {
      get(target, name, receiver) {
        const value: unknown = Reflect.get(target, name, receiver);
        if (typeof value !== 'function') return value;
        if (name !== 'transaction') return (value as (...args: unknown[]) => unknown).bind(target);
        return () => {
          run.opened += 1;
          if (run.opened === failing) throw new Error('the database is away');
          return (value as () => unknown).call(target);
        };
      },
    });
    return { database, run };
  };

  it('says once in 15 minutes the approved requests standing past 15 minutes, never one waiting for a reason', async () => {
    const { w, acting } = await ready();
    // First, one waiting for its supplier's payee (a reason the run knows); then one whose Tx A fails every run.
    const waiting = await ask(acting, w, { amount: ALLOWED(), supplierId: w.suppliers[1] ?? '' });
    const stuck = await ask(acting, w, { amount: ALLOWED() });
    // A run's transactions from its list (the pause read before it): the approved requests (1), each one's Tx A (2, 3),
    // then the stale count.
    const failing = failingInEachRun(3);
    const job = createHandoff({
      list: () => {
        failing.run.opened = 0;
        return Promise.resolve([w.org]);
      },
      database: failing.database,
      outbox: createOutbox({ ids, clock, keys }),
      rail: w.rail,
      keys,
      ids,
      clock,
      logger: testLogger(capture),
      health: createRailHealth({ clock, logger: testLogger(capture) }),
      databaseGate: handoffDatabaseGate(6),
    });

    await job.run();
    expect(lines('handoff.failed')).toEqual([expect.objectContaining({ requestId: stuck.id })]);
    expect(lines('handoff.waiting')).toEqual([expect.objectContaining({ requestId: waiting.id, why: 'payee' })]);
    expect(lines('handoff.queue_stale')).toEqual([]);

    clock.advanceBy(QUEUE_STALE_MS + 60_000);
    await job.run();
    await job.run();
    expect(lines('handoff.queue_stale')).toEqual([expect.objectContaining({ requests: 1 })]);
    // Approved by the database's clock, aged by the test's: 16 minutes, give or take the seconds between them.
    expect([15, 16]).toContain(lines('handoff.queue_stale')[0]?.oldestMinutes);

    // Said again once 15 minutes have passed, while it still stands.
    clock.advanceBy(QUEUE_STALE_MS);
    await job.run();
    expect(lines('handoff.queue_stale')).toHaveLength(2);
    expect(await statusOf(w, stuck.id)).toBe('APPROVED');
  });

  it('says nothing while hand-offs are held: the pause is a reason', async () => {
    const { w, acting } = await ready();
    await ask(acting, w, { amount: ALLOWED() });
    const job = handoffOf(w);
    await pauseMoved(true);
    try {
      clock.advanceBy(QUEUE_STALE_MS + 60_000);
      await job.run();
    } finally {
      await pauseMoved(false);
    }

    expect(lines('handoff.queue_stale')).toEqual([]);
  });
});

describe('failures logged, the run going on', () => {
  it('marks an unexpected partner error UNKNOWN, never resent, and says so', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const rail: FakeRail = { ...w.rail, submitApprovedIntent: () => Promise.reject(new Error('socket hang up')) };

    await handoffOf(w, rail).run();

    expect(await paymentOf(w, request.id)).toMatchObject({ transaction: { status: 'UNKNOWN' } });
    expect(lines('handoff.partner_failed')).toEqual([expect.objectContaining({ requestId: request.id })]);
  });

  it('marks the partner unreachable UNKNOWN quietly: no error, as its own adapter said why', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const rail: FakeRail = { ...w.rail, submitApprovedIntent: () => Promise.reject(new RailUnavailable()) };

    await handoffOf(w, rail).run();

    expect(await paymentOf(w, request.id)).toMatchObject({ transaction: { status: 'UNKNOWN' } });
    expect(lines('handoff.partner_failed')).toEqual([]);
  });

  it('says the answer went unrecorded, never handed off, when the transaction can’t be believed (its alarm raised)', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    // Its transaction changed past the app while the partner answers: Tx B can't believe it.
    const rail: FakeRail = {
      ...w.rail,
      submitApprovedIntent: async (intent) => {
        const answer = await w.rail.submitApprovedIntent(intent);
        const owner = await tamperAsOwner(database, TRANSACTIONS, w.org);
        try {
          const [row] = await owner.query<{ id: string }>(
            'select id from transactions.transactions where instruction_id = $1',
            [intent.instructionId],
          );
          await owner.stripSeals(row?.id ?? '');
        } finally {
          await owner.end();
        }
        return answer;
      },
    };

    await handoffOf(w, rail).run();

    expect(await statusOf(w, request.id)).toBe('HANDED_OFF');
    expect(lines('handoff.answer_unrecorded')).toEqual([expect.objectContaining({ requestId: request.id })]);
    expect(lines('handoff.handed_off')).toEqual([]);
    expect(lines('audit.integrity_failed').length).toBeGreaterThan(0);
  });

  it('hands nothing off for a request whose key can’t be believed, and goes on to the next', async () => {
    const { w, acting } = await ready();
    const first = await ask(acting, w, { amount: ALLOWED() });
    const owner = await tamperAsOwner(database, AGENT_KEYS, w.org);
    try {
      await owner.stripSeals(acting.keyId);
    } finally {
      await owner.end();
    }
    const other = await ready();
    const second = await ask(other.acting, other.w, { amount: ALLOWED() });

    await handoffOf(w, w.rail, () => Promise.resolve([w.org, other.w.org])).run();

    expect(await statusOf(w, first.id)).toBe('APPROVED');
    expect(lines('handoff.failed')).toEqual([expect.objectContaining({ requestId: first.id })]);
    // The other organisation's goes, through its own partner's consent... which only its own fake holds.
    expect(await statusOf(other.w, second.id)).toBe('HANDED_OFF');
  });

  it('says so when the organisations can’t be listed, and hands nothing off', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });

    await handoffOf(w, w.rail, () => Promise.reject(new Error('directory down'))).run();

    expect(await statusOf(w, request.id)).toBe('APPROVED');
    expect(lines('handoff.run_failed')).toHaveLength(1);
  });

  it('says so when an organisation’s requests can’t be read, and goes on to the next', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });

    await handoffOf(w, w.rail, () => Promise.resolve(['not-an-organisation', w.org])).run();

    expect(lines('handoff.failed')).toHaveLength(1);
    expect(await statusOf(w, request.id)).toBe('HANDED_OFF');
  });
});

describe('the answer believed only about this payment, never undoing the bank’s word (gate H1; SEC-PTR-09)', () => {
  it.each([
    ['another organisation', (e: PaymentExecution) => ({ ...e, organizationId: ids.next() })],
    ['another instruction', (e: PaymentExecution) => ({ ...e, instructionId: ids.next() })],
    ['another amount', (e: PaymentExecution) => ({ ...e, amountMinor: e.amountMinor + 1n })],
    ['another currency', (e: PaymentExecution) => ({ ...e, currency: 'USD' })],
  ])('never counts as paid a credit about %s: UNKNOWN, its money held, no remittance, said', async (_, other) => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });

    await handoffOf(
      w,
      answeredAs(w, (e) => other(credited(e))),
    ).run();

    expect(await paymentOf(w, request.id)).toMatchObject({ transaction: { status: 'UNKNOWN', providerStatus: null } });
    expect(await holdingsOf(w, request.id)).toEqual(HOLDS_AFTER.UNKNOWN);
    expect(await remittancesOf(w)).toEqual([]);
    expect(lines('handoff.unreadable')).toEqual([
      expect.objectContaining({
        transactionId: await transactionIdOf(w, request.id),
        status: 'SUBMISSION_PENDING',
        why: 'not_this_payment',
      }),
    ]);
  });

  it('tells its admins once when the bank refuses it for a block, by the partner’s map (5E3, LP10)', async () => {
    const { w, acting } = await ready();
    const blocked = await ask(acting, w, { amount: ALLOWED() });
    const rail: FakeRail = {
      ...w.rail,
      submitApprovedIntent: () => Promise.resolve({ kind: 'refused', code: 'AANI.AC07' }),
    };

    await handoffOf(w, rail).run();

    // FAILED on its code as any refusal, never sent again; the block said once.
    expect(await paymentOf(w, blocked.id)).toMatchObject({
      transaction: { status: 'FAILED', rejectCode: 'AANI.AC07' },
    });
    expect(await holdingsOf(w, blocked.id)).toEqual(HOLDS_AFTER.FAILED);
    expect(await alertsOf(w, await transactionIdOf(w, blocked.id))).toEqual({
      kept: [
        {
          action: 'payment.blocked',
          details: {
            block: 'payee_blocked',
            payeeRef: expect.any(String) as unknown,
            consentRef: expect.any(String) as unknown,
          },
        },
      ],
      emailed: ['payment_blocked'],
    });
  });

  it('leaves a payment the bank check found under way as it found it, when a refusal comes late: said, never FAILED', async () => {
    const { w, acting } = await ready();
    // .01 fils: the fake declines it, after the bank check has already seen it Pending at the bank.
    const request = await ask(acting, w, { amount: ALLOWED(1n) });
    const rail: FakeRail = {
      ...w.rail,
      submitApprovedIntent: async (intent) => {
        await settledBy(w, request.id, 'submitted', { providerStatus: 'Pending' });
        return w.rail.submitApprovedIntent(intent);
      },
    };

    await handoffOf(w, rail).run();

    expect(await paymentOf(w, request.id)).toMatchObject({ transaction: { status: 'SUBMITTED', rejectCode: null } });
    expect(await holdingsOf(w, request.id)).toEqual(HOLDS_AFTER.PROCESSING);
    expect(lines('handoff.refused_late')).toEqual([
      expect.objectContaining({ transactionId: await transactionIdOf(w, request.id), status: 'SUBMITTED' }),
    ]);
    expect(lines('handoff.handed_off')).toEqual([expect.objectContaining({ answer: 'refused', recorded: 'late' })]);
    // Kept in the organisation's audit log and its admins emailed (decision 37b).
    expect(await alertsOf(w, await transactionIdOf(w, request.id))).toEqual({
      kept: [
        { action: 'payment.contradicted', details: { status: 'SUBMITTED', refused: expect.any(String) as unknown } },
      ],
      emailed: ['payment_contradicted'],
    });
  });

  it('keeps UNKNOWN, its money held, one the bank check marked on the bank’s word, when a refusal comes late', async () => {
    const { w, acting } = await ready();
    // .01 fils: declined, after the bank check read it Rejected with no proof the money stayed (a partner's nudge).
    const request = await ask(acting, w, { amount: ALLOWED(1n) });
    const rail: FakeRail = {
      ...w.rail,
      submitApprovedIntent: async (intent) => {
        await settledBy(w, request.id, 'submitted', { providerStatus: 'Rejected' });
        await settledBy(w, request.id, 'lose_track');
        return w.rail.submitApprovedIntent(intent);
      },
    };

    await handoffOf(w, rail).run();

    expect(await paymentOf(w, request.id)).toMatchObject({ transaction: { status: 'UNKNOWN', rejectCode: null } });
    expect(await holdingsOf(w, request.id)).toEqual(HOLDS_AFTER.UNKNOWN);
    expect(lines('handoff.refused_late')).toEqual([expect.objectContaining({ status: 'UNKNOWN' })]);
    // The bank's word was already a rejection: nothing gone back on, no alert to its admins (decision 37b; review).
    expect(await alertsOf(w, await transactionIdOf(w, request.id))).toEqual({ kept: [], emailed: [] });
  });

  it('tells no admin of a late refusal of one the bank check already failed on the bank’s word (decision 37b; review)', async () => {
    const { w, acting } = await ready();
    // .01 fils: declined, after the bank check read it Rejected with the proof the money stayed.
    const request = await ask(acting, w, { amount: ALLOWED(1n) });
    const rail: FakeRail = {
      ...w.rail,
      submitApprovedIntent: async (intent) => {
        await settledBy(w, request.id, 'submitted', { providerStatus: 'Rejected' });
        await settledBy(w, request.id, 'fail', { providerStatus: 'Rejected', rejectCode: 'AANI.AM04' });
        return w.rail.submitApprovedIntent(intent);
      },
    };

    await handoffOf(w, rail).run();

    expect(await paymentOf(w, request.id)).toMatchObject({ transaction: { status: 'FAILED' } });
    expect(lines('handoff.refused_late')).toEqual([expect.objectContaining({ status: 'FAILED' })]);
    expect(await alertsOf(w, await transactionIdOf(w, request.id))).toEqual({ kept: [], emailed: [] });
  });

  it('leaves as it found it one the bank check already moved, when the answer is about another payment: said', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const mixed = answeredAs(w, (e) => ({ ...credited(e), amountMinor: e.amountMinor + 1n }));
    const rail: FakeRail = {
      ...mixed,
      submitApprovedIntent: async (intent) => {
        await settledBy(w, request.id, 'submitted', { providerStatus: 'Pending' });
        return mixed.submitApprovedIntent(intent);
      },
    };

    await handoffOf(w, rail).run();

    expect(await paymentOf(w, request.id)).toMatchObject({ transaction: { status: 'SUBMITTED' } });
    expect(await holdingsOf(w, request.id)).toEqual(HOLDS_AFTER.PROCESSING);
    expect(await remittancesOf(w)).toEqual([]);
    expect(lines('handoff.unreadable')).toEqual([expect.objectContaining({ status: 'SUBMITTED' })]);
  });

  it('settles FAILED an accepted answer the bank rejected with no debit proven and no code: its reference the proof', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const rejected = (e: PaymentExecution): PaymentExecution => ({
      ...e,
      providerStatus: 'Rejected',
      state: 'FAILED',
      noDebitProven: true,
      rejectCode: null,
    });

    await handoffOf(w, answeredAs(w, rejected)).run();

    expect(await paymentOf(w, request.id)).toMatchObject({ transaction: { status: 'FAILED', rejectCode: null } });
    expect(await holdingsOf(w, request.id)).toEqual(HOLDS_AFTER.FAILED);
    expect(lines('handoff.answer_unrecorded')).toEqual([]);
  });
});

describe('the model: random batches handed off by runs racing each other (D1; SEC-DP-01, ADR-007 §10)', () => {
  /** The fake's fils outcome, and the status each leaves (decision 5). */
  const OUTCOMES = [
    { fils: 0n, status: 'PROCESSING' },
    { fils: 1n, status: 'FAILED' },
    { fils: 2n, status: 'UNKNOWN' },
    { fils: 3n, status: 'UNKNOWN' },
    { fils: 4n, status: 'PROCESSING' },
  ] as const;
  const REQUEST = fc.record({
    outcome: fc.constantFrom(...OUTCOMES),
    // The second supplier has no payee: its requests wait.
    supplier: fc.integer({ min: 0, max: 1 }),
    // A run that reaches it dies before its answer is recorded.
    dies: fc.boolean(),
  });
  /** AED 100, or 150 for one whose run dies, and the fils: six stay under the approval threshold together (the split check). */
  const LIVES = 10_000n;
  const DIES = 15_000n;
  // The call's limit, on real time, is never reached here (B5's own tests time it; checked below): an answer held
  // back stands for a run that died. The wait is on the test's clock, which each run moves past it.
  const LIMITS = { callTimeoutMs: 180_000, unknownAfterMs: 180_001 };
  /** Two runs at once that die at the first two, one a refusal that comes late; the rest go in the second round. */
  const dying = (fils: bigint) => ({
    outcome: OUTCOMES.find((outcome) => outcome.fils === fils) ?? OUTCOMES[0],
    supplier: 0,
    dies: true,
  });
  const ROUND_TWO: [ReturnType<typeof dying>[], number] = [
    [dying(1n), dying(4n), { ...dying(2n), dies: false }, dying(0n)],
    2,
  ];

  it('sends each request once, one instruction and one transaction; one left waiting UNKNOWN, never sent again', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.array(REQUEST, { minLength: 2, maxLength: 6 }),
        fc.integer({ min: 1, max: 4 }),
        async (batch, racing) => {
          capture = new LogCapture();
          const { w, acting } = await ready();
          const asked: { request: { id: string }; outcome: (typeof OUTCOMES)[number]; supplier: number }[] = [];
          for (const r of batch) {
            const { outcome } = r;
            const amount = AED((r.dies ? DIES : LIVES) + outcome.fils);
            const request = await ask(acting, w, { amount, supplierId: w.suppliers[r.supplier] ?? '' });
            expect(request.status).toBe('APPROVED');
            asked.push({ request, outcome, supplier: r.supplier });
          }
          // Every submission counted by its instruction; in the first runs, an answer to one that dies held back.
          const sent = new Map<string, number>();
          const held = new Set<string>();
          let holding = true;
          const { promise: released, resolve: release } = Promise.withResolvers<undefined>();
          const rail: FakeRail = {
            ...w.rail,
            submitApprovedIntent: async (intent) => {
              sent.set(intent.instructionId, (sent.get(intent.instructionId) ?? 0) + 1);
              if (holding && intent.amountMinor >= DIES) {
                held.add(intent.instructionId);
                await released;
              }
              return w.rail.submitApprovedIntent(intent);
            },
          };
          const run = () =>
            createHandoff({
              list: () => Promise.resolve([w.org]),
              database: app,
              outbox: createOutbox({ ids, clock, keys }),
              rail,
              keys,
              ids,
              clock,
              logger: testLogger(capture),
              // Many unknowns in a row are this model's point: the breaker has tests of its own (handoff-lanes.db.test.ts).
              health: createRailHealth({ clock, logger: testLogger(capture), laneUnknowns: 1_000 }),
              databaseGate: handoffDatabaseGate(6),
              // One at a time, each run reaching one that dies at most: at concurrency, handoff-lanes.db.test.ts.
              limits: { total: 1, perOrganisation: 1 },
              ...LIMITS,
            }).run();

          // The first runs at once, each going until it finishes or reaches one that dies (one each at most).
          let finished = 0;
          const first = Array.from({ length: racing }, () => run().then(() => (finished += 1)));
          await expect.poll(() => finished + held.size, { timeout: 60_000 }).toBe(racing);
          // Past every wait, more at once: the rest handed off, those left waiting swept.
          holding = false;
          clock.advanceBy(LIMITS.unknownAfterMs + 1);
          await Promise.all(Array.from({ length: racing }, run));
          // The dead runs' answers come after all.
          release(undefined);
          await Promise.all(first);

          for (const { request, outcome, supplier } of asked) {
            const payment = await paymentOf(w, request.id);
            if (supplier === 1) {
              expect(await statusOf(w, request.id)).toBe('APPROVED');
              expect(payment).toEqual({ instruction: 'missing' });
              continue;
            }
            expect(await statusOf(w, request.id)).toBe('HANDED_OFF');
            const instructionId = typeof payment.instruction === 'object' ? payment.instruction.id : '';
            // Left waiting: UNKNOWN, whatever its late answer; a late refusal is still proof (B5).
            const left = outcome.status === 'FAILED' ? 'FAILED' : 'UNKNOWN';
            const status = held.has(instructionId) ? left : outcome.status;
            expect(payment).toMatchObject({ transactions: 1, transaction: { status } });
            // What it holds follows where its payment ended, however the runs raced (C3).
            expect(await holdingsOf(w, request.id), status).toEqual(HOLDS_AFTER[status]);
            expect(sent.get(instructionId)).toBe(1);
          }
          // Nothing sent but the instructions made, each once.
          expect([...sent.values()].reduce((total, count) => total + count, 0)).toBe(
            asked.filter(({ supplier }) => supplier === 0).length,
          );
          expect(lines('handoff.marked_unknown')).toHaveLength(held.size);
          expect(lines('handoff.failed')).toEqual([]);
          expect(lines('handoff.answer_unrecorded')).toEqual([]);
          expect(lines('handoff.sweep_failed')).toEqual([]);
          expect(lines('handoff.partner_timeout')).toEqual([]);
        },
      ),
      // Shrinking replays whole worlds, and a race may not replay at all: the failing batch is printed as it was.
      { numRuns: 8, endOnFailure: true, examples: [ROUND_TWO] },
    );
  }, 300_000);
});

/** The world's remittances, by the transaction each is about. */
const remittancesOf = (w: World) =>
  withTenant(app, w.org, async (tx) =>
    (
      await tx
        // A global table (0021): the world's own organisation's notices alone.
        .selectFrom('notifications.outbox')
        .select(['about_id', 'recipient_user_id', 'recipient_contact_id', 'to_contacts'])
        .where('org_id', '=', w.org)
        .where('kind', '=', 'payment_remittance')
        .orderBy('id')
        .execute()
    ).map((row) => ({ ...row })),
  );

/** The request's transaction's ID, through its instruction. */
const transactionIdOf = (w: World, requestId: string) =>
  withTenant(app, w.org, async (tx) => {
    const row = await tx
      .selectFrom('transactions.transactions as t')
      .innerJoin('instructions.instructions as i', 'i.id', 't.instruction_id')
      .select('t.id')
      .where('i.spend_request_id', '=', requestId)
      .executeTakeFirstOrThrow();
    return row.id;
  });

/** The world's fake, its accepted answers changed as a mixed-up or garbled connection might give them. */
const answeredAs = (w: World, change: (execution: PaymentExecution) => PaymentExecution): FakeRail => ({
  ...w.rail,
  submitApprovedIntent: async (intent) => {
    const answer = await w.rail.submitApprovedIntent(intent);
    return answer.kind === 'accepted' ? { ...answer, execution: change(answer.execution) } : answer;
  },
});
const credited = (execution: PaymentExecution): PaymentExecution => ({
  ...execution,
  providerStatus: 'AcceptedCreditSettlementCompleted',
  state: 'SUCCEEDED',
});

/** The world's fake, its accepted answers the creditor's account credited at once, as a faster rail might answer. */
const creditedAtOnce = (w: World): FakeRail => answeredAs(w, credited);

/** The partner's later word on the payment, applied as the outcomes module applies it: in lock order, then settled. */
const settledBy = async (w: World, requestId: string, event: TransactionEvent, facts: Partial<ProviderFacts> = {}) => {
  const key = { orgId: w.org, id: await transactionIdOf(w, requestId) };
  await withSignedStates(app, w.org, quiet(), async (tx, states) => {
    await transactionOf(tx, states, key, 'change');
    await lockHoldingsOf(tx, states, { orgId: w.org, requestId });
    const moved = await moveTransaction(
      tx,
      states,
      key,
      event,
      { ...NO_ANSWER_FACTS, ...facts },
      { actor: { type: 'system', id: 'test' }, details: {} },
    );
    if (moved.outcome !== 'moved') throw new Error(`not moved by ${event}: ${moved.outcome}`);
    await settleHoldings(tx, states, { orgId: w.org, requestId, status: moved.to, at: clock.now() });
  });
};

describe('what a handed-off request holds follows its payment (C3; ADR-006 §10–§11, SEC-LIM-02)', () => {
  /** The world's holdings checked as the API's job checks them, its pass logged. */
  const holdingsChecked = async (w: World) => {
    await createHoldingsCheck({
      list: () => Promise.resolve([w.org]),
      database: app,
      keys,
      ids,
      logger: testLogger(capture),
    }).run();
    return lines('holdings_check.passed');
  };

  it('spends it on success, its order kept for good; a reversal after gives nothing back', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    await handoffOf(w).run();
    expect(await holdingsOf(w, request.id)).toEqual(HOLDS_AFTER.PROCESSING);

    await settledBy(w, request.id, 'succeed');
    expect(await holdingsOf(w, request.id)).toEqual(HOLDS_AFTER.SUCCEEDED);
    // Later: its reservation, spent once, is left as it was (it settles once: 0040).
    clock.advanceBy(60_000);
    await settledBy(w, request.id, 'reverse');
    expect(await holdingsOf(w, request.id)).toEqual(HOLDS_AFTER.SUCCEEDED);

    expect(await holdingsChecked(w)).toEqual([
      expect.objectContaining({ mismatched: 0, tampered: 0, totals: 1, totalsMismatched: 0 }),
    ]);
  });

  it('keeps an unknown one blocked until it is known: then spent on success, given back after a proven failure', async () => {
    const { w, acting } = await ready();
    const paid = await ask(acting, w, { amount: SMALL(2n) });
    const failed = await ask(acting, w, { amount: SMALL(2n) });
    await handoffOf(w).run();
    expect(await holdingsOf(w, paid.id)).toEqual(HOLDS_AFTER.UNKNOWN);
    expect(await holdingsOf(w, failed.id)).toEqual(HOLDS_AFTER.UNKNOWN);

    await settledBy(w, paid.id, 'succeed');
    await settledBy(w, failed.id, 'fail', { rejectCode: 'AANI.AM04' });

    expect(await holdingsOf(w, paid.id)).toEqual(HOLDS_AFTER.SUCCEEDED);
    expect(await holdingsOf(w, failed.id)).toEqual(HOLDS_AFTER.FAILED);
    // Its order let go of in its slots once the failure is proven (TR-2); the paid one's held for good.
    const slotsLetGo = await withTenant(app, w.org, (tx) =>
      tx
        .selectFrom('audit.events')
        .select('details')
        .where('subject_type', '=', 'order_slot')
        .where('action', '=', 'order_slot.released')
        .execute(),
    );
    expect(slotsLetGo.length).toBeGreaterThan(0);
    for (const { details } of slotsLetGo) {
      expect(JSON.parse(details)).toMatchObject({ requestIds: failed.id.toLowerCase() });
    }
    expect(await holdingsChecked(w)).toEqual([
      expect.objectContaining({
        mismatched: 0,
        tampered: 0,
        totals: 1,
        totalsMismatched: 0,
        slotsMismatched: 0,
        slotsMissing: 0,
      }),
    ]);
  });

  it("gives a verified cancellation's amount back to its month's total once (GM-1a), the rest still held", async () => {
    const { w, acting } = await ready();
    const cancelled = await ask(acting, w, { amount: SMALL(2n) });
    const kept = await ask(acting, w, { amount: SMALL(2n) });
    await handoffOf(w).run();
    const heldBefore = await spentOf(w, acting);

    await settledBy(w, cancelled.id, 'cancel');

    expect(await holdingsOf(w, cancelled.id)).toEqual({ reservation: 'RELEASED', released: true });
    expect(await holdingsOf(w, kept.id)).toEqual(HOLDS_AFTER.UNKNOWN);
    expect(await spentOf(w, acting)).toBe(heldBefore - SMALL(2n).minor);
    const released = await withTenant(app, w.org, (tx) =>
      tx
        .selectFrom('audit.events')
        .select('action')
        .where('subject_type', '=', 'month_total')
        .where('action', '=', 'month_total.released')
        .execute(),
    );
    expect(released).toHaveLength(1);
    // Its payee's windows likewise, each once (GM-1b): its supplier's, its payee key's and the pair's, the kept one
    // still in each.
    const windowReleased = await withTenant(app, w.org, (tx) =>
      tx
        .selectFrom('audit.events')
        .select('details')
        .where('subject_type', '=', 'payee_window')
        .where('action', '=', 'payee_window.released')
        .execute(),
    );
    expect(windowReleased).toHaveLength(3);
    for (const { details } of windowReleased) {
      expect(JSON.parse(details)).toMatchObject({
        requestIds: cancelled.id.toLowerCase(),
        amountMinor: SMALL(2n).minor.toString(),
      });
    }
    expect(await holdingsChecked(w)).toEqual([
      expect.objectContaining({
        mismatched: 0,
        tampered: 0,
        totals: 1,
        totalsMismatched: 0,
        totalsMissing: 0,
        windows: 3,
        windowsMismatched: 0,
        windowsMissing: 0,
      }),
    ]);
  });

  it('SEC-LIM-02: an unknown payment still uses the month and blocks its order; a failed one gives both back', async () => {
    // A month of AED 500: the unknown AED 200.02 and the refused AED 200.01 both fit, with room for one more only.
    const { w, acting } = await ready({
      perOrderLimit: AED(50_000n),
      monthlyLimit: AED(50_000n),
      approvalThreshold: AED(50_000n),
    });
    const unknown = await ask(acting, w, { amount: SMALL(2n), orderReference: 'INV-C3-UNKNOWN' });
    const refused = await ask(acting, w, { amount: SMALL(1n), orderReference: 'INV-C3-REFUSED' });
    await handoffOf(w).run();

    const twice = await ask(acting, w, { amount: SMALL(), orderReference: 'INV-C3-UNKNOWN' });
    expect(twice.reasons).toContain('DUPLICATE_ORDER_REFERENCE');
    // Decided on the signed month total (GM-1a): the unknown's AED 200.02 still counts, so AED 299.99 more is over.
    const over = await ask(acting, w, { amount: AED(50_000n - SMALL(2n).minor + 1n), orderReference: 'INV-C3-OVER' });
    expect(over.status).not.toBe('APPROVED');
    expect(over.reasons).toContain('MANDATE_MONTHLY_LIMIT');
    // The refused one's AED 200.01 given back: AED 299.98 reaches the limit exactly, and its order is free again.
    const again = await ask(acting, w, { amount: AED(50_000n - SMALL(2n).minor), orderReference: 'INV-C3-REFUSED' });
    expect(again.reasons).not.toContain('DUPLICATE_ORDER_REFERENCE');
    expect(again.status).toBe('APPROVED');
    expect(await holdingsOf(w, refused.id)).toEqual(HOLDS_AFTER.FAILED);
    expect(await holdingsOf(w, unknown.id)).toEqual(HOLDS_AFTER.UNKNOWN);
  });

  describe('refused past the app (0060), and alarmed by the holdings check where it got past', () => {
    /** `change` run as the tables' owner on the world's rows, with the guards on, or switched off for it. */
    const asOwner = async (w: World, change: (owner: TestClient) => Promise<unknown>, guards: 'on' | 'off') => {
      const owner = await database.connect('owner');
      try {
        await owner.query("select pg_catalog.set_config('app.org_id', $1, false)", [w.org]);
        await owner.query('begin');
        if (guards === 'off') {
          await owner.query('alter table limit_reservations.reservations disable trigger user');
          await owner.query('alter table spend_requests.order_claims disable trigger user');
        }
        await change(owner);
        if (guards === 'off') {
          await owner.query('alter table limit_reservations.reservations enable trigger user');
          await owner.query('alter table spend_requests.order_claims enable trigger user');
        }
        await owner.query('commit');
      } catch (error) {
        await owner.query('rollback');
        throw error;
      } finally {
        await owner.end();
      }
    };
    /** The request's reservation moved to `state`, settled or not as 0040's `settled_at_its_end` needs. */
    const reservationTo = (state: string) => (id: string) => (owner: TestClient) =>
      owner.query(
        `update limit_reservations.reservations
           set state = $1, settled_at = case when $1 in ('FINALISED', 'RELEASED') then reserved_at end
           where request_id = $2`,
        [state, id],
      );
    const claimReleased = (id: string) => (owner: TestClient) =>
      owner.query('update spend_requests.order_claims set released_at = claimed_at where request_id = $1', [id]);

    it.each([
      ['released while under way', 'PROCESSING', 0n, reservationTo('RELEASED')],
      ['finalised while under way', 'PROCESSING', 0n, reservationTo('FINALISED')],
      ['blocked while under way', 'PROCESSING', 0n, reservationTo('BLOCKED_UNKNOWN')],
      ['released while unknown', 'UNKNOWN', 2n, reservationTo('RELEASED')],
      ['finalised while unknown', 'UNKNOWN', 2n, reservationTo('FINALISED')],
      ['its claim released while unknown', 'UNKNOWN', 2n, claimReleased],
      ['its claim released while under way', 'PROCESSING', 0n, claimReleased],
    ] as const)('a reservation or claim %s', async (_name, status, fils, change) => {
      const { w, acting } = await ready();
      const request = await ask(acting, w, { amount: ALLOWED(fils) });
      await handoffOf(w).run();
      expect(await paymentOf(w, request.id)).toMatchObject({ transaction: { status } });

      await expect(asOwner(w, change(request.id), 'on')).rejects.toThrow(
        /only as its payment does|only after its payment failed/,
      );
      expect(await holdingsOf(w, request.id)).toEqual(HOLDS_AFTER[status]);

      await asOwner(w, change(request.id), 'off');
      expect(await holdingsChecked(w)).toEqual([expect.objectContaining({ mismatched: 1 })]);
    });

    it('a failed one kept held: never given back is a mismatch too', async () => {
      const { w, acting } = await ready();
      const request = await ask(acting, w, { amount: ALLOWED(1n) });
      await handoffOf(w).run();
      await asOwner(
        w,
        (owner) =>
          owner.query(
            `update limit_reservations.reservations set state = 'HELD', settled_at = null where request_id = $1`,
            [request.id],
          ),
        'off',
      );

      expect(await holdingsChecked(w)).toEqual([expect.objectContaining({ mismatched: 1 })]);
    });

    it('a handed-off request whose transaction is gone holds nothing it can be matched against', async () => {
      const { w, acting } = await ready();
      const request = await ask(acting, w, { amount: ALLOWED() });
      await handoffOf(w).run();
      const owner = await tamperAsOwner(database, TRANSACTIONS, w.org);
      try {
        await owner.query(
          `delete from transactions.transactions where instruction_id =
             (select id from instructions.instructions where spend_request_id = $1)`,
          [request.id],
        );
      } finally {
        await owner.end();
      }

      expect(await holdingsChecked(w)).toEqual([expect.objectContaining({ mismatched: 1 })]);
    });
    it.each([
      ['instruction', INSTRUCTIONS],
      ['transaction', TRANSACTIONS],
    ] as const)(
      'a handed-off request whose %s can’t be believed holds nothing it can be matched against',
      async (_name, table) => {
        const { w, acting } = await ready();
        const request = await ask(acting, w, { amount: SMALL() });
        await handoffOf(w).run();
        const payment = await paymentOf(w, request.id);
        const instructionId = typeof payment.instruction === 'object' ? payment.instruction.id : '';
        const transactionId = typeof payment.transaction === 'object' ? payment.transaction.id : '';
        const owner = await tamperAsOwner(database, table, w.org);
        try {
          await owner.stripSeals(table === INSTRUCTIONS ? instructionId : transactionId);
        } finally {
          await owner.end();
        }

        expect(await holdingsChecked(w)).toEqual([expect.objectContaining({ mismatched: 1 })]);
      },
    );
  });

  it('settles in the lock order: its holdings locked before the head, so their holder never waits on it (ADR-006 §6)', async () => {
    const { w, acting } = await ready();
    // Refused: Tx B gives its holdings back, so it writes them.
    const request = await ask(acting, w, { amount: SMALL(1n) });
    const { promise: answered, resolve: answer } = Promise.withResolvers<undefined>();
    const { promise: called, resolve: calling } = Promise.withResolvers<undefined>();
    const rail: FakeRail = {
      ...w.rail,
      submitApprovedIntent: async (intent) => {
        calling(undefined);
        await answered;
        return w.rail.submitApprovedIntent(intent);
      },
    };
    const run = handoffOf(w, rail).run();
    await called;
    // Something holding the request's reservation (as an ending or a holdings page would) as the answer is recorded.
    const holder = await database.connect('owner');
    try {
      await holder.query("select pg_catalog.set_config('app.org_id', $1, false)", [w.org]);
      await holder.query('begin');
      await holder.query('select id from limit_reservations.reservations where request_id = $1 for no key update', [
        request.id,
      ]);
      answer(undefined);
      await waitUntilQueued(database.as('admin'), 1);
      // Tx B waits at the reservation (11) holding nothing of the head (12): the organisation's head is free.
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
    await run;

    expect(await holdingsOf(w, request.id)).toEqual(HOLDS_AFTER.FAILED);
    expect(lines('handoff.handed_off')).toEqual([
      expect.objectContaining({ requestId: request.id, recorded: 'recorded' }),
    ]);
  });
});

describe('a payment that SUCCEEDED queues its supplier’s remittance email, once (C2b; partner decision 34a)', () => {
  it('queues one remittance to the supplier itself, about the transaction, in the Tx B that records SUCCEEDED', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });

    await handoffOf(w, creditedAtOnce(w)).run();

    expect(await holdingsOf(w, request.id)).toEqual(HOLDS_AFTER.SUCCEEDED);
    expect(await remittancesOf(w)).toEqual([
      {
        about_id: await transactionIdOf(w, request.id),
        recipient_user_id: null,
        recipient_contact_id: null,
        to_contacts: false,
      },
    ]);
    // Another run finds nothing approved: the payment, and its remittance, once.
    await handoffOf(w, creditedAtOnce(w)).run();
    expect(await remittancesOf(w)).toHaveLength(1);
  });

  it('queues none for a payment under way, refused or unknown: only one that SUCCEEDED is told', async () => {
    const { w, acting } = await ready();
    const underWay = await ask(acting, w, { amount: SMALL() });
    const refused = await ask(acting, w, { amount: SMALL(1n) });
    const unknown = await ask(acting, w, { amount: SMALL(2n) });

    await handoffOf(w).run();

    expect(await holdingsOf(w, underWay.id)).toEqual(HOLDS_AFTER.PROCESSING);
    expect(await holdingsOf(w, refused.id)).toEqual(HOLDS_AFTER.FAILED);
    expect(await holdingsOf(w, unknown.id)).toEqual(HOLDS_AFTER.UNKNOWN);
    expect(await remittancesOf(w)).toEqual([]);
  });

  describe('read as it is sent, from the payment’s verified records (remittances.ts)', () => {
    const SUPPLIER_EMAIL = 'accounts@gulf-office.example.test';
    const remittances = () => createRemittances({ database: app, keys, ids, logger: testLogger(capture) });
    /**
     * An order reference the rail can't carry whole: its bank reference keeps the Latin part alone. Not
     * invoice-shaped (Arabic letters), so the supplier is shown that bank reference in its place (AG11).
     */
    const INVOICE = 'فاتورة INV-C2B-0042';

    /** What the world's audit log keeps of its remittances (partner S119): readable by its admins. */
    const remittanceEvents = (w: World) =>
      withTenant(app, w.org, async (tx) =>
        (
          await tx
            .selectFrom('audit.events')
            .select(['actor_type', 'actor_id', 'action', 'subject_id', 'details'])
            .where('org_id', '=', w.org)
            .where('subject_type', '=', 'payment_remittance')
            .orderBy('seq')
            .execute()
        ).map((row) => ({ ...row, details: JSON.parse(row.details) as unknown })),
      );

    /** A world whose first supplier holds SUPPLIER_EMAIL (unless `email` says otherwise), and one payment to it credited. */
    async function paid(email: string | null = SUPPLIER_EMAIL) {
      const { w, acting } = await ready();
      const supplierId = w.suppliers[0] ?? '';
      if (email !== null) await shared.detailsChanged(w, supplierId, undefined, email);
      const request = await ask(acting, w, { amount: ALLOWED(), orderReference: INVOICE });
      await handoffOf(w, creditedAtOnce(w)).run();
      return { w, supplierId, request, transactionId: await transactionIdOf(w, request.id) };
    }

    it('gives the supplier’s address and the payment’s four facts: who paid, the invoice, the bank reference, the amount', async () => {
      const { w, request, transactionId } = await paid();
      const payment = await paymentOf(w, request.id);
      if (typeof payment.instruction === 'string') throw new Error('no instruction');

      expect(payment.instruction.paymentReference).toBe('INV-C2B-0042');
      expect(await remittances().remittanceOf(w.org, transactionId)).toEqual({
        outcome: 'send',
        to: SUPPLIER_EMAIL,
        paid: {
          payerName: 'Acme Trading LLC',
          orderReference: INVOICE,
          bankReference: 'INV-C2B-0042',
          amountMinor: ALLOWED().minor,
          currency: 'AED',
        },
      });
      // Nothing kept until it is sent; then that it was, by the API, with which reference it showed
      // (AG11: never the agent's text itself), never the address.
      expect(await remittanceEvents(w)).toEqual([]);
      await remittances().emailed(w.org, transactionId, 'payment_reference');
      expect(await remittanceEvents(w)).toEqual([
        {
          actor_type: 'system',
          actor_id: 'api',
          action: 'payment.remittance_emailed',
          subject_id: transactionId,
          details: { reference: 'payment_reference' },
        },
      ]);
    });

    it('keeps a remittance given up in the audit log, with why, by the API (gate H2)', async () => {
      const { w, transactionId } = await paid();
      await remittances().givenUp(w.org, transactionId, 'address_refused');
      expect(await remittanceEvents(w)).toEqual([
        {
          actor_type: 'system',
          actor_id: 'api',
          action: 'payment.remittance_failed',
          subject_id: transactionId,
          details: { reason: 'address_refused' },
        },
      ]);
    });

    it('says no email when the version paid holds none (34c), and off once the setting is turned off since (34b)', async () => {
      const bare = await paid(null);
      expect(await remittances().remittanceOf(bare.w.org, bare.transactionId)).toEqual({ outcome: 'no_email' });
      expect(await remittanceEvents(bare.w)).toMatchObject([
        { action: 'payment.remittance_skipped', subject_id: bare.transactionId, details: { reason: 'no_email' } },
      ]);

      const { w, supplierId, transactionId } = await paid();
      await signed(w, async (tx, states) => {
        await supplierOf(tx, states, { orgId: w.org, id: supplierId }, 'change');
        const read = await remittanceOf(tx, states, { orgId: w.org, supplierId }, 'change');
        if (read.outcome === 'tampered') throw new Error('tampered');
        await setRemittance(tx, states, read, {
          orgId: w.org,
          supplierId,
          remittanceEmail: 'off',
          at: clock.now(),
          actor: OPERATOR,
        });
      });
      expect(await remittances().remittanceOf(w.org, transactionId)).toEqual({ outcome: 'off' });
      expect(await remittanceEvents(w)).toMatchObject([
        { action: 'payment.remittance_skipped', subject_id: transactionId, details: { reason: 'setting_off' } },
      ]);
    });

    it('says not succeeded for a payment still under way, whatever its setting and address', async () => {
      const { w, acting } = await ready();
      await shared.detailsChanged(w, w.suppliers[0] ?? '', undefined, SUPPLIER_EMAIL);
      const request = await ask(acting, w, { amount: ALLOWED() });
      await handoffOf(w).run();

      const transactionId = await transactionIdOf(w, request.id);
      expect(await remittances().remittanceOf(w.org, transactionId)).toEqual({ outcome: 'not_succeeded' });
      expect(await remittanceEvents(w)).toMatchObject([
        {
          action: 'payment.remittance_skipped',
          subject_id: transactionId,
          details: { reason: 'payment_not_succeeded' },
        },
      ]);
    });

    it('throws, sending nothing, for a transaction it can’t find or can’t believe (its alarm raised)', async () => {
      const { w, transactionId } = await paid();
      await expect(remittances().remittanceOf(w.org, ids.next())).rejects.toThrow("can't be believed");

      const owner = await tamperAsOwner(database, TRANSACTIONS, w.org);
      try {
        await owner.stripSeals(transactionId);
      } finally {
        await owner.end();
      }
      await expect(remittances().remittanceOf(w.org, transactionId)).rejects.toThrow("can't be believed");
      expect(lines('audit.integrity_failed').length).toBeGreaterThan(0);
    });

    it.each([
      ['its supplier version', SUPPLIER_VERSIONS],
      ['its supplier’s setting', REMITTANCE_SETTINGS],
      ['its request', SPEND_REQUESTS],
    ] as const)('throws, sending nothing, when %s can’t be believed', async (_what, table) => {
      const { w, supplierId, request, transactionId } = await paid();
      const payment = await paymentOf(w, request.id);
      if (typeof payment.instruction === 'string') throw new Error('no instruction');
      const id = {
        [SUPPLIER_VERSIONS.table]: payment.instruction.supplierVersionId,
        [REMITTANCE_SETTINGS.table]: supplierId,
        [SPEND_REQUESTS.table]: request.id,
      }[table.table];
      const owner = await tamperAsOwner(database, table, w.org);
      try {
        await owner.stripSeals(id);
      } finally {
        await owner.end();
      }

      await expect(remittances().remittanceOf(w.org, transactionId)).rejects.toThrow("can't be believed");
    });
  });
});

describe('a row changed past the app before the hand-off (FX-TAMPER; gate H7)', () => {
  type Owner = Awaited<ReturnType<typeof tamperAsOwner>>;

  /** The run once, by a rail that counts its calls; then what it made and whether the organisation is held. */
  async function handedOnce(w: World, requestId: string, anchors?: AnchorStore | Anchoring) {
    const { rail, submitted } = counted(w);
    // A store alone: its anchors as given, none made at the run.
    const anchoring = anchors === undefined || 'anchors' in anchors ? anchors : { anchors, anchorFirst: noAnchorMade };
    await handoffOf(w, rail, undefined, anchoring).run();
    const hold = await signed(w, (tx, states) => states.holdRecord(tx, w.org));
    return {
      submitted: submitted(),
      payment: await paymentOf(w, requestId),
      status: await statusOf(w, requestId),
      hold,
    };
  }

  /** What every row asks of Tx A: no call, no instruction, not handed off, the organisation held, the alarm said. */
  function refusedWithTheHold(made: Awaited<ReturnType<typeof handedOnce>>) {
    expect(made.submitted).toBe(0);
    expect(made.payment).toEqual({ instruction: 'missing' });
    expect(made.status).not.toBe('HANDED_OFF');
    expect(made.hold).toMatchObject({ outcome: 'held' });
    expect(lines('audit.integrity_failed').length).toBeGreaterThan(0);
  }

  /** The owner's own statements on one of the world's tables, the connection ended after. */
  async function asOwner(w: World, table: Parameters<typeof tamperAsOwner>[1], run: (owner: Owner) => Promise<void>) {
    const owner = await tamperAsOwner(database, table, w.org);
    try {
      await run(owner);
    } finally {
      await owner.end();
    }
  }

  /** The two guards a decision flipped would meet off while `run` flips it: its status move, and its decision fixed at creation. */
  async function decisionGuardsOff(run: () => Promise<void>, owner: Owner) {
    await owner.query(
      'alter table spend_requests.requests disable trigger status_guard, disable trigger fixed_at_creation',
    );
    try {
      await run();
    } finally {
      await owner.query(
        'alter table spend_requests.requests enable trigger status_guard, enable trigger fixed_at_creation',
      );
    }
  }

  it('SEC-DB-05 refuses a request set APPROVED past the app, with no signed approval: no call, the hold', async () => {
    const { w, acting } = await ready();
    // Over the approval threshold (AED 1,000): it waits for an admin's approval.
    const waiting = await ask(acting, w, { amount: AED(150_000n) });
    expect(await statusOf(w, waiting.id)).toBe('APPROVAL_REQUIRED');
    await asOwner(w, SPEND_REQUESTS, (owner) => owner.setColumn(waiting.id, 'status', 'APPROVED'));

    refusedWithTheHold(await handedOnce(w, waiting.id));
  });

  it('SEC-DB-07 refuses a request whose decision is flipped past the app, DENIED to APPROVED: no call, the hold', async () => {
    const { w, acting } = await ready();
    // Past the source's consent: denied at once.
    const denied = await ask(acting, w, { amount: AED(10_000_000n) });
    expect(await statusOf(w, denied.id)).toBe('DENIED');
    await asOwner(w, SPEND_REQUESTS, (owner) =>
      decisionGuardsOff(async () => {
        // In one statement: an ALLOW carries no reasons (0039's reasons_with_the_decision).
        await owner.query(
          "update spend_requests.requests set status = 'APPROVED', decision = 'ALLOW', reason_codes = null where id = $1",
          [denied.id],
        );
      }, owner),
    );

    refusedWithTheHold(await handedOnce(w, denied.id));
  });

  it('SEC-DB-07 refuses a request put back to its older signed state, approved, after its cancel: no call, the hold', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    expect(await statusOf(w, request.id)).toBe('APPROVED');
    // Its row as approved, whole: an older state its own signed event still seals.
    let saved: Awaited<ReturnType<Owner['saveRow']>> | undefined;
    await asOwner(w, SPEND_REQUESTS, async (owner) => {
      saved = await owner.saveRow(request.id);
    });
    await signed(w, (tx, states) =>
      cancelRequest(
        tx,
        states,
        keys,
        { orgId: w.org, id: request.id },
        { kind: 'user', userId: w.admin.userId },
        clock.now(),
      ),
    );
    expect(await statusOf(w, request.id)).toBe('CANCELLED');
    await asOwner(w, SPEND_REQUESTS, (owner) =>
      owner.withoutStatusGuard(async () => {
        if (saved === undefined) throw new Error('no saved row');
        await owner.restoreRow(saved);
      }),
    );

    refusedWithTheHold(await handedOnce(w, request.id));
  });

  it('SEC-DB-02 refuses a verified payee’s key changed past the app after the approval: no call, the hold', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    await asOwner(w, SUPPLIERS, (owner) => owner.setColumn(w.suppliers[0] ?? '', 'payee_key', 'planted-payee'));

    refusedWithTheHold(await handedOnce(w, request.id));
  });

  it('SEC-DB-02 refuses the payee’s bank reference changed past the app after the approval: no call, the hold', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    // The supplier's version in force: its beneficiary reference is what Tx A sends the partner to pay.
    let versionId: string | undefined;
    await asOwner(w, SUPPLIERS, async (owner) => {
      [{ current_version_id: versionId } = { current_version_id: undefined }] = await owner.query<{
        current_version_id: string;
      }>('select current_version_id from suppliers.suppliers where id = $1', [w.suppliers[0]]);
    });
    // Past the database's own guard too (a version is made once): only the seal is left to find it.
    await asOwner(w, SUPPLIER_VERSIONS, async (owner) => {
      await owner.query('alter table suppliers.supplier_versions disable trigger made_once');
      try {
        await owner.setColumn(versionId ?? '', 'beneficiary_ref', 'planted-beneficiary');
      } finally {
        await owner.query('alter table suppliers.supplier_versions enable trigger made_once');
      }
    });

    refusedWithTheHold(await handedOnce(w, request.id));
  });

  it('SEC-AG-12 refuses a mandate version’s end pushed out past the app once it has passed: no call, the hold (6F1 G3)', async () => {
    const { w, acting } = await ready({ endsAt: new Date(clock.now().getTime() + HOUR) });
    const request = await ask(acting, w, { amount: ALLOWED() });
    clock.advanceBy(HOUR);
    const mandateId = await mandateIdOf(w);
    const { current_version_id: versionId } = await withTenant(app, w.org, (tx) =>
      tx
        .selectFrom('mandates.mandates')
        .select('current_version_id')
        .where('id', '=', mandateId)
        .executeTakeFirstOrThrow(),
    );
    await asOwner(w, MANDATE_VERSIONS, async (owner) => {
      await owner.query('alter table mandates.versions disable trigger made_once');
      try {
        await owner.setColumn(versionId ?? '', 'ends_at', new Date(clock.now().getTime() + 24 * HOUR).toISOString());
      } finally {
        await owner.query('alter table mandates.versions enable trigger made_once');
      }
    });

    refusedWithTheHold(await handedOnce(w, request.id));
  });

  it('SEC-DB-08 refuses the organisation unfrozen past the app after the approval: no call, the hold', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    await signed(w, (tx, states) =>
      states.changeStatus(tx, ORGANIZATIONS, { orgId: w.org, id: w.org }, 'freeze', {
        actor: OPERATOR,
        action: 'organization.freeze',
        details: {},
      }),
    );
    await database
      .as('admin')
      .query(`update organizations.organizations set status = 'ACTIVE' where org_id = $1`, [w.org]);

    refusedWithTheHold(await handedOnce(w, request.id));
  });

  it('SEC-DB-08 refuses the agent reactivated past the app after the approval: no call, the hold', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    await signed(w, (tx, states) =>
      states.changeStatus(tx, AGENTS, { orgId: w.org, id: w.agent }, 'suspend', {
        actor: OPERATOR,
        action: 'agent.suspended',
        details: {},
      }),
    );
    await asOwner(w, AGENTS, (owner) => owner.setColumn(w.agent, 'status', 'ACTIVE'));

    refusedWithTheHold(await handedOnce(w, request.id));
  });

  it('SEC-DB-11 refuses once the organisation’s audit chain is wound back after the approval: no call, the hold', async () => {
    const { w, acting } = await ready();
    let head: Awaited<ReturnType<Owner['saveHead']>> | undefined;
    await asOwner(w, SPEND_REQUESTS, async (owner) => {
      head = await owner.saveHead();
    });
    // Approved, then the chain put back to before it: the approval's events gone, the row still approved.
    const request = await ask(acting, w, { amount: ALLOWED() });
    await asOwner(w, SPEND_REQUESTS, async (owner) => {
      if (head === undefined) throw new Error('no saved head');
      await owner.windBack(head);
    });

    refusedWithTheHold(await handedOnce(w, request.id));
  });

  /** An anchorFirst that anchors nothing (the database unreachable, say). */
  const noAnchorMade = () => Promise.resolve();

  /** The organisation's chain anchored where its head is now, as the anchor check anchors it (H11). */
  async function anchoredNow(w: World): Promise<AnchorStore> {
    let head: Awaited<ReturnType<Owner['saveHead']>> | undefined;
    await asOwner(w, SPEND_REQUESTS, async (owner) => {
      head = await owner.saveHead();
    });
    if (head === undefined) throw new Error('no head');
    const anchors = createMemoryAnchorStore();
    const chain = { kind: 'organisation', orgId: w.org } as const;
    anchors.keep(signAnchor(keys, chain, { seq: BigInt(head.seq), hash: head.hash, macKeyVersion: 1 }, clock.now()));
    return anchors;
  }

  /**
   * The anchor check's walk of the whole chain, kept in a digest (AT13) as job-list.ts keeps one, and the chain anchored
   * where it stands: what a process holding the digest gives Tx A. Every signed state read here is held to it until
   * `checkStatesWith(undefined)`.
   */
  async function digestedNow(
    w: World,
    forgetting: 'requests' | 'nothing' = 'nothing',
  ): Promise<{ anchors: AnchorStore; digest: DigestLog }> {
    const digest = createDigestLog({
      keys,
      logger: testLogger(capture),
      now: () => clock.now(),
      epoch: 1,
      alertAfterMs: 60_000,
      mostBytes: 64 * 1024 * 1024,
      // As job-list.ts gives it: a request's facts forgotten past the approval horizon (AT13d).
      ...(forgetting === 'requests' ? { forgetRequestsAfterMs: APPROVAL_HORIZON_MS } : {}),
    });
    const chain = { kind: 'organisation', orgId: w.org } as const;
    const step = await createAuditTrail({ keys, ids }).checkFromAnchor(app, w.org, CHAIN_START);
    if (!step.ok || step.signed === undefined) throw new Error('The chain should have checked out');
    digest.record(chain, step.signed, clock.now(), { from: 0n, to: step });
    const anchors = createMemoryAnchorStore();
    anchors.keep(signAnchor(keys, chain, step, clock.now()));
    return { anchors, digest };
  }

  describe('AT13: an authority row’s newest signed events deleted below the anchor, its row rolled back', () => {
    interface Stop {
      readonly table: typeof AGENT_KEYS | typeof AGENTS;
      readonly action: string;
      readonly id: (acting: { readonly keyId: string }, w: World) => string;
      readonly change: (w: World, id: string) => Promise<unknown>;
    }
    const by = (action: string) => ({ actor: OPERATOR, action, details: { reason: 'test' } });
    const KEY_REVOKED: Stop = {
      table: AGENT_KEYS,
      action: 'agent_key.revoked',
      id: (acting) => acting.keyId,
      change: (w, id) =>
        signed(w, (tx, states) =>
          states.changeStatus(tx, AGENT_KEYS, { orgId: w.org, id }, 'revoke', by('agent_key.revoked')),
        ),
    };
    const AGENT_SUSPENDED: Stop = {
      table: AGENTS,
      action: 'agent.suspended',
      id: (_acting, w) => w.agent,
      change: (w, id) =>
        signed(w, (tx, states) =>
          states.changeStatus(tx, AGENTS, { orgId: w.org, id }, 'suspend', by('agent.suspended')),
        ),
    };

    /** An approved request, then the row changed (a stop) and the change taken back by the owner below the anchor. */
    async function rolledBack(stop: Stop) {
      const { w, acting } = await ready();
      const request = await ask(acting, w, { amount: ALLOWED() });
      const id = stop.id(acting, w);
      let saved: SavedRow | undefined;
      await asOwner(w, stop.table, async (owner) => {
        saved = await owner.saveRow(id);
      });
      await stop.change(w, id);
      // Events after it, so the change lies below the anchor and is not the anchored event itself.
      await withTenant(app, w.org, async (tx) => {
        for (const step of [1, 2]) {
          await createAuditTrail({ keys, ids }).record(tx, w.org, {
            actor: OPERATOR,
            action: 'probe.stepped',
            subject: { type: 'probe', id: w.agent, version: step },
            details: { step },
          });
        }
      });
      const kept = await digestedNow(w);
      const row = saved;
      if (row === undefined) throw new Error('nothing saved');
      await asOwner(w, stop.table, async (owner) => {
        await owner.query('delete from audit.events where org_id = $1 and subject_id = $2 and action = $3', [
          w.org,
          id,
          stop.action,
        ]);
        await owner.withoutStatusGuard(() => owner.restoreRow(row));
      });
      return { w, request, ...kept };
    }

    it.each([
      ['an agent key’s revocation', KEY_REVOKED],
      ['an agent’s suspension', AGENT_SUSPENDED],
    ] as const)('%s: Tx A refuses at decision time, the hold, no call', async (_what, stop) => {
      const { w, request, anchors, digest } = await rolledBack(stop);
      checkStatesWith(digest);
      try {
        refusedWithTheHold(await handedOnce(w, request.id, { anchors, anchorFirst: noAnchorMade, digest }));
      } finally {
        checkStatesWith(undefined);
      }
      expect(lines('audit.integrity_failed')).toContainEqual(
        expect.objectContaining({ check: 'state', reason: 'log', subjectType: stop.table.subject }),
      );
    });

    it('the positive control: with no digest the anchor alone lets the payment go, the limit AT13 closes', async () => {
      const { w, request, anchors } = await rolledBack(KEY_REVOKED);
      const made = await handedOnce(w, request.id, { anchors, anchorFirst: noAnchorMade });
      expect(made).toMatchObject({ submitted: 1, status: 'HANDED_OFF', hold: { outcome: 'clear' } });
    });

    it('a digest not yet read since the start: the payment waits, digest_pending, no call, no hold', async () => {
      const { w, acting } = await ready();
      const request = await ask(acting, w, { amount: ALLOWED() });
      const anchors = await anchoredNow(w);
      const unread = createDigestLog({
        store: createFakeWriteOnceStore().store,
        keys,
        logger: testLogger(capture),
        now: () => clock.now(),
        epoch: 1,
        alertAfterMs: 60_000,
        mostBytes: 1024 * 1024,
      });
      checkStatesWith(unread);
      try {
        const made = await handedOnce(w, request.id, { anchors, anchorFirst: noAnchorMade, digest: unread });
        expect(made).toMatchObject({ submitted: 0, status: 'APPROVED', hold: { outcome: 'clear' } });
      } finally {
        checkStatesWith(undefined);
      }
      expect(lines('handoff.waiting')).toEqual([
        expect.objectContaining({ requestId: request.id, why: 'digest_pending' }),
      ]);
      expect(lines('audit.integrity_failed')).toEqual([]);
    });

    it('a chain grown honestly since the digest’s walk hands off as ever: no false alarm', async () => {
      const { w, acting } = await ready();
      await ask(acting, w, { amount: ALLOWED() });
      const { anchors, digest } = await digestedNow(w);
      const later = await ask(acting, w, { amount: ALLOWED() });
      checkStatesWith(digest);
      try {
        const made = await handedOnce(w, later.id, { anchors, anchorFirst: noAnchorMade, digest });
        expect(made).toMatchObject({ submitted: 2, status: 'HANDED_OFF', hold: { outcome: 'clear' } });
      } finally {
        checkStatesWith(undefined);
      }
      expect(lines('audit.integrity_failed')).toEqual([]);
    });

    it('AT13c: the platform chain anchored past what the digest covers: the payment waits, digest_pending; covered, it goes', async () => {
      const { w, acting } = await ready();
      const request = await ask(acting, w, { amount: ALLOWED() });
      const { anchors, digest } = await digestedNow(w);
      const platform = { kind: 'platform' } as const;
      // The platform chain's own head (TR-1: the digest's coverage head is one the pause's read is held to).
      const walked = await chain.checkFromAnchor(app, CHAIN_START);
      if (!walked.ok) throw new Error('the platform chain should check out');
      const head = { seq: walked.seq, hash: walked.hash, macKeyVersion: walked.macKeyVersion };
      anchors.keep(signAnchor(keys, platform, head, clock.now()));
      checkStatesWith(digest);
      try {
        const waited = await handedOnce(w, request.id, { anchors, anchorFirst: noAnchorMade, digest });
        expect(waited).toMatchObject({ submitted: 0, status: 'APPROVED', hold: { outcome: 'clear' } });
        expect(lines('handoff.waiting')).toEqual([
          expect.objectContaining({ requestId: request.id, why: 'digest_pending' }),
        ]);
        // The whole walk of the platform chain recorded, as the anchor check's first run after a start does.
        digest.record(platform, new Map(), clock.now(), { from: 0n, to: head });
        const made = await handedOnce(w, request.id, { anchors, anchorFirst: noAnchorMade, digest });
        expect(made).toMatchObject({ submitted: 1, status: 'HANDED_OFF', hold: { outcome: 'clear' } });
      } finally {
        checkStatesWith(undefined);
      }
      expect(lines('audit.integrity_failed')).toEqual([]);
    });
  });

  it('AT13d: a cancel rolled back to APPROVED once the digest forgot the request: Tx A refuses it APPROVAL_LAPSED, no call', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    let saved: SavedRow | undefined;
    await asOwner(w, SPEND_REQUESTS, async (owner) => {
      saved = await owner.saveRow(request.id);
    });
    await signed(w, (tx, states) =>
      cancelRequest(
        tx,
        states,
        keys,
        { orgId: w.org, id: request.id },
        { kind: 'user', userId: w.admin.userId },
        clock.now(),
      ),
    );
    const { anchors, digest } = await digestedNow(w, 'requests');
    const chain = { kind: 'organisation', orgId: w.org } as const;
    expect(digest.latest(chain, SPEND_REQUESTS.subject, request.id)).toBeDefined();
    // The approval sealed now by the database's clock, so only the app's clock can age it: the horizon, the digest's
    // day of margin and a few minutes on, the digest's next record forgets the request.
    clock.advanceBy(APPROVAL_HORIZON_MS + 24 * HOUR + 5 * 60_000);
    digest.record(chain, new Map(), clock.now());
    expect(digest.latest(chain, SPEND_REQUESTS.subject, request.id)).toBeUndefined();
    const row = saved;
    if (row === undefined) throw new Error('nothing saved');
    await asOwner(w, SPEND_REQUESTS, async (owner) => {
      await owner.query('delete from audit.events where org_id = $1 and subject_id = $2 and action = $3', [
        w.org,
        request.id,
        'spend_request.cancelled',
      ]);
      await owner.withoutStatusGuard(() => owner.restoreRow(row));
    });
    expect(await statusOf(w, request.id)).toBe('APPROVED');

    checkStatesWith(digest);
    try {
      const made = await handedOnce(w, request.id, { anchors, anchorFirst: noAnchorMade, digest });
      expect(made).toMatchObject({ submitted: 0, payment: { instruction: 'missing' }, status: 'DENIED' });
    } finally {
      checkStatesWith(undefined);
    }
    expect(lines('handoff.denied')).toEqual([
      expect.objectContaining({ requestId: request.id, causes: 'APPROVAL_LAPSED' }),
    ]);
  });

  /** Events of the organisation's own, sealed by the app's keys and naming no state: the chain grows, nothing else. */
  const grown = (w: World, times: number) =>
    withTenant(app, w.org, async (tx) => {
      const trail = createAuditTrail({ keys, ids });
      for (let time = 0; time < times; time += 1) {
        await trail.record(tx, w.org, {
          actor: OPERATOR,
          action: 'invitation.drafted',
          subject: { type: 'invitation', id: ids.next(), version: 1 },
          details: {},
        });
      }
    });

  const anchorAlarms = () => lines('audit.integrity_failed').filter((line) => line.check === 'anchor');

  it('SEC-DB-11 (H11) refuses a cancelled request put back approved, its chain wound back behind its anchor: no call, the hold', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    // The approved state, the row and the head, kept; then cancelled, and anchored as the anchor check would.
    let saved: Awaited<ReturnType<Owner['saveRow']>> | undefined;
    let head: Awaited<ReturnType<Owner['saveHead']>> | undefined;
    await asOwner(w, SPEND_REQUESTS, async (owner) => {
      saved = await owner.saveRow(request.id);
      head = await owner.saveHead();
    });
    await signed(w, (tx, states) =>
      cancelRequest(
        tx,
        states,
        keys,
        { orgId: w.org, id: request.id },
        { kind: 'user', userId: w.admin.userId },
        clock.now(),
      ),
    );
    const anchors = await anchoredNow(w);
    // Both put back: the chain and the row agree, the cancel gone from each. Only the anchor, held apart, shows it.
    await asOwner(w, SPEND_REQUESTS, async (owner) => {
      const [row, back] = [saved, head];
      if (row === undefined || back === undefined) throw new Error('nothing saved');
      await owner.windBack(back);
      await owner.withoutStatusGuard(() => owner.restoreRow(row));
    });

    refusedWithTheHold(await handedOnce(w, request.id, anchors));
    expect(anchorAlarms()).toEqual([expect.objectContaining({ level: 'error', reason: 'anchor', orgId: w.org })]);
  });

  it('SEC-DB-11 (H11) refuses a chain grown again on a wound-back head, past its anchor: no call, the hold', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    let head: Awaited<ReturnType<Owner['saveHead']>> | undefined;
    await asOwner(w, SPEND_REQUESTS, async (owner) => {
      head = await owner.saveHead();
    });
    await grown(w, 1);
    const anchors = await anchoredNow(w);
    // Wound back past the anchored event, and grown again beyond it: the head is ahead, the anchored event another.
    await asOwner(w, SPEND_REQUESTS, async (owner) => {
      if (head === undefined) throw new Error('no head');
      await owner.windBack(head);
    });
    await grown(w, 2);

    refusedWithTheHold(await handedOnce(w, request.id, anchors));
    expect(anchorAlarms()).toEqual([expect.objectContaining({ level: 'error', reason: 'anchor', orgId: w.org })]);
  });

  it('hands off a request whose chain holds its anchor, at the head or grown past it (H11)', async () => {
    const { w, acting } = await ready();
    const first = await ask(acting, w, { amount: ALLOWED() });
    const atTheHead = await handedOnce(w, first.id, await anchoredNow(w));
    expect(atTheHead).toMatchObject({ submitted: 1, status: 'HANDED_OFF', hold: { outcome: 'clear' } });

    const anchors = await anchoredNow(w);
    const second = await ask(acting, w, { amount: ALLOWED() });
    const grownPast = await handedOnce(w, second.id, anchors);
    expect(grownPast).toMatchObject({ submitted: 1, status: 'HANDED_OFF', hold: { outcome: 'clear' } });
    expect(anchorAlarms()).toEqual([]);
  });

  /** The anchor check as main.ts makes it, over this organisation alone, its anchors in `anchors`. */
  const anchorCheckOf = (w: World, anchors: AnchorStore, durable?: AnchorLog) => {
    const trail = createAuditTrail({ keys, ids });
    return createAnchorCheck({
      chains: [],
      organizations: {
        list: () => Promise.resolve([w.org]),
        recorded: () => Promise.resolve([w.org]),
        verify: (orgId, anchor) => trail.verifyAlone(app, orgId, anchor),
        hold: (orgId, failure) => holdOrganisation(app, orgId, { keys, ids, logger: testLogger(capture) }, failure),
      },
      keys,
      clock,
      logger: testLogger(capture),
      staleAfterMs: 60_000,
      deadlineMs: 30_000,
      anchors,
      ...(durable === undefined ? {} : { durable }),
    });
  };

  /** What a process makes as it starts (job-list.ts): the anchors over the store, the check over them, Tx A's reads from them. */
  const startedOver = (w: World, fake: FakeWriteOnceStore) => {
    const durable = createAnchorLog({
      store: fake.store,
      keys,
      logger: testLogger(capture),
      now: () => clock.now(),
      epoch: 1,
      alertAfterMs: 60_000,
    });
    const check = anchorCheckOf(w, durable, durable);
    return {
      check,
      anchoring: {
        anchors: durable,
        anchorFirst: (orgId: string, signal?: AbortSignal) => check.anchorOrganisation(orgId, signal),
      },
    };
  };

  it('SEC-DB-11 (H11, PL-58) a chain wound back while no process ran: the first Tx A after the restart refuses it, no call, the hold', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    let saved: Awaited<ReturnType<Owner['saveRow']>> | undefined;
    let head: Awaited<ReturnType<Owner['saveHead']>> | undefined;
    await asOwner(w, SPEND_REQUESTS, async (owner) => {
      saved = await owner.saveRow(request.id);
      head = await owner.saveHead();
    });
    await signed(w, (tx, states) =>
      cancelRequest(
        tx,
        states,
        keys,
        { orgId: w.org, id: request.id },
        { kind: 'user', userId: w.admin.userId },
        clock.now(),
      ),
    );
    // The run before the stop anchors the cancel, in the store. The process goes.
    const fake = createFakeWriteOnceStore();
    await startedOver(w, fake).check.run();
    expect(fake.files.size).toBe(1);

    // With no process running, the chain and the row put back: the cancel gone from each.
    await asOwner(w, SPEND_REQUESTS, async (owner) => {
      const [row, back] = [saved, head];
      if (row === undefined || back === undefined) throw new Error('nothing saved');
      await owner.windBack(back);
      await owner.withoutStatusGuard(() => owner.restoreRow(row));
    });

    // The new process's hand-off comes first: anchored from the store, not afresh on the wound-back chain.
    const { anchoring } = startedOver(w, fake);
    refusedWithTheHold(await handedOnce(w, request.id, anchoring));
    expect(anchorAlarms()).toEqual([expect.objectContaining({ level: 'error', reason: 'anchor', orgId: w.org })]);
  });

  it('(PL-58) a store outage and a restart: the payment waits and says so, no call, no hold; the store back, it goes', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const fake = createFakeWriteOnceStore();
    await startedOver(w, fake).check.run();

    fake.instead.list = () => Promise.reject(new Error('the store is away'));
    const after = startedOver(w, fake);
    const waiting = await handedOnce(w, request.id, after.anchoring);

    expect(waiting).toMatchObject({ submitted: 0, status: 'APPROVED', hold: { outcome: 'clear' } });
    expect(lines('handoff.waiting')).toEqual([
      expect.objectContaining({ requestId: request.id, why: 'anchor_pending' }),
    ]);
    expect(lines('audit.anchor_store_unreadable')).toEqual([expect.objectContaining({ level: 'error' })]);
    expect(lines('audit.integrity_failed')).toEqual([]);

    delete fake.instead.list;
    await after.check.run();
    const gone = await handedOnce(w, request.id, after.anchoring);
    expect(gone).toMatchObject({ submitted: 1, status: 'HANDED_OFF', hold: { outcome: 'clear' } });
    expect(lines('audit.integrity_failed')).toEqual([]);
  });

  it('anchors a chain it holds no anchor for first, as a process just started, then hands off: no false alarm (S146)', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const anchors = createMemoryAnchorStore();
    const check = anchorCheckOf(w, anchors);

    const made = await handedOnce(w, request.id, {
      anchors,
      anchorFirst: (orgId, signal) => check.anchorOrganisation(orgId, signal),
    });

    expect(made).toMatchObject({ submitted: 1, status: 'HANDED_OFF', hold: { outcome: 'clear' } });
    expect(anchors.latest({ kind: 'organisation', orgId: w.org })).toBeDefined();
    expect(lines('audit.integrity_failed')).toEqual([]);
  });

  it('hands off after the real anchor check anchored the chain, grown honestly since: no false alarm (H11)', async () => {
    const { w, acting } = await ready();
    await ask(acting, w, { amount: ALLOWED() });
    const anchors = createMemoryAnchorStore();
    await anchorCheckOf(w, anchors).run();
    expect(anchors.latest({ kind: 'organisation', orgId: w.org })).toBeDefined();
    const later = await ask(acting, w, { amount: ALLOWED() });

    expect(await handedOnce(w, later.id, anchors)).toMatchObject({
      submitted: 2,
      status: 'HANDED_OFF',
      hold: { outcome: 'clear' },
    });
    expect(lines('audit.integrity_failed')).toEqual([]);
  });

  it('anchors first only a chain it holds no anchor for: one it holds is compared, never checked whole again (S146)', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    let checkedWhole = 0;
    const anchorFirst = () => {
      checkedWhole += 1;
      return Promise.resolve();
    };

    const made = await handedOnce(w, request.id, { anchors: await anchoredNow(w), anchorFirst });

    expect(made).toMatchObject({ submitted: 1, status: 'HANDED_OFF' });
    expect(checkedWhole).toBe(0);
  });

  it('waits, never handing off uncompared, while no anchor could be made: APPROVED, no call, no hold (S146)', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });

    const made = await handedOnce(w, request.id, createMemoryAnchorStore());

    expect(made).toMatchObject({ submitted: 0, status: 'APPROVED', hold: { outcome: 'clear' } });
    expect(lines('handoff.waiting')).toEqual([
      expect.objectContaining({ requestId: request.id, why: 'anchor_pending' }),
    ]);
  });

  it('holds an empty chain’s anchor (seq 0) as kept: nothing to compare, nothing alarmed (H11)', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const anchors = createMemoryAnchorStore();
    const chain = { kind: 'organisation', orgId: w.org } as const;
    anchors.keep(signAnchor(keys, chain, { seq: 0n, hash: Buffer.alloc(32), macKeyVersion: 0 }, clock.now()));

    expect(await handedOnce(w, request.id, anchors)).toMatchObject({ submitted: 1, status: 'HANDED_OFF' });
    expect(anchorAlarms()).toEqual([]);
  });

  /**
   * The anchors as a log that lets shards go holds them (PL-65 PR3): a shard let go says nothing until pinned, which
   * reads it again; a pinned one is never let go. Each pin, release and read of an anchor noted, with the pins then held.
   */
  const shardOver = (anchors: AnchorStore, { away = false, readable = true } = {}) => {
    const events: string[] = [];
    const state = { pins: 0, gone: away };
    return {
      events,
      state,
      anchoring: {
        anchors: {
          latest: (chain: Chain) => {
            events.push(`latest ${String(state.pins)}`);
            return state.gone ? undefined : anchors.latest(chain);
          },
          keep: (anchor: Anchor) => {
            if (!state.gone) anchors.keep(anchor);
          },
        },
        anchorFirst: noAnchorMade,
        pin: (): Promise<(() => void) | undefined> => {
          if (!readable) return Promise.resolve(undefined);
          state.pins += 1;
          state.gone = false;
          events.push(`pin ${String(state.pins)}`);
          return Promise.resolve(() => {
            state.pins -= 1;
            events.push(`release ${String(state.pins)}`);
          });
        },
      } satisfies Anchoring,
    };
  };

  it('(PL-65 PR3) the shard pinned from the lane’s first anchor through Tx A, never let go between; all released after', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const shard = shardOver(await anchoredNow(w));
    const handed = await handedOnce(w, request.id, shard.anchoring);
    expect(handed).toMatchObject({ submitted: 1, status: 'HANDED_OFF', hold: { outcome: 'clear' } });
    // Pinned at the page, Tx A's own pin taken before the page's goes, every anchor read with a pin held.
    expect(shard.events.slice(0, 3)).toEqual(['pin 1', 'latest 1', 'pin 2']);
    expect(shard.events.filter((event) => event.startsWith('latest'))).not.toContain('latest 0');
    const firstPin = shard.events.indexOf('pin 1');
    const lastRead = shard.events.findLastIndex((event) => event.startsWith('latest'));
    expect(shard.events.slice(firstPin, lastRead).filter((event) => event === 'release 0')).toEqual([]);
    expect(shard.state.pins).toBe(0);
  });

  it('(PL-65 PR3) a run stopped once the page is read, before Tx A: the page’s pin goes with the run', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const shard = shardOver(await anchoredNow(w));
    const stopping = new AbortController();
    // Stopped as the page's first anchor is read: its item is never taken.
    const anchoring = {
      ...shard.anchoring,
      anchors: {
        ...shard.anchoring.anchors,
        latest: (chain: Chain) => {
          stopping.abort();
          return shard.anchoring.anchors.latest(chain);
        },
      },
    } satisfies Anchoring;
    await handoffOf(w, w.rail, undefined, anchoring).run(stopping.signal);
    expect(await statusOf(w, request.id)).toBe('APPROVED');
    expect(shard.events).toEqual(['pin 1', 'latest 1', 'release 0']);
    expect(shard.state.pins).toBe(0);
  });

  it('(PL-65 PR3) a shard let go before the run: read again by its pin before Tx A, compared and handed off', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const shard = shardOver(await anchoredNow(w), { away: true });
    expect(await handedOnce(w, request.id, shard.anchoring)).toMatchObject({ submitted: 1, status: 'HANDED_OFF' });
    expect(lines('handoff.waiting')).toEqual([]);
    expect(shard.state.pins).toBe(0);
  });

  it('(PL-65 PR3) a shard let go that can’t be read again: the payment waits, anchor_pending, no call, no hold', async () => {
    const { w, acting } = await ready();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const shard = shardOver(await anchoredNow(w), { away: true, readable: false });
    expect(await handedOnce(w, request.id, shard.anchoring)).toMatchObject({
      submitted: 0,
      status: 'APPROVED',
      hold: { outcome: 'clear' },
    });
    expect(lines('handoff.waiting')).toEqual([
      expect.objectContaining({ requestId: request.id, why: 'anchor_pending' }),
    ]);
  });

  it('compares the anchor only under the head’s lock: asked before integrityHold took it, it throws', async () => {
    const { w } = await ready();
    const anchor = { seq: 1n, hash: Buffer.alloc(32) };

    await expect(signed(w, (tx, states) => states.anchorKept(tx, w.org, anchor))).rejects.toThrow(
      "integrityHold has locked the chain's head",
    );
  });
});

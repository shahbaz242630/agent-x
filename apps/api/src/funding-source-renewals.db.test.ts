// Phase 5 slice 5B3b (BR-13..BR-17, plan F2): a new list of suppliers for a
// bank consent, through the use case the routes call, on the real migrated
// schema, as the app role, the world's source on a listed consent at the fake
// partner and each supplier's payee registered there. The approval at the
// bank moves the source to its new consent, and a payment waiting for the
// bank's approval goes by itself at the hand-off's next pass; turned down,
// nothing changes and the payment still voids at the approval horizon. The
// routes' answers are funding-source-renewal-routes.test.ts.
import { consentPayeesOf, SOURCES, sourceOf } from '@agentx/core/modules/funding-sources';
import { createStepUpChallenges } from '@agentx/core/modules/identity';
import { createOutbox } from '@agentx/core/modules/notifications';
import { changeHandoffPause, createPlatformChain } from '@agentx/core/modules/platform-controls';
import {
  ConsentRenewalRefused,
  type FakeRail,
  type FinancialRailAdapter,
  type LinkOutcome,
  RailUnavailable,
  SANDBOX_ACCOUNTS,
} from '@agentx/core/modules/providers';
import { addSupplier } from '@agentx/core/modules/suppliers';
import { APPROVAL_HORIZON_MS } from '@agentx/core/modules/spend-requests';
import { createDatabase, type Database, withTenant } from '@agentx/platform/db';
import {
  createTestDatabase,
  FixedClock,
  LogCapture,
  SequentialIds,
  type TestDatabase,
  testLogger,
} from '@agentx/testing';
import { afterAll, beforeAll, beforeEach, describe, expect, inject, it } from 'vitest';

import { createFundingSourceChanges, REFRESH_OPERATION } from './funding-source-changes.ts';
import {
  createFundingSourceRenewals,
  type FundingSourceRenewals,
  RENEWAL_CONFIRM_OPERATION,
  RENEWAL_OPERATION,
  RENEWAL_REFRESH_OPERATION,
} from './funding-source-renewals.ts';
import { createHandoff, handoffDatabaseGate } from './handoff.ts';
import { ALLOWED, handoffWorld, type HandoffWorldTables } from './handoff-world.helper.test.ts';
import { createMandateRegistry, type MandateRegistry } from './mandate-registry.ts';
import { AED, askedFor, keys, type Member, OPERATOR, refused, type World } from './mandate-world.helper.test.ts';
import { createRailHealth } from './rail-health.ts';
import { createSpendRequestDecisions, type SpendRequestDecisions } from './spend-request-decisions.ts';
import { spendWorld } from './spend-world.helper.test.ts';

type Tables = HandoffWorldTables;

const server = inject('postgres');
let database: TestDatabase;
let app: Database<Tables>;

const ids = new SequentialIds(0x5b3b_a000_0000);
const CORRELATION = '0199a0f0-0000-7000-8000-0000005b3b00';
const IBANS = SANDBOX_ACCOUNTS.flatMap((account) => account.AccountIdentifiers.map((each) => each.Identification));
const APP_CODE = ['pwd', 'otp', 'mfa'] as const;

let clock: FixedClock;
let capture: LogCapture;
let registry: MandateRegistry;
let decisions: SpendRequestDecisions;

const shared = spendWorld({
  app: () => app,
  clock: () => clock,
  ids,
  name: 'renewals',
  registry: () => registry,
  decisions: () => decisions,
});
const { payeeRegistered } = handoffWorld({ app: () => app, clock: () => clock, ids, registry: () => registry, shared });
const { keyed, stepUp, ask, statusOf, holdingsOf } = shared;

const lines = (event: string) => capture.lines().filter((line) => line.event === event);

/** The use case over the world, through `rail` (the world's own fake unless given, `null` for none set up). */
const renewalsOf = (w: World, rail: FinancialRailAdapter | null = w.rail): FundingSourceRenewals =>
  createFundingSourceRenewals({
    database: app,
    keys,
    ids,
    clock,
    rail: rail ?? undefined,
    partner: 'fake',
    challenges: createStepUpChallenges({ ids, clock, keys, logger: testLogger() }),
    outbox: createOutbox({ ids, clock, keys }),
    logger: testLogger(capture),
  });

/** The source brought up to the world's fake partner, as an admin's refresh would. */
async function refreshed(w: World): Promise<void> {
  const changes = createFundingSourceChanges({
    database: app,
    keys,
    ids,
    clock,
    rail: w.rail,
    challenges: createStepUpChallenges({ ids, clock, keys, logger: testLogger() }),
    logger: testLogger(capture),
  });
  const done = await changes.refresh(w.admin, keyed(w.admin, REFRESH_OPERATION), w.source, CORRELATION);
  if (done.outcome !== 'changed') throw new Error(`not refreshed: ${JSON.stringify(done)}`);
}

/**
 * A world whose suppliers each have a payee registered with its fake partner,
 * all verified, with a mandate in force and the agent's key; its source on a
 * consent naming none of them, of at most `limit` payees, as the bank holds
 * it and Agent X keeps it.
 */
async function renewalWorld({ limit = 2, suppliers = 2 } = {}) {
  const w = await shared.world({ suppliers });
  const refs: string[] = [];
  for (const [index, supplierId] of w.suppliers.entries()) {
    const registered = await w.rail.registerBeneficiary({
      route: 'pass_through',
      organizationId: w.org,
      registrationId: ids.next(),
      payee: { name: 'Gulf Office Supplies LLC', iban: IBANS[index] ?? '' },
    });
    if (registered.kind !== 'registered') throw new Error(`not registered: ${registered.kind}`);
    const { beneficiaryRef } = registered.beneficiary;
    await payeeRegistered(w, { supplierId, beneficiaryRef, payeeKey: 'bcdefghijklmnop'.charAt(index).repeat(32) });
    await shared.verified(w, supplierId);
    refs.push(beneficiaryRef);
  }
  await w.rail.bank.renew(w.org, w.state.externalRef, undefined, { kind: 'listed', limit, beneficiaryRefs: [] });
  await refreshed(w);
  await shared.inForce(registry, w, { approvalThreshold: AED(100_000n) });
  return { w, refs, acting: await shared.agentKey(w) };
}

/** The renewal asked for, signed in again for (a passkey unless named), and started. */
async function started(
  w: World,
  renewals: FundingSourceRenewals,
  supplierIds: readonly string[],
  {
    confirmedWith = supplierIds,
    amr,
    key,
  }: { confirmedWith?: readonly string[]; amr?: readonly string[]; key?: string } = {},
) {
  const challengeId = askedFor(
    await renewals.ask(w.admin, keyed(w.admin, RENEWAL_OPERATION), w.source, supplierIds, CORRELATION),
  );
  await stepUp(w.admin, challengeId, amr);
  return renewals.start(
    w.admin,
    keyed(w.admin, RENEWAL_CONFIRM_OPERATION, key),
    w.source,
    { stepUpChallengeId: challengeId, supplierIds: confirmedWith },
    CORRELATION,
  );
}

/** The renewal started, or why not. */
function startedOf(write: Awaited<ReturnType<FundingSourceRenewals['start']>>) {
  if (write.outcome !== 'started') throw new Error(`not started: ${JSON.stringify(write)}`);
  return write;
}

const refresh = (w: World, renewals: FundingSourceRenewals, renewalId: string, who: Member = w.admin) =>
  renewals.refresh(who, keyed(who, RENEWAL_REFRESH_OPERATION), w.source, renewalId, CORRELATION);

/** The fake bank's session for a renewal: the last part of its page. */
const sessionOf = (authoriseUrl: string) => authoriseUrl.split('/').at(-1) ?? '';

/** The source as Agent X holds it now. */
const sourceNow = (w: World) =>
  shared.signed(w, async (tx, states) => {
    const read = await sourceOf(tx, states, { orgId: w.org, id: w.source }, 'share');
    if (read.outcome !== 'found') throw new Error(`not found: ${read.outcome}`);
    return read.source;
  });

/** The source's renewal events, oldest first. */
const renewalEvents = async (w: World) =>
  (await shared.eventsAbout(w.org, w.source, 'funding_source')).filter((event) =>
    event.action.startsWith('funding_source.renewal_'),
  );

/** The world's notices about its source. */
const noticesAbout = async (w: World) =>
  (await shared.noticesOf(w.org)).filter((notice) => notice.about_id === w.source).map((notice) => notice.kind);

/** The hand-off over the world alone, paying through the world's own fake. */
const handoffOf = (w: World) =>
  createHandoff({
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

/** The world's fake, but answering with `change` made to what it would. */
const railWith = (w: World, change: Partial<FinancialRailAdapter>): FinancialRailAdapter => ({ ...w.rail, ...change });

/** The world's fake, counting each renewal it is asked to start. */
function counted(w: World): { rail: FakeRail; asked: () => number } {
  let asked = 0;
  return {
    rail: {
      ...w.rail,
      startConsentRenewal: (input) => {
        asked += 1;
        return w.rail.startConsentRenewal(input);
      },
    },
    asked: () => asked,
  };
}

beforeAll(async () => {
  database = await createTestDatabase(server, { schema: 'migrated' });
  app = createDatabase<Tables>({ ...database.connection('app'), maxConnections: 6 }, testLogger());
  // Born paused (ADR-014 §4): resumed for these tests, as the operator would once B4 is live.
  const operator = createDatabase<Tables>({ ...database.connection('operator'), maxConnections: 1 }, testLogger());
  const chain = createPlatformChain({ keys, ids: new SequentialIds(0x5b3b_b000_0000) });
  await operator
    .transaction()
    .execute((tx) =>
      changeHandoffPause(
        tx,
        { chain, keys, logger: testLogger() },
        { paused: false, reason: 'TEST-5B3B', actor: { type: 'system', id: 'operator' }, release: 'r-test', run: null },
      ),
    );
  await operator.destroy();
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
});

describe(`a new list of suppliers approved at the bank (5B3b, Postgres ${server.version})`, () => {
  it('moves the source to the new consent naming them, and a payment waiting for it goes by itself', async () => {
    const { w, refs, acting } = await renewalWorld();
    const [first = ''] = w.suppliers;
    const request = await ask(acting, w, { amount: ALLOWED() });
    const job = handoffOf(w);
    await job.run();
    expect(await statusOf(w, request.id)).toBe('APPROVED');
    const before = await sourceNow(w);
    const renewals = renewalsOf(w);

    const { renewal, authoriseUrl } = startedOf(await started(w, renewals, [first.toUpperCase()]));
    expect(renewal).toMatchObject({
      outcome: 'open',
      replacesConsentId: before.accountConsentId,
      startedBy: w.admin.membershipId,
      payees: [{ supplierId: first, beneficiaryRef: refs[0] }],
    });
    // Still at the bank: answered open, nothing kept; the old consent stays in force.
    expect(await refresh(w, renewals, renewal.id)).toMatchObject({
      outcome: 'refreshed',
      renewal: { outcome: 'open' },
    });
    expect((await sourceNow(w)).accountConsentId).toBe(before.accountConsentId);

    const consentId = await w.rail.bank.approveRenewal(w.org, sessionOf(authoriseUrl));
    const settled = await refresh(w, renewals, renewal.id);

    expect(settled).toMatchObject({
      outcome: 'refreshed',
      renewal: { outcome: 'linked', consentId },
      source: { accountConsentId: consentId, replacesConsentId: before.accountConsentId, status: 'ACTIVE' },
    });
    expect(
      await withTenant(app, w.org, (tx) => consentPayeesOf(tx, { orgId: w.org, sourceId: w.source, consentId })),
    ).toEqual({ kind: 'listed', limit: 2, beneficiaryRefs: [refs[0]] });
    expect((await renewalEvents(w)).map((event) => [event.action, event.actorType])).toEqual([
      ['funding_source.renewal_started', 'user'],
      ['funding_source.renewal_approved', 'user'],
    ]);
    expect((await renewalEvents(w))[0]?.details).toMatchObject({
      renewalId: renewal.id,
      suppliers: '1',
      replacesConsentId: before.accountConsentId,
      methods: 'pwd user mfa',
    });
    expect(await noticesAbout(w)).toEqual(['consent_renewal_started', 'consent_renewal_approved']);

    await job.run();
    expect(await statusOf(w, request.id)).toBe('HANDED_OFF');

    // Settled: asked again, answered as it stands, nothing asked of the partner or recorded twice.
    expect(await refresh(w, renewalsOf(w, null), renewal.id)).toEqual({
      outcome: 'refused',
      status: 503,
      code: 'PARTNER_UNAVAILABLE',
    });
    expect(await refresh(w, renewals, renewal.id)).toMatchObject({ renewal: { outcome: 'linked' } });
    expect(await renewalEvents(w)).toHaveLength(2);
    expect(await renewals.list(w.org, w.source, CORRELATION)).toMatchObject({
      outcome: 'read',
      renewals: [{ id: renewal.id, outcome: 'linked' }],
      consent: { kind: 'listed', limit: 2, used: 1, coveredSupplierIds: [first] },
    });
  });

  it('changes nothing when turned down at the bank: the payment still waits, and is voided at the approval horizon', async () => {
    const { w, acting } = await renewalWorld();
    const request = await ask(acting, w, { amount: ALLOWED() });
    const before = await sourceNow(w);
    const renewals = renewalsOf(w);
    const { renewal, authoriseUrl } = startedOf(await started(w, renewals, [...w.suppliers]));

    await w.rail.bank.reject(w.org, sessionOf(authoriseUrl));
    expect(await refresh(w, renewals, renewal.id)).toMatchObject({ renewal: { outcome: 'rejected', consentId: null } });

    expect(await sourceNow(w)).toEqual(before);
    expect(await noticesAbout(w)).toEqual(['consent_renewal_started', 'consent_renewal_refused']);
    expect((await renewalEvents(w)).at(-1)?.details).toMatchObject({ renewalId: renewal.id, outcome: 'rejected' });
    const job = handoffOf(w);
    await job.run();
    expect(await statusOf(w, request.id)).toBe('APPROVED');
    clock.advanceBy(APPROVAL_HORIZON_MS + 60 * 60_000);
    await job.run();
    expect(await statusOf(w, request.id)).toBe('DENIED');
    expect(await holdingsOf(w, request.id)).toEqual({ reservation: 'RELEASED', released: true });
  });

  it('answers a refresh crossing another as the first left it: settled once, nothing recorded twice', async () => {
    const { w } = await renewalWorld();
    const renewals = renewalsOf(w);
    const { renewal, authoriseUrl } = startedOf(await started(w, renewals, [w.suppliers[0] ?? '']));
    await w.rail.bank.approveRenewal(w.org, sessionOf(authoriseUrl));
    // The second refresh finds the renewal open and asks the partner; meanwhile the first settles it.
    const crossing = railWith(w, {
      confirmSourceLink: async (input) => {
        await refresh(w, renewals, renewal.id);
        return w.rail.confirmSourceLink(input);
      },
    });

    expect(await refresh(w, renewalsOf(w, crossing), renewal.id)).toMatchObject({
      outcome: 'refreshed',
      renewal: { outcome: 'linked' },
    });
    expect((await renewalEvents(w)).map((event) => event.action)).toEqual([
      'funding_source.renewal_started',
      'funding_source.renewal_approved',
    ]);
  });

  it('shows which suppliers a consent made at the bank names, with no renewal behind it', async () => {
    const { w, refs } = await renewalWorld();
    const [first = ''] = w.suppliers;
    // The bank's consent names the first supplier's payee and one Agent X knows no supplier for.
    await w.rail.bank.renew(w.org, w.state.externalRef, undefined, {
      kind: 'listed',
      limit: 3,
      beneficiaryRefs: [refs[0] ?? '', 'fake-beneficiary-unknown'],
    });
    await refreshed(w);

    expect(await renewalsOf(w).list(w.org, w.source, CORRELATION)).toEqual({
      outcome: 'read',
      renewals: [],
      consent: { kind: 'listed', limit: 3, used: 2, coveredSupplierIds: [first] },
    });
  });

  it('settles one the bank let run out, or the partner doesn’t know, as such; another may then start', async () => {
    const { w } = await renewalWorld();
    const [first = ''] = w.suppliers;
    const renewals = renewalsOf(w);
    const lapsing = startedOf(await started(w, renewals, [first])).renewal;
    clock.advanceBy(16 * 60_000);
    expect(await refresh(w, renewals, lapsing.id)).toMatchObject({ renewal: { outcome: 'expired' } });

    const unknown = startedOf(await started(w, renewals, [first])).renewal;
    const forgetful = railWith(w, { confirmSourceLink: () => Promise.resolve({ kind: 'refused', reason: 'unknown' }) });
    expect(await refresh(w, renewalsOf(w, forgetful), unknown.id)).toMatchObject({
      renewal: { outcome: 'unknown' },
    });
    expect(await renewals.list(w.org, w.source, CORRELATION)).toMatchObject({
      renewals: [{ outcome: 'unknown' }, { outcome: 'expired' }],
      consent: { kind: 'listed', used: 0, coveredSupplierIds: [] },
    });
  });
});

describe(`refused before anything reaches the partner (5B3b, Postgres ${server.version})`, () => {
  it.each([
    ['a supplier the organisation holds none of', 'unknown', 'RENEWAL_SUPPLIER_NOT_PAYABLE'],
    ['a supplier not verified', 'unverified', 'RENEWAL_SUPPLIER_NOT_PAYABLE'],
    ['a verified supplier with no payee', 'no-payee', 'RENEWAL_SUPPLIER_NOT_PAYABLE'],
    ['more suppliers than the consent may name', 'over-limit', 'CONSENT_PAYEE_LIMIT'],
  ] as const)('%s', async (_name, which, code) => {
    const { w } = await renewalWorld({ limit: 2, suppliers: 2 });
    const { rail, asked } = counted(w);
    const renewals = renewalsOf(w, rail);
    const extra = ids.next();
    if (which !== 'unknown' && which !== 'over-limit') {
      await shared.signed(w, async (tx, states) => {
        await addSupplier(tx, states, keys, {
          orgId: w.org,
          id: extra,
          versionId: ids.next(),
          supplier: {
            displayName: 'Desert Paper Trading LLC',
            contacts: { phone: '+971501234568', email: null, tradeLicence: null },
            source: { kind: 'registry', ref: 'DED-654321' },
          },
          enteredBy: ids.next(),
          remittanceEmail: 'on',
          createdAt: clock.now(),
          actor: OPERATOR,
        });
      });
      if (which === 'no-payee') await shared.verified(w, extra);
      // Not verified, though its payee is registered with the partner: its status alone refuses it.
      if (which === 'unverified') {
        const registered = await w.rail.registerBeneficiary({
          route: 'pass_through',
          organizationId: w.org,
          registrationId: ids.next(),
          payee: { name: 'Desert Paper Trading LLC', iban: IBANS[2] ?? '' },
        });
        if (registered.kind !== 'registered') throw new Error(`not registered: ${registered.kind}`);
        const { beneficiaryRef } = registered.beneficiary;
        await payeeRegistered(w, { supplierId: extra, beneficiaryRef, payeeKey: 'o'.repeat(32) });
      }
    }
    const named = which === 'over-limit' ? [...w.suppliers, extra] : [w.suppliers[0] ?? '', extra];

    const answer = await renewals.ask(w.admin, keyed(w.admin, RENEWAL_OPERATION), w.source, named, CORRELATION);

    expect(answer).toEqual(refused(409, code));
    expect(asked()).toBe(0);
  });

  it('a supplier of another organisation’s, as one it holds none of', async () => {
    const { w } = await renewalWorld();
    const other = await renewalWorld();
    const renewals = renewalsOf(w);

    expect(
      await renewals.ask(
        w.admin,
        keyed(w.admin, RENEWAL_OPERATION),
        w.source,
        [other.w.suppliers[0] ?? ''],
        CORRELATION,
      ),
    ).toEqual(refused(409, 'RENEWAL_SUPPLIER_NOT_PAYABLE'));
    // Nor another's source, or renewal.
    expect(
      await renewals.ask(
        w.admin,
        keyed(w.admin, RENEWAL_OPERATION),
        other.w.source,
        [w.suppliers[0] ?? ''],
        CORRELATION,
      ),
    ).toEqual(refused(404, 'NOT_FOUND'));
    expect(await refresh(w, renewals, ids.next())).toEqual(refused(404, 'NOT_FOUND'));
    expect(await renewals.list(w.org, other.w.source, CORRELATION)).toEqual(refused(404, 'NOT_FOUND'));
  });

  it('a consent that lists no payees: nothing to renew, and none kept is shown so', async () => {
    const w = await shared.world();
    const renewals = renewalsOf(w);

    expect(
      await renewals.ask(w.admin, keyed(w.admin, RENEWAL_OPERATION), w.source, [w.suppliers[0] ?? ''], CORRELATION),
    ).toEqual(refused(409, 'CONSENT_PAYEES_OPEN'));
    expect(await renewals.list(w.org, w.source, CORRELATION)).toEqual({
      outcome: 'read',
      renewals: [],
      consent: { kind: 'open', limit: null, used: null, coveredSupplierIds: [] },
    });
    await database.as('admin').query('delete from funding_sources.consent_payees where org_id = $1', [w.org]);
    expect(await renewals.list(w.org, w.source, CORRELATION)).toMatchObject({ consent: { kind: 'unknown' } });
  });

  it('a source ended, a partner that can’t renew, none set up, or one down; a member not an admin', async () => {
    const { w } = await renewalWorld();
    const named = [w.suppliers[0] ?? ''];
    const asking = (renewals: FundingSourceRenewals, who: Member = w.admin) =>
      renewals.ask(who, keyed(who, RENEWAL_OPERATION), w.source, named, CORRELATION);
    const cannot = railWith(w, {
      capabilities: async () => ({ ...(await w.rail.capabilities()), consentRenewal: false }),
    });

    expect(await asking(renewalsOf(w, cannot))).toEqual(refused(409, 'RENEWAL_NOT_OFFERED'));
    expect(await asking(renewalsOf(w, null))).toEqual(refused(503, 'PARTNER_UNAVAILABLE'));
    const confirm = (renewals: FundingSourceRenewals) =>
      renewals.start(
        w.admin,
        keyed(w.admin, RENEWAL_CONFIRM_OPERATION),
        w.source,
        { stepUpChallengeId: ids.next(), supplierIds: named },
        CORRELATION,
      );
    expect(await confirm(renewalsOf(w, cannot))).toEqual(refused(409, 'RENEWAL_NOT_OFFERED'));
    expect(await refresh(w, renewalsOf(w, null), ids.next())).toEqual(refused(503, 'PARTNER_UNAVAILABLE'));
    w.rail.bank.goDown();
    expect(await asking(renewalsOf(w))).toEqual(refused(503, 'PARTNER_UNAVAILABLE'));
    w.rail.bank.comeBack();
    expect(await asking(renewalsOf(w), await shared.member(w.org, 'approver'))).toEqual(refused(403, 'FORBIDDEN'));

    await w.rail.bank.changeConsent(w.org, (await sourceNow(w)).accountConsentId, 'Revoked');
    await refreshed(w);
    expect(await asking(renewalsOf(w))).toEqual(refused(409, 'SOURCE_NOT_USABLE'));
  });
});

describe(`one at a time, and the step-up bound to exactly the list (5B3b, Postgres ${server.version})`, () => {
  /** The start sent again with its key and body, as a client's retry would: a step-up of its own, never needed. */
  const retried = (w: World, renewals: FundingSourceRenewals, supplierIds: readonly string[], key: string) =>
    renewals.start(
      w.admin,
      keyed(w.admin, RENEWAL_CONFIRM_OPERATION, key),
      w.source,
      { stepUpChallengeId: ids.next(), supplierIds },
      CORRELATION,
    );

  it('replays a settled start’s answer to its retry, with its own page and no second call to the partner', async () => {
    const { w } = await renewalWorld();
    const [first = ''] = w.suppliers;
    const { rail, asked } = counted(w);
    const renewals = renewalsOf(w, rail);
    const one = startedOf(await started(w, renewals, [first], { key: 'K-settled' }));
    await w.rail.bank.approveRenewal(w.org, sessionOf(one.authoriseUrl));
    expect(await refresh(w, renewals, one.renewal.id)).toMatchObject({ renewal: { outcome: 'linked' } });

    // The source now stands on the new consent, so the retry's change would name another ID: never asked for.
    const again = startedOf(await retried(w, renewals, [first], 'K-settled'));

    expect(asked()).toBe(1);
    expect(again.authoriseUrl).toBe(one.authoriseUrl);
    expect(again.renewal).toMatchObject({ id: one.renewal.id, outcome: 'linked' });
    expect(await renewals.list(w.org, w.source, CORRELATION)).toMatchObject({ renewals: [{ id: one.renewal.id }] });
  });

  it('replays an open start’s answer to its retry after its change moved, never RENEWAL_ALREADY_OPEN', async () => {
    const { w } = await renewalWorld();
    const [first = ''] = w.suppliers;
    const { rail, asked } = counted(w);
    const renewals = renewalsOf(w, rail);
    const one = await started(w, renewals, [first], { key: 'K-rotated' });
    // What the retry's change is read against moves: the bank's consent renewed as another of its own meanwhile.
    await w.rail.bank.renew(w.org, w.state.externalRef, undefined, { kind: 'listed', limit: 2, beneficiaryRefs: [] });
    await refreshed(w);

    expect(await retried(w, renewals, [first], 'K-rotated')).toEqual(one);
    expect(asked()).toBe(1);
  });

  it('never answers a key used again for another list with the earlier list’s session (the 5B3b review)', async () => {
    const { w, refs } = await renewalWorld();
    const [first = '', second = ''] = w.suppliers;
    const sessions: string[] = [];
    const recording = railWith(w, {
      startConsentRenewal: async (input) => {
        const session = await w.rail.startConsentRenewal(input);
        sessions.push(session.sessionRef);
        return session;
      },
    });
    const renewals = renewalsOf(w, recording);
    // L1 under key K: the partner asked, then the step-up refused (never signed in again), so K's claim rolled back.
    const l1 = askedFor(await renewals.ask(w.admin, keyed(w.admin, RENEWAL_OPERATION), w.source, [first], CORRELATION));
    expect(
      await renewals.start(
        w.admin,
        keyed(w.admin, RENEWAL_CONFIRM_OPERATION, 'K'),
        w.source,
        { stepUpChallengeId: l1, supplierIds: [first] },
        CORRELATION,
      ),
    ).toEqual(refused(403, 'STEP_UP_FAILED'));

    // L2 under the same key K: a session of its own, never L1's, and the bank's approval keeps L2's list.
    const { renewal, authoriseUrl } = startedOf(await started(w, renewals, [first, second], { key: 'K' }));
    expect(sessions).toHaveLength(2);
    expect(new Set(sessions).size).toBe(2);
    expect(sessionOf(authoriseUrl)).toBe(sessions[1]);
    const consentId = await w.rail.bank.approveRenewal(w.org, sessionOf(authoriseUrl));
    expect(await refresh(w, renewals, renewal.id)).toMatchObject({ renewal: { outcome: 'linked', consentId } });
    expect(
      await withTenant(app, w.org, (tx) => consentPayeesOf(tx, { orgId: w.org, sourceId: w.source, consentId })),
    ).toEqual({ kind: 'listed', limit: 2, beneficiaryRefs: refs });
  });

  it('starts nothing here when the consent moved while the partner was asked: RENEWAL_CHANGED', async () => {
    const { w } = await renewalWorld();
    const moving = railWith(w, {
      startConsentRenewal: async (input) => {
        const session = await w.rail.startConsentRenewal(input);
        await w.rail.bank.renew(w.org, w.state.externalRef, undefined, {
          kind: 'listed',
          limit: 2,
          beneficiaryRefs: [],
        });
        await refreshed(w);
        return session;
      },
    });
    const renewals = renewalsOf(w, moving);

    expect(await started(w, renewals, [w.suppliers[0] ?? ''])).toEqual(refused(409, 'RENEWAL_CHANGED'));
    expect(await renewals.list(w.org, w.source, CORRELATION)).toMatchObject({ renewals: [] });
    expect(await noticesAbout(w)).toEqual([]);
  });

  it('refuses a second while one is open; the first’s retry answers it again, the partner never asked twice', async () => {
    const { w } = await renewalWorld();
    const [first = '', second = ''] = w.suppliers;
    const { rail, asked } = counted(w);
    const renewals = renewalsOf(w, rail);
    const one = startedOf(await started(w, renewals, [first], { key: 'renewal-1' }));

    expect(await renewals.ask(w.admin, keyed(w.admin, RENEWAL_OPERATION), w.source, [second], CORRELATION)).toEqual(
      refused(409, 'RENEWAL_ALREADY_OPEN'),
    );
    const again = await renewals.start(
      w.admin,
      keyed(w.admin, RENEWAL_CONFIRM_OPERATION, 'renewal-1'),
      w.source,
      { stepUpChallengeId: ids.next(), supplierIds: [first] },
      CORRELATION,
    );
    expect(again).toEqual(one);
    expect(asked()).toBe(1);
    expect(await noticesAbout(w)).toEqual(['consent_renewal_started']);
  });

  it('refuses a key used again once its record was swept, its renewal taken: IDEMPOTENCY_KEY_REUSED', async () => {
    const { w } = await renewalWorld();
    const [first = ''] = w.suppliers;
    // A start with this key, 30 days ago, settled since; then its key's record swept, as the sweep does past 30 days.
    const renewals = renewalsOf(w);
    const { renewal, authoriseUrl } = startedOf(await started(w, renewals, [first], { key: 'swept' }));
    await w.rail.bank.reject(w.org, sessionOf(authoriseUrl));
    expect(await refresh(w, renewals, renewal.id)).toMatchObject({ renewal: { outcome: 'rejected' } });
    await database.as('admin').query("delete from idempotency.keys where key = 'swept'");

    expect(await started(w, renewalsOf(w), [first], { key: 'swept' })).toEqual(refused(409, 'IDEMPOTENCY_KEY_REUSED'));
  });

  it('SEC-HA-02 refuses a confirm naming another list, after the consent moved on, or signed in again without a passkey', async () => {
    const { w } = await renewalWorld();
    const [first = '', second = ''] = w.suppliers;
    const renewals = renewalsOf(w);

    expect(await started(w, renewals, [first], { confirmedWith: [first, second] })).toEqual(
      refused(403, 'STEP_UP_FAILED'),
    );
    expect(await started(w, renewals, [first], { amr: APP_CODE })).toEqual(refused(403, 'STEP_UP_FAILED'));

    const challengeId = askedFor(
      await renewals.ask(w.admin, keyed(w.admin, RENEWAL_OPERATION), w.source, [first], CORRELATION),
    );
    await stepUp(w.admin, challengeId);
    // The bank's consent renewed meanwhile, as another of its own: the step-up was for the one before.
    await w.rail.bank.renew(w.org, w.state.externalRef, undefined, { kind: 'listed', limit: 2, beneficiaryRefs: [] });
    await refreshed(w);
    expect(
      await renewals.start(
        w.admin,
        keyed(w.admin, RENEWAL_CONFIRM_OPERATION),
        w.source,
        { stepUpChallengeId: challengeId, supplierIds: [first] },
        CORRELATION,
      ),
    ).toEqual(refused(403, 'STEP_UP_FAILED'));
    expect(await renewals.list(w.org, w.source, CORRELATION)).toMatchObject({ renewals: [] });
  });
});

describe(`the partner’s answers, believed only as far as they hold (5B3b, Postgres ${server.version})`, () => {
  it.each([
    ['payee_unknown', 'RENEWAL_REFUSED_BY_PARTNER'],
    ['not_offered', 'RENEWAL_NOT_OFFERED'],
  ] as const)('a start the partner refuses (%s): refused, told, nothing kept', async (reason, code) => {
    const { w } = await renewalWorld();
    const refusing = railWith(w, { startConsentRenewal: () => Promise.reject(new ConsentRenewalRefused(reason)) });

    expect(await started(w, renewalsOf(w, refusing), [w.suppliers[0] ?? ''])).toEqual(refused(409, code));
    expect(lines('funding_sources.renewal_refused_by_partner')).toEqual([
      expect.objectContaining({ level: 'warn', reason }),
    ]);
    expect(await renewalEvents(w)).toEqual([]);
  });

  it('a page not the partner’s own, or no answer: PARTNER_UNAVAILABLE, nothing kept; anything else thrown', async () => {
    const { w } = await renewalWorld();
    const named = [w.suppliers[0] ?? ''];
    const elsewhere = railWith(w, {
      startConsentRenewal: async (input) => ({
        ...(await w.rail.startConsentRenewal(input)),
        authoriseUrl: 'https://elsewhere.example/authorise/x',
      }),
    });
    expect(await started(w, renewalsOf(w, elsewhere), named)).toEqual(refused(503, 'PARTNER_UNAVAILABLE'));
    expect(lines('funding_sources.partner_page_refused')).toHaveLength(1);
    const silent = railWith(w, {
      startConsentRenewal: () => Promise.reject(new RailUnavailable()),
    });
    expect(await started(w, renewalsOf(w, silent), named)).toEqual(refused(503, 'PARTNER_UNAVAILABLE'));
    const broken = railWith(w, { startConsentRenewal: () => Promise.reject(new Error('a bug')) });
    await expect(started(w, renewalsOf(w, broken), named)).rejects.toThrow('a bug');
    expect(await renewalEvents(w)).toEqual([]);
  });

  it.each([
    ['another source', { externalRef: 'fake-source-other' }, 'funding_sources.partner_answer_mismatch'],
    [
      'another organisation',
      { organizationId: '00000000-0000-7000-8000-00000000ffff' },
      'funding_sources.partner_answer_mismatch',
    ],
    ['limits in another currency', 'USD', 'funding_sources.currency_mismatch'],
    ['a consent gone already', { availability: 'UNAVAILABLE' as const }, undefined],
  ] as const)(
    'a linked answer about %s: the renewal rejected, the source on its consent',
    async (_name, change, event) => {
      const { w } = await renewalWorld();
      const before = await sourceNow(w);
      const renewals = renewalsOf(w);
      const { renewal, authoriseUrl } = startedOf(await started(w, renewals, [w.suppliers[0] ?? '']));
      await w.rail.bank.approveRenewal(w.org, sessionOf(authoriseUrl));
      const odd = railWith(w, {
        confirmSourceLink: async (input): Promise<LinkOutcome> => {
          const outcome = await w.rail.confirmSourceLink(input);
          if (outcome.kind !== 'linked') throw new Error(`not linked: ${outcome.kind}`);
          const source =
            change === 'USD'
              ? { ...outcome.source, controls: { ...outcome.source.controls, currency: 'USD' } }
              : { ...outcome.source, ...change };
          return { kind: 'linked', source };
        },
      });

      expect(await refresh(w, renewalsOf(w, odd), renewal.id)).toMatchObject({ renewal: { outcome: 'rejected' } });

      expect((await sourceNow(w)).accountConsentId).toBe(before.accountConsentId);
      expect(
        lines('funding_sources.partner_answer_mismatch').concat(lines('funding_sources.currency_mismatch')),
      ).toEqual(event === undefined ? [] : [expect.objectContaining({ event, level: 'error' })]);
    },
  );

  it('a linked answer naming other payees than were sent: settled unknown, the source left as it is, told', async () => {
    const { w, refs } = await renewalWorld();
    const before = await sourceNow(w);
    const renewals = renewalsOf(w);
    const { renewal, authoriseUrl } = startedOf(await started(w, renewals, [w.suppliers[0] ?? '']));
    await w.rail.bank.approveRenewal(w.org, sessionOf(authoriseUrl));
    const otherList = railWith(w, {
      confirmSourceLink: async (input): Promise<LinkOutcome> => {
        const outcome = await w.rail.confirmSourceLink(input);
        if (outcome.kind !== 'linked') throw new Error(`not linked: ${outcome.kind}`);
        return {
          kind: 'linked',
          source: { ...outcome.source, payees: { kind: 'listed', limit: 2, beneficiaryRefs: refs } },
        };
      },
    });

    expect(await refresh(w, renewalsOf(w, otherList), renewal.id)).toMatchObject({
      renewal: { outcome: 'unknown', consentId: null },
    });
    expect((await sourceNow(w)).accountConsentId).toBe(before.accountConsentId);
    expect(lines('funding_sources.renewal_payees_mismatch')).toEqual([
      expect.objectContaining({ level: 'error', renewalId: renewal.id }),
    ]);
    expect(await noticesAbout(w)).toEqual(['consent_renewal_started', 'consent_renewal_refused']);
  });

  it('a linked answer older than the source holds: left open, nothing approved, read again later', async () => {
    const { w } = await renewalWorld();
    const before = await sourceNow(w);
    const renewals = renewalsOf(w);
    const { renewal, authoriseUrl } = startedOf(await started(w, renewals, [w.suppliers[0] ?? '']));
    await w.rail.bank.approveRenewal(w.org, sessionOf(authoriseUrl));
    const stale = railWith(w, {
      confirmSourceLink: async (input): Promise<LinkOutcome> => {
        const outcome = await w.rail.confirmSourceLink(input);
        if (outcome.kind !== 'linked') throw new Error(`not linked: ${outcome.kind}`);
        const older = new Date(before.partnerChangedAt.getTime() - 60_000);
        return { kind: 'linked', source: { ...outcome.source, statusChangedAt: older } };
      },
    });

    expect(await refresh(w, renewalsOf(w, stale), renewal.id)).toMatchObject({ renewal: { outcome: 'open' } });
    expect((await sourceNow(w)).accountConsentId).toBe(before.accountConsentId);
    expect(lines('funding_sources.renewal_answer_older')).toEqual([
      expect.objectContaining({ level: 'warn', renewalId: renewal.id }),
    ]);
    expect(await noticesAbout(w)).toEqual(['consent_renewal_started']);
    // Read again with the partner's own answer, it settles.
    expect(await refresh(w, renewals, renewal.id)).toMatchObject({ renewal: { outcome: 'linked' } });
  });

  it('a linked answer for a source ended since it started: the renewal rejected, the source left ended', async () => {
    const { w } = await renewalWorld();
    const renewals = renewalsOf(w);
    const { renewal, authoriseUrl } = startedOf(await started(w, renewals, [w.suppliers[0] ?? '']));
    await shared.signed(w, (tx, states) =>
      states.changeStatus(tx, SOURCES, { orgId: w.org, id: w.source }, 'end', {
        actor: OPERATOR,
        action: 'funding_source.ended',
        details: {},
      }),
    );
    await w.rail.bank.approveRenewal(w.org, sessionOf(authoriseUrl));

    expect(await refresh(w, renewals, renewal.id)).toMatchObject({
      renewal: { outcome: 'rejected' },
      source: { status: 'ENDED' },
    });
  });
});

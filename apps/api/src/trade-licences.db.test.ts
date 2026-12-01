// Phase 5 slice 5B3c (plan F6, P5-6; Rule Book §1.9; partner S119): the
// organisation's trade licence number set by an admin with a passkey
// step-up, through the use case the routes call, on the real migrated
// schema, as the app role. Each setting is a new version, the newest
// standing, and is recorded on the organisation's audit chain with the
// number and the step-up's evidence. The routes' answers are
// trade-licences.test.ts; the table's own rules and its tamper rows are the
// organizations module's trade-licences.db.test.ts.
import { createHash } from 'node:crypto';

import { type AuditTables, withSignedStates } from '@agentx/core/modules/audit';
import type { DirectoryTables } from '@agentx/core/modules/directory';
import {
  addMembership,
  createSessions,
  createStepUpChallenges,
  type IdentityTables,
  type Role,
  userForSubject,
} from '@agentx/core/modules/identity';
import { createOutbox, type NotificationsTables } from '@agentx/core/modules/notifications';
import { createOrganization, type OrganizationsTables } from '@agentx/core/modules/organizations';
import { createDatabase, type Database, type IdempotentRequest, withTenant } from '@agentx/platform/db';
import { createKeyProvider, PURPOSES } from '@agentx/platform/keys';
import { createTestDatabase, FixedClock, SequentialIds, type TestDatabase, testLogger } from '@agentx/testing';
import { afterAll, beforeAll, beforeEach, describe, expect, inject, it } from 'vitest';

import {
  createTradeLicences,
  TRADE_LICENCE_CONFIRM_OPERATION,
  TRADE_LICENCE_OPERATION,
  type TradeLicences,
  type TradeLicenceWrite,
} from './trade-licences.ts';
import type { SessionMember } from './use-case-work.ts';

type Tables = IdentityTables & OrganizationsTables & DirectoryTables & AuditTables & NotificationsTables;

const server = inject('postgres');
let database: TestDatabase;
let app: Database<Tables>;

const keys = createKeyProvider(
  Object.fromEntries(
    PURPOSES.map((purpose, index) => [purpose, { current: 1, versions: new Map([[1, Buffer.alloc(32, index + 1)]]) }]),
  ),
);
const ids = new SequentialIds(0x5b3c_2000_0000);
const OPERATOR = { type: 'system' as const, id: 'test-operator' };
const CORRELATION = '0199a0f0-0000-7000-8000-000000005b3d';
const PASSKEY = ['pwd', 'user', 'mfa'] as const;
const APP_CODE = ['pwd', 'otp', 'mfa'] as const;

let clock: FixedClock;
let licences: TradeLicences;
const challenges = () => createStepUpChallenges({ ids, clock, keys, logger: testLogger() });
const quiet = () => ({ keys, ids, logger: testLogger() });

let people = 0;
/** A person with a session and a membership in the organisation. */
async function member(org: string, role: Role): Promise<SessionMember> {
  people += 1;
  const userId = await userForSubject(
    app,
    { issuer: 'https://auth.example.test', subject: `trade-licence-${String(people)}` },
    { ...quiet(), clock },
  );
  const sessions = createSessions({
    ids,
    clock,
    timeouts: { idleSeconds: 1800, absoluteSeconds: 43_200 },
    keys,
    logger: testLogger(),
  });
  const { sessionId } = await sessions.open(app, userId, {
    idpSessionId: 'V1_1',
    authTime: clock.now(),
    amr: [...PASSKEY],
  });
  await withSignedStates(app, org, quiet(), (tx, states) =>
    addMembership(tx, states, { orgId: org, id: ids.next(), userId, role, joinedAt: clock.now(), actor: OPERATOR }),
  );
  return { orgId: org, userId, sessionId };
}

async function organization(): Promise<string> {
  const org = ids.next();
  await withSignedStates(app, org, quiet(), (tx, states) =>
    createOrganization(tx, states, { id: org, name: 'Acme Trading LLC', actor: OPERATOR }),
  );
  return org;
}

let keysUsed = 0;
const keyed = (who: SessionMember, operation: string, key?: string): IdempotentRequest => {
  keysUsed += 1;
  return {
    orgId: who.orgId,
    client: { kind: 'user', id: who.userId },
    operation,
    key: key ?? `key-${String(keysUsed)}`,
    payload: '{}',
  };
};

const ask = (who: SessionMember, licence: string) =>
  licences.ask(who, keyed(who, TRADE_LICENCE_OPERATION), licence, CORRELATION);
const confirm = (who: SessionMember, stepUpChallengeId: string, licence: string, key?: string) =>
  licences.confirm(who, keyed(who, TRADE_LICENCE_CONFIRM_OPERATION, key), { stepUpChallengeId, licence }, CORRELATION);

/** The member signs in again for the challenge: its evidence recorded, as the step-up's return does. */
const stepUp = (who: SessionMember, challengeId: string, amr: readonly string[] = PASSKEY) =>
  challenges().recordEvidence(app, challengeId, who.sessionId, {
    authTime: clock.now(),
    amr,
    idpSessionId: 'V1_2',
    idTokenHash: createHash('sha256').update('an ID token').digest(),
  });

const askedFor = (write: TradeLicenceWrite): string => {
  if (write.outcome !== 'asked') throw new Error(`not asked: ${JSON.stringify(write)}`);
  return write.stepUpChallengeId;
};

/** Asked, signed in again with a passkey, and confirmed: the change as the routes make it. */
async function set(who: SessionMember, licence: string) {
  const challengeId = askedFor(await ask(who, licence));
  await stepUp(who, challengeId);
  return confirm(who, challengeId, licence);
}

const standing = async (org: string, who: SessionMember) => {
  const read = await licences.read(who, CORRELATION);
  if (read.outcome !== 'read') throw new Error(`not read: ${JSON.stringify(read)}`);
  expect(who.orgId).toBe(org);
  return read.tradeLicence;
};

/** The organisation's trade licence events, oldest first. */
const events = (org: string) =>
  withTenant(app, org, (tx) =>
    tx
      .selectFrom('audit.events')
      .select(['action', 'actor_type', 'actor_id', 'subject_id', 'details'])
      .where('subject_type', '=', 'trade_licence')
      .orderBy('seq')
      .execute(),
  );

/** The organisation's notices of a changed trade licence number. */
const noticesOf = (org: string) =>
  withTenant(app, org, (tx) =>
    tx
      .selectFrom('notifications.outbox')
      .select(['kind', 'recipient_user_id', 'about_id'])
      .where('org_id', '=', org)
      .where('kind', '=', 'organization_trade_licence_changed')
      .execute(),
  );

const versions = (org: string) =>
  withTenant(app, org, (tx) =>
    tx.selectFrom('organizations.trade_licences').select(['id', 'licence']).orderBy('set_at').execute(),
  );

beforeAll(async () => {
  database = await createTestDatabase(server, { schema: 'migrated' });
  app = createDatabase<Tables>({ ...database.connection('app'), maxConnections: 4 }, testLogger());
});

afterAll(async () => {
  await app.destroy();
  await database.drop();
});

beforeEach(() => {
  // The audit chain seals each event's time by the database's clock, so the tests start from now.
  clock = new FixedClock(new Date());
  licences = createTradeLicences({
    database: app,
    keys,
    ids,
    clock,
    challenges: challenges(),
    outbox: createOutbox({ ids, clock, keys }),
    logger: testLogger(),
  });
});

describe('an admin sets the trade licence number, with a passkey (5B3c; P5-6, Rule Book §1.9)', () => {
  it('has none until set; set, it stands, kept as a version and recorded with the number and the step-up', async () => {
    const org = await organization();
    const admin = await member(org, 'admin');
    const viewer = await member(org, 'viewer');
    expect(await standing(org, viewer)).toBeNull();

    const written = await set(admin, 'CN-1234567');

    expect(written).toMatchObject({ outcome: 'set', tradeLicence: { licence: 'CN-1234567', setBy: admin.userId } });
    expect(await standing(org, viewer)).toMatchObject({ licence: 'CN-1234567', setBy: admin.userId });
    const [event] = await events(org);
    expect(event).toMatchObject({
      action: 'organization.trade_licence_set',
      actor_type: 'user',
      actor_id: admin.userId,
    });
    // Every admin told, found as it is sent: one notice about the organisation, to no one person.
    expect(await noticesOf(org)).toEqual([
      { kind: 'organization_trade_licence_changed', recipient_user_id: null, about_id: org },
    ]);
    expect(JSON.parse(event?.details ?? '{}')).toMatchObject({
      tradeLicence: 'CN-1234567',
      methods: PASSKEY.join(' '),
      stepUpChallengeId: expect.any(String) as unknown,
    });
  });

  it('a change is a new version, the newest standing, each recorded; the same number again is refused before any step-up', async () => {
    const org = await organization();
    const admin = await member(org, 'admin');
    await set(admin, 'CN-1234567');

    expect(await ask(admin, 'CN-1234567')).toEqual({
      outcome: 'refused',
      status: 409,
      code: 'TRADE_LICENCE_UNCHANGED',
    });
    await set(admin, 'DMCC-30412/2024');

    expect(await standing(org, admin)).toMatchObject({ licence: 'DMCC-30412/2024' });
    expect((await versions(org)).map(({ licence }) => licence)).toEqual(['CN-1234567', 'DMCC-30412/2024']);
    expect((await events(org)).map(({ action }) => action)).toEqual([
      'organization.trade_licence_set',
      'organization.trade_licence_set',
    ]);
  });

  it('answers its key sent again as it stands, setting nothing more', async () => {
    const org = await organization();
    const admin = await member(org, 'admin');
    const challengeId = askedFor(await ask(admin, 'CN-1234567'));
    await stepUp(admin, challengeId);

    const first = await confirm(admin, challengeId, 'CN-1234567', 'the-same-key');
    const again = await confirm(admin, challengeId, 'CN-1234567', 'the-same-key');

    expect(again).toEqual(first);
    expect(await versions(org)).toHaveLength(1);
  });

  it('SEC-HA-02 refuses a step-up signed in with an app code, for another number, or from where it no longer stands', async () => {
    const org = await organization();
    const admin = await member(org, 'admin');
    const other = await member(org, 'admin');
    const refused = { outcome: 'refused', status: 403, code: 'STEP_UP_FAILED' };

    // An app code where a passkey is needed (SEC-HA-12).
    const byCode = askedFor(await ask(admin, 'CN-1234567'));
    await stepUp(admin, byCode, APP_CODE);
    expect(await confirm(admin, byCode, 'CN-1234567')).toEqual(refused);
    // Signed in again for one number, confirming another.
    const forOne = askedFor(await ask(admin, 'CN-1234567'));
    await stepUp(admin, forOne);
    expect(await confirm(admin, forOne, 'CN-7654321')).toEqual(refused);
    // Asked from none set, another admin's number set since.
    const stale = askedFor(await ask(admin, 'CN-1111111'));
    await stepUp(admin, stale);
    await set(other, 'CN-2222222');
    expect(await confirm(admin, stale, 'CN-1111111')).toEqual(refused);

    expect((await versions(org)).map(({ licence }) => licence)).toEqual(['CN-2222222']);
    expect(await events(org)).toHaveLength(1);
    expect(await noticesOf(org)).toHaveLength(1);
  });

  it.each(['approver', 'developer', 'viewer'] as const)('refuses a %s: only an admin sets it', async (role) => {
    const org = await organization();
    const who = await member(org, role);

    expect(await ask(who, 'CN-1234567')).toEqual({ outcome: 'refused', status: 403, code: 'FORBIDDEN' });
    expect(await versions(org)).toEqual([]);
  });

  it('SEC-TEN-01 sets and reads its own organisation’s alone', async () => {
    const mine = await organization();
    const theirs = await organization();
    const admin = await member(mine, 'admin');
    const theirAdmin = await member(theirs, 'admin');
    await set(admin, 'CN-1234567');

    expect(await standing(theirs, theirAdmin)).toBeNull();
    expect(await versions(theirs)).toEqual([]);
  });
});

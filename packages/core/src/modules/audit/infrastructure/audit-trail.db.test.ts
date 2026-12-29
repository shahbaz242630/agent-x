import { AsyncResource } from 'node:async_hooks';

import {
  createTestDatabase,
  failures,
  race,
  SequentialIds,
  successes,
  type TestDatabase,
  testLogger,
  type TestSession,
  waitUntilQueued,
  within,
} from '@agentx/testing';
import {
  CHAIN_START,
  ChainBroken,
  type CheckedPoint,
  type ChainReport,
  LAST_COUNTED,
  linkHash,
  sealState,
  type StateFacts,
  stateSealDetails,
  stateSealMatches,
} from '@agentx/platform/audit-chain';
import { createDatabase, type Database, TenantContextError, withTenant } from '@agentx/platform/db';
import { createKeyProvider, type KeyMaterial, type KeyProvider, PURPOSES } from '@agentx/platform/keys';
import { type RawBuilder, sql } from 'kysely';
import { afterAll, beforeAll, beforeEach, describe, expect, inject, it } from 'vitest';

import { canonicalDetails } from '../../../shared-kernel/index.ts';
import { type AuditEvent, AuditEventRefused, eventContent } from '../domain/event.ts';
import { HOLD_SUBJECT } from '../domain/integrity-hold.ts';
import {
  type AuditTransaction,
  type AuditTrail,
  createAuditTrail,
  edgesRead,
  eventsSinceChecked,
  headJoins,
  type HistoryToRead,
  type LogPageToRead,
  signedEvent,
  TooManyEventsAboutObject,
  TooManyEventsToRead,
} from './audit-trail.ts';
import { cancelledSince, movedOtherwiseSince, newestDetail } from './newest-detail.ts';
import type { AuditTables } from './tables.ts';

const server = inject('postgres');
let database: TestDatabase;
let app: Database<AuditTables>;
/** The FX-TAMPER attacker: the server's superuser, past every wall, holding none of the app's keys. */
let attacker: TestSession;

/** Stand-in keys, one per purpose; `auditMac` replaces the audit MAC key's versions. */
function keysWith(auditMac?: { current: number; versions: Map<number, Buffer> }): KeyProvider {
  const material = Object.fromEntries(
    PURPOSES.map((purpose, index) => [
      purpose,
      purpose === 'audit-mac' && auditMac !== undefined
        ? auditMac
        : { current: 1, versions: new Map([[1, Buffer.alloc(32, index + 1)]]) },
    ]),
  ) as unknown as KeyMaterial;
  return createKeyProvider(material);
}

const keys = keysWith();

/** The audit MAC key rotated: version 1 as every other test's, and version 2 made current. */
const ROTATED_MAC = {
  current: 2,
  versions: new Map([
    [1, Buffer.alloc(32, PURPOSES.indexOf('audit-mac') + 1)],
    [2, Buffer.alloc(32, 99)],
  ]),
};
const ids = new SequentialIds(0x100);
const trail: AuditTrail = createAuditTrail({ keys, ids });

let orgNumber = 0;
/** A fresh organisation for each test, so their chains never meet. */
const newOrg = (): string => {
  orgNumber += 1;
  return `0199a0f0-0000-7000-8000-${orgNumber.toString(16).padStart(12, '0')}`;
};
let org: string;

const USER = '0199a0f0-0000-7000-8000-0000000000aa';
const event = (step: number): AuditEvent => ({
  actor: { type: 'user', id: USER },
  action: 'probe.stepped',
  subject: { type: 'probe', id: USER, version: step },
  details: { step },
});

const record = (orgId: string, ...events: AuditEvent[]) =>
  withTenant(app, orgId, async (tx) => {
    const recorded = [];
    for (const one of events) recorded.push(await trail.record(tx, orgId, one));
    return recorded;
  });

const verify = (orgId: string, using: AuditTrail = trail): Promise<ChainReport> =>
  withTenant(app, orgId, (tx) => using.verify(tx, orgId, undefined));

const problemOf = async (orgId: string): Promise<unknown> => {
  const report = await verify(orgId);
  return report.ok ? 'ok' : report.problem;
};

beforeAll(async () => {
  database = await createTestDatabase(server, { schema: 'migrated' });
  const logger = testLogger();
  app = createDatabase<AuditTables>({ ...database.connection('app'), maxConnections: 12 }, logger);
  attacker = database.as('admin');
});

afterAll(async () => {
  await app.destroy();
  await database.drop();
});

beforeEach(() => {
  org = newOrg();
});

describe('recording audit events (ADR-011 §3)', () => {
  it('adds events in order, each linked to the last, and the chain checks out', async () => {
    const recorded = await record(org, event(1), event(2), event(3));

    expect(recorded.map((one) => one.seq)).toEqual([1n, 2n, 3n]);
    expect(await verify(org)).toMatchObject({ ok: true, seq: 3n });
  });

  it("stores the event as given, in canonical form, at the database's time to the millisecond", async () => {
    const [recorded] = await record(org, {
      ...event(1),
      actor: { type: 'user', id: USER.toUpperCase() },
      details: { zeta: 'z', alpha: 1 },
    });
    const [row] = await attacker.query('select * from audit.events where org_id = $1', [org]);

    expect(row).toMatchObject({
      org_id: org,
      seq: '1',
      id: recorded?.id,
      actor_type: 'user',
      actor_id: USER,
      action: 'probe.stepped',
      subject_type: 'probe',
      subject_id: USER,
      subject_version: 1,
      details: '{"alpha":1,"zeta":"z"}',
      mac_key_version: 1,
    });
    expect(row?.recorded_at).toEqual(recorded?.recordedAt);
    const [timing] = await attacker.query(
      `select recorded_at = pg_catalog.date_trunc('milliseconds', recorded_at) as whole_ms,
              pg_catalog.now() - recorded_at < interval '1 minute' as recent
       from audit.events where org_id = $1`,
      [org],
    );
    expect(timing).toEqual({ whole_ms: true, recent: true });
  });

  it('writes nothing when the change it records rolls back', async () => {
    await record(org, event(1));
    await expect(
      withTenant(app, org, async (tx) => {
        await trail.record(tx, org, event(2));
        throw new Error('the change failed');
      }),
    ).rejects.toThrow('the change failed');

    expect(await verify(org)).toMatchObject({ ok: true, seq: 1n });
  });

  it('names the organisation by its ID in lower case, however it was written', async () => {
    await record(org.toUpperCase(), event(1));

    expect(await verify(org)).toMatchObject({ ok: true, seq: 1n });
  });

  it('reports a chain that was never started as empty', async () => {
    expect(await verify(org)).toMatchObject({ ok: true, seq: 0n });
  });

  it('keeps checking events sealed before a key rotation, and seals new ones with the new key', async () => {
    await record(org, event(1));
    const rotated = createAuditTrail({ keys: keysWith(ROTATED_MAC), ids });
    await withTenant(app, org, (tx) => rotated.record(tx, org, event(2)));

    expect(await verify(org, rotated)).toMatchObject({ ok: true, seq: 2n });
    const versions = await attacker.query<{ mac_key_version: number }>(
      'select mac_key_version from audit.events where org_id = $1 order by seq',
      [org],
    );
    expect(versions.map((row) => row.mac_key_version)).toEqual([1, 2]);

    // A process still on version 1 as current, but holding version 2 (a release rolled back, or the old
    // revision still running), stays on 2 for this chain, so the check raises no alarm.
    const rolledBack = createAuditTrail({
      keys: keysWith({ current: 1, versions: new Map([...ROTATED_MAC.versions]) }),
      ids,
    });
    await withTenant(app, org, (tx) => rolledBack.record(tx, org, event(3)));
    expect(await verify(org, rotated)).toMatchObject({ ok: true, seq: 3n });

    // A process that doesn't hold version 2 at all can't add to the chain: new keys go everywhere first.
    await expect(withTenant(app, org, (tx) => trail.record(tx, org, event(4)))).rejects.toThrow(ChainBroken);
  });

  it('refuses an event that breaks the rules, and writes nothing', async () => {
    await expect(record(org, { ...event(1), action: 'Bad' })).rejects.toThrow(AuditEventRefused);

    expect(await attacker.query('select 1 from audit.heads where org_id = $1', [org])).toEqual([]);
  });

  it("refuses details named like the logger's secret and personal fields (ADR-014 §3)", async () => {
    await expect(record(org, { ...event(1), details: { contactEmail: 'x' } })).rejects.toThrow(
      new AuditEventRefused([
        'details.contactEmail looks like a secret or personal data, which audit rows never hold (ADR-014 §3)',
      ]),
    );
  });

  it('keeps a detail named like a code when its value is a plain constant, as the logger does', async () => {
    await record(org, { ...event(1), details: { reasonCode: 'DUPLICATE_ORDER_REFERENCE' } });

    expect(await verify(org)).toMatchObject({ ok: true, seq: 1n });
  });

  it("stores the ID generator's IDs in lower case, so the chain checks out whatever case they came in", async () => {
    const shouting = createAuditTrail({ keys, ids: { next: () => ids.next().toUpperCase() } });
    await withTenant(app, org, (tx) => shouting.record(tx, org, event(1)));

    expect(await verify(org)).toMatchObject({ ok: true, seq: 1n });
  });

  it('refuses an ID from the generator that is not a UUID, and writes nothing', async () => {
    const broken = createAuditTrail({ keys, ids: { next: () => 'not-a-uuid' } });

    await expect(withTenant(app, org, (tx) => broken.record(tx, org, event(1)))).rejects.toThrow(
      new RangeError('The ID generator gave an ID that is not a UUID'),
    );
    expect(await attacker.query('select 1 from audit.events where org_id = $1', [org])).toEqual([]);
  });

  it('refuses an organisation ID that is not a UUID', async () => {
    await withTenant(app, org, async (tx) => {
      await expect(trail.record(tx, 'org-1', event(1))).rejects.toThrow(
        new AuditEventRefused(['the organisation ID must be a UUID']),
      );
      await expect(trail.verify(tx, 'org-1', undefined)).rejects.toThrow(TenantContextError);
    });
  });
});

describe("the request's correlation ID, sealed into its events (ADR-011 §7)", () => {
  const CORRELATION = '0199a0f0-0000-7000-8000-00000000c0de';

  it('seals it in lower case into the details of every event the trail records, and the chain checks out', async () => {
    const linked = createAuditTrail({ keys, ids, correlationId: CORRELATION.toUpperCase() });
    await withTenant(app, org, async (tx) => {
      await linked.record(tx, org, event(1));
      await linked.record(tx, org, { ...event(2), details: { zeta: 'z' } });
    });
    const rows = await attacker.query('select details from audit.events where org_id = $1 order by seq', [org]);

    expect(rows).toEqual([
      { details: `{"correlationId":"${CORRELATION}","step":1}` },
      { details: `{"correlationId":"${CORRELATION}","zeta":"z"}` },
    ]);
    expect(await verify(org)).toMatchObject({ ok: true, seq: 2n });
  });

  it('adds nothing for a trail made without one', async () => {
    await record(org, event(1));
    const [row] = await attacker.query('select details from audit.events where org_id = $1', [org]);

    expect(row).toEqual({ details: '{"step":1}' });
  });

  it('refuses a correlation ID from a caller, with the trail’s own or without, and writes nothing', async () => {
    const forged = { ...event(1), details: { correlationId: CORRELATION } };
    const refusal = new AuditEventRefused(["details.correlationId is the request's own, added by the trail alone"]);
    const linked = createAuditTrail({ keys, ids, correlationId: CORRELATION });

    await expect(record(org, forged)).rejects.toThrow(refusal);
    await expect(withTenant(app, org, (tx) => linked.record(tx, org, forged))).rejects.toThrow(refusal);
    expect(await attacker.query('select 1 from audit.events where org_id = $1', [org])).toEqual([]);
  });

  it('refuses to make a trail sealing a correlation ID that is not a UUID', () => {
    expect(() => createAuditTrail({ keys, ids, correlationId: 'request-1' })).toThrow(
      new TypeError('A correlation ID sealed into the audit log must be a UUID'),
    );
  });
});

describe('the tenant walls (SEC-TEN-01 on the audit tables)', () => {
  it("keeps one organisation's chain out of another's sight", async () => {
    await record(org, event(1), event(2));
    const other = newOrg();
    const seen = await withTenant(app, other, (tx) =>
      tx.selectFrom('audit.events').select('seq').where('org_id', '=', org).execute(),
    );

    expect(seen).toEqual([]);
  });

  it("refuses to check a chain from another organisation's transaction, where it would look empty", async () => {
    await record(org, event(1));
    const other = newOrg();

    await expect(withTenant(app, other, (tx) => trail.verify(tx, org, undefined))).rejects.toThrow(TenantContextError);
  });

  it("refuses to record into another organisation's chain", async () => {
    const other = newOrg();

    await expect(withTenant(app, other, (tx) => trail.record(tx, org, event(1)))).rejects.toThrow(/row-level security/);
  });
});

describe('SEC-EVD-01 the app role only adds to and reads the audit trail', () => {
  // Postgres checks the table right before row-level security, so no tenant is needed to be refused.
  // eslint-disable-next-line agentx/no-string-built-sql -- The statements are fixed text, written in the tests below.
  const asApp = (statement: string) => database.as('app').query(statement);

  beforeEach(async () => {
    await record(org, event(1));
  });

  it.each([
    'update audit.events set action = $$probe.forged$$',
    'delete from audit.events',
    'truncate audit.events',
    'delete from audit.heads',
    'truncate audit.heads',
  ])('refuses: %s', async (statement) => {
    await expect(asApp(statement)).rejects.toThrow(/permission denied/);
  });

  it('lets it move the chain head on, the one row it changes', async () => {
    await expect(asApp('update audit.heads set seq = seq')).resolves.toBeDefined();
  });
});

describe('FX-RACE recording at the same time', () => {
  it('puts every event in its own place, in one unbroken chain', async () => {
    await record(org, event(100));
    const outcomes = await race(10, (party, sync) =>
      withTenant(app, org, async (tx) => {
        await sync();
        return trail.record(tx, org, event(party + 1));
      }),
    );

    expect(failures(outcomes)).toEqual([]);
    expect(
      successes(outcomes)
        .map((one) => one.seq)
        .sort((a, b) => Number(a - b)),
    ).toEqual(Array.from({ length: 10 }, (_, i) => BigInt(i + 2)));
    expect(await verify(org)).toMatchObject({ ok: true, seq: 11n });
    // Each time is read once the head's lock is held, so the times rise with the numbers.
    const times = await attacker.query<{ recorded_at: Date }>(
      'select recorded_at from audit.events where org_id = $1 order by seq',
      [org],
    );
    const ms = times.map((row) => row.recorded_at.getTime());
    expect(ms).toEqual([...ms].sort((a, b) => a - b));
  });

  it("starts a new organisation's chain once when its first events race", async () => {
    const outcomes = await race(6, (party, sync) =>
      withTenant(app, org, async (tx) => {
        await sync();
        return trail.record(tx, org, event(party + 1));
      }),
    );

    expect(failures(outcomes)).toEqual([]);
    expect(await verify(org)).toMatchObject({ ok: true, seq: 6n });
  });

  // 4D2d P2 (partner S157): the lock and the clock are one statement, and the
  // check for events past the head is in the write. Each is proved with the
  // head held by another transaction while the event waits for it.
  describe('with the head held while an event waits for it (4D2d P2)', () => {
    /** Holds the head's row in a transaction of the attacker's own, runs `meanwhile` in it once `record` queues, then commits. */
    async function heldWhile(meanwhile: (holder: TestSession) => Promise<void>) {
      const holder = await database.connect('admin');
      try {
        await holder.query('begin');
        await holder.query('select seq from audit.heads where org_id = $1 for update', [org]);
        const waiting = record(org, event(2));
        // Caught here so an early refusal can't go unhandled while the test waits.
        const settled = waiting.then(
          (recorded) => ({ recorded }),
          (error: unknown) => ({ error }),
        );
        await waitUntilQueued(attacker, 1);
        await meanwhile(holder);
        await holder.query('commit');
        return await settled;
      } finally {
        await holder.end();
      }
    }

    it('reads the time once the lock is held, after the wait, so times still rise with the numbers', async () => {
      await record(org, event(1));
      let released = new Date(0);
      const outcome = await heldWhile(async (holder) => {
        const [row] = await holder.query<{ now: Date }>('select pg_catalog.clock_timestamp() as now');
        released = row?.now ?? released;
      });

      expect(outcome).toHaveProperty('recorded');
      const [recorded] = 'recorded' in outcome ? outcome.recorded : [];
      // A millisecond's leeway: the event's time is cut to the millisecond, the release's rounded to it.
      expect(recorded?.recordedAt.getTime()).toBeGreaterThanOrEqual(released.getTime() - 1);
    });

    it('seals on the head as the holder moved it during the wait, taking the next place', async () => {
      await record(org, event(1));
      let release = (): void => undefined;
      const held = new Promise<void>((resolve) => {
        release = resolve;
      });
      let moved = (): void => undefined;
      const headMoved = new Promise<void>((resolve) => {
        moved = resolve;
      });
      // A real recorder holds the head, moves it to 2, and keeps its transaction open.
      const holding = withTenant(app, org, async (tx) => {
        const recorded = await trail.record(tx, org, event(2));
        moved();
        await held;
        return recorded;
      });
      try {
        await headMoved;
        const waiting = record(org, event(3));
        await waitUntilQueued(attacker, 1);
        release();

        expect((await holding).seq).toBe(2n);
        expect((await waiting).map((one) => one.seq)).toEqual([3n]);
      } finally {
        release();
      }
      expect(await verify(org)).toMatchObject({ ok: true, seq: 3n });
    });

    it('refuses, writing nothing, when an event is slipped in past the head during the wait', async () => {
      await record(org, event(1));
      const outcome = await heldWhile(async (holder) => {
        // Past the head by two, so the event's own place stays free: only the check can refuse it.
        await holder.query(
          `insert into audit.events
           select org_id, 3, pg_catalog.gen_random_uuid(), recorded_at, actor_type, actor_id, action, subject_type,
                  subject_id, subject_version, details, prev_hash, hash, mac, mac_key_version
           from audit.events where org_id = $1 and seq = 1`,
          [org],
        );
      });

      expect(outcome).toEqual({ error: new ChainBroken({ kind: 'organisation', orgId: org }) });
      const stored = await attacker.query<{ seq: string }>(
        'select seq::text from audit.events where org_id = $1 order by seq',
        [org],
      );
      expect(stored.map((row) => row.seq)).toEqual(['1', '3']);
    });
  });
});

/** The event columns the migration makes NOT NULL, other than the key. */
const EVENT_COLUMNS = [
  'id',
  'recorded_at',
  'actor_type',
  'actor_id',
  'action',
  'subject_type',
  'subject_id',
  'subject_version',
  'details',
  'prev_hash',
  'hash',
  'mac',
  'mac_key_version',
];

describe('SEC-EVD-02, FX-TAMPER: changes made past the app are found', () => {
  beforeEach(async () => {
    await record(org, event(1), event(2), event(3), event(4));
  });

  /** Runs statements as the attacker, one after another; the organisation is $1 wherever a statement names it. */
  const tamper = async (...statements: string[]): Promise<void> => {
    for (const statement of statements) {
      // eslint-disable-next-line agentx/no-string-built-sql -- The statements are fixed text, written in the tests below.
      await attacker.query(statement, statement.includes('$1') ? [org] : []);
    }
  };

  /** Puts back every rule the unreadable-row cases take away, now that their rows are gone. */
  const restoreRules = (): Promise<void> =>
    tamper(
      ...EVENT_COLUMNS.map((column) => `alter table audit.events alter column ${column} set not null`),
      ...['seq', 'hash', 'mac', 'mac_key_version'].map(
        (column) => `alter table audit.heads alter column ${column} set not null`,
      ),
    );

  it('passes a chain whose rows Postgres has stored out of order, since it reads them by number', async () => {
    // A no-op update writes a row's new version at the end of the table, so a plain scan meets event 1 last.
    await tamper('update audit.events set action = action where org_id = $1 and seq = 1');

    expect(await verify(org)).toMatchObject({ ok: true, seq: 4n });
  });

  it('an event edited', async () => {
    await tamper(`update audit.events set details = '{"step":9}' where org_id = $1 and seq = 3`);

    expect(await problemOf(org)).toEqual({ reason: 'hash', seq: 3n });
  });

  it("an event's details rewritten with the same meaning", async () => {
    await tamper(`update audit.events set details = '{"step": 3}' where org_id = $1 and seq = 3`);

    expect(await problemOf(org)).toEqual({ reason: 'hash', seq: 3n });
  });

  it('an event forged at a number the check never reads, 0', async () => {
    await tamper(
      'alter table audit.events drop constraint events_seq_check',
      `insert into audit.events
         select org_id, 0, '0199a0f0-0000-7000-8000-0000000000fe', recorded_at, actor_type, actor_id, 'probe.forged',
                subject_type, subject_id, subject_version, details, prev_hash, hash, mac, mac_key_version
         from audit.events where org_id = $1 and seq = 1`,
    );
    try {
      expect(await problemOf(org)).toEqual({ reason: 'head', seq: 4n });
    } finally {
      await tamper(
        'delete from audit.events where org_id = $1',
        'alter table audit.events add constraint events_seq_check check (seq >= 1)',
      );
    }
  });

  it("another organisation's events copied in, under that organisation's own sealed head", async () => {
    // The target has a real head for four events of its own; its events are swapped for ours, MACs and all.
    const other = newOrg();
    await record(other, event(1), event(2), event(3), event(4));
    await attacker.query('delete from audit.events where org_id = $1', [other]);
    await attacker.query(
      `insert into audit.events
         select $2::uuid, seq, id, recorded_at, actor_type, actor_id, action, subject_type, subject_id, subject_version,
                details, prev_hash, hash, mac, mac_key_version
         from audit.events where org_id = $1`,
      [org, other],
    );

    // Every event's hash names the chain it was made for.
    expect(await problemOf(other)).toEqual({ reason: 'hash', seq: 1n });
  });

  it('SEC-DB-02 a correctly chained event appended with no valid MAC, and the head moved to it', async () => {
    // The attacker can compute every hash: the format is public. Only the MAC needs the key.
    const [head] = await attacker.query<{ hash: Buffer }>('select hash from audit.heads where org_id = $1', [org]);
    if (head === undefined) throw new Error('The chain has no head');
    const forged = { ...event(5), action: 'probe.forged' };
    const entry = {
      seq: 5n,
      id: '0199a0f0-0000-7000-8000-0000000000ff',
      recordedAt: new Date('2026-09-19T08:00:00.000Z'),
      content: eventContent(forged, canonicalDetails(forged.details)),
    };
    const hash = linkHash({ kind: 'organisation', orgId: org }, head.hash, entry);
    await attacker.query(
      `insert into audit.events (org_id, seq, id, recorded_at, actor_type, actor_id, action, subject_type, subject_id,
         subject_version, details, prev_hash, hash, mac, mac_key_version)
       values ($1, 5, $2, $3, 'user', $4, 'probe.forged', 'probe', $5, 5, '{"step":5}', $6, $7, $8, 1)`,
      [org, entry.id, entry.recordedAt, USER, USER, head.hash, hash, Buffer.alloc(32)],
    );

    expect(await problemOf(org)).toEqual({ reason: 'head', seq: 4n });
    await tamper(
      'update audit.heads set seq = 5, hash = (select hash from audit.events where org_id = $1 and seq = 5) where org_id = $1',
    );
    expect(await problemOf(org)).toEqual({ reason: 'head', seq: 5n });
  });

  it('a mid-chain event deleted', async () => {
    await tamper('delete from audit.events where org_id = $1 and seq = 2');

    expect(await problemOf(org)).toEqual({ reason: 'gap', seq: 2n });
  });

  it('the tail deleted, the head left', async () => {
    await tamper('delete from audit.events where org_id = $1 and seq = 4');

    expect(await problemOf(org)).toEqual({ reason: 'head', seq: 4n });
  });

  it('an event moved into another organisation', async () => {
    const other = newOrg();
    await record(other, event(1));
    await attacker.query('update audit.events set org_id = $2, seq = 2 where org_id = $1 and seq = 4', [org, other]);
    await attacker.query(
      'update audit.heads set seq = 2, hash = (select hash from audit.events where org_id = $1 and seq = 2) where org_id = $1',
      [other],
    );

    expect(await problemOf(org)).toEqual({ reason: 'head', seq: 4n });
    expect(await problemOf(other)).toEqual({ reason: 'head', seq: 2n });
  });

  it('a MAC made under a key version the app does not hold', async () => {
    await tamper('update audit.events set mac_key_version = 7 where org_id = $1 and seq = 1');

    expect(await problemOf(org)).toEqual({ reason: 'mac', seq: 1n });
  });

  // Each case takes away a column's NOT NULL (or CHECK) and spoils the second event's value, then puts the rule back.
  it.each([
    [
      'id',
      [
        'alter table audit.events alter column id drop not null',
        'update audit.events set id = null where org_id = $1 and seq = 2',
      ],
    ],
    [
      'recorded_at',
      [
        'alter table audit.events alter column recorded_at drop not null',
        'update audit.events set recorded_at = null where org_id = $1 and seq = 2',
      ],
    ],
    ['recorded_at at infinity', ["update audit.events set recorded_at = 'infinity' where org_id = $1 and seq = 2"]],
    [
      "recorded_at past JavaScript's range",
      ["update audit.events set recorded_at = '290000-01-01' where org_id = $1 and seq = 2"],
    ],
    [
      'recorded_at off a whole millisecond',
      ["update audit.events set recorded_at = recorded_at + interval '500 microseconds' where org_id = $1 and seq = 2"],
    ],
    [
      'actor_type',
      [
        'alter table audit.events alter column actor_type drop not null',
        'update audit.events set actor_type = null where org_id = $1 and seq = 2',
      ],
    ],
    [
      'actor_id',
      [
        'alter table audit.events alter column actor_id drop not null',
        'update audit.events set actor_id = null where org_id = $1 and seq = 2',
      ],
    ],
    [
      'action',
      [
        'alter table audit.events alter column action drop not null',
        'update audit.events set action = null where org_id = $1 and seq = 2',
      ],
    ],
    [
      'subject_type',
      [
        'alter table audit.events alter column subject_type drop not null',
        'update audit.events set subject_type = null where org_id = $1 and seq = 2',
      ],
    ],
    [
      'subject_id',
      [
        'alter table audit.events alter column subject_id drop not null',
        'update audit.events set subject_id = null where org_id = $1 and seq = 2',
      ],
    ],
    [
      'subject_version',
      [
        'alter table audit.events alter column subject_version drop not null',
        'update audit.events set subject_version = null where org_id = $1 and seq = 2',
      ],
    ],
    [
      'details',
      [
        'alter table audit.events alter column details drop not null',
        'update audit.events set details = null where org_id = $1 and seq = 2',
      ],
    ],
    [
      'prev_hash',
      [
        'alter table audit.events alter column prev_hash drop not null',
        'update audit.events set prev_hash = null where org_id = $1 and seq = 2',
      ],
    ],
    [
      'hash',
      [
        'alter table audit.events alter column hash drop not null',
        'update audit.events set hash = null where org_id = $1 and seq = 2',
      ],
    ],
    [
      'mac',
      [
        'alter table audit.events alter column mac drop not null',
        'update audit.events set mac = null where org_id = $1 and seq = 2',
      ],
    ],
    [
      'mac_key_version',
      [
        'alter table audit.events alter column mac_key_version drop not null',
        'update audit.events set mac_key_version = null where org_id = $1 and seq = 2',
      ],
    ],
  ])('an event the app cannot read at all: %s', async (_column, statements) => {
    await tamper(...statements);
    try {
      expect(await problemOf(org)).toEqual({ reason: 'unreadable', seq: 2n });
    } finally {
      await tamper('delete from audit.events where org_id = $1', 'delete from audit.heads where org_id = $1');
      await restoreRules();
    }
  });

  it('the head edited: the chain fails its check, and nothing more is recorded on it', async () => {
    await tamper('update audit.heads set seq = 9 where org_id = $1');

    expect(await problemOf(org)).toEqual({ reason: 'head', seq: 9n });
    await expect(record(org, event(5))).rejects.toThrow(ChainBroken);
  });

  it.each([
    [
      'seq',
      ['alter table audit.heads alter column seq drop not null', 'update audit.heads set seq = null where org_id = $1'],
    ],
    [
      'hash',
      [
        'alter table audit.heads alter column hash drop not null',
        'update audit.heads set hash = null where org_id = $1',
      ],
    ],
    [
      'mac',
      ['alter table audit.heads alter column mac drop not null', 'update audit.heads set mac = null where org_id = $1'],
    ],
    [
      'mac_key_version',
      [
        'alter table audit.heads alter column mac_key_version drop not null',
        'update audit.heads set mac_key_version = null where org_id = $1',
      ],
    ],
  ])('the head unreadable (%s): the same', async (_column, statements) => {
    await tamper(...statements);
    try {
      expect(await problemOf(org)).toEqual({ reason: 'head', seq: 0n });
      await expect(record(org, event(5))).rejects.toThrow(ChainBroken);
    } finally {
      await tamper('delete from audit.events where org_id = $1', 'delete from audit.heads where org_id = $1');
      await restoreRules();
    }
  });

  it('the head deleted: the events are left headless, and nothing more is recorded on them', async () => {
    await tamper('delete from audit.heads where org_id = $1');

    expect(await problemOf(org)).toEqual({ reason: 'head', seq: 0n });
    await expect(record(org, event(5))).rejects.toThrow(ChainBroken);
  });

  it('the head wound back to an earlier sealed value, with events left after it: nothing more is recorded', async () => {
    const [earlier] = await attacker.query(
      'select seq, hash, mac, mac_key_version from audit.heads where org_id = $1',
      [org],
    );
    if (earlier === undefined) throw new Error('The chain has no head');
    await record(org, event(5), event(6));
    // Event 5 deleted, event 6 left: the next record would otherwise take place 5 and carry on from there.
    await tamper('delete from audit.events where org_id = $1 and seq = 5');
    await attacker.query(
      'update audit.heads set seq = $2, hash = $3, mac = $4, mac_key_version = $5 where org_id = $1',
      [org, earlier.seq, earlier.hash, earlier.mac, earlier.mac_key_version],
    );

    await expect(record(org, event(7))).rejects.toThrow(ChainBroken);
    expect(await problemOf(org)).toEqual({ reason: 'head', seq: 4n });
  });

  it('the head and the first event deleted: the chain does not start again on the rest', async () => {
    await tamper('delete from audit.heads where org_id = $1', 'delete from audit.events where org_id = $1 and seq = 1');

    await expect(record(org, event(5))).rejects.toThrow(ChainBroken);
    expect(await problemOf(org)).toEqual({ reason: 'head', seq: 0n });
  });

  it('SEC-DB-11 the tail deleted and the head wound back to its earlier sealed value: the chain alone looks whole, its anchor does not', async () => {
    const other = newOrg();
    await record(other, event(1), event(2));
    const [earlier] = await attacker.query(
      'select seq, hash, mac, mac_key_version from audit.heads where org_id = $1',
      [org],
    );
    if (earlier === undefined) throw new Error('The chain has no head');
    await record(org, event(5), event(6));
    // The anchor check saw the chain at 6 and anchored it there.
    const anchored = await verify(org);
    if (!anchored.ok) throw new Error('The chain should have checked out before the tampering');
    await tamper('delete from audit.events where org_id = $1 and seq > 4');
    await attacker.query(
      'update audit.heads set seq = $2, hash = $3, mac = $4, mac_key_version = $5 where org_id = $1',
      [org, earlier.seq, earlier.hash, earlier.mac, earlier.mac_key_version],
    );

    expect(await verify(org)).toMatchObject({ ok: true, seq: 4n });
    const anchor = { seq: anchored.seq, hash: anchored.hash };
    expect(await withTenant(app, org, (tx) => trail.verify(tx, org, anchor))).toEqual({
      ok: false,
      problem: { reason: 'anchor', seq: 6n },
    });

    // The app then records on the wound-back head, as it would, and the chain grows whole again, but not the one anchored.
    await record(org, event(7), event(8), event(9));
    expect(await verify(org)).toMatchObject({ ok: true, seq: 7n });
    expect(await withTenant(app, org, (tx) => trail.verify(tx, org, anchor))).toEqual({
      ok: false,
      problem: { reason: 'anchor', seq: 6n },
    });
  });
});

describe('checking a chain alone, for the anchor check (B1d-2)', () => {
  it('checks the whole chain in a withTenant of its own, against the anchor it is given', async () => {
    await record(org, event(1), event(2), event(3));
    const report = await trail.verifyAlone(app, org, undefined);
    expect(report).toMatchObject({ ok: true, seq: 3n });
    if (!report.ok) throw new Error('the chain should check out');

    await attacker.query('delete from audit.events where org_id = $1 and seq = 3', [org]);
    await attacker.query(
      `update audit.heads h set seq = e.seq, hash = e.hash, mac = pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex')
       from audit.events e where h.org_id = $1 and e.org_id = h.org_id and e.seq = 2`,
      [org],
    );
    expect(await trail.verifyAlone(app, org, { seq: report.seq, hash: report.hash })).toMatchObject({ ok: false });
  });

  it('gives up on a statement after 10 seconds, a wait for a lock included, rather than hang', async () => {
    await record(org, event(1));
    const holder = await database.connect('admin');
    await holder.query('begin');
    await holder.query('lock table audit.events in access exclusive mode');
    try {
      const began = performance.now();
      await expect(within(20_000, trail.verifyAlone(app, org, undefined), 'the check')).rejects.toThrow(
        /statement timeout/,
      );
      expect(performance.now() - began).toBeGreaterThanOrEqual(9_000);
    } finally {
      await holder.query('rollback');
      await holder.end();
    }
  });

  it('reads an organisation with no chain as empty, and refuses to run inside another withTenant', async () => {
    expect(await trail.verifyAlone(app, org, undefined)).toMatchObject({ ok: true, seq: 0n });
    await expect(withTenant(app, newOrg(), () => trail.verifyAlone(app, org, undefined))).rejects.toThrow(
      TenantContextError,
    );
  });
});

describe('checking a chain from its anchor, under the wall (4D2e E2)', () => {
  /** Where a whole check has reached, as the anchor would have signed it. */
  const checked = async (orgId: string) => {
    const report = await verify(orgId);
    if (!report.ok) throw new Error('the chain should check out');
    const { seq, hash, macKeyVersion } = report;
    return { seq, hash, macKeyVersion };
  };

  /** Counts the trips a transaction of the app's makes, each a query. */
  const counted = () => {
    const trips: string[] = [];
    const counting = app.withPlugin({
      transformQuery: ({ node }) => {
        trips.push(node.kind);
        return node;
      },
      transformResult: ({ result }) => Promise.resolve(result),
    });
    return { trips, counting };
  };

  it('reads a chain that has not moved in one trip, and one that has in two', async () => {
    await record(org, event(1), event(2));
    const from = await checked(org);

    const still = counted();
    expect(await trail.checkFromAnchor(still.counting, org, from)).toMatchObject({ ok: true, seq: 2n, to: 2n });
    expect(still.trips).toHaveLength(1);

    await record(org, event(3));
    const moved = counted();
    expect(await trail.checkFromAnchor(moved.counting, org, from)).toMatchObject({
      ok: true,
      seq: 3n,
      to: 3n,
      macKeyVersion: 1,
    });
    expect(moved.trips).toHaveLength(2);
  });

  it('stops at its limit, and goes on from there', async () => {
    await record(org, event(1), event(2), event(3), event(4));

    const first = await trail.checkFromAnchor(app, org, CHAIN_START, 3);
    expect(first).toMatchObject({ ok: true, seq: 3n, to: 4n });
    if (!first.ok) throw new Error('the step should pass');
    expect(await trail.checkFromAnchor(app, org, first, 3)).toMatchObject({ ok: true, seq: 4n, to: 4n });
  });

  it('reads an organisation with no chain as empty, and sees nothing of another under its wall', async () => {
    const other = newOrg();
    await record(other, event(1), event(2));

    expect(await trail.checkFromAnchor(app, org, CHAIN_START)).toMatchObject({ ok: true, seq: 0n, to: 0n });
    expect(await trail.countStep(app, org, 0n, 2n)).toEqual({ reason: 'gap', seq: 1n });
    expect(await trail.passStep(app, org, CHAIN_START, await checked(other), 5)).toEqual({
      ok: false,
      problem: { reason: 'gap', seq: 1n },
    });
    // The other's anchor, read under this organisation's wall, is a chain that no longer holds it.
    expect(await trail.checkFromAnchor(app, org, await checked(other))).toEqual({
      ok: false,
      problem: { reason: 'anchor', seq: 2n },
    });
  });

  it('refuses to run inside another withTenant, and an ID that is not one', async () => {
    await expect(withTenant(app, newOrg(), () => trail.checkFromAnchor(app, org, CHAIN_START))).rejects.toThrow(
      TenantContextError,
    );
    await expect(trail.checkFromAnchor(app, 'not-an-id', CHAIN_START)).rejects.toThrow(AuditEventRefused);
  });

  it('checks the chain as its edges stood, and takes no later event for tampering', async () => {
    await record(org, event(1), event(2), event(3));
    const from = await checked(org);
    await record(org, event(4));
    // Another transaction adds an event the moment the check has read the edges, before it reads any event.
    const addEvent = AsyncResource.bind(() => record(org, event(5)));
    const edgeReads = new WeakSet<object>();
    let added = false;
    const racing = app.withPlugin({
      transformQuery: ({ node, queryId }) => {
        if (node.kind === 'RawNode' && node.sqlFragments.join('').includes('head_event_hash')) edgeReads.add(queryId);
        return node;
      },
      transformResult: async ({ result, queryId }) => {
        if (edgeReads.has(queryId) && !added) {
          added = true;
          await addEvent();
        }
        return result;
      },
    });

    expect(await trail.checkFromAnchor(racing, org, from)).toMatchObject({ ok: true, seq: 4n, to: 4n });
    expect(added).toBe(true);
    expect(await trail.checkFromAnchor(app, org, from)).toMatchObject({ ok: true, seq: 5n, to: 5n });
  });

  describe('FX-TAMPER: the attacker, holding none of the keys', () => {
    /** Three events anchored at the second, and the chain moved one on. */
    const anchoredAtTwo = async () => {
      await record(org, event(1), event(2));
      const from = await checked(org);
      await record(org, event(3));
      return from;
    };

    /** The head put back to the state a chain's whole check once read at `seq`, its own MAC and all. */
    const windBackTo = async (saved: { seq: bigint; hash: Buffer; mac: Buffer; mac_key_version: number }) => {
      await attacker.query(
        'update audit.heads set seq = $2, hash = $3, mac = $4, mac_key_version = $5 where org_id = $1',
        [org, saved.seq, saved.hash, saved.mac, saved.mac_key_version],
      );
    };

    const headRow = async () => {
      const [row] = await attacker.query<{ seq: bigint; hash: Buffer; mac: Buffer; mac_key_version: number }>(
        'select seq, hash, mac, mac_key_version from audit.heads where org_id = $1',
        [org],
      );
      if (row === undefined) throw new Error('no head');
      return row;
    };

    it('finds a chain wound back, its tail removed with its head', async () => {
      await record(org, event(1), event(2));
      const earlier = await headRow();
      await record(org, event(3), event(4));
      const from = await checked(org);
      await attacker.query('delete from audit.events where org_id = $1 and seq > 2', [org]);
      await windBackTo(earlier);

      expect(await trail.checkFromAnchor(app, org, from)).toEqual({
        ok: false,
        problem: { reason: 'anchor', seq: 4n },
      });
    });

    it('finds the tail removed with the head left', async () => {
      const from = await anchoredAtTwo();
      await attacker.query('delete from audit.events where org_id = $1 and seq = 3', [org]);

      expect(await trail.checkFromAnchor(app, org, from)).toEqual({
        ok: false,
        problem: { reason: 'head', seq: 3n },
      });
    });

    it('finds an event left past a wound-back head, reading no event', async () => {
      await record(org, event(1), event(2));
      const earlier = await headRow();
      const from = await checked(org);
      await record(org, event(3));
      await windBackTo(earlier);

      expect(await trail.checkFromAnchor(app, org, from)).toEqual({
        ok: false,
        problem: { reason: 'head', seq: 2n },
      });
    });

    it('finds the first event removed, wherever the anchor stands', async () => {
      const from = await anchoredAtTwo();
      await attacker.query('delete from audit.events where org_id = $1 and seq = 1', [org]);

      expect(await trail.checkFromAnchor(app, org, from)).toEqual({ ok: false, problem: { reason: 'gap', seq: 1n } });
      expect(await trail.countStep(app, org, 0n, 2n)).toEqual({ reason: 'gap', seq: 1n });
    });

    it('finds the anchored event edited, and an event after it edited', async () => {
      const from = await anchoredAtTwo();
      await attacker.query(`update audit.events set action = 'probe.edited' where org_id = $1 and seq = 3`, [org]);
      expect(await trail.checkFromAnchor(app, org, from)).toEqual({ ok: false, problem: { reason: 'hash', seq: 3n } });

      await attacker.query(`update audit.events set action = 'probe.edited' where org_id = $1 and seq = 2`, [org]);
      expect(await trail.checkFromAnchor(app, org, from)).toEqual({
        ok: false,
        problem: { reason: 'anchor', seq: 2n },
      });
    });

    it('finds an old event edited only on a pass, and deleted only on a count or a pass', async () => {
      const from = await anchoredAtTwo();
      const target = await checked(org);
      await attacker.query(`update audit.events set action = 'probe.edited' where org_id = $1 and seq = 1`, [org]);

      expect(await trail.checkFromAnchor(app, org, from)).toMatchObject({ ok: true, seq: 3n });
      expect(await trail.passStep(app, org, CHAIN_START, target, 10)).toEqual({
        ok: false,
        problem: { reason: 'hash', seq: 1n },
      });
    });

    it('finds a middle event deleted by count, and by a pass, though the edges hold', async () => {
      await record(org, event(1), event(2), event(3), event(4));
      const whole = await checked(org);
      await attacker.query('delete from audit.events where org_id = $1 and seq = 2', [org]);

      // Among the chain's last 1,000, which the edges count since 4D2e E8 (decision 1): where the count starts.
      expect(await trail.checkFromAnchor(app, org, whole)).toEqual({ ok: false, problem: { reason: 'gap', seq: 1n } });
      expect(await trail.countStep(app, org, 0n, 4n)).toEqual({ reason: 'gap', seq: 1n });
      expect(await trail.countStep(app, org, 2n, 4n)).toBeUndefined();
      expect(await trail.passStep(app, org, CHAIN_START, whole, 10)).toEqual({
        ok: false,
        problem: { reason: 'gap', seq: 2n },
      });
    });

    it("believes no anchored event with another at its number, the table's key gone", async () => {
      const from = await anchoredAtTwo();
      await attacker.query('alter table audit.events drop constraint events_pkey cascade');
      const copy = await attacker.query<{ id: string }>(
        `insert into audit.events (org_id, seq, id, recorded_at, actor_type, actor_id, action, subject_type, subject_id,
                                   subject_version, details, prev_hash, hash, mac, mac_key_version)
         select org_id, seq, gen_random_uuid(), recorded_at, actor_type, actor_id, action, subject_type, subject_id,
                subject_version, details, prev_hash, hash, mac, mac_key_version
         from audit.events where org_id = $1 and seq = 2 returning id`,
        [org],
      );
      try {
        expect(await trail.checkFromAnchor(app, org, from)).toEqual({
          ok: false,
          problem: { reason: 'anchor', seq: 2n },
        });
      } finally {
        await attacker.query('delete from audit.events where id = $1', [copy[0]?.id]);
        await attacker.query('alter table audit.events add primary key (org_id, seq)');
      }
    });

    it('reads a head removed, its events left, as no usable head', async () => {
      const from = await anchoredAtTwo();
      await attacker.query('delete from audit.heads where org_id = $1', [org]);

      expect(await trail.checkFromAnchor(app, org, from)).toEqual({ ok: false, problem: { reason: 'head', seq: 0n } });
    });
  });

  describe('the probe of many organisations at once (4D2e E8)', () => {
    /** Each organisation's answer, by ID. */
    const probed = async (asked: readonly { orgId: string; from: CheckedPoint }[], signal?: AbortSignal) =>
      Object.fromEntries(await trail.probeHeads(app, asked, signal));

    it('probes each under its own wall against its anchor: unmoved, moved, never started, and failing', async () => {
      const [still, moved, empty, removed, stranger] = [newOrg(), newOrg(), newOrg(), newOrg(), newOrg()];
      await record(still, event(1), event(2));
      await record(moved, event(1));
      await record(removed, event(1), event(2), event(3));
      const [stillFrom, movedFrom, removedFrom] = [await checked(still), await checked(moved), await checked(removed)];
      await record(moved, event(2));
      await attacker.query('delete from audit.events where org_id = $1 and seq = 2', [removed]);

      expect(
        await probed([
          { orgId: still.toUpperCase(), from: stillFrom },
          { orgId: moved, from: movedFrom },
          { orgId: empty, from: CHAIN_START },
          { orgId: removed, from: removedFrom },
          // Another's anchor, read under this organisation's wall: a chain that no longer holds it.
          { orgId: stranger, from: stillFrom },
        ]),
      ).toEqual({
        [still]: { kind: 'same' },
        [moved]: { kind: 'moved' },
        [empty]: { kind: 'same' },
        [removed]: { kind: 'failed', problem: { reason: 'gap', seq: 1n } },
        [stranger]: { kind: 'failed', problem: { reason: 'anchor', seq: 2n } },
      });
    });

    it('reads 500 organisations a transaction and a trip, and stops between pages once told', async () => {
      const pages: string[] = [];
      const counting = app.withPlugin({
        transformQuery: ({ node }) => {
          if (node.kind === 'RawNode' && node.sqlFragments.join('').includes("'app.org_id', '', true"))
            pages.push('page');
          return node;
        },
        transformResult: ({ result }) => Promise.resolve(result),
      });
      const asked = Array.from({ length: 1001 }, () => ({ orgId: newOrg(), from: CHAIN_START }));

      const answers = await trail.probeHeads(counting, asked);
      expect(answers.size).toBe(1001);
      expect([...answers.values()].every((answer) => answer.kind === 'same')).toBe(true);
      expect(pages).toHaveLength(3);

      const stop = new AbortController();
      stop.abort();
      expect((await trail.probeHeads(counting, asked, stop.signal)).size).toBe(0);
      expect(pages).toHaveLength(3);

      // Three pages at once, each its own transaction: every one answered, and no page read twice.
      const together = await trail.probeHeads(counting, asked, undefined, 3);
      expect([...together.keys()].toSorted()).toEqual(asked.map(({ orgId }) => orgId).toSorted());
      expect(pages).toHaveLength(6);
    });

    it('begins its pages at once, and each stops between pages once told', async () => {
      // Told to stop as the first page is sent: one page a time would read that page alone.
      const stop = new AbortController();
      const stopping = app.withPlugin({
        transformQuery: ({ node }) => {
          if (node.kind === 'RawNode' && node.sqlFragments.join('').includes("'app.org_id', '', true")) stop.abort();
          return node;
        },
        transformResult: ({ result }) => Promise.resolve(result),
      });
      const asked = Array.from({ length: 2500 }, () => ({ orgId: newOrg(), from: CHAIN_START }));

      expect((await trail.probeHeads(stopping, asked, stop.signal, 2)).size).toBe(1000);
    });

    it("answers the others when one organisation's read fails, and says that one missed, with why", async () => {
      const [failing, other] = [newOrg(), newOrg()];
      await record(failing, event(1));
      await record(other, event(1));
      const from = await checked(other);
      // A row of that organisation's divides by zero as it is read. A policy takes no bound value; the ID is newOrg's.
      // eslint-disable-next-line agentx/no-string-built-sql -- the ID is a UUID this test made, as the line above says.
      await attacker.query(
        `create policy probe_fails on audit.events as restrictive
         using (1 / (case when org_id = '${failing}'::uuid then 0 else 1 end) = 1)`,
      );
      try {
        const answers = await probed([
          { orgId: failing, from: CHAIN_START },
          { orgId: other, from },
        ]);
        expect(answers).toEqual({
          [failing]: { kind: 'missed', error: expect.objectContaining({ code: '22012' }) as unknown },
          [other]: { kind: 'same' },
        });
      } finally {
        await attacker.query('drop policy probe_fails on audit.events');
      }
    });

    it('waits for no lock a recording holds: the head held as an event is added, the probe reads on', async () => {
      await record(org, event(1));
      const from = await checked(org);
      const holder = await database.connect('admin');
      try {
        await holder.query('begin');
        await holder.query('select seq from audit.heads where org_id = $1 for no key update', [org]);
        // A recording queued behind the held head, as one would be.
        const queued = record(org, event(2));
        await waitUntilQueued(attacker, 1);

        expect(await within(5_000, probed([{ orgId: org, from }]), 'the probe')).toEqual({ [org]: { kind: 'same' } });
        await holder.query('commit');
        await queued;
      } finally {
        await holder.end();
      }
      expect(await probed([{ orgId: org, from }])).toEqual({ [org]: { kind: 'moved' } });
    });
  });

  describe('a full pass', () => {
    it('walks from the start to where it set out for, a page a step, no further', async () => {
      await record(org, event(1), event(2), event(3));
      const target = await checked(org);
      await record(org, event(4));

      const first = await trail.passStep(app, org, CHAIN_START, target, 2);
      expect(first).toMatchObject({ ok: true, seq: 2n, to: 3n });
      if (!first.ok) throw new Error('the step should pass');
      expect(await trail.passStep(app, org, first, target, 2)).toMatchObject({
        ok: true,
        seq: 3n,
        to: 3n,
        hash: target.hash,
      });
    });

    it('passes a chain across a key rotation, and an anchor taken before it', async () => {
      const rotated = keysWith(ROTATED_MAC);
      const after = createAuditTrail({ keys: rotated, ids });
      await record(org, event(1));
      const before = await checked(org);
      await withTenant(app, org, (tx) => after.record(tx, org, event(2)));

      expect(await after.checkFromAnchor(app, org, before)).toMatchObject({ ok: true, seq: 2n, macKeyVersion: 2 });
      // Anchored after the rotation, the first event's older version is one a later event can't fall back to.
      const report = await after.checkFromAnchor(app, org, CHAIN_START);
      expect(report).toMatchObject({ ok: true, seq: 2n, macKeyVersion: 2 });
    });
  });

  it('counts a stretch of events of this chain alone', async () => {
    await record(org, event(1), event(2), event(3));

    expect(await trail.countStep(app, org, 0n, 3n)).toBeUndefined();
    expect(await trail.countStep(app, org, 1n, 2n)).toBeUndefined();
    expect(await trail.countStep(app, org, 2n, 5n)).toEqual({ reason: 'gap', seq: 3n });
  });

  describe("an organisation's day: its last events walked to its anchor (4D2e E7, decision 2b)", () => {
    const sixAnchored = async () => {
      await record(org, ...[1, 2, 3, 4, 5, 6].map(event));
      return checked(org);
    };

    it('reads the start with the edges, then walks to the anchor: two trips, in one transaction', async () => {
      const target = await sixAnchored();
      const walking = counted();

      expect(await trail.walkLast(walking.counting, org, target, 3)).toMatchObject({
        ok: true,
        seq: 6n,
        to: 6n,
        hash: target.hash,
      });
      expect(walking.trips).toHaveLength(2);
    });

    it('finds an event in the window edited to hide it from a signed-state read, its count unchanged', async () => {
      const target = await sixAnchored();
      await attacker.query(`update audit.events set subject_id = gen_random_uuid() where org_id = $1 and seq = 5`, [
        org,
      ]);

      expect(await trail.countStep(app, org, 0n, 6n)).toBeUndefined();
      expect(await trail.walkLast(app, org, target, 3)).toEqual({ ok: false, problem: { reason: 'hash', seq: 5n } });
    });

    it('finds the window start edited, and leaves an edit below it to the full pass', async () => {
      const target = await sixAnchored();
      await attacker.query(`update audit.events set action = 'probe.edited' where org_id = $1 and seq = 2`, [org]);
      expect(await trail.walkLast(app, org, target, 3)).toMatchObject({ ok: true, seq: 6n });
      expect(await trail.passStep(app, org, CHAIN_START, target, 10)).toEqual({
        ok: false,
        problem: { reason: 'hash', seq: 2n },
      });

      await attacker.query(`update audit.events set action = 'probe.edited' where org_id = $1 and seq = 3`, [org]);
      expect(await trail.walkLast(app, org, target, 3)).toEqual({ ok: false, problem: { reason: 'hash', seq: 3n } });
    });

    it('finds the window start deleted, as the count does', async () => {
      const target = await sixAnchored();
      await attacker.query('delete from audit.events where org_id = $1 and seq = 3', [org]);

      expect(await trail.walkLast(app, org, target, 3)).toEqual({
        ok: false,
        problem: { reason: 'unreadable', seq: 3n },
      });
      expect(await trail.countStep(app, org, 0n, 6n)).toEqual({ reason: 'gap', seq: 1n });
    });

    it("reads under the organisation's own wall: another's anchor is a chain not held", async () => {
      const other = newOrg();
      await record(other, ...[1, 2, 3, 4].map(event));
      const theirs = await checked(other);

      expect(await trail.walkLast(app, org, theirs, 2)).toEqual({
        ok: false,
        problem: { reason: 'unreadable', seq: 2n },
      });
      await expect(withTenant(app, newOrg(), () => trail.walkLast(app, org, theirs, 2))).rejects.toThrow(
        TenantContextError,
      );
    });

    it('waits for no event being added: a held transaction appending does not slow, nor trip, the count or the walk', async () => {
      const target = await sixAnchored();
      const { promise: recorded, resolve: wasRecorded } = Promise.withResolvers<undefined>();
      const { promise: release, resolve: letGo } = Promise.withResolvers<undefined>();
      // Bound to the test's own context, so it is a transaction of its own, its head lock held until let go.
      const holding = AsyncResource.bind(() =>
        withTenant(app, org, async (tx) => {
          await trail.record(tx, org, event(7));
          wasRecorded(undefined);
          await release;
        }),
      )();
      await recorded;
      try {
        expect(await within(5000, trail.countStep(app, org, 0n, 6n), 'the count')).toBeUndefined();
        expect(await within(5000, trail.walkLast(app, org, target, 3), 'the walk')).toMatchObject({
          ok: true,
          seq: 6n,
        });
        expect(await within(5000, trail.passStep(app, org, CHAIN_START, target, 6), 'the pass step')).toMatchObject({
          ok: true,
          seq: 6n,
        });
      } finally {
        letGo(undefined);
        await holding;
      }
      expect(await trail.countStep(app, org, 0n, 7n)).toBeUndefined();
    });
  });
});

describe('checking a chain while events are added', () => {
  it('checks the chain as its head stood, and takes no later event for tampering', async () => {
    await record(org, event(1), event(2), event(3), event(4));
    // Another transaction adds an event the moment the check has read the head, before it reads any event.
    // It is bound to the test's own context, where no withTenant is open, so it is a transaction of its own.
    const addEvent = AsyncResource.bind(() => record(org, event(5)));
    const headReads = new WeakSet<object>();
    let added = false;
    const racing = app.withPlugin({
      transformQuery: ({ node, queryId }) => {
        if (node.kind === 'RawNode' && node.sqlFragments.join('').includes('has_head')) headReads.add(queryId);
        return node;
      },
      transformResult: async ({ result, queryId }) => {
        if (headReads.has(queryId) && !added) {
          added = true;
          await addEvent();
        }
        return result;
      },
    });

    expect(await withTenant(racing, org, (tx) => trail.verify(tx, org, undefined))).toMatchObject({
      ok: true,
      seq: 4n,
    });
    expect(added).toBe(true);
    expect(await verify(org)).toMatchObject({ ok: true, seq: 5n });
  });
});

describe('a long chain', () => {
  it('counts an event hidden as a second copy at the end of a batch, which the batches never read', async () => {
    await record(org, ...Array.from({ length: 501 }, (_, i) => event(i + 1)));
    await attacker.query('alter table audit.events drop constraint events_pkey');
    await attacker.query('alter table audit.events drop constraint events_org_id_id_key');
    try {
      // An exact copy, so whichever of the two Postgres returns first, the batches read one and skip the other.
      await attacker.query('insert into audit.events select * from audit.events where org_id = $1 and seq = 500', [
        org,
      ]);

      expect(await problemOf(org)).toEqual({ reason: 'head', seq: 501n });
    } finally {
      await attacker.query('delete from audit.events where org_id = $1', [org]);
      await attacker.query('alter table audit.events add constraint events_pkey primary key (org_id, seq)');
      await attacker.query('alter table audit.events add constraint events_org_id_id_key unique (org_id, id)');
    }
  });

  it('is checked in batches, and a problem deep in it is found', async () => {
    await record(org, ...Array.from({ length: 1000 }, (_, i) => event(i + 1)));

    expect(await verify(org)).toMatchObject({ ok: true, seq: 1000n });
    await attacker.query(`update audit.events set details = '{"step":0}' where org_id = $1 and seq = 777`, [org]);
    expect(await problemOf(org)).toEqual({ reason: 'hash', seq: 777n });
  });
});

describe("ADR-012 §2 an object's latest signed state, read from the log itself", () => {
  const AGENT = '0199a0f0-0000-7000-8000-0000000000a1';
  const OTHER_AGENT = '0199a0f0-0000-7000-8000-0000000000a2';

  /** The agent's state at `version`, as A3b-2's row side will seal it. */
  const facts = (orgId: string, version: number, status: string, id = AGENT): StateFacts => ({
    orgId,
    subject: { type: 'agent', id, version },
    fields: [['status', status]],
  });

  /** An event that signs the agent's state: its details carry the seal, marked as signed states mark theirs. */
  const signed = (orgId: string, version: number, status: string, id = AGENT, type = 'agent'): AuditEvent =>
    signedEvent({
      actor: { type: 'user', id: USER },
      action: `${type}.status_changed`,
      subject: { type, id, version },
      details: { status, ...stateSealDetails(sealState(keys, facts(orgId, version, status, id))) },
    });

  /** An event about the agent that signs nothing, such as a rename. */
  const unsigned = (version: number, id = AGENT): AuditEvent => ({
    actor: { type: 'user', id: USER },
    action: 'agent.renamed',
    subject: { type: 'agent', id, version },
    details: {},
  });

  const latest = (orgId: string, subject = { type: 'agent', id: AGENT }) =>
    withTenant(app, orgId, (tx) => trail.latestSignedState(tx, orgId, subject));

  /** Runs one statement as the attacker; the organisation is $1 wherever the statement names it. */
  const tamper = (statement: string): Promise<unknown> =>
    // eslint-disable-next-line agentx/no-string-built-sql -- The statements are fixed text, written in the tests below.
    attacker.query(statement, statement.includes('$1') ? [org] : []);

  it('finds none for an object no event has signed', async () => {
    expect(await latest(org)).toEqual({ kind: 'none' });
    await record(org, unsigned(1));
    expect(await latest(org)).toEqual({ kind: 'none' });
  });

  it('finds the signed event, and its seal matches the state it signed', async () => {
    const [recorded] = await record(org, signed(org, 1, 'ACTIVE'));
    const found = await latest(org);

    expect(found).toEqual({
      kind: 'signed',
      id: recorded?.id,
      seq: recorded?.seq,
      recordedAt: recorded?.recordedAt,
      version: 1,
      seal: sealState(keys, facts(org, 1, 'ACTIVE')),
      // Its action, and the earlier events it names (state-trail.ts): an event written here names none.
      action: 'agent.status_changed',
      tracked: undefined,
    });
    if (found.kind !== 'signed') throw new Error('The test expected a signed state');
    expect(stateSealMatches(keys, facts(org, 1, 'ACTIVE'), found.seal)).toBe(true);
    expect(stateSealMatches(keys, facts(org, 1, 'REVOKED'), found.seal)).toBe(false);
  });

  it('finds the newest of several, and passes over newer events that sign nothing', async () => {
    await record(org, signed(org, 1, 'ACTIVE'), signed(org, 2, 'SUSPENDED'), unsigned(2), event(1));

    expect(await latest(org)).toMatchObject({ kind: 'signed', seq: 2n, version: 2 });
  });

  it("keeps each object's apart: another ID, another type with the same ID, another organisation", async () => {
    const other = newOrg();
    await record(org, signed(org, 1, 'ACTIVE'));
    await record(org, signed(org, 5, 'REVOKED', OTHER_AGENT), signed(org, 7, 'REVOKED', AGENT, 'agent_key'));
    await record(other, signed(other, 9, 'REVOKED'));

    expect(await latest(org)).toMatchObject({ kind: 'signed', seq: 1n, version: 1 });
    expect(await latest(org, { type: 'agent', id: OTHER_AGENT })).toMatchObject({ version: 5 });
    expect(await latest(org, { type: 'agent_key', id: AGENT })).toMatchObject({ version: 7 });
    expect(await latest(other)).toMatchObject({ kind: 'signed', version: 9 });
  });

  it('reads at most 1,000 events about the object in one go: past that it throws, and never calls the object broken', async () => {
    await record(org, signed(org, 1, 'ACTIVE'), ...Array.from({ length: 999 }, () => unsigned(1)));
    expect(await latest(org)).toMatchObject({ kind: 'signed', seq: 1n });

    await record(org, unsigned(1));
    await expect(latest(org)).rejects.toBeInstanceOf(TooManyEventsAboutObject);
  });

  it('past 1,000 events about the object, one of them past the head: broken, not thrown', async () => {
    await record(org, signed(org, 1, 'ACTIVE'), ...Array.from({ length: 999 }, () => unsigned(1)));
    await tamper(
      `insert into audit.events (org_id, seq, id, recorded_at, actor_type, actor_id, action, subject_type, subject_id,
         subject_version, details, prev_hash, hash, mac, mac_key_version)
       select org_id, seq + 1, gen_random_uuid(), recorded_at, actor_type, actor_id, action, subject_type, subject_id,
         subject_version, details, prev_hash, hash, mac, mac_key_version
       from audit.events where org_id = $1 and seq = 1000`,
    );

    expect(await latest(org)).toEqual({ kind: 'broken', seq: 1001n });
  });

  describe('for many objects at once (latestSignedStates; E1c)', () => {
    const NEVER = '0199a0f0-0000-7000-8000-0000000000ee';
    const latestOfMany = (ids: readonly string[], type = 'agent') =>
      withTenant(app, org, (tx) => trail.latestSignedStates(tx, org, type, ids));

    it('judges each object as latestSignedState judges one, keeping each apart', async () => {
      await record(
        org,
        signed(org, 1, 'ACTIVE'),
        signed(org, 2, 'SUSPENDED'),
        unsigned(2),
        signed(org, 5, 'REVOKED', OTHER_AGENT),
        signed(org, 7, 'REVOKED', NEVER, 'agent_key'),
      );

      const many = await latestOfMany([AGENT.toUpperCase(), OTHER_AGENT, NEVER]);
      expect([...many.keys()]).toEqual([AGENT, OTHER_AGENT, NEVER]);
      expect(many.get(AGENT)).toEqual(await latest(org));
      expect(many.get(AGENT)).toMatchObject({ kind: 'signed', seq: 2n, version: 2 });
      expect(many.get(OTHER_AGENT)).toEqual(await latest(org, { type: 'agent', id: OTHER_AGENT }));
      expect(many.get(NEVER)).toEqual({ kind: 'none' });
    });

    it('answers backlog past 1,000 events about one object, judging the others from a read without it (Phase 3 A1b)', async () => {
      await record(org, signed(org, 1, 'ACTIVE', OTHER_AGENT), signed(org, 1, 'ACTIVE'));
      await record(org, ...Array.from({ length: 999 }, () => unsigned(1)));
      expect((await latestOfMany([OTHER_AGENT, AGENT])).get(AGENT)).toMatchObject({ kind: 'signed', seq: 2n });

      await record(org, unsigned(1));
      const many = await latestOfMany([OTHER_AGENT, AGENT]);
      expect([...many.keys()]).toEqual([OTHER_AGENT, AGENT]);
      expect(many.get(AGENT)).toEqual({ kind: 'backlog' });
      expect(many.get(OTHER_AGENT)).toEqual(await latest(org, { type: 'agent', id: OTHER_AGENT }));
      // One object alone still throws: decision 5 refuses the action.
      await expect(latest(org)).rejects.toBeInstanceOf(TooManyEventsAboutObject);
    });

    it("never lets one object's backlog crowd out another's newer signed state (Phase 3 A1b)", async () => {
      // AGENT's events alone fill the statement's limit (two objects, 1,001 rows each) before OTHER_AGENT's.
      await record(org, signed(org, 1, 'ACTIVE'), ...Array.from({ length: 2001 }, () => unsigned(1)));
      await record(org, signed(org, 4, 'SUSPENDED', OTHER_AGENT));

      const many = await latestOfMany([AGENT, OTHER_AGENT]);
      expect(many.get(AGENT)).toEqual({ kind: 'backlog' });
      expect(many.get(OTHER_AGENT)).toMatchObject({ kind: 'signed', version: 4 });
    });

    it('counts only the type asked toward a backlog: another type with the same ID never makes one (A1b mutation pass)', async () => {
      const keyRenamed = (): AuditEvent => ({ ...unsigned(1), subject: { type: 'agent_key', id: AGENT, version: 1 } });
      await record(org, signed(org, 1, 'ACTIVE'), ...Array.from({ length: 1001 }, keyRenamed));

      expect((await latestOfMany([AGENT])).get(AGENT)).toMatchObject({ kind: 'signed', seq: 1n, version: 1 });
    });

    it('answers backlog for each object that has one, for all when all have, and judges the rest (A1b review)', async () => {
      const THIRD = '0199a0f0-0000-7000-8000-0000000000a3';
      await record(org, signed(org, 1, 'ACTIVE'), ...Array.from({ length: 1001 }, () => unsigned(1)));
      await record(
        org,
        signed(org, 2, 'ACTIVE', OTHER_AGENT),
        ...Array.from({ length: 1001 }, () => unsigned(2, OTHER_AGENT)),
      );
      await record(org, signed(org, 3, 'SUSPENDED', THIRD), unsigned(3, NEVER));

      const many = await latestOfMany([AGENT, OTHER_AGENT, THIRD, NEVER]);
      expect(many.get(AGENT)).toEqual({ kind: 'backlog' });
      expect(many.get(OTHER_AGENT)).toEqual({ kind: 'backlog' });
      expect(many.get(THIRD)).toMatchObject({ kind: 'signed', version: 3 });
      // Never signed, though its one event came after both backlogs: none, read whole.
      expect(many.get(NEVER)).toEqual({ kind: 'none' });
      expect(await latestOfMany([OTHER_AGENT, AGENT])).toEqual(
        new Map([
          [OTHER_AGENT, { kind: 'backlog' }],
          [AGENT, { kind: 'backlog' }],
        ]),
      );
    });

    it('calls every object broken, never backlogged, when a backlogged chain holds an event past its head', async () => {
      await record(org, signed(org, 1, 'ACTIVE', OTHER_AGENT), signed(org, 1, 'ACTIVE'));
      await record(org, ...Array.from({ length: 1000 }, () => unsigned(1)));
      await tamper(
        `insert into audit.events (org_id, seq, id, recorded_at, actor_type, actor_id, action, subject_type, subject_id,
           subject_version, details, prev_hash, hash, mac, mac_key_version)
         select org_id, seq + 1, gen_random_uuid(), recorded_at, actor_type, actor_id, action, subject_type, subject_id,
           subject_version, details, prev_hash, hash, mac, mac_key_version
         from audit.events where org_id = $1 and seq = 1002`,
      );

      const many = await latestOfMany([OTHER_AGENT, AGENT]);
      expect(many.get(AGENT)).toEqual({ kind: 'broken', seq: 1003n });
      expect(many.get(OTHER_AGENT)).toEqual({ kind: 'broken', seq: 1003n });
    });

    it('calls every object broken, signed or not, when the chain holds an event past its head', async () => {
      await record(org, signed(org, 1, 'ACTIVE'));
      await tamper(
        `insert into audit.events (org_id, seq, id, recorded_at, actor_type, actor_id, action, subject_type, subject_id,
           subject_version, details, prev_hash, hash, mac, mac_key_version)
         select org_id, seq + 1, gen_random_uuid(), recorded_at, actor_type, actor_id, action, subject_type, subject_id,
           subject_version, details, prev_hash, hash, mac, mac_key_version
         from audit.events where org_id = $1 and seq = 1`,
      );

      expect(await latestOfMany([AGENT, NEVER])).toEqual(
        new Map([
          [AGENT, { kind: 'broken', seq: 2n }],
          [NEVER, { kind: 'broken', seq: 2n }],
        ]),
      );
    });

    it('judges several events past the head as it always has, the seek for the first changing nothing (S178)', async () => {
      await record(org, signed(org, 1, 'ACTIVE'));
      await tamper(
        `insert into audit.events (org_id, seq, id, recorded_at, actor_type, actor_id, action, subject_type, subject_id,
           subject_version, details, prev_hash, hash, mac, mac_key_version)
         select org_id, seq + n, gen_random_uuid(), recorded_at, actor_type, actor_id, action, subject_type, subject_id,
           subject_version, details, prev_hash, hash, mac, mac_key_version
         from audit.events cross join (values (1), (2)) as extra (n) where org_id = $1 and seq = 1`,
      );

      // As before the head's seek was made indexable: the same broken place, read the same way.
      expect(await latestOfMany([AGENT])).toEqual(new Map([[AGENT, { kind: 'broken', seq: 3n }]]));
    });

    it('reads nothing for no IDs, and refuses a bad type, an ID not a UUID or more than 500 before any SQL runs', async () => {
      expect(await latestOfMany([])).toEqual(new Map());
      await expect(latestOfMany([AGENT], 'Agent')).rejects.toBeInstanceOf(AuditEventRefused);
      await expect(latestOfMany([AGENT, 'agent-1'])).rejects.toThrow('subject.id must be a UUID');
      const tooMany = Array.from(
        { length: 501 },
        (_, index) => `0199a0f0-0000-7000-8000-${index.toString(16).padStart(12, '0')}`,
      );
      await expect(latestOfMany(tooMany)).rejects.toThrow("At most 500 objects' signed states are read at once");
    });
  });

  it('finds an object by its ID in any case', async () => {
    await record(org, signed(org, 1, 'ACTIVE'));

    expect(await latest(org, { type: 'agent', id: AGENT.toUpperCase() })).toMatchObject({ kind: 'signed' });
  });

  it("refuses to look from another organisation's transaction, where the object would look unsigned", async () => {
    await record(org, signed(org, 1, 'ACTIVE'));

    await expect(
      withTenant(app, newOrg(), (tx) => trail.latestSignedState(tx, org, { type: 'agent', id: AGENT })),
    ).rejects.toBeInstanceOf(TenantContextError);
  });

  it.each([
    ['a type written wrong', { type: 'Agent', id: AGENT }, 'subject.type must be lower-case words joined by _'],
    ['an ID that is not a UUID', { type: 'agent', id: 'agent-1' }, 'subject.id must be a UUID'],
  ])('refuses to look for %s', async (_what, subject, problem) => {
    await expect(latest(org, subject)).rejects.toEqual(new AuditEventRefused([problem]));
  });

  it.each([
    ['only a fingerprint', { stateFingerprint: 'ab'.repeat(32) }],
    ['only a key version', { stateKeyVersion: 1 }],
    ['a fingerprint that is not one', { stateFingerprint: 'not-a-fingerprint', stateKeyVersion: 1 }],
  ])('refuses to record details carrying %s, and writes nothing', async (_what, details) => {
    await expect(record(org, { ...unsigned(1), details })).rejects.toEqual(
      new AuditEventRefused([
        'details.stateFingerprint and details.stateKeyVersion must hold a state seal, both of them or neither',
      ]),
    );
    expect(await verify(org)).toMatchObject({ ok: true, seq: 0n });
  });

  describe('a state seal given to the public path', () => {
    const SEAL_REFUSED = new AuditEventRefused([
      'details.stateFingerprint and details.stateKeyVersion are a state seal, recorded by signed states alone',
    ]);
    /** A well-formed seal, under the app's own key, on an event signedEvent never marked. */
    const copied = (): AuditEvent => ({ ...signed(org, 1, 'ACTIVE') });
    const along = (eventId: string, gate: RawBuilder<unknown>) => sql`select ${eventId}::text as id where ${gate}`;

    it.each<[string, (tx: AuditTransaction) => Promise<unknown>]>([
      ['record', (tx) => trail.record(tx, org, copied())],
      ['recordAlong', (tx) => trail.recordAlong(tx, org, copied(), along)],
      ['recordAllAlong', (tx) => trail.recordAllAlong(tx, org, [event(1), copied()], along)],
    ])('is refused by %s, and writes nothing', async (_way, recording) => {
      await expect(withTenant(app, org, recording)).rejects.toEqual(SEAL_REFUSED);

      expect(await latest(org)).toEqual({ kind: 'none' });
      expect(await verify(org)).toMatchObject({ ok: true, seq: 0n });
    });

    it('is taken only on the marked event itself, which the signed state then reads', async () => {
      await withTenant(app, org, (tx) => trail.record(tx, org, signed(org, 1, 'ACTIVE')));

      expect(await latest(org)).toMatchObject({ kind: 'signed', version: 1 });
    });
  });

  describe('FX-TAMPER: a signed event changed past the app is not believed', () => {
    beforeEach(async () => {
      await record(org, signed(org, 1, 'ACTIVE'), signed(org, 2, 'REVOKED'), signed(org, 1, 'ACTIVE', OTHER_AGENT));
    });

    it("another object's signed event moved onto it, newer than its own", async () => {
      await tamper(
        `update audit.events set subject_id = '0199a0f0-0000-7000-8000-0000000000a1' where org_id = $1 and seq = 3`,
      );

      expect(await latest(org)).toEqual({ kind: 'broken', seq: 3n });
    });

    it('a later event about the object that signs nothing, edited', async () => {
      await record(org, unsigned(2));
      await tamper(`update audit.events set details = '{"note":"x"}' where org_id = $1 and seq = 4`);

      expect(await latest(org)).toEqual({ kind: 'broken', seq: 4n });
    });

    it.each([
      ["the head's MAC replaced", `update audit.heads set mac = pg_catalog.decode('00', 'hex') where org_id = $1`],
      ['the head deleted', 'delete from audit.heads where org_id = $1'],
    ])('%s: nothing about the chain can be believed', async (_change, statement) => {
      await tamper(statement);

      expect(await latest(org)).toEqual({ kind: 'broken', seq: 2n });
    });

    it('a sealed signed event past the head: the head wound back under it', async () => {
      const [saved] = await attacker.query<{ seq: bigint; hash: Buffer; mac: Buffer }>(
        'select seq, hash, mac from audit.heads where org_id = $1',
        [org],
      );
      if (saved === undefined) throw new Error('The chain has no head');
      await record(org, signed(org, 3, 'ACTIVE'));
      await attacker.query('update audit.heads set seq = $2, hash = $3, mac = $4 where org_id = $1', [
        org,
        saved.seq,
        saved.hash,
        saved.mac,
      ]);

      expect(await latest(org)).toEqual({ kind: 'broken', seq: 4n });
    });

    it("another organisation's signed event about the object moved in, past the head", async () => {
      const other = newOrg();
      await record(other, signed(other, 9, 'ACTIVE'));
      await attacker.query('update audit.events set org_id = $1, seq = 9 where org_id = $2 and seq = 1', [org, other]);

      expect(await latest(org)).toEqual({ kind: 'broken', seq: 9n });
    });

    it('an event about another object planted past the head: every object broken, one with no events too', async () => {
      await tamper(
        `insert into audit.events (org_id, seq, id, recorded_at, actor_type, actor_id, action, subject_type, subject_id,
           subject_version, details, prev_hash, hash, mac, mac_key_version)
         select org_id, 4, gen_random_uuid(), recorded_at, actor_type, actor_id, action, 'planted', gen_random_uuid(), 1,
           '{}', prev_hash, hash, mac, mac_key_version
         from audit.events where org_id = $1 and seq = 3`,
      );

      expect(await latest(org)).toEqual({ kind: 'broken', seq: 4n });
      expect(await latest(org, { type: 'agent_key', id: AGENT })).toEqual({ kind: 'broken', seq: 4n });
    });

    it.each([
      [
        'its details edited, the seal kept',
        `update audit.events set details = replace(details, 'REVOKED', 'ACTIVE') where org_id = $1 and seq = 2`,
      ],
      ['its version wound back', 'update audit.events set subject_version = 1 where org_id = $1 and seq = 2'],
      [
        "the older state's seal copied onto it",
        `update audit.events set details = (select details from audit.events where org_id = $1 and seq = 1) where org_id = $1 and seq = 2`,
      ],
      [
        'its MAC replaced',
        `update audit.events set mac = pg_catalog.decode('00', 'hex') where org_id = $1 and seq = 2`,
      ],
      [
        'its time moved off a whole millisecond',
        `update audit.events set recorded_at = recorded_at + interval '1 microsecond' where org_id = $1 and seq = 2`,
      ],
      [
        'stripped of its seal, so an older one would look latest',
        `update audit.events set details = '{"status":"REVOKED"}' where org_id = $1 and seq = 2`,
      ],
      [
        'its seal renamed by one letter',
        `update audit.events set details = replace(details, '"stateFingerprint"', '"stateFingerprinx"') where org_id = $1 and seq = 2`,
      ],
      [
        'its seal spaced out, so the search misses it',
        `update audit.events set details = replace(details, '"stateFingerprint":', '"stateFingerprint" :') where org_id = $1 and seq = 2`,
      ],
    ])('%s', async (_change, statement) => {
      await tamper(statement);

      expect(await latest(org)).toEqual({ kind: 'broken', seq: 2n });
    });

    it("SEC-DB-02 a signed event forged with the chain's real hashes but no key, as the newest", async () => {
      const [head] = await attacker.query<{ hash: Buffer }>('select hash from audit.heads where org_id = $1', [org]);
      if (head === undefined) throw new Error('The chain has no head');
      const forged = signed(org, 3, 'ACTIVE');
      const detailsText = canonicalDetails({ ...forged.details, stateFingerprint: 'ab'.repeat(32) });
      const entry = {
        seq: 4n,
        id: '0199a0f0-0000-7000-8000-0000000000fe',
        recordedAt: new Date('2026-09-19T08:00:00.000Z'),
        content: eventContent(forged, detailsText),
      };
      await attacker.query(
        `insert into audit.events (org_id, seq, id, recorded_at, actor_type, actor_id, action, subject_type, subject_id,
           subject_version, details, prev_hash, hash, mac, mac_key_version)
         values ($1, 4, $2, $3, 'user', $4, 'agent.status_changed', 'agent', $5, 3, $6, $7, $8, $9, 1)`,
        [
          org,
          entry.id,
          entry.recordedAt,
          USER,
          AGENT,
          detailsText,
          head.hash,
          linkHash({ kind: 'organisation', orgId: org }, head.hash, entry),
          Buffer.alloc(32),
        ],
      );

      expect(await latest(org)).toEqual({ kind: 'broken', seq: 4n });
    });

    it('details that are not JSON at all, with the rule that keeps them JSON dropped', async () => {
      await tamper('alter table audit.events drop constraint events_details_check');
      try {
        await tamper(`update audit.events set details = '{"stateFingerprint": broken' where org_id = $1 and seq = 2`);

        expect(await latest(org)).toEqual({ kind: 'broken', seq: 2n });
      } finally {
        await tamper(`delete from audit.events where org_id = $1`);
        await tamper(
          `alter table audit.events add constraint events_details_check check (pg_catalog.jsonb_typeof(details::jsonb) = 'object')`,
        );
      }
    });

    // The limit, which the chain's check and its anchor cover (ADR-012 §2): an event
    // deleted leaves the older one latest.
    it('the newest signed event deleted: the older one is found, and the chain check fails', async () => {
      await tamper('delete from audit.events where org_id = $1 and seq = 2');

      expect(await latest(org)).toMatchObject({ kind: 'signed', seq: 1n, version: 1 });
      expect(await verify(org)).toMatchObject({ ok: false });
    });
  });
});

describe('a history read whole (recordedEvents; ADR-012 §1, E3-1)', () => {
  const about = (type: string, step: number): AuditEvent => ({
    actor: { type: 'user', id: USER },
    action: `${type}.stepped`,
    subject: { type, id: USER, version: step },
    details: { step },
  });
  const history = (orgId: string, subjectTypes: readonly string[] = ['membership', 'invitation'], limit = 10) =>
    withTenant(app, orgId, (tx) => trail.recordedEvents(tx, orgId, { subjectTypes, limit }));
  /** Runs one statement as the attacker, the organisation as $1. */
  const tamper = (statement: string): Promise<unknown> =>
    // eslint-disable-next-line agentx/no-string-built-sql -- The statements are fixed text, written in the tests below.
    attacker.query(statement, [org]);

  it('gives every event about the types asked, in chain order, each as recorded, and none of any other type', async () => {
    await record(org, about('membership', 1), about('probe', 2), about('invitation', 3), about('membership', 4));

    const read = await history(org);
    expect(read.kind).toBe('recorded');
    if (read.kind !== 'recorded') return;
    expect(
      read.events.map(({ seq, event: { action, subject } }) => [seq, action, subject.type, subject.version]),
    ).toEqual([
      [1n, 'membership.stepped', 'membership', 1],
      [3n, 'invitation.stepped', 'invitation', 3],
      [4n, 'membership.stepped', 'membership', 4],
    ]);
    expect(read.events[0]).toEqual({
      id: expect.any(String) as string,
      seq: 1n,
      recordedAt: expect.any(Date) as Date,
      event: {
        actor: { type: 'user', id: USER },
        action: 'membership.stepped',
        subject: { type: 'membership', id: USER, version: 1 },
        details: { step: 1 },
      },
    });
  });

  it('gives one object’s events alone when it names one, whatever its ID’s case (E3-2a)', async () => {
    const other = '0199a0f0-0000-7000-8000-0000000000bb';
    await record(org, about('supplier', 1), {
      ...about('supplier', 2),
      subject: { type: 'supplier', id: other, version: 2 },
    });
    await record(org, about('supplier', 3));

    const read = await withTenant(app, org, (tx) =>
      trail.recordedEvents(tx, org, { subjectTypes: ['supplier'], subjectId: USER.toUpperCase(), limit: 2 }),
    );
    expect(read).toMatchObject({ kind: 'recorded', events: [{ seq: 1n }, { seq: 3n }] });
    await record(org, { ...about('supplier', 4), action: 'supplier.verified_once' });
    const once = await withTenant(app, org, (tx) =>
      trail.recordedEvents(tx, org, {
        subjectTypes: ['supplier'],
        subjectId: USER,
        actions: ['supplier.verified_once'],
        limit: 1,
      }),
    );
    expect(once).toMatchObject({ kind: 'recorded', events: [{ seq: 4n }] });
    await expect(
      withTenant(app, org, (tx) =>
        trail.recordedEvents(tx, org, { subjectTypes: ['supplier'], subjectId: 'x', limit: 2 }),
      ),
    ).rejects.toThrow('subject.id must be a UUID');
    // One event by an ID that isn't one, as an object's: refused before any SQL.
    await expect(withTenant(app, org, (tx) => trail.recordedEvent(tx, org, { eventId: 'x' }))).rejects.toThrow(
      new AuditEventRefused(['eventId must be a UUID']),
    );
  });

  it('gives several objects’ events alone when it names them, and refuses one and several together, or none (E1c)', async () => {
    const other = '0199a0f0-0000-7000-8000-0000000000bb';
    const third = '0199a0f0-0000-7000-8000-0000000000cc';
    await record(org, about('supplier', 1), {
      ...about('supplier', 2),
      subject: { type: 'supplier', id: other, version: 2 },
    });
    await record(org, { ...about('supplier', 3), subject: { type: 'supplier', id: third, version: 3 } });

    const read = await withTenant(app, org, (tx) =>
      trail.recordedEvents(tx, org, { subjectTypes: ['supplier'], subjectIds: [USER, third.toUpperCase()], limit: 2 }),
    );
    expect(read).toMatchObject({ kind: 'recorded', events: [{ seq: 1n }, { seq: 3n }] });
    const refused = (find: Partial<HistoryToRead>) =>
      withTenant(app, org, (tx) => trail.recordedEvents(tx, org, { subjectTypes: ['supplier'], limit: 2, ...find }));
    await expect(refused({ subjectId: USER, subjectIds: [other] })).rejects.toThrow('One object or several, not both');
    await expect(refused({ subjectIds: [] })).rejects.toThrow('At least one object is read');
    await expect(refused({ subjectIds: [USER, 'x'] })).rejects.toThrow('subject.id must be a UUID');
  });

  it('gives none for a chain that holds none, or was never started', async () => {
    expect(await history(org)).toEqual({ kind: 'recorded', events: [] });
    await record(org, about('probe', 1));
    expect(await history(org)).toEqual({ kind: 'recorded', events: [] });
  });

  it('reads up to its limit, and throws past it rather than give part of the history', async () => {
    await record(org, about('membership', 1), about('membership', 2), about('probe', 3));

    expect(await history(org, ['membership'], 2)).toMatchObject({
      kind: 'recorded',
      events: [{ seq: 1n }, { seq: 2n }],
    });
    await expect(history(org, ['membership'], 1)).rejects.toThrow(TooManyEventsToRead);
  });

  it('reads the newest alone when asked, in chain order, never throwing past its limit (C2a)', async () => {
    await record(org, about('membership', 1), about('membership', 2), about('probe', 3), about('membership', 4));
    const newest = (limit: number) =>
      withTenant(app, org, (tx) =>
        trail.recordedEvents(tx, org, { subjectTypes: ['membership'], limit, newest: true }),
      );

    expect(await newest(1)).toMatchObject({ kind: 'recorded', events: [{ seq: 4n }] });
    expect(await newest(2)).toMatchObject({ kind: 'recorded', events: [{ seq: 2n }, { seq: 4n }] });
    expect(await newest(5)).toMatchObject({ kind: 'recorded', events: [{ seq: 1n }, { seq: 2n }, { seq: 4n }] });
    await tamper(`update audit.events set details = '{"step":9}' where org_id = $1 and seq = 4`);
    expect(await newest(1)).toEqual({ kind: 'broken', seq: 4n });
  });

  it('reads the oldest alone after a seq when asked, never throwing past its limit, never with the newest (F1 G1)', async () => {
    await record(org, about('membership', 1), about('membership', 2), about('probe', 3), about('membership', 4));
    const oldest = (limit: number, afterSeq?: bigint) =>
      withTenant(app, org, (tx) =>
        trail.recordedEvents(tx, org, {
          subjectTypes: ['membership'],
          limit,
          oldest: true,
          ...(afterSeq === undefined ? {} : { afterSeq }),
        }),
      );

    expect(await oldest(1)).toMatchObject({ kind: 'recorded', events: [{ seq: 1n }] });
    expect(await oldest(2, 1n)).toMatchObject({ kind: 'recorded', events: [{ seq: 2n }, { seq: 4n }] });
    expect(await oldest(5, 2n)).toMatchObject({ kind: 'recorded', events: [{ seq: 4n }] });
    expect(await oldest(5, 4n)).toEqual({ kind: 'recorded', events: [] });
    await expect(
      withTenant(app, org, (tx) =>
        trail.recordedEvents(tx, org, { subjectTypes: ['membership'], limit: 1, newest: true, oldest: true }),
      ),
    ).rejects.toThrow(RangeError);
  });

  describe('several at once (recordedHistories, 4D2d P8)', () => {
    const histories = (finds: readonly HistoryToRead[]) =>
      withTenant(app, org, (tx) => trail.recordedHistories(tx, org, finds));
    const each = (finds: readonly HistoryToRead[]) =>
      withTenant(app, org, async (tx) => {
        const reads = [];
        for (const find of finds) reads.push(await trail.recordedEvents(tx, org, find));
        return reads;
      });
    const newestMembership: HistoryToRead = { subjectTypes: ['membership'], limit: 1, newest: true };
    const finds: readonly HistoryToRead[] = [
      newestMembership,
      { subjectTypes: ['supplier', 'invitation'], subjectId: USER, limit: 5 },
      { subjectTypes: ['probe'], limit: 2, oldest: true, afterSeq: 1n },
    ];

    it('gives each history as recordedEvents gives it alone, in the order asked, in one statement', async () => {
      await record(org, about('membership', 1), about('supplier', 2), about('membership', 3), about('invitation', 4));

      const read = await histories(finds);
      expect(read).toEqual(await each(finds));
      expect(read).toMatchObject([
        { kind: 'recorded', events: [{ seq: 3n }] },
        { kind: 'recorded', events: [{ seq: 2n }, { seq: 4n }] },
        { kind: 'recorded', events: [] },
      ]);
      expect(await histories([])).toEqual([]);
    });

    it('gives none for a chain that holds none', async () => {
      expect(await histories(finds)).toEqual(finds.map(() => ({ kind: 'recorded', events: [] })));
    });

    it('judges each alone: one tampered with is broken where, the others whole', async () => {
      await record(org, about('membership', 1), about('supplier', 2));
      await tamper(`update audit.events set details = '{"step":9}' where org_id = $1 and seq = 2`);

      expect(await histories(finds.slice(0, 2))).toEqual([
        expect.objectContaining({ kind: 'recorded' }),
        { kind: 'broken', seq: 2n },
      ]);
    });

    it('calls every history broken for a chain holding an event past its head', async () => {
      await record(org, about('membership', 1), about('supplier', 2), about('membership', 3));
      await tamper('update audit.heads set seq = 2 where org_id = $1');

      expect(await histories(finds)).toEqual(finds.map(() => ({ kind: 'broken', seq: 3n })));
    });

    it('throws past a history’s limit, as one read alone does, and refuses more histories than one read takes', async () => {
      await record(org, about('supplier', 1), about('supplier', 2));

      await expect(histories([{ subjectTypes: ['supplier'], limit: 1 }])).rejects.toThrow(TooManyEventsToRead);
      await expect(histories(Array.from({ length: 9 }, () => newestMembership))).rejects.toThrow(RangeError);
    });
  });

  it('tells a query whether an object was stopped to cancel since another’s first event, unverified (cancelledSince, F1 G1)', async () => {
    const cancelled = () =>
      withTenant(app, org, async (tx) => {
        const { rows } = await sql<{ cancelled: boolean }>`select ${cancelledSince({
          type: 'agent',
          idColumn: 'o.id',
          orgColumn: 'o.org_id',
          cancels: ['agent.suspended'],
          cancelsIfChosen: ['agent.reactivated'],
          cancelsPastEnd: ['agent.chosen'],
          markedBy: 'lapsedConsentId',
          since: { type: 'spend_request', idColumn: 'o.id' },
        })} as cancelled from (values (${org}::uuid, ${USER}::uuid)) as o (org_id, id)`.execute(tx);
        return rows[0]?.cancelled;
      });
    const stop = (step: number, action: string, details: Record<string, string>) => ({
      ...about('agent', step),
      action,
      details,
    });

    // A cancel before the request counts for nothing; none at all is no cancel.
    await record(org, stop(1, 'agent.suspended', { pendingRequests: 'cancel' }), {
      ...about('spend_request', 2),
      action: 'spend_request.decided',
    });
    expect(await cancelled()).toBe(false);
    // A pause, and a lift naming no cancel, cancel nothing.
    await record(org, stop(3, 'agent.suspended', { pendingRequests: 'pause' }), stop(4, 'agent.reactivated', {}));
    expect(await cancelled()).toBe(false);
    // Another action of the object's is no stop, whatever its details say.
    await record(org, stop(5, 'agent.renamed', { pendingRequests: 'cancel' }));
    expect(await cancelled()).toBe(false);
    // A cancel chosen before the end, unmarked, cancels nothing.
    await record(org, stop(6, 'agent.chosen', { pendingRequests: 'cancel' }));
    expect(await cancelled()).toBe(false);
    // Marked as chosen past the end, it cancels.
    await record(org, stop(7, 'agent.chosen', { pendingRequests: 'cancel', lapsedConsentId: 'c-1' }));
    expect(await cancelled()).toBe(true);
  });

  it('tells a query a lift chosen to cancel cancelled (cancelledSince, F1 G1)', async () => {
    await record(
      org,
      { ...about('spend_request', 1), action: 'spend_request.decided' },
      { ...about('agent', 2), action: 'agent.reactivated', details: { pendingRequests: 'cancel' } },
    );
    const { rows } = await withTenant(app, org, (tx) =>
      sql<{ cancelled: boolean }>`select ${cancelledSince({
        type: 'agent',
        idColumn: 'o.id',
        orgColumn: 'o.org_id',
        cancels: [],
        cancelsIfChosen: ['agent.reactivated'],
        cancelsPastEnd: [],
        markedBy: 'lapsedConsentId',
        since: { type: 'spend_request', idColumn: 'o.id' },
      })} as cancelled from (values (${org}::uuid, ${USER}::uuid)) as o (org_id, id)`.execute(tx),
    );
    expect(rows).toEqual([{ cancelled: true }]);
  });

  it('tells a query a stop naming no choice cancelled (cancelledSince, F1 G1)', async () => {
    await record(
      org,
      { ...about('spend_request', 1), action: 'spend_request.decided' },
      { ...about('agent', 2), action: 'agent.suspended' },
    );
    const { rows } = await withTenant(app, org, (tx) =>
      sql<{ cancelled: boolean }>`select ${cancelledSince({
        type: 'agent',
        idColumn: 'o.id',
        orgColumn: 'o.org_id',
        cancels: ['agent.suspended'],
        cancelsIfChosen: [],
        cancelsPastEnd: [],
        markedBy: 'lapsedConsentId',
        since: { type: 'spend_request', idColumn: 'o.id' },
      })} as cancelled from (values (${org}::uuid, ${USER}::uuid)) as o (org_id, id)`.execute(tx),
    );
    expect(rows).toEqual([{ cancelled: true }]);
  });

  it('gives an object’s newest detail of the actions named to a query, unverified, null for none (newestDetail, C2a, C3b)', async () => {
    await record(
      org,
      { ...about('supplier', 1), action: 'supplier.suspend', details: { pendingRequests: 'pause' } },
      { ...about('supplier', 2), action: 'supplier.suspend', details: { pendingRequests: 'cancel' } },
      { ...about('supplier', 3), action: 'supplier.reactivate', details: { pendingRequests: 'pause' } },
    );
    const detail = (orgId: string, ...actions: string[]) =>
      withTenant(app, orgId, (tx) =>
        sql<{ found: string | null }>`select ${newestDetail({
          type: 'supplier',
          idColumn: 'o.id',
          orgColumn: 'o.org_id',
          actions,
          key: 'pendingRequests',
        })} as found from (values (${orgId}::uuid, ${USER}::uuid)) as o (org_id, id)`.execute(tx),
      );

    expect((await detail(org, 'supplier.suspend')).rows).toEqual([{ found: 'cancel' }]);
    expect((await detail(org, 'supplier.unknown')).rows).toEqual([{ found: null }]);
    // The newest of several actions (C3b): the reactivate, after the suspends.
    expect((await detail(org, 'supplier.suspend', 'supplier.reactivate')).rows).toEqual([{ found: 'pause' }]);
  });

  it('tells a query whether an object moved otherwise than one way since another’s first event, unverified (movedOtherwiseSince, E3)', async () => {
    const PAUSE = { pendingRequests: 'pause' };
    const moved = (most = 5) =>
      withTenant(app, org, async (tx) => {
        const { rows } = await sql<{ moved: boolean }>`select ${movedOtherwiseSince({
          type: 'supplier',
          idColumn: 'o.id',
          orgColumn: 'o.org_id',
          actions: ['supplier.details_changed', 'supplier.payee_change_confirmed'],
          since: { type: 'spend_request', idColumn: 'o.id' },
          only: { action: 'supplier.details_changed', key: 'pendingRequests', value: 'pause' },
          most,
        })} as moved from (values (${org}::uuid, ${USER}::uuid)) as o (org_id, id)`.execute(tx);
        return rows[0]?.moved;
      });

    // A cancel before the request counts for nothing.
    await record(
      org,
      { ...about('supplier', 1), action: 'supplier.details_changed', details: { pendingRequests: 'cancel' } },
      { ...about('spend_request', 2), action: 'spend_request.decided' },
    );
    expect(await moved()).toBe(false);
    await record(org, { ...about('supplier', 3), action: 'supplier.details_changed', details: PAUSE });
    expect(await moved()).toBe(false);
    expect(await moved(0)).toBe(true);
    // Another action of the object's is no move.
    await record(org, { ...about('supplier', 4), action: 'supplier.unverify', details: {} });
    expect(await moved()).toBe(false);
    // A new payee is never the one way, whatever its details say.
    await record(org, { ...about('supplier', 5), action: 'supplier.payee_change_confirmed', details: PAUSE });
    expect(await moved()).toBe(true);
  });

  it('tells a query a details change naming no choice moved otherwise (movedOtherwiseSince, E3)', async () => {
    await record(
      org,
      { ...about('spend_request', 1), action: 'spend_request.decided' },
      { ...about('supplier', 2), action: 'supplier.details_changed', details: { step: 2 } },
    );
    const { rows } = await withTenant(app, org, (tx) =>
      sql<{ moved: boolean }>`select ${movedOtherwiseSince({
        type: 'supplier',
        idColumn: 'o.id',
        orgColumn: 'o.org_id',
        actions: ['supplier.details_changed'],
        since: { type: 'spend_request', idColumn: 'o.id' },
        only: { action: 'supplier.details_changed', key: 'pendingRequests', value: 'pause' },
        most: 5,
      })} as moved from (values (${org}::uuid, ${USER}::uuid)) as o (org_id, id)`.execute(tx),
    );
    expect(rows).toEqual([{ moved: true }]);
  });

  it('is broken at an event edited past the app', async () => {
    await record(org, about('membership', 1), about('membership', 2), about('membership', 3));
    await tamper(`update audit.events set details = '{"step":9}' where org_id = $1 and seq = 2`);

    expect(await history(org)).toEqual({ kind: 'broken', seq: 2n });
  });

  it('is broken at an event whose MAC fails, though its hash holds', async () => {
    await record(org, about('membership', 1), about('invitation', 2));
    await attacker.query('update audit.events set mac = $2 where org_id = $1 and seq = 2', [org, Buffer.alloc(32, 7)]);

    expect(await history(org)).toEqual({ kind: 'broken', seq: 2n });
  });

  it('is broken for a chain holding an event past its head, even one about another type', async () => {
    await record(org, about('membership', 1));
    const [head] = await attacker.query('select seq, hash, mac, mac_key_version from audit.heads where org_id = $1', [
      org,
    ]);
    if (head === undefined) throw new Error('The chain has no head');
    await record(org, about('probe', 2));
    await attacker.query(
      'update audit.heads set seq = $2, hash = $3, mac = $4, mac_key_version = $5 where org_id = $1',
      [org, head.seq, head.hash, head.mac, head.mac_key_version],
    );

    expect(await history(org)).toEqual({ kind: 'broken', seq: 2n });
  });

  it('is broken for events with no head, or a head that fails its own MAC', async () => {
    await record(org, about('membership', 1));
    await attacker.query('update audit.heads set mac = $2 where org_id = $1', [org, Buffer.alloc(32, 7)]);
    expect(await history(org)).toEqual({ kind: 'broken', seq: 1n });

    await tamper('delete from audit.heads where org_id = $1');
    expect(await history(org)).toEqual({ kind: 'broken', seq: 1n });
  });

  it('refuses a subject type that is not one, no type at all, or a limit that is not a whole number from 1', async () => {
    await expect(history(org, ['Not A Type'])).rejects.toThrow(AuditEventRefused);
    await expect(history(org, [])).rejects.toThrow('At least one subject type is read');
    for (const limit of [0, 1.5, Number.NaN]) {
      await expect(history(org, ['membership'], limit)).rejects.toThrow('The limit is a whole number from 1');
    }
  });

  it("is read only in withTenant's transaction for the organisation", async () => {
    await expect(
      withTenant(app, newOrg(), (tx) => trail.recordedEvents(tx, org, { subjectTypes: ['membership'], limit: 1 })),
    ).rejects.toThrow("the transaction isn't withTenant's for this organisation");
  });
});

describe('a page of the whole log, for the organisation’s admins (logPage; Phase 3 E10, decision 24)', () => {
  const EVER = { from: new Date('2000-01-01T00:00:00Z'), to: new Date('2100-01-01T00:00:00Z') };
  const page = (find: Partial<LogPageToRead> = {}, orgId = org) =>
    withTenant(app, orgId, (tx) => trail.logPage(tx, orgId, { ...EVER, limit: 10, ...find }));
  const seqsOf = (read: Awaited<ReturnType<typeof page>>) =>
    read.kind === 'read' ? read.events.map((e) => e.seq) : read;
  /** A moment a millisecond past the event, as the log's clock keeps it, then a pause so the next is later. */
  const after = async ({ recordedAt }: { readonly recordedAt: Date }): Promise<Date> => {
    await new Promise((resolve) => setTimeout(resolve, 5));
    return new Date(recordedAt.getTime() + 1);
  };

  it('gives every event of every kind newest first, each whole with its chain links, paged by `next`', async () => {
    await record(org, event(1), { ...event(2), action: 'other.stepped' }, event(3));

    const first = await page({ limit: 2 });
    expect(seqsOf(first)).toEqual([3n, 2n]);
    expect(first).toMatchObject({ kind: 'read', next: 2n });
    if (first.kind !== 'read') return;
    const [third, second] = first.events;
    expect(third).toMatchObject({ event: { action: 'probe.stepped', details: { step: 3 } } });
    expect(third?.prevHash).toBe(second?.hash);
    expect(third?.hash).toMatch(/^[0-9a-f]{64}$/);
    const rest = await page({ limit: 2, beforeSeq: 2n });
    expect(seqsOf(rest)).toEqual([1n]);
    expect(rest).toMatchObject({ next: null });
  });

  it('keeps to the range, from inclusive and to exclusive, and to the actions named', async () => {
    const [first] = await record(org, event(1));
    if (first === undefined) throw new Error('nothing recorded');
    const middle = await after(first);
    await record(org, { ...event(2), action: 'other.stepped' }, event(3));

    expect(seqsOf(await page({ from: middle }))).toEqual([3n, 2n]);
    expect(seqsOf(await page({ to: middle }))).toEqual([1n]);
    expect(seqsOf(await page({ actions: ['other.stepped'] }))).toEqual([2n]);
    // At its own moment: inside a range from it, outside one to it.
    expect(seqsOf(await page({ from: first.recordedAt, to: middle }))).toEqual([1n]);
    expect(seqsOf(await page({ to: first.recordedAt }))).toEqual([]);
  });

  it('keeps to the one actor named, by type and ID together (decision 26)', async () => {
    const agentSameId = { ...event(2), actor: { type: 'agent' as const, id: USER } };
    const system = { ...event(3), actor: { type: 'system' as const, id: 'probe-runner' } };
    await record(org, event(1), agentSameId, system, event(4));

    expect(seqsOf(await page({ actor: { type: 'user', id: USER } }))).toEqual([4n, 1n]);
    expect(seqsOf(await page({ actor: { type: 'agent', id: USER } }))).toEqual([2n]);
    expect(seqsOf(await page({ actor: { type: 'agent', id: USER.toUpperCase() } }))).toEqual([2n]);
    expect(seqsOf(await page({ actor: { type: 'system', id: 'probe-runner' }, actions: ['probe.stepped'] }))).toEqual([
      3n,
    ]);
    expect(seqsOf(await page({ actor: { type: 'system', id: 'someone-else' } }))).toEqual([]);
    // Paged within the actor's own events.
    const first = await page({ actor: { type: 'user', id: USER }, limit: 1 });
    expect(first).toMatchObject({ next: 4n });
    expect(seqsOf(await page({ actor: { type: 'user', id: USER }, beforeSeq: 4n }))).toEqual([1n]);
  });

  it('is broken for a chain holding an event past its head, even when the page asks only for another', async () => {
    await record(org, event(1));
    const [head] = await attacker.query('select seq, hash, mac, mac_key_version from audit.heads where org_id = $1', [
      org,
    ]);
    if (head === undefined) throw new Error('The chain has no head');
    await record(org, { ...event(2), action: 'other.stepped' });
    await attacker.query(
      'update audit.heads set seq = $2, hash = $3, mac = $4, mac_key_version = $5 where org_id = $1',
      [org, head.seq, head.hash, head.mac, head.mac_key_version],
    );

    expect(await page({ actions: ['probe.stepped'] })).toEqual({ kind: 'broken', seq: 2n });
  });

  it('is broken, never short, for an event that can’t be believed, and empty for a chain never started', async () => {
    expect(await page()).toEqual({ kind: 'read', events: [], next: null });
    await record(org, event(1), event(2));
    await attacker.query(`update audit.events set details = '{"step":9}' where org_id = $1 and seq = 1`, [org]);

    expect(await page()).toEqual({ kind: 'broken', seq: 1n });
  });

  it('refuses a range that doesn’t start before it ends, a limit under 1, and another organisation’s transaction', async () => {
    await expect(page({ from: EVER.to, to: EVER.to })).rejects.toThrow('starts before it ends');
    await expect(page({ limit: 0 })).rejects.toThrow('The limit is a whole number from 1');
    await expect(withTenant(app, newOrg(), (tx) => trail.logPage(tx, org, { ...EVER, limit: 1 }))).rejects.toThrow(
      "the transaction isn't withTenant's for this organisation",
    );
  });
});

describe('recordAllAlong (4D2d P13): events recorded together, in one step of the chain', () => {
  const along = (eventId: string, gate: RawBuilder<unknown>) => sql`select ${eventId}::text as id where ${gate}`;
  const recordTwo = (first: number) =>
    withTenant(app, org, (tx) => trail.recordAllAlong(tx, org, [event(first), event(first + 1)], along));

  const storedSeqs = async () => {
    const stored = await attacker.query<{ seq: string }>(
      'select seq::text from audit.events where org_id = $1 order by seq',
      [org],
    );
    return stored.map(({ seq }) => seq);
  };

  it('chains them, the statement given the last, and the whole chain checks out, sharing one time', async () => {
    await record(org, event(1));

    const { recorded, along: rows } = await recordTwo(2);

    expect(recorded.map(({ seq }) => seq)).toEqual([2n, 3n]);
    expect(rows).toEqual([{ id: recorded[1]?.id }]);
    expect(recorded[0]?.recordedAt).toEqual(recorded[1]?.recordedAt);
    expect(await verify(org)).toMatchObject({ ok: true, seq: 3n });
    const stored = await attacker.query<{ prev_hash: Buffer; hash: Buffer; subject_version: number }>(
      'select prev_hash, hash, subject_version from audit.events where org_id = $1 and seq >= 2 order by seq',
      [org],
    );
    expect(stored[1]?.prev_hash).toEqual(stored[0]?.hash);
    expect(stored.map((row) => row.subject_version)).toEqual([2, 3]);
  });

  it('starts a chain with none yet', async () => {
    const { recorded } = await recordTwo(1);

    expect(recorded.map(({ seq }) => seq)).toEqual([1n, 2n]);
    expect(await verify(org)).toMatchObject({ ok: true, seq: 2n });
  });

  it('refuses them all before any trip if any one breaks the rules', async () => {
    await record(org, event(1));

    await expect(
      withTenant(app, org, (tx) =>
        trail.recordAllAlong(
          tx,
          org,
          [event(2), { ...event(3), subject: { ...event(3).subject, type: HOLD_SUBJECT } }],
          along,
        ),
      ),
    ).rejects.toThrow(AuditEventRefused);
    expect(await storedSeqs()).toEqual(['1']);
  });

  it('runs the statement only with the events written, and refuses them all on a chain holding an event past its head', async () => {
    await record(org, event(1), event(2));
    await attacker.query(
      `insert into audit.events (org_id, seq, id, recorded_at, actor_type, actor_id, action, subject_type, subject_id,
         subject_version, details, prev_hash, hash, mac, mac_key_version)
       select org_id, seq + 3, '0199a0f0-0000-7000-8000-0000000000fd', recorded_at, actor_type, actor_id, action,
         subject_type, subject_id, subject_version, details, prev_hash, hash, mac, mac_key_version
       from audit.events where org_id = $1 and seq = 2`,
      [org],
    );
    let ran = false;

    await expect(
      withTenant(app, org, (tx) =>
        trail.recordAllAlong(tx, org, [event(3), event(4)], (eventId, gate) => {
          ran = true;
          return along(eventId, gate);
        }),
      ),
    ).rejects.toThrow(ChainBroken);
    // Built, as part of the one statement, which refused it all.
    expect(ran).toBe(true);
    expect(await storedSeqs()).toEqual(['1', '2', '5']);
  });

  describe('waiting for a head another holds', () => {
    it('seals both on the head as the holder moved it, taking the next places', async () => {
      await record(org, event(1));
      let release = (): void => undefined;
      const held = new Promise<void>((resolve) => {
        release = resolve;
      });
      let moved = (): void => undefined;
      const headMoved = new Promise<void>((resolve) => {
        moved = resolve;
      });
      const holding = withTenant(app, org, async (tx) => {
        const recorded = await trail.record(tx, org, event(2));
        moved();
        await held;
        return recorded;
      });
      try {
        await headMoved;
        const waiting = recordTwo(3);
        await waitUntilQueued(attacker, 1);
        release();

        expect((await holding).seq).toBe(2n);
        expect((await waiting).recorded.map(({ seq }) => seq)).toEqual([3n, 4n]);
      } finally {
        release();
      }
      expect(await verify(org)).toMatchObject({ ok: true, seq: 4n });
    });

    it('refuses both, writing nothing, when an event is slipped in past the head during the wait', async () => {
      await record(org, event(1));
      const holder = await database.connect('admin');
      try {
        await holder.query('begin');
        await holder.query('select seq from audit.heads where org_id = $1 for update', [org]);
        const settled = recordTwo(2).then(
          () => 'recorded',
          (error: unknown) => error,
        );
        await waitUntilQueued(attacker, 1);
        // Past the head by three, so both events' own places stay free: only the check can refuse them.
        await holder.query(
          `insert into audit.events
           select org_id, 4, pg_catalog.gen_random_uuid(), recorded_at, actor_type, actor_id, action, subject_type,
                  subject_id, subject_version, details, prev_hash, hash, mac, mac_key_version
           from audit.events where org_id = $1 and seq = 1`,
          [org],
        );
        await holder.query('commit');

        expect(await settled).toBeInstanceOf(ChainBroken);
      } finally {
        await holder.end();
      }
      expect(await storedSeqs()).toEqual(['1', '4']);
    });
  });
});

describe("recordAlong (4D2d P8): a statement in the event's own write", () => {
  const along = (eventId: string, gate: RawBuilder<unknown>) => sql`select ${eventId}::text as id where ${gate}`;

  it("runs it with the event's ID, only once the event is written, and gives back its rows", async () => {
    await record(org, event(1));

    const recorded = await withTenant(app, org, (tx) => trail.recordAlong(tx, org, event(2), along));
    expect(recorded).toMatchObject({ seq: 2n });
    expect(recorded.along).toEqual([{ id: recorded.id }]);
    expect(await verify(org)).toMatchObject({ ok: true, seq: 2n });
    // A statement that gives nothing back: none.
    const none = await withTenant(app, org, (tx) =>
      trail.recordAlong(tx, org, event(3), (_, gate) => sql`select 1 as one where ${gate} and false`),
    );
    expect(none.along).toEqual([]);
  });

  it('refuses the event, the statement with it, on a chain holding an event past its head', async () => {
    await record(org, event(1), event(2));
    await attacker.query(
      `insert into audit.events (org_id, seq, id, recorded_at, actor_type, actor_id, action, subject_type, subject_id,
         subject_version, details, prev_hash, hash, mac, mac_key_version)
       select org_id, seq + 1, '0199a0f0-0000-7000-8000-0000000000fe', recorded_at, actor_type, actor_id, action,
         subject_type, subject_id, subject_version, details, prev_hash, hash, mac, mac_key_version
       from audit.events where org_id = $1 and seq = 2`,
      [org],
    );

    await expect(withTenant(app, org, (tx) => trail.recordAlong(tx, org, event(4), along))).rejects.toThrow(
      ChainBroken,
    );
  });
});

describe("the head's check and the chain's edges under the tenant wall (S178, S236)", () => {
  /** Every node of a JSON plan, flat. */
  const nodes = (plan: Readonly<Record<string, unknown>>): Readonly<Record<string, unknown>>[] => [
    plan,
    ...((plan.Plans as Readonly<Record<string, unknown>>[] | undefined) ?? []).flatMap(nodes),
  ];
  /**
   * A read planned and run as the app inside the organisation's wall: its row, and its scans of the events that ran.
   * The head's check has a branch for a chain with a head and one without; the other is planned too and never runs, so
   * which index it would have used says nothing of a read's cost (S236).
   */
  const readOf = <Row>(orgId: string, read: RawBuilder<Row>) =>
    withTenant(app, orgId, async (tx) => {
      const { rows } = await read.execute(tx);
      const explained = await sql<{ 'QUERY PLAN': [{ Plan: Record<string, unknown> }] }>`
        explain (analyze, buffers, format json) ${read}`.execute(tx);
      const plan = explained.rows[0]?.['QUERY PLAN'][0].Plan ?? {};
      return {
        row: rows[0],
        ran: nodes(plan).filter((n) => n['Relation Name'] === 'events' && n['Actual Loops'] !== 0),
      };
    });
  /** The check alone, as every read joins it. */
  const pastHead = (orgId: string) =>
    sql<{ past_head: bigint | null }>`
      select past.past_head from (values (1)) as one (x) ${headJoins({ kind: 'organisation', orgId })}`;
  const pagesOf = (scan: Readonly<Record<string, unknown>>) =>
    Number(scan['Shared Hit Blocks']) + Number(scan['Shared Read Blocks']);
  /** Long enough that a walk of the log, or of any index over it, reads hundreds of pages: a seek reads a handful. */
  const LONG = 20_000;
  const MOST_PAGES = 10;
  /** The organisation's first event copied up to `upTo`, for reads that judge no seal; its head put at `head`, or taken away. */
  const lengthen = async (orgId: string, upTo: number, head: string | undefined) => {
    await attacker.query(
      `insert into audit.events (org_id, seq, id, recorded_at, actor_type, actor_id, action, subject_type, subject_id,
         subject_version, details, prev_hash, hash, mac, mac_key_version)
       select org_id, n, pg_catalog.gen_random_uuid(), recorded_at, actor_type, actor_id, action, subject_type, subject_id,
         subject_version, details, prev_hash, hash, mac, mac_key_version
       from audit.events, pg_catalog.generate_series(2, $2::bigint) as n where org_id = $1 and seq = 1`,
      [orgId, upTo],
    );
    await (head === undefined
      ? attacker.query('delete from audit.heads where org_id = $1', [orgId])
      : attacker.query('update audit.heads set seq = $2 where org_id = $1', [orgId, head]));
  };

  it.each([
    ['a head', false],
    ['no head', true],
  ])('seeks the first event past the head with the index, never walking the log: %s', async (_, headless) => {
    await record(org, event(1));
    await lengthen(org, LONG, headless ? undefined : String(LONG));
    // The plan rests on the table's statistics, so they are taken here, not whenever autovacuum comes by (S236).
    await attacker.query('analyze audit.events', []);

    const { row, ran } = await readOf(org, pastHead(org));
    expect(row?.past_head).toBe(headless ? 1n : null);
    expect(ran).toHaveLength(1);
    for (const scan of ran) {
      // The head's place is a seek condition, so no row of the log is read only to be thrown away.
      expect(String(scan['Index Cond'])).toMatch(/seq >/);
      expect(scan['Rows Removed by Filter'] ?? 0).toBe(0);
      expect(pagesOf(scan)).toBeLessThanOrEqual(MOST_PAGES);
    }
  });

  it("reads a long chain's edges by seeking, and its last events alone for their count", async () => {
    await record(org, event(1));
    await lengthen(org, LONG, String(LONG));
    await attacker.query('analyze audit.events', []);

    const { row, ran } = await readOf(org, edgesRead(org, 1n));
    expect(row).toMatchObject({ lowest: 1n, highest: BigInt(LONG), last_stored: BigInt(LAST_COUNTED) });
    // The lowest, the highest, the head's own, the anchored one and the count.
    expect(ran).toHaveLength(5);
    // Read under the tenant wall with the sum in its condition, the count read every event below them and threw it away.
    expect(ran.map((scan) => scan['Rows Removed by Filter'] ?? 0)).toEqual([0, 0, 0, 0, 0]);
    const pages = ran.map(pagesOf).sort((a, b) => b - a);
    // The count's: LAST_COUNTED events, a twentieth of the chain, whose walk reads over 500 pages.
    expect(pages[0]).toBeLessThanOrEqual(100);
    for (const seek of pages.slice(1)) expect(seek).toBeLessThanOrEqual(MOST_PAGES);
  });

  it.each([
    ['one short of the count', 999, '999', '', 999n],
    ['the count exactly', 1000, '1000', '', 1000n],
    ['one past the count', 1001, '1001', '', 1000n],
    ['no head', 1500, undefined, '', 0n],
    ['a head behind its events', 1500, '1200', '', 1000n],
    ['a head ahead of its events', 1500, '1600', '', 900n],
    ['a gap among the last', 1500, '1500', 'seq between 1000 and 1009', 990n],
    ['the first of the last gone', 1500, '1500', 'seq = 501', 999n],
    ['the one before them gone', 1500, '1500', 'seq = 500', 1000n],
    ['every event gone', 1500, '1500', 'true', 0n],
  ])('counts the last events up to the head: %s', async (_, upTo, head, gone, counted) => {
    await record(org, event(1));
    await lengthen(org, upTo, head);
    if (gone !== '') {
      // eslint-disable-next-line agentx/no-string-built-sql -- The conditions are fixed text, written in the table above.
      await attacker.query(`delete from audit.events where org_id = $1 and ${gone}`, [org]);
    }
    const { row } = await readOf(org, edgesRead(org, 1n));
    expect(row?.last_stored).toBe(counted);
  });

  it("answers with a column planted on the heads under the count's own name", async () => {
    await record(org, event(1));
    await lengthen(org, 1500, '1500');
    await attacker.query('alter table audit.heads add column counted_from bigint not null default 1400', []);
    try {
      const { row } = await readOf(org, edgesRead(org, 1n));
      expect(row).toMatchObject({ heads: 1n, head_seq: 1500n, highest: 1500n, last_stored: 1000n });
    } finally {
      await attacker.query('alter table audit.heads drop column counted_from', []);
    }
  });

  it("answers for a head's place forged to the lowest there is, where the sum alone would fail the read", async () => {
    await record(org, event(1));
    await attacker.query('alter table audit.heads drop constraint heads_seq_check', []);
    try {
      await lengthen(org, 20, String(-(2n ** 63n)));
      const { row } = await readOf(org, edgesRead(org, 1n));
      expect(row).toMatchObject({ head_seq: -(2n ** 63n), highest: 20n, last_stored: 0n });
    } finally {
      await attacker.query('update audit.heads set seq = 0 where seq < 0', []);
      await attacker.query('alter table audit.heads add constraint heads_seq_check check (seq >= 0)', []);
    }
  });
});

describe("the organisation's events since a time, the chain checked through them (eventsSinceChecked; S206, R-15)", () => {
  const since = (orgId: string, at: Date) => withTenant(app, orgId, (tx) => eventsSinceChecked(tx, keys, at));
  /**
   * A time by the database's own clock that every event recorded so far is before, and every one recorded next is at
   * or after. Events are stamped to the whole millisecond, so a plain clock reading can share the last event's
   * millisecond and take it into the window: the next whole millisecond is used, and the database waits until it.
   */
  const dbNow = async (): Promise<Date> => {
    const [row] = await attacker.query(
      "select pg_catalog.date_trunc('milliseconds', pg_catalog.clock_timestamp()) + interval '1 millisecond' as at",
      [],
    );
    const at = row?.at as Date;
    await attacker.query('select pg_catalog.pg_sleep_until($1::timestamptz)', [at]);
    return at;
  };
  const START = new Date('2026-11-19T09:00:00Z');
  const steps = (check: Awaited<ReturnType<typeof since>>) =>
    check.kind === 'checked' ? check.events.map(({ details }) => details) : check;

  /** Two events, then the time, then two more: the edge is the second. */
  async function twoAndTwo(): Promise<Date> {
    await record(org, event(1), event(2));
    const at = await dbNow();
    await record(org, event(3), event(4));
    return at;
  }

  it('gives the events since the time, by whom and with what, the chain checked from the last before it', async () => {
    const at = await twoAndTwo();
    expect(steps(await since(org, at))).toEqual(['{"step":3}', '{"step":4}']);
    const check = await since(org, at);
    expect(check.kind === 'checked' && check.events[0]).toEqual({
      actorType: 'user',
      actorId: USER,
      details: '{"step":3}',
    });
  });

  it('checks the whole chain when none was recorded before the time, and none after it', async () => {
    const first = await dbNow();
    await record(org, event(1), event(2));
    expect(steps(await since(org, first))).toEqual(['{"step":1}', '{"step":2}']);
    expect(steps(await since(org, await dbNow()))).toEqual([]);
    expect(steps(await since(newOrg(), first))).toEqual([]);
  });

  it("believes nothing outside an organisation's transaction", async () => {
    expect(await app.transaction().execute((tx) => eventsSinceChecked(tx, keys, START))).toEqual({
      kind: 'unbelieved',
      reason: 'no_organisation',
    });
  });

  it.each([
    ['an event since the time deleted', 'delete from audit.events where org_id = $1 and seq = 3', 'gap', 3n],
    ['the edge before the time deleted', 'delete from audit.events where org_id = $1 and seq = 2', 'gap', 2n],
    ['every event before the time deleted', 'delete from audit.events where org_id = $1 and seq <= 2', 'gap', 1n],
    [
      'an event since moved before the time, to be taken as the edge',
      "update audit.events set recorded_at = recorded_at - interval '1 hour' where org_id = $1 and seq = 3",
      'hash',
      3n,
    ],
    [
      'the details of one since emptied',
      "update audit.events set details = '{}' where org_id = $1 and seq = 4",
      'hash',
      4n,
    ],
  ])('FX-TAMPER: with %s, believes none of them, and says where', async (_what, tamper, reason, seq) => {
    const at = await twoAndTwo();
    // eslint-disable-next-line agentx/no-string-built-sql -- The statements are fixed text, written in the table above.
    await attacker.query(tamper, [org]);
    expect(await since(org, at)).toEqual({ kind: 'unbelieved', reason, orgId: org, seq });
  });

  it('FX-TAMPER: an event since moved to just before the time is taken as the edge, and refused there', async () => {
    const at = await twoAndTwo();
    await attacker.query(
      "update audit.events set recorded_at = $2::timestamptz - interval '1 millisecond' where org_id = $1 and seq = 3",
      [org, at],
    );
    expect(await since(org, at)).toEqual({ kind: 'unbelieved', reason: 'anchor', orgId: org, seq: 3n });
  });
});

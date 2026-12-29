import {
  createTenantProbe,
  createTestDatabase,
  holdNamedLock,
  LogCapture,
  type TestDatabase,
  testLogger,
  waitUntilQueued,
  within,
} from '@agentx/testing';
import { type Kysely, type RawNode, sql, type Transaction, ValueNode } from 'kysely';
import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest';

import { createLogger } from '../observability/index.ts';
import { createDatabase } from './database.ts';
import { noStatementTimes, timingStatements } from './statement-times.ts';
import {
  afterCommit,
  assertTenant,
  holdTransactionLock,
  inBoundedSavepoint,
  limitedTransaction,
  limitStatements,
  lockName,
  readAloneOnOneTrip,
  readEachTenant,
  sendTogether,
  STATEMENT_SECONDS,
  TenantContextError,
  withTenant,
} from './tenant.ts';

interface ProbeSchema {
  'probe.items': { org_id: string; id: string; label: string };
}

const ORG_A = '0199a000-0000-7000-8000-00000000000a';
const ORG_B = '0199b000-0000-7000-8000-00000000000b';
const ITEM = (n: number): string => `0199c000-0000-7000-8000-${String(n).padStart(12, '0')}`;

const server = inject('postgres');
let database: TestDatabase;
let app: Kysely<ProbeSchema>;

/** A logger whose lines the test can read. */
function capturedLogger(): { capture: LogCapture; logger: ReturnType<typeof createLogger> } {
  const capture = new LogCapture();
  const logger = testLogger(capture);
  return { capture, logger };
}

const appDatabase = (maxConnections?: number, logger = capturedLogger().logger): Kysely<ProbeSchema> =>
  createDatabase<ProbeSchema>(
    maxConnections === undefined ? database.connection('app') : { ...database.connection('app'), maxConnections },
    logger,
  );

/** Every label the organisation can see, sorted. */
const labelsSeenBy = (orgId: string): Promise<string[]> =>
  withTenant(app, orgId, async (tx) => {
    const rows = await tx.selectFrom('probe.items').select('label').orderBy('label').execute();
    return rows.map((row) => row.label);
  });

/** What withTenant says when work changed the setting and left it changed. */
const changed = new TenantContextError(
  'the organisation setting changed inside the transaction, so nothing it wrote is kept',
);

/** The connection's tenant setting, read outside any transaction. */
const settingOutside = async (db: Kysely<ProbeSchema>): Promise<string | null> => {
  const { rows } = await sql<{ org_id: string | null }>`
    select pg_catalog.current_setting('app.org_id', true) as org_id
  `.execute(db);
  return rows[0]?.org_id ?? null;
};

const backendId = async (db: Kysely<ProbeSchema>): Promise<number> => {
  const { rows } = await sql<{ pid: number }>`select pg_catalog.pg_backend_pid() as pid`.execute(db);
  return rows[0]?.pid ?? 0;
};

beforeAll(async () => {
  database = await createTestDatabase(server, { schema: 'migrated' });
  await createTenantProbe(database);
  app = appDatabase();
  await withTenant(app, ORG_A, (tx) =>
    tx
      .insertInto('probe.items')
      .values([
        { org_id: ORG_A, id: ITEM(1), label: 'a1' },
        { org_id: ORG_A, id: ITEM(2), label: 'a2' },
      ])
      .execute(),
  );
  await withTenant(app, ORG_B, (tx) =>
    tx
      .insertInto('probe.items')
      .values({ org_id: ORG_B, id: ITEM(3), label: 'b1' })
      .execute(),
  );
});

afterAll(async () => {
  await app.destroy();
  await database.drop();
});

describe(`SEC-TEN-02 row-level security alone keeps organisations apart (Postgres ${server.version})`, () => {
  it('returns only the organisation’s own rows to a query with no org_id filter', async () => {
    expect(await labelsSeenBy(ORG_A)).toEqual(['a1', 'a2']);
    expect(await labelsSeenBy(ORG_B)).toEqual(['b1']);
  });

  it('refuses to write a row for another organisation', async () => {
    await expect(
      withTenant(app, ORG_A, (tx) =>
        tx
          .insertInto('probe.items')
          .values({ org_id: ORG_B, id: ITEM(9), label: 'smuggled' })
          .execute(),
      ),
    ).rejects.toThrow(/row-level security/);
    expect(await labelsSeenBy(ORG_B)).toEqual(['b1']);
  });

  it('lets an update with no filter reach only the organisation’s own rows', async () => {
    await expect(
      withTenant(app, ORG_A, async (tx) => {
        const updated = await tx.updateTable('probe.items').set({ label: 'changed' }).executeTakeFirst();
        expect(updated.numUpdatedRows).toBe(2n);
        throw new Error('roll back');
      }),
    ).rejects.toThrow('roll back');
  });

  it('lets a delete with no filter reach only the organisation’s own rows', async () => {
    await expect(
      withTenant(app, ORG_A, async (tx) => {
        const deleted = await tx.deleteFrom('probe.items').executeTakeFirst();
        expect(deleted.numDeletedRows).toBe(2n);
        throw new Error('roll back');
      }),
    ).rejects.toThrow('roll back');
    const aimedAtB = await withTenant(app, ORG_A, (tx) =>
      tx.deleteFrom('probe.items').where('label', '=', 'b1').executeTakeFirst(),
    );
    expect(aimedAtB.numDeletedRows).toBe(0n);
    expect(await labelsSeenBy(ORG_B)).toEqual(['b1']);
  });

  it('refuses to move a row into another organisation', async () => {
    await expect(
      withTenant(app, ORG_A, (tx) =>
        tx.updateTable('probe.items').set({ org_id: ORG_B }).where('label', '=', 'a1').execute(),
      ),
    ).rejects.toThrow(/row-level security/);
  });
});

describe('SEC-TEN-03 with no tenant context, nothing is visible', () => {
  it('shows the app no rows outside withTenant', async () => {
    expect(await app.selectFrom('probe.items').selectAll().execute()).toEqual([]);
  });

  it('refuses the app a write outside withTenant', async () => {
    await expect(
      app
        .insertInto('probe.items')
        .values({ org_id: ORG_A, id: ITEM(8), label: 'no context' })
        .execute(),
    ).rejects.toThrow(/row-level security/);
  });

  it('binds the table owner too, because row-level security is forced', async () => {
    expect(await database.as('owner').query('select org_id from probe.items')).toEqual([]);
  });

  it('lets only the backup role, the documented exception, read every organisation', async () => {
    const rows = await database
      .as('backup')
      .query<{ org_id: string }>('select org_id from probe.items order by org_id');
    expect(rows.map((row) => row.org_id)).toEqual([ORG_A, ORG_A, ORG_B]);
    await expect(
      database
        .as('backup')
        .query('insert into probe.items (org_id, id, label) values ($1, $2, $3)', [ORG_A, ITEM(7), 'backup write']),
    ).rejects.toThrow(/permission denied/);
  });
});

describe('SEC-TEN-06 a pooled connection never carries a tenant', () => {
  it('starts a new connection with no setting at all (NULL), which matches no rows', async () => {
    const fresh = appDatabase(1);
    try {
      expect(await settingOutside(fresh)).toBeNull();
      expect(await fresh.selectFrom('probe.items').selectAll().execute()).toEqual([]);
    } finally {
      await fresh.destroy();
    }
  });

  it('leaves an empty setting behind after a transaction, which nullif turns into no rows', async () => {
    const single = appDatabase(1);
    try {
      expect(await withTenant(single, ORG_A, async (tx) => (await settingOutside(tx)) === ORG_A)).toBe(true);
      // The same connection, back in the pool: the transaction's setting is gone.
      expect(await settingOutside(single)).toBe('');
      expect(await single.selectFrom('probe.items').selectAll().execute()).toEqual([]);
    } finally {
      await single.destroy();
    }
  });

  it('clears the setting after a transaction that fails, too', async () => {
    const single = appDatabase(1);
    try {
      await expect(withTenant(single, ORG_B, () => Promise.reject(new Error('work failed')))).rejects.toThrow(
        'work failed',
      );
      expect(await settingOutside(single)).toBe('');
      expect(await single.selectFrom('probe.items').selectAll().execute()).toEqual([]);
    } finally {
      await single.destroy();
    }
  });

  // Found by the adversarial review: a session-wide setting made inside the
  // work, with the name built from pieces so lint can't see it (as injected
  // SQL would), outlived the transaction on the pooled connection.
  // Since 4D2d P1 another organisation is refused at commit (below), so the
  // leftover here names the transaction's own organisation.
  it('discards a connection that work left with a session-wide tenant, and logs it', async () => {
    const { capture, logger } = capturedLogger();
    const single = appDatabase(1, logger);
    try {
      const poisoned = await withTenant(single, ORG_A, async (tx) => {
        await sql`select pg_catalog.set_config('app.' || 'org_id', ${ORG_A}, false)`.execute(tx);
        return backendId(tx);
      });
      expect(await single.selectFrom('probe.items').select('label').execute()).toEqual([]);
      expect(await settingOutside(single)).toBeNull();
      expect(await backendId(single)).not.toBe(poisoned);
      expect(capture.lines().map((line) => line.event)).toEqual(['db.tenant.leftover_discarded']);
    } finally {
      await single.destroy();
    }
  });

  it('discards a connection given a session-wide tenant outside withTenant, too', async () => {
    const { capture, logger } = capturedLogger();
    const single = appDatabase(1, logger);
    try {
      await sql`select pg_catalog.set_config('app.' || 'org_id', ${ORG_B}, false)`.execute(single);
      expect(await single.selectFrom('probe.items').select('label').execute()).toEqual([]);
      expect(capture.lines()).toHaveLength(1);
    } finally {
      await single.destroy();
    }
  });

  it('still gives the next organisation only its own rows after a poisoned connection', async () => {
    const single = appDatabase(1);
    try {
      await withTenant(single, ORG_A, async (tx) => {
        await sql`select pg_catalog.set_config('app.' || 'org_id', ${ORG_A}, false)`.execute(tx);
      });
      const seen = await withTenant(single, ORG_B, (tx) =>
        tx.selectFrom('probe.items').select('label').orderBy('label').execute(),
      );
      expect(seen.map((row) => row.label)).toEqual(['b1']);
    } finally {
      await single.destroy();
    }
  });

  it.each([
    ['the role', (name: string) => `alter role agentx_app in database ${name} set app.org_id = '${ORG_A}'`],
    ['the database', (name: string) => `alter database ${name} set app.org_id = '${ORG_A}'`],
  ])('closes a new connection that %s presets with a tenant, and never uses it', async (_, preset) => {
    // The superuser plays the attacker; the owner could preset the database the same way.
    // eslint-disable-next-line agentx/no-string-built-sql -- Test setup: the database name is generated, and ALTER can't take it as a parameter.
    await database.as('admin').query(preset(database.name));
    const exposed = appDatabase();
    try {
      await expect(exposed.selectFrom('probe.items').selectAll().execute()).rejects.toThrow(TenantContextError);
      await expect(exposed.selectFrom('probe.items').selectAll().execute()).rejects.toThrow(/already carries/);
    } finally {
      await exposed.destroy();
      // eslint-disable-next-line agentx/no-string-built-sql -- Test cleanup, as above.
      await database.as('admin').query(`alter role agentx_app in database ${database.name} reset all`);
      // eslint-disable-next-line agentx/no-string-built-sql -- Test cleanup, as above.
      await database.as('admin').query(`alter database ${database.name} reset all`);
    }
  });
});

describe(`a read alone on one trip (4D2e C5, Postgres ${server.version})`, () => {
  const inside = (db: Kysely<ProbeSchema>) =>
    readAloneOnOneTrip(
      db,
      sql<{ pid: number; limit: string; level: string; readOnly: string; tenant: string | null }>`
        select pg_catalog.pg_backend_pid() as pid,
          pg_catalog.current_setting('statement_timeout') as limit,
          pg_catalog.current_setting('transaction_isolation') as level,
          pg_catalog.current_setting('transaction_read_only') as "readOnly",
          pg_catalog.current_setting('app.org_id', true) as tenant
      `,
    ).then(([row]) => row);

  /** The session's state and open transaction's start, as the server sees them. */
  const stateOfSession = async (pid: number | undefined) => {
    const [row] = await database
      .as('admin')
      .query<{ state: string; xact_start: Date | null }>(
        'select state, xact_start from pg_catalog.pg_stat_activity where pid = $1',
        [pid],
      );
    return row;
  };

  it('takes one trip, read committed, read only and limited, with a parameter bound, and leaves no transaction open', async () => {
    const single = appDatabase(1);
    try {
      const times = noStatementTimes();
      const row = await timingStatements(times, () => inside(single));

      expect(row).toMatchObject({ limit: `${String(STATEMENT_SECONDS)}s`, level: 'read committed', readOnly: 'on' });
      expect(row?.tenant ?? '').toBe('');
      expect(times.trips).toBe(1);
      // The commit was answered with the read: the session is idle with the answer in hand.
      expect(await stateOfSession(row?.pid)).toEqual({ state: 'idle', xact_start: null });
      // What it set ended with it, on the same connection.
      const { rows } = await sql<{ limit: string; pid: number }>`
        select pg_catalog.current_setting('statement_timeout') as limit, pg_catalog.pg_backend_pid() as pid
      `.execute(single);
      expect(rows).toEqual([{ limit: '0', pid: row?.pid }]);

      const bound = await readAloneOnOneTrip(single, sql<{ echoed: string }>`select ${"it's bound"}::text as echoed`);
      expect(bound).toEqual([{ echoed: "it's bound" }]);
    } finally {
      await single.destroy();
    }
  });

  it('keeps nothing: a write inside it is refused by the transaction’s read-only mode', async () => {
    const single = appDatabase(1);
    try {
      await expect(
        readAloneOnOneTrip(
          single,
          sql`insert into probe.items (org_id, id, label) values (${ORG_A}, ${ITEM(900)}, 'written')`,
        ),
      ).rejects.toMatchObject({ code: '25006' });
      expect(await labelsSeenBy(ORG_A)).not.toContain('written');
    } finally {
      await single.destroy();
    }
  });

  it.each([
    ['a tenant', sql`select pg_catalog.set_config('app.' || 'org_id', ${ORG_A}, false)`, 'organisation'],
    ['a changed search path', sql`select pg_catalog.set_config('search_path', 'public', false)`, 'search_path'],
  ])('discards a connection carrying %s, its answer never used, and answers from the next', async (_, poison, word) => {
    const { capture, logger } = capturedLogger();
    const single = appDatabase(1, logger);
    try {
      const poisoned = await backendId(single);
      await poison.execute(single);

      const row = await inside(single);

      expect(row?.pid).not.toBe(poisoned);
      expect(row?.tenant ?? '').toBe('');
      expect(capture.lines()).toMatchObject([
        { level: 'error', event: 'db.tenant.leftover_discarded', problem: expect.stringContaining(word) as unknown },
      ]);
    } finally {
      await single.destroy();
    }
  });

  it('logs a connection carrying a tenant even when its read fails too, and gives back the failure from the next', async () => {
    const { capture, logger } = capturedLogger();
    const single = appDatabase(1, logger);
    try {
      await sql`select pg_catalog.set_config('app.' || 'org_id', ${ORG_A}, false)`.execute(single);

      await expect(readAloneOnOneTrip(single, sql`select 1 / 0`)).rejects.toMatchObject({ code: '22012' });

      expect(capture.lines()).toMatchObject([{ level: 'error', event: 'db.tenant.leftover_discarded', attempt: 1 }]);
      expect(await settingOutside(single)).toBeNull();
    } finally {
      await single.destroy();
    }
  });

  it('gives back the failure of a read that fails, and leaves nothing open for the next', async () => {
    const single = appDatabase(1);
    try {
      await expect(readAloneOnOneTrip(single, sql`select 1 / 0`)).rejects.toMatchObject({ code: '22012' });
      const row = await inside(single);
      expect(row).toMatchObject({ readOnly: 'on' });
      expect(
        (await sql<{ limit: string }>`select pg_catalog.current_setting('statement_timeout') as limit`.execute(single))
          .rows,
      ).toEqual([{ limit: '0' }]);
    } finally {
      await single.destroy();
    }
  });

  it('never hangs when the connection is killed mid-trip, and the next read is answered', async () => {
    const single = appDatabase(1);
    const holder = await database.connect('admin');
    await holder.query('begin');
    await holder.query('lock table probe.items in access exclusive mode');
    try {
      const reading = within(
        20_000,
        readAloneOnOneTrip(single, single.selectFrom('probe.items').select('label')),
        'the read',
      );
      const outcome = expect(reading).rejects.toThrow();
      const [pid] = await waitUntilQueued(database.as('admin'), 1);
      await database.as('admin').query('select pg_catalog.pg_terminate_backend($1)', [pid]);
      await outcome;
    } finally {
      await holder.query('rollback');
      await holder.end();
    }
    await expect(within(20_000, inside(single), 'the next read')).resolves.toMatchObject({ readOnly: 'on' });
    await single.destroy();
  });

  it('gives up after 10 seconds, a wait for a lock included', async () => {
    const holder = await database.connect('admin');
    await holder.query('begin');
    await holder.query('lock table probe.items in access exclusive mode');
    try {
      await expect(
        within(20_000, readAloneOnOneTrip(app, app.selectFrom('probe.items').select('label')), 'the read'),
      ).rejects.toThrow(/statement timeout/);
    } finally {
      await holder.query('rollback');
      await holder.end();
    }
  });

  it('reads under one organisation’s wall when given one, on the one trip, the wall and the lock bound ending with it (AG1)', async () => {
    const single = appDatabase(1);
    try {
      const times = noStatementTimes();
      const rows = await timingStatements(times, () =>
        readAloneOnOneTrip(
          single,
          sql<{ labels: string | null; tenant: string; lock: string }>`
            select (select pg_catalog.string_agg(label, ',' order by label) from probe.items) as labels,
              pg_catalog.current_setting('app.org_id', true) as tenant,
              pg_catalog.current_setting('lock_timeout') as lock
          `,
          { orgId: ORG_B.toUpperCase(), lockWaitBounded: true },
        ),
      );
      const seen = await labelsSeenBy(ORG_B);
      expect(rows).toEqual([{ labels: seen.length === 0 ? null : seen.join(','), tenant: ORG_B, lock: '5s' }]);
      expect(times.trips).toBe(1);
      expect(await settingOutside(single)).toBe('');
      const { rows: after } = await sql<{
        lock: string;
      }>`select pg_catalog.current_setting('lock_timeout') as lock`.execute(single);
      expect(after).toEqual([{ lock: '0' }]);
    } finally {
      await single.destroy();
    }
  });

  it('gives up on a lock after 5 seconds when bounded, not its statement’s 10 (AG1)', async () => {
    const holder = await database.connect('admin');
    await holder.query('begin');
    await holder.query('lock table probe.items in access exclusive mode');
    try {
      const began = performance.now();
      await expect(
        within(
          20_000,
          readAloneOnOneTrip(app, app.selectFrom('probe.items').select('label'), {
            orgId: ORG_A,
            lockWaitBounded: true,
          }),
          'the read',
        ),
      ).rejects.toMatchObject({ code: '55P03' });
      expect(performance.now() - began).toBeLessThan(9_000);
    } finally {
      await holder.query('rollback');
      await holder.end();
    }
  });

  it('is refused inside a transaction, which has a connection of its own already', async () => {
    await expect(
      withTenant(app, ORG_A, (tx) => readAloneOnOneTrip<ProbeSchema, unknown>(tx, sql`select 1`)),
    ).rejects.toThrow(new TenantContextError('a read alone opens its own transaction'));
  });
});

describe('withTenant', () => {
  it('refuses an organisation ID that is not a UUID, before opening a transaction', async () => {
    for (const orgId of ['', 'org-a', `${ORG_A} `, `{${ORG_A}}`, ORG_A.replaceAll('-', ''), "' or true --"]) {
      await expect(withTenant(app, orgId, () => Promise.resolve('ran'))).rejects.toThrow(TenantContextError);
    }
    expect(await withTenant(app, ORG_A.toUpperCase(), () => Promise.resolve('ran'))).toBe('ran');
  });

  it('commits when the work resolves, and rolls back when it throws', async () => {
    await withTenant(app, ORG_B, (tx) =>
      tx
        .insertInto('probe.items')
        .values({ org_id: ORG_B, id: ITEM(4), label: 'b2' })
        .execute(),
    );
    await expect(
      withTenant(app, ORG_B, async (tx) => {
        await tx
          .insertInto('probe.items')
          .values({ org_id: ORG_B, id: ITEM(5), label: 'b3' })
          .execute();
        throw new Error('changed my mind');
      }),
    ).rejects.toThrow('changed my mind');
    expect(await labelsSeenBy(ORG_B)).toEqual(['b1', 'b2']);
  });

  it('cannot be nested on the same transaction', async () => {
    await expect(
      withTenant(app, ORG_A, (tx) => withTenant<ProbeSchema, string>(tx, ORG_B, () => Promise.resolve('inner'))),
    ).rejects.toThrow(TenantContextError);
  });

  it('cannot be nested through the pool either, which would open a second transaction', async () => {
    await expect(withTenant(app, ORG_A, () => withTenant(app, ORG_B, () => Promise.resolve('inner')))).rejects.toThrow(
      /inside another withTenant/,
    );
    // Outside a withTenant again, it works.
    expect(await withTenant(app, ORG_B, () => Promise.resolve('after'))).toBe('after');
  });

  it('lets work started inside withTenant, such as a timer, use withTenant once the first has finished', async () => {
    let later: Promise<string> = Promise.resolve('not scheduled');
    await withTenant(app, ORG_A, () => {
      later = new Promise((resolve, reject) => {
        setTimeout(() => {
          withTenant(app, ORG_B, () => Promise.resolve('ran later')).then(resolve, reject);
        }, 50);
      });
      return Promise.resolve();
    });
    expect(await later).toBe('ran later');
  });

  it('runs READ COMMITTED even when the role’s default says otherwise (ADR-006)', async () => {
    // eslint-disable-next-line agentx/no-string-built-sql -- Test setup: the database name is generated, and ALTER can't take it as a parameter.
    await database
      .as('admin')
      .query(`alter role agentx_app in database ${database.name} set default_transaction_isolation = 'serializable'`);
    const strict = appDatabase();
    try {
      const level = sql<{ level: string }>`select pg_catalog.current_setting('transaction_isolation') as level`;
      const outside = await level.execute(strict);
      expect(outside.rows[0]?.level).toBe('serializable');
      const inside = await withTenant(strict, ORG_A, async (tx) => (await level.execute(tx)).rows[0]?.level);
      expect(inside).toBe('read committed');
    } finally {
      await strict.destroy();
      // eslint-disable-next-line agentx/no-string-built-sql -- Test cleanup, as above.
      await database.as('admin').query(`alter role agentx_app in database ${database.name} reset all`);
    }
  });
});

describe('4D2d P1 (decision 41): the setting is read back before commit', () => {
  it.each([
    ['for the transaction', true],
    ['for the whole session', false],
  ])(
    'refuses the commit, keeping nothing written, when work moves the setting to another organisation %s',
    async (_, local) => {
      const single = appDatabase(1);
      const before = [await labelsSeenBy(ORG_A), await labelsSeenBy(ORG_B)];
      try {
        await expect(
          withTenant(single, ORG_A, async (tx) => {
            await tx
              .insertInto('probe.items')
              .values({ org_id: ORG_A, id: ITEM(6), label: 'a-kept?' })
              .execute();
            await sql`select pg_catalog.set_config('app.' || 'org_id', ${ORG_B}, ${local})`.execute(tx);
            await tx
              .insertInto('probe.items')
              .values({ org_id: ORG_B, id: ITEM(7), label: 'b-smuggled' })
              .execute();
          }),
        ).rejects.toThrow(changed);
        expect([await labelsSeenBy(ORG_A), await labelsSeenBy(ORG_B)]).toEqual(before);
        // The rollback took a session-wide setting with it too: the connection comes back clean.
        expect(await settingOutside(single)).toBe('');
      } finally {
        await single.destroy();
      }
    },
  );

  it('refuses the commit when work clears the setting', async () => {
    await expect(
      withTenant(app, ORG_A, async (tx) => {
        await sql`select pg_catalog.set_config('app.' || 'org_id', '', true)`.execute(tx);
        return 'cleared';
      }),
    ).rejects.toThrow(changed);
  });

  it('commits when the setting is unchanged, however the organisation ID was written', async () => {
    expect(await withTenant(app, ORG_A.toUpperCase(), () => Promise.resolve('kept'))).toBe('kept');
  });
});

describe('assertTenant', () => {
  it('compares with what withTenant set, without asking the database again (the commit asks)', async () => {
    const refused = new TenantContextError("the transaction isn't withTenant's for this organisation");
    await expect(
      withTenant(app, ORG_A, async (tx) => {
        await sql`select pg_catalog.set_config('app.' || 'org_id', ${ORG_B}, true)`.execute(tx);
        await expect(assertTenant(tx, ORG_A)).resolves.toBeUndefined();
        await expect(assertTenant(tx, ORG_B)).rejects.toThrow(refused);
      }),
    ).rejects.toThrow(changed);
  });

  it('asks the database for a transaction withTenant did not open', async () => {
    await app.transaction().execute(async (tx) => {
      await sql`select pg_catalog.set_config('app.' || 'org_id', ${ORG_A}, true)`.execute(tx);
      await expect(assertTenant(tx, ORG_A)).resolves.toBeUndefined();
      await expect(assertTenant(tx, ORG_B)).rejects.toThrow(TenantContextError);
      // A setting that isn't a UUID never passes, even when the ID asked about matches it.
      await sql`select pg_catalog.set_config('app.' || 'org_id', 'org-b', true)`.execute(tx);
      await expect(assertTenant(tx, 'org-b')).rejects.toThrow(TenantContextError);
    });
  });

  it('forgets the transaction once withTenant has finished with it', async () => {
    let kept: Transaction<ProbeSchema> | undefined;
    await withTenant(app, ORG_A, (tx) => {
      kept = tx;
      return Promise.resolve();
    });
    if (kept === undefined) throw new Error('the work never ran');
    // Asked of the database now, on a transaction that has ended: refused either way, never passed from memory.
    await expect(assertTenant(kept, ORG_A)).rejects.toThrow();
  });

  it('passes inside withTenant for the same organisation, however its ID is written', async () => {
    await withTenant(app, ORG_A, async (tx) => {
      await expect(assertTenant(tx, ORG_A)).resolves.toBeUndefined();
      await expect(assertTenant(tx, ORG_A.toUpperCase())).resolves.toBeUndefined();
    });
  });

  it("refuses another organisation's transaction, a transaction with no tenant, and an ID that isn't a UUID", async () => {
    const refused = new TenantContextError("the transaction isn't withTenant's for this organisation");
    await withTenant(app, ORG_B, async (tx) => {
      await expect(assertTenant(tx, ORG_A)).rejects.toThrow(refused);
      await expect(assertTenant(tx, 'org-b')).rejects.toThrow(refused);
    });
    await app.transaction().execute(async (tx) => {
      await expect(assertTenant(tx, ORG_A)).rejects.toThrow(refused);
    });
  });
});

describe('limitStatements', () => {
  it(`limits each later statement to ${String(STATEMENT_SECONDS)} seconds, for that transaction alone`, async () => {
    const read = () => sql<{ limit: string }>`select pg_catalog.current_setting('statement_timeout') as limit`;
    await withTenant(app, ORG_A, async (tx) => {
      const before = (await read().execute(tx)).rows[0]?.limit;
      await limitStatements(tx);
      expect((await read().execute(tx)).rows[0]?.limit).toBe(`${String(STATEMENT_SECONDS)}s`);
      expect(before).not.toBe(`${String(STATEMENT_SECONDS)}s`);
    });
    // The next transaction on the same pool starts without it.
    const after = await app.transaction().execute(async (tx) => (await read().execute(tx)).rows[0]?.limit);
    expect(after).not.toBe(`${String(STATEMENT_SECONDS)}s`);
  });

  it("is set with the organisation by withTenant's `limited` (4D2d P4), for that transaction alone", async () => {
    const read = () =>
      sql<{ limit: string; org: string }>`
        select pg_catalog.current_setting('statement_timeout') as limit,
          pg_catalog.current_setting('app.org_id', true) as org
      `;
    const limited = await withTenant(app, ORG_A, async (tx) => (await read().execute(tx)).rows[0], { limited: true });
    const plain = await withTenant(app, ORG_A, async (tx) => (await read().execute(tx)).rows[0]);
    const after = await app.transaction().execute(async (tx) => (await read().execute(tx)).rows[0]);

    expect(limited).toEqual({ limit: `${String(STATEMENT_SECONDS)}s`, org: ORG_A.toLowerCase() });
    expect(plain?.org).toBe(ORG_A.toLowerCase());
    expect(plain?.limit).not.toBe(`${String(STATEMENT_SECONDS)}s`);
    expect(after?.limit).not.toBe(`${String(STATEMENT_SECONDS)}s`);
  });

  it('still refuses an organisation ID that is not a UUID, before opening a transaction, when `limited`', async () => {
    await expect(withTenant(app, 'org-a', () => Promise.resolve('ran'), { limited: true })).rejects.toThrow(
      TenantContextError,
    );
  });
});

describe('holdTransactionLock', () => {
  it('names the lock by its scope and its IDs in lower case', () => {
    expect(lockName('factor-resets', ORG_A.toUpperCase(), ITEM(1))).toBe(`agentx.factor-resets:${ORG_A}:${ITEM(1)}`);
  });

  it('waits while another transaction holds the lock, and takes it once that one ends', async () => {
    const holder = await database.connect('admin');
    await holder.query('begin');
    try {
      await holdNamedLock(holder, lockName('probe', ORG_A));
      const order: string[] = [];
      const taking = within(
        20_000,
        withTenant(app, ORG_A, async (tx) => {
          await holdTransactionLock(tx, 'probe', ORG_A);
          order.push('taken');
        }),
        'the lock',
      );
      await waitUntilQueued(database.as('admin'), 1);
      order.push('released');
      await holder.query('commit');
      await taking;

      expect(order).toEqual(['released', 'taken']);
    } finally {
      await holder.query('rollback');
      await holder.end();
    }
  });

  it("doesn't wait for another scope's lock, or another organisation's", async () => {
    const holder = await database.connect('admin');
    await holder.query('begin');
    try {
      await holdNamedLock(holder, lockName('probe', ORG_A));

      await within(
        5_000,
        withTenant(app, ORG_A, (tx) => holdTransactionLock(tx, 'other', ORG_A)),
        'another scope',
      );
      await within(
        5_000,
        withTenant(app, ORG_B, (tx) => holdTransactionLock(tx, 'probe', ORG_B)),
        'another organisation',
      );
    } finally {
      await holder.query('rollback');
      await holder.end();
    }
  });
});

describe('APP-02 the app role cannot get round the walls', () => {
  it.each([
    ['switch row-level security off', 'alter table probe.items disable row level security', /must be owner/],
    ['stop forcing row-level security', 'alter table probe.items no force row level security', /must be owner/],
    ['drop the policy', 'drop policy tenant_isolation on probe.items', /must be owner/],
    ['become the owner', 'set role agentx_owner', /permission denied/],
    ['become the backup role', 'set role agentx_backup', /permission denied/],
    ['change its session identity', 'set session authorization agentx_owner', /permission denied/],
    ['create a table in the public schema', 'create table public.planted (id int)', /permission denied/],
    ['create a schema', 'create schema planted', /permission denied/],
    ['create a temporary table', 'create temporary table planted (id int)', /permission denied/],
  ])('cannot %s', async (_, statement, refusal) => {
    // eslint-disable-next-line agentx/no-string-built-sql -- The statements are fixed text in this table.
    await expect(database.as('app').query(statement)).rejects.toThrow(refusal);
  });
});

describe(`a statement's answer given up on, for a connection dead without a word (4D2e E6, Postgres ${server.version})`, () => {
  it('ends the transaction at the limit, and the connection is closed, so its place in the pool comes back', async () => {
    const small = createDatabase<{ 'probe.none': { id: number } }>(
      { ...database.connection('app'), maxConnections: 1 },
      testLogger(),
    );
    try {
      const began = performance.now();
      await expect(
        withTenant(small, ORG_A, (tx) => sql`select pg_catalog.pg_sleep(8)`.execute(tx), {
          limited: true,
          answeredWithinMs: 200,
        }),
      ).rejects.toThrow(/read timeout/i);
      expect(performance.now() - began).toBeLessThan(4000);
      const { rows } = await withTenant(small, ORG_A, (tx) => sql<{ one: number }>`select 1 as one`.execute(tx));
      expect(rows).toEqual([{ one: 1 }]);
    } finally {
      await small.destroy();
    }
  });

  it('a statement answered in time is as any other, and the transaction commits', async () => {
    const { rows } = await withTenant(app, ORG_A, (tx) => sql<{ one: number }>`select 1 as one`.execute(tx), {
      limited: true,
      answeredWithinMs: 5000,
    });
    expect(rows).toEqual([{ one: 1 }]);
  });
});

describe(`inBoundedSavepoint (4D2e D10, Postgres ${server.version})`, () => {
  const limits = (tx: Transaction<ProbeSchema>) =>
    sql<{ lock: string; statement: string }>`select pg_catalog.current_setting('lock_timeout') as lock,
      pg_catalog.current_setting('statement_timeout') as statement`
      .execute(tx)
      .then(({ rows }) => rows[0]);
  const BOUNDS = { statementMs: 1_000, lockMs: 500 };
  const label = (n: number) => `bounded-${String(n)}`;
  const insert = (tx: Transaction<ProbeSchema>, n: number) =>
    tx
      .insertInto('probe.items')
      .values({ org_id: ORG_A, id: ITEM(9_100 + n), label: label(n) })
      .execute();

  it('runs the step under its own limits, keeps what it wrote, and puts the transaction’s limits back', async () => {
    const seen = await withTenant(app, ORG_A, async (tx) => {
      await sql`set local lock_timeout = '5s'`.execute(tx);
      const before = await limits(tx);
      const inside = await inBoundedSavepoint(tx, 'probe_step', BOUNDS, async () => {
        await insert(tx, 1);
        return limits(tx);
      });
      return { before, inside, after: await limits(tx) };
    });
    expect(seen.inside).toEqual({ lock: '500ms', statement: '1s' });
    expect(seen.after).toEqual(seen.before);
    expect(seen.before?.lock).toBe('5s');
    expect(await labelsSeenBy(ORG_A)).toContain(label(1));
  });

  it('a step that fails is undone alone and thrown; the transaction goes on, its limits back, and commits', async () => {
    const after = await withTenant(app, ORG_A, async (tx) => {
      await insert(tx, 2);
      const before = await limits(tx);
      await expect(
        inBoundedSavepoint(tx, 'probe_step', BOUNDS, async () => {
          await insert(tx, 3);
          await sql`select pg_catalog.pg_sleep(2)`.execute(tx);
        }),
      ).rejects.toMatchObject({ code: '57014' });
      await insert(tx, 4);
      return { before, after: await limits(tx) };
    });
    expect(after.after).toEqual(after.before);
    const labels = await labelsSeenBy(ORG_A);
    expect(labels).toEqual(expect.arrayContaining([label(2), label(4)]));
    expect(labels).not.toContain(label(3));
  });
});

describe(`each organisation's read under its own wall, in one trip (4D2e E8, Postgres ${server.version})`, () => {
  const ORG_C = '0199c000-0000-7000-8000-00000000000c';
  /** Each organisation's labels, with the setting each read ran under: no filter but the wall. */
  const labels = () => sql<{ label: string | null; tenant: string }>`
    select (select pg_catalog.string_agg(label, ',' order by label) from probe.items) as label,
           pg_catalog.current_setting('app.org_id', true) as tenant
  `;
  const each = (orgIds: readonly string[], db: Kysely<ProbeSchema> = app, answeredWithinMs?: number) =>
    readEachTenant(
      db,
      orgIds.map((orgId) => ({ orgId })),
      labels,
      answeredWithinMs === undefined ? {} : { answeredWithinMs },
    );
  const rowsOf = (answers: Awaited<ReturnType<typeof each>>) =>
    answers.map(({ item, read }) => [item.orgId, 'rows' in read ? read.rows : 'failed']);
  /** What the organisation sees under withTenant, as `labels` reads it: other tests add rows. */
  const seenBy = async (orgId: string) => {
    const seen = await labelsSeenBy(orgId);
    return [{ label: seen.length === 0 ? null : seen.join(','), tenant: orgId }];
  };

  it('reads each under its own setting, in the order given, and forty take the trips two do', async () => {
    const two = noStatementTimes();
    expect(rowsOf(await timingStatements(two, () => each([ORG_B, ORG_A.toUpperCase(), ORG_C])))).toEqual([
      [ORG_B, await seenBy(ORG_B)],
      [ORG_A.toUpperCase(), await seenBy(ORG_A)],
      [ORG_C, [{ label: null, tenant: ORG_C }]],
    ]);
    const forty = noStatementTimes();
    const many = Array.from({ length: 40 }, (_, n) => `0199d000-0000-7000-8000-${String(n).padStart(12, '0')}`);
    await timingStatements(forty, () => each(many));
    // The start, the reads together, the commit.
    expect(two.trips).toBe(3);
    expect(forty.trips).toBe(3);
  });

  it('leaves the connection with no organisation and no limit, used again with nothing discarded', async () => {
    const { capture, logger } = capturedLogger();
    const single = appDatabase(1, logger);
    try {
      await each([ORG_A, ORG_B], single);
      expect(await settingOutside(single)).toBe('');
      const { rows } = await sql<{
        limit: string;
      }>`select pg_catalog.current_setting('statement_timeout') as limit`.execute(single);
      expect(rows).toEqual([{ limit: '0' }]);
      expect(capture.lines().filter((line) => line.event === 'db.tenant.leftover_discarded')).toEqual([]);
    } finally {
      await single.destroy();
    }
  });

  it('refuses an ID that is not one, one named twice, or a call inside withTenant; and reads nothing for none', async () => {
    await expect(each([ORG_A, 'not-an-id'])).rejects.toThrow(TenantContextError);
    await expect(each([ORG_A, ORG_A.toUpperCase()])).rejects.toThrow(/named twice/);
    await expect(withTenant(app, ORG_B, () => each([ORG_A]))).rejects.toThrow(/inside withTenant/);
    const none = noStatementTimes();
    expect(await timingStatements(none, () => each([]))).toEqual([]);
    expect(none.trips).toBe(0);
  });

  it("reads again singly a page one organisation's read fails, and only that one fails, with its own error", async () => {
    const dividing = (item: { orgId: string }) =>
      sql<{ label: string }>`select (select pg_catalog.string_agg(label, ',' order by label) from probe.items) as label,
        1 / ${item.orgId === ORG_B ? 0 : 1}::integer as one`;
    const answers = await readEachTenant(app, [{ orgId: ORG_A }, { orgId: ORG_B }, { orgId: ORG_C }], dividing);

    expect(answers.map(({ read }) => ('rows' in read ? read.rows : read.failed))).toEqual([
      [{ label: (await seenBy(ORG_A))[0]?.label, one: 1 }],
      expect.objectContaining({ code: '22012' }),
      [{ label: null, one: 1 }],
    ]);
  });

  it('fails the rest with a retry the database gives no answer to, rather than each waiting out its limit', async () => {
    const small = appDatabase(2);
    try {
      const sleeping = (item: { orgId: string }) =>
        sql<{ one: number }>`select 1 as one, pg_catalog.pg_sleep(${item.orgId === ORG_B ? 2 : 0}::float8)`;
      const began = performance.now();
      const answers = await readEachTenant(small, [{ orgId: ORG_A }, { orgId: ORG_B }, { orgId: ORG_C }], sleeping, {
        answeredWithinMs: 300,
      });
      const [first, second, third] = answers.map(({ read }) => read);

      expect(first).toMatchObject({ rows: [{ one: 1 }] });
      expect(second).toEqual({
        failed: expect.objectContaining({ message: expect.stringMatching(/read timeout/i) as unknown }) as unknown,
      });
      // The same failure, the read never sent.
      expect(third && 'failed' in third ? third.failed : undefined).toBe(
        second && 'failed' in second ? second.failed : 0,
      );
      // The page's limit and one retry's, not a third.
      expect(performance.now() - began).toBeLessThan(1500);
    } finally {
      await small.destroy();
    }
  });

  /** The app's pool, each statement's text or values changed on the way, as a database that broke a setting would. */
  const twisted = (rewrite: (node: RawNode) => RawNode) =>
    app.withPlugin({
      transformQuery: ({ node }) => (node.kind === 'RawNode' ? rewrite(node) : node),
      transformResult: ({ result }) => Promise.resolve(result),
    });

  it("refuses a page whose setting didn't take, and reads each again under its own wall", async () => {
    let twistedOnce = false;
    const settingAnother = twisted((node) => {
      const [value] = node.parameters;
      if (!node.sqlFragments.join('').includes('set_config') || value === undefined || !ValueNode.is(value))
        return node;
      if (value.value !== ORG_B) return node;
      twistedOnce = true;
      return { ...node, parameters: [ValueNode.create(ORG_A)] };
    });

    expect(rowsOf(await each([ORG_A, ORG_B], settingAnother))).toEqual([
      [ORG_A, await seenBy(ORG_A)],
      [ORG_B, await seenBy(ORG_B)],
    ]);
    expect(twistedOnce).toBe(true);
  });

  it("refuses a page whose setting didn't clear, and reads each again under its own wall", async () => {
    let twistedOnce = false;
    const leftSet = twisted((node) => {
      const text = node.sqlFragments.join('');
      if (!text.includes("'app.org_id', '', true")) return node;
      twistedOnce = true;
      return { ...node, sqlFragments: [text.replace("'app.org_id', ''", "'app.org_id', 'left'")] };
    });

    const times = noStatementTimes();
    const answers = await timingStatements(times, () => each([ORG_B], leftSet));
    expect(rowsOf(answers)).toEqual([[ORG_B, await seenBy(ORG_B)]]);
    expect(twistedOnce).toBe(true);
    // Refused and read again: the page's three trips, then the retry's own.
    expect(times.trips).toBeGreaterThan(3);
  });
});

describe(`a connection whose transaction never ended (DT6, Postgres ${server.version})`, () => {
  type Work = (tx: Transaction<ProbeSchema>) => Promise<unknown>;

  beforeAll(async () => {
    // No row security on it: a plain transaction's write to it is one the walls don't stop.
    await database.as('admin').query('create table probe.unwalled (label text primary key)');
    await database.as('admin').query('grant select, insert on probe.unwalled to agentx_app');
  });

  it.each([
    ['limitedTransaction', (db: Kysely<ProbeSchema>, work: Work) => limitedTransaction(db, work)],
    ['withTenant', (db: Kysely<ProbeSchema>, work: Work) => withTenant(db, ORG_A, work)],
  ] as const)('%s: the next user gets a fresh session, with none of its writes or locks', async (name, open) => {
    const single = appDatabase(1);
    const written = sql<{ label: string }>`select label from probe.unwalled where label = ${name}`;
    try {
      let ended: Transaction<ProbeSchema> | undefined;
      await open(single, (tx) => {
        ended = tx;
        return Promise.resolve();
      });
      let backend = 0;
      await expect(
        open(single, async (tx) => {
          backend = await backendId(tx);
          await holdTransactionLock(tx, 'dt6-probe', ORG_A);
          await sql`insert into probe.unwalled values (${name})`.execute(tx);
          if (ended !== undefined) await written.execute(ended);
        }),
      ).rejects.toThrow('Transaction is already committed');

      expect((await written.execute(single)).rows).toEqual([]);
      expect(await backendId(single)).not.toBe(backend);
      // Had by another connection: the closed one's session let go of it. Limited, so one still held fails here.
      await limitedTransaction(app, (tx) => holdTransactionLock(tx, 'dt6-probe', ORG_A));
      expect((await written.execute(app)).rows).toEqual([]);
    } finally {
      await single.destroy();
    }
  });
});

describe(`afterCommit (AT13h, Postgres ${server.version})`, () => {
  /** A hook that counts its runs, given in `tx`: whether it was kept. */
  const counted = () => {
    const runs = { count: 0 };
    return { runs, give: (tx: Kysely<ProbeSchema>) => afterCommit(tx, () => (runs.count += 1)) };
  };

  it('runs once the transaction commits, after the commit, and never on a rollback', async () => {
    const { runs, give } = counted();
    const inside = await withTenant(app, ORG_A, async (tx) => {
      expect(await give(tx)).toBe(true);
      return runs.count;
    });
    expect(inside).toBe(0);
    expect(runs.count).toBe(1);

    const rolled = counted();
    await expect(
      withTenant(app, ORG_A, async (tx) => {
        await rolled.give(tx);
        throw new Error('rolled back');
      }),
    ).rejects.toThrow('rolled back');
    expect(rolled.runs.count).toBe(0);
    // Nothing left on the connection for the next transaction to run.
    await withTenant(app, ORG_A, (tx) => tx.selectFrom('probe.items').select('id').execute());
    expect(rolled.runs.count).toBe(0);
  });

  it('a savepoint rolled back after the hook was given keeps it from running; one rolled back before does not', async () => {
    const after = counted();
    const before = counted();
    await withTenant(app, ORG_A, async (tx) => {
      await sql`savepoint probe_first`.execute(tx);
      await sql`rollback to savepoint probe_first`.execute(tx);
      await before.give(tx);
      await after.give(tx);
      await sql`savepoint probe_second`.execute(tx);
      // Sent together, as the idempotency claim sends its savepoint: counted all the same.
      await sendTogether(tx, [sql`select 1 as one`, sql`rollback to savepoint probe_second`]);
    });
    expect(after.runs.count).toBe(0);
    expect(before.runs.count).toBe(0);

    const kept = counted();
    await withTenant(app, ORG_A, async (tx) => {
      await sql`savepoint probe_first`.execute(tx);
      await sql`rollback to savepoint probe_first`.execute(tx);
      await kept.give(tx);
    });
    expect(kept.runs.count).toBe(1);
  });

  it('a transaction a failed statement aborted, its commit answered ROLLBACK: the caller is told, nothing runs', async () => {
    const single = appDatabase(1);
    try {
      const { runs, give } = counted();
      const backend = await backendId(single);
      await expect(
        single.transaction().execute(async (tx) => {
          await give(tx);
          await expect(sql`select 1 / 0`.execute(tx)).rejects.toMatchObject({ code: '22012' });
        }),
      ).rejects.toThrow('The transaction was rolled back, not committed');
      expect(runs.count).toBe(0);
      // The transaction ended all the same, so its connection is given back, and works on.
      expect(await backendId(single)).toBe(backend);
    } finally {
      await single.destroy();
    }
  });

  it('a handle that is no transaction keeps nothing; a hook that throws is said, and the commit stands', async () => {
    expect(await afterCommit(app, () => undefined)).toBe(false);

    const { capture, logger } = capturedLogger();
    const own = appDatabase(undefined, logger);
    try {
      const later = counted();
      await withTenant(own, ORG_A, async (tx) => {
        await afterCommit(tx, () => {
          throw new Error('a hook gone wrong');
        });
        await later.give(tx);
        await tx
          .insertInto('probe.items')
          .values({ org_id: ORG_A, id: ITEM(9_200), label: 'after-commit' })
          .execute();
      });
      expect(later.runs.count).toBe(1);
      expect(capture.lines()).toMatchObject([{ level: 'error', event: 'db.after_commit_failed' }]);
      expect(await labelsSeenBy(ORG_A)).toContain('after-commit');
    } finally {
      await own.destroy();
    }
  });
});

import { setImmediate as nextTurn } from 'node:timers/promises';

import { LogCapture, testLogger } from '@agentx/testing';
import {
  DummyDriver,
  Kysely,
  PostgresAdapter,
  PostgresIntrospector,
  PostgresQueryCompiler,
  sql,
  type Transaction,
} from 'kysely';
import type pg from 'pg';
import { describe, expect, it, vi } from 'vitest';

import { createLogger } from '../observability/index.ts';
import { PINNED_SEARCH_PATH_VALUE } from './search-path.ts';
import {
  afterCommit,
  limitedTransaction,
  readAloneOnOneTrip,
  TenantContextError,
  tenantCheckedDialect,
  withTenant,
} from './tenant.ts';

/** What a sound connection reports: the pin poolConfig puts in the startup packet. */
const PINNED = PINNED_SEARCH_PATH_VALUE;

const ORG = '0199a000-0000-7000-8000-00000000000a';

const CHECK =
  "select pg_catalog.current_setting('app.org_id', true) as org_id, pg_catalog.current_setting('search_path', true) as search_path";

/** What pg's `query` is given: text, or a statement with its values and limit, as the driver now sends every trip. */
type Asked = string | { readonly text: string; readonly query_timeout?: number };
const textOf = (asked: Asked): string => (typeof asked === 'string' ? asked : asked.text);

interface Stand {
  readonly client: pg.PoolClient;
  /** Each round trip's text, in order. */
  readonly sent: string[];
  /** Each round trip's limit on its answer, in order. */
  readonly limits: (number | undefined)[];
  readonly released: unknown[];
}

/**
 * A stand-in connection that reports `tenant` and `searchPath` to its check,
 * reads back `setBack` (by default what it was given) at a transaction's
 * start, and refuses the commit's read-back with `commitRefusal`. The search path
 * defaults to the pinned one, so each test names only the fault it is about.
 */
function connection(
  tenant: string | null | Error,
  {
    searchPath = PINNED,
    setBack,
    commitRefusal,
    rollbackFailure,
    commitAnswer = 'COMMIT',
  }: {
    searchPath?: string | null;
    setBack?: string;
    commitRefusal?: Error;
    rollbackFailure?: Error;
    commitAnswer?: string;
  } = {},
): Stand {
  const sent: string[] = [];
  const limits: (number | undefined)[] = [];
  const released: unknown[] = [];
  const state = { org_id: tenant, search_path: searchPath };
  const query = (asked: string | { readonly text: string; readonly query_timeout?: number }): Promise<unknown> => {
    const text = typeof asked === 'string' ? asked : asked.text;
    limits.push(typeof asked === 'string' ? undefined : asked.query_timeout);
    sent.push(text);
    if (tenant instanceof Error) return Promise.reject(tenant);
    if (text === 'rollback' && rollbackFailure) return Promise.reject(rollbackFailure);
    if (text === 'commit') return Promise.resolve({ command: commitAnswer, rows: [] });
    if (text === CHECK) return Promise.resolve({ command: 'SELECT', rows: [state] });
    if (text.startsWith('select 1 / ')) {
      return commitRefusal
        ? Promise.reject(commitRefusal)
        : Promise.resolve([
            { command: 'SELECT', rows: [{ unchanged: 1 }] },
            { command: 'COMMIT', rows: [] },
          ]);
    }
    if (text.includes('; ')) {
      const given = /'app\.org_id', '([^']*)'/.exec(text)?.[1];
      return Promise.resolve([
        { command: 'START', rows: [] },
        { command: 'SELECT', rows: [state] },
        { command: 'SELECT', rows: [{ org_id: setBack ?? given }] },
      ]);
    }
    return Promise.resolve({ command: text.split(' ')[0]?.toUpperCase(), rowCount: 1, rows: [{ answer: 1 }] });
  };
  const client = {
    query,
    release: (how?: unknown) => {
      released.push(how);
    },
  };
  return { client: client as unknown as pg.PoolClient, sent, limits, released };
}

/** A stand-in pool that hands out the given connections in turn. */
function poolOf(...stands: Stand[]): { pool: pg.Pool; ended: () => boolean } {
  let ended = false;
  const queue = stands.map((each) => each.client);
  const pool = {
    options: { max: 3 },
    connect: () => {
      const next = queue.shift();
      return next === undefined ? Promise.reject(new Error('no connections left')) : Promise.resolve(next);
    },
    end: () => {
      ended = true;
      return Promise.resolve();
    },
  };
  return { pool: pool as unknown as pg.Pool, ended: () => ended };
}

function logger(): { capture: LogCapture; logger: ReturnType<typeof createLogger> } {
  const capture = new LogCapture();
  return { capture, logger: testLogger(capture) };
}

/** A database over the stand-in connections, `attempts` tries each. */
function databaseOf(attempts: number, log: ReturnType<typeof logger>, ...stands: Stand[]): Kysely<unknown> {
  return new Kysely<unknown>({ dialect: tenantCheckedDialect(poolOf(...stands).pool, log.logger, attempts) });
}

const one = (db: Kysely<unknown> | Transaction<unknown>) => sql`select 1 as answer`.execute(db);

describe('SEC-TEN-06 every connection is checked before its first statement', () => {
  it('runs the statement on a connection with no tenant, whether the setting is missing or empty', async () => {
    for (const tenant of [null, '']) {
      const clean = connection(tenant);
      const log = logger();
      expect((await one(databaseOf(3, log, clean))).rows).toEqual([{ answer: 1 }]);
      expect(clean.sent).toEqual([CHECK, 'select 1 as answer']);
      expect(clean.released).toEqual([undefined]);
      expect(log.capture.lines()).toEqual([]);
    }
  });

  it('closes a connection left with a tenant, logs it without the tenant, and uses the next', async () => {
    const poisoned = connection(ORG);
    const clean = connection(null);
    const log = logger();

    await one(databaseOf(3, log, poisoned, clean));
    expect(poisoned.sent).toEqual([CHECK]);
    expect(poisoned.released).toEqual([true]);
    expect(clean.sent).toEqual([CHECK, 'select 1 as answer']);
    expect(log.capture.lines()).toMatchObject([{ level: 'error', event: 'db.tenant.leftover_discarded', attempt: 1 }]);
    expect(log.capture.text).not.toContain(ORG);
  });

  it('gives up after the allowed number of tries', async () => {
    const tries = [connection(ORG), connection(ORG), connection(ORG)];

    await expect(one(databaseOf(2, logger(), ...tries))).rejects.toThrow(
      new TenantContextError('no sound connection after 2 tries'),
    );
    expect(tries.map((each) => each.released)).toEqual([[true], [true], []]);
  });

  it.each([
    ['a schema in front of pg_catalog', 'audit,pg_catalog,pg_temp'],
    ['a schema after it', 'pg_catalog,pg_temp,audit'],
    ['pg_temp moved in front, where it shadows type names', 'pg_temp,pg_catalog'],
    ['pg_temp dropped, which puts it in front again', 'pg_catalog'],
    ['the default path', '"$user", public'],
    ['nothing at all', ''],
    ['no setting', null],
    ['the same schemas written differently', 'pg_catalog, pg_temp'],
  ])('closes a connection whose search_path is %s, and uses the next', async (_case, searchPath) => {
    const poisoned = connection(null, { searchPath });
    const clean = connection(null);
    const log = logger();

    await one(databaseOf(3, log, poisoned, clean));
    expect(poisoned.released).toEqual([true]);
    expect(log.capture.lines()).toMatchObject([
      {
        level: 'error',
        event: 'db.tenant.leftover_discarded',
        attempt: 1,
        problem: expect.stringContaining('search_path') as unknown,
      },
    ]);
  });

  it('never echoes the schemas a poisoned search_path names', async () => {
    const log = logger();
    await one(databaseOf(3, log, connection(null, { searchPath: 'planted_schema, pg_catalog' }), connection(null)));
    expect(log.capture.text).not.toContain('planted_schema');
  });

  it('closes a connection whose check fails, and passes the error on', async () => {
    const failure = new Error('connection reset');
    const broken = connection(failure);

    await expect(one(databaseOf(3, logger(), broken))).rejects.toBe(failure);
    expect(broken.released).toEqual([true]);
  });

  it('checks a connection once, however many statements it then runs', async () => {
    const clean = connection(null);
    await databaseOf(3, logger(), clean)
      .connection()
      .execute(async (db) => {
        await one(db);
        await one(db);
      });
    expect(clean.sent).toEqual([CHECK, 'select 1 as answer', 'select 1 as answer']);
  });

  it('ends the pool at shutdown', async () => {
    const stand = poolOf(connection(null));
    const db = new Kysely<unknown>({ dialect: tenantCheckedDialect(stand.pool, logger().logger, 1) });
    // Kysely starts its driver at the first statement, and ends only one it started.
    await one(db);
    await db.destroy();
    expect(stand.ended()).toBe(true);
  });
});

/** withTenant's start: the check and the organisation with the limit, in one round trip. */
const tenantStart = (limit: boolean): string =>
  [
    'start transaction isolation level read committed',
    CHECK,
    `select pg_catalog.set_config('app.org_id', '${ORG}', true) as org_id${limit ? ", pg_catalog.set_config('statement_timeout', '10s', true) as statement_timeout" : ''}`,
  ].join('; ');

describe('4D2d P11: a transaction opens and commits with its checks, a round trip each', () => {
  it("opens withTenant's transaction with the check and the organisation, and commits it after reading it back", async () => {
    for (const limited of [false, true]) {
      const clean = connection(null);
      await withTenant(databaseOf(3, logger(), clean), ORG.toUpperCase(), (tx) => one(tx), { limited });
      expect(clean.sent).toEqual([
        tenantStart(limited),
        'select 1 as answer',
        `select 1 / (case when pg_catalog.lower(pg_catalog.current_setting('app.org_id', true)) is distinct from '${ORG}' then 0 else 1 end) as unchanged; commit`,
      ]);
      expect(clean.released).toEqual([undefined]);
    }
  });

  it('opens on the next connection when the first carries a tenant, and logs it', async () => {
    const poisoned = connection(ORG);
    const clean = connection(null);
    const log = logger();

    await withTenant(databaseOf(3, log, poisoned, clean), ORG, (tx) => one(tx));
    expect(poisoned.sent).toEqual([tenantStart(false)]);
    expect(poisoned.released).toEqual([true]);
    expect(clean.sent[0]).toBe(tenantStart(false));
    expect(log.capture.lines()).toMatchObject([{ event: 'db.tenant.leftover_discarded', attempt: 1 }]);
  });

  it("refuses the work when the start's read-back isn't the organisation, and closes the connection", async () => {
    for (const setBack of ['', '0199b000-0000-7000-8000-00000000000b']) {
      const odd = connection(null, { setBack });
      let ran = false;
      await expect(
        withTenant(databaseOf(3, logger(), odd), ORG, () => {
          ran = true;
          return Promise.resolve();
        }),
      ).rejects.toThrow(new TenantContextError("the organisation setting didn't take"));
      expect(ran).toBe(false);
      expect(odd.sent).toEqual([tenantStart(false)]);
      expect(odd.released).toEqual([true]);
    }
  });

  it("refuses the commit when the commit's read-back says the setting changed, and rolls back", async () => {
    const changed = connection(null, {
      commitRefusal: Object.assign(new Error('division by zero'), { code: '22012' }),
    });
    await expect(withTenant(databaseOf(3, logger(), changed), ORG, (tx) => one(tx))).rejects.toThrow(
      new TenantContextError('the organisation setting changed inside the transaction, so nothing it wrote is kept'),
    );
    expect(changed.sent.at(-1)).toBe('rollback');
    // The rollback was answered, so the connection is sound: given back, not closed.
    expect(changed.released).toEqual([undefined]);
  });

  it('passes on any other failure of the commit', async () => {
    const failure = Object.assign(new Error('could not serialize'), { code: '40001' });
    const failing = connection(null, { commitRefusal: failure });

    await expect(withTenant(databaseOf(3, logger(), failing), ORG, (tx) => one(tx))).rejects.toBe(failure);
  });

  it("opens a transaction begun inside withTenant's work as a plain one, with no organisation", async () => {
    const first = connection(null);
    const second = connection(null);
    const db = databaseOf(3, logger(), first, second);
    await withTenant(db, ORG, () => db.transaction().execute((tx) => one(tx)));
    expect(second.sent).toEqual([`begin; ${CHECK}`, 'select 1 as answer', 'commit']);
  });

  it('opens a limited transaction with the check and the limit alone, and commits it plainly', async () => {
    const clean = connection(null);
    await limitedTransaction(databaseOf(3, logger(), clean), (tx) => one(tx));
    expect(clean.sent).toEqual([
      `start transaction isolation level read committed; ${CHECK}; select pg_catalog.set_config('statement_timeout', '10s', true) as statement_timeout`,
      'select 1 as answer',
      'commit',
    ]);
  });
});

/** A database whose driver sends nothing anywhere: Kysely's own stand-in, each statement noted in `seen`. */
const elsewhere = (seen: string[] = []): Kysely<unknown> =>
  new Kysely<unknown>({
    log: (event) => {
      seen.push(event.query.sql);
    },
    dialect: {
      createAdapter: () => new PostgresAdapter(),
      createDriver: () => new DummyDriver(),
      createIntrospector: (db) => new PostgresIntrospector(db),
      createQueryCompiler: () => new PostgresQueryCompiler(),
    },
  });

describe('nothing is sent on a connection once its transaction has ended (DT6, kysely 0.29.10)', () => {
  it('drops the statements still queued when the work fails, so none runs after the rollback, on its own', async () => {
    const clean = connection(null);
    // Each answer takes a turn, as a real one does, so a statement could go out while the rollback is unanswered.
    const answer = clean.client.query.bind(clean.client) as (asked: Asked) => Promise<unknown>;
    clean.client.query = (async (asked: Asked) => {
      const given = answer(asked);
      await nextTurn();
      return given;
    }) as unknown as typeof clean.client.query;
    let given: Promise<unknown>[] = [];
    await expect(
      withTenant(databaseOf(3, logger(), clean), ORG, (tx) => {
        given = [one(tx), one(tx), one(tx)];
        return Promise.all([Promise.reject(new Error('the work failed')), ...given]);
      }),
    ).rejects.toThrow('the work failed');
    expect((await Promise.allSettled(given)).map(({ status }) => status)).toEqual([
      'fulfilled',
      'rejected',
      'rejected',
    ]);
    expect(clean.sent).toEqual([tenantStart(false), 'select 1 as answer', 'rollback']);
  });

  it('commits only behind every statement given, those the work never waited for too', async () => {
    const clean = connection(null);
    await limitedTransaction(databaseOf(3, logger(), clean), (tx) => {
      void one(tx);
      void one(tx);
      return Promise.resolve();
    });
    expect(clean.sent.slice(1)).toEqual(['select 1 as answer', 'select 1 as answer', 'commit']);
  });

  it('refuses a statement given once the commit is under way, as one from an afterCommit hook would be', async () => {
    const clean = connection(null);
    let late: Promise<unknown> | undefined;
    await withTenant(databaseOf(3, logger(), clean), ORG, async (tx) => {
      await afterCommit(tx, () => {
        late = one(tx);
        late.catch(() => undefined);
      });
    });
    await expect(late).rejects.toThrow('Transaction is already committing');
    expect(clean.sent.at(-1)).toMatch(/; commit$/);
  });
});

describe('a connection whose transaction was not seen to end is closed, never given back (DT6)', () => {
  const opened = [
    ['limitedTransaction', (db: Kysely<unknown>, work: Work) => limitedTransaction(db, work)],
    ['withTenant', (db: Kysely<unknown>, work: Work) => withTenant(db, ORG, work)],
  ] as const;
  type Work = (tx: Transaction<unknown>) => Promise<unknown>;

  it.each(opened)('%s: when the work fails on the handle of a transaction ended before', async (_name, open) => {
    const first = connection(null);
    const second = connection(null);
    const db = databaseOf(3, logger(), first, second);
    let ended: Transaction<unknown> | undefined;
    await open(db, (tx) => {
      ended = tx;
      return one(tx);
    });
    expect(first.released).toEqual([undefined]);

    await expect(
      open(db, async (tx) => {
        await one(tx);
        if (ended !== undefined) await one(ended);
      }),
    ).rejects.toThrow('Transaction is already committed');
    // Kysely takes the second for committed too, and sends no rollback: closing the connection is what ends it.
    expect(second.sent.at(-1)).toBe('select 1 as answer');
    expect(second.released).toEqual([true]);
  });

  it.each(opened)('%s: when its rollback fails, with no limit set on the answer', async (_name, open) => {
    const failing = connection(null, { rollbackFailure: new Error('the rollback was lost') });
    await expect(
      open(databaseOf(3, logger(), failing), () => Promise.reject(new Error('the work failed'))),
    ).rejects.toThrow('the rollback was lost');
    expect(failing.sent.at(-1)).toBe('rollback');
    expect(failing.released).toEqual([true]);
  });

  it('when its commit is lost and the rollback after it too', async () => {
    const lost = connection(null, {
      commitRefusal: new Error('the commit was lost'),
      rollbackFailure: new Error('the rollback was lost'),
    });
    await expect(withTenant(databaseOf(3, logger(), lost), ORG, (tx) => one(tx))).rejects.toThrow(
      'the rollback was lost',
    );
    expect(lost.released).toEqual([true]);
  });

  it.each([
    ['transaction', (own: Kysely<unknown>) => own.transaction().execute((tx) => one(tx))],
    ['read alone', (own: Kysely<unknown>) => readAloneOnOneTrip(own, sql`select 1 as answer`)],
  ] as const)('and no %s starts inside it on a connection held for several', async (_name, start) => {
    const before = connection(null);
    const held = connection(null);
    const db = databaseOf(3, logger(), before, held);
    let ended: Transaction<unknown> | undefined;
    await limitedTransaction(db, (tx) => {
      ended = tx;
      return one(tx);
    });
    await db.connection().execute(async (own) => {
      await expect(
        own.transaction().execute(async () => {
          if (ended !== undefined) await one(ended);
        }),
      ).rejects.toThrow('Transaction is already committed');
      const sent = held.sent.length;
      await expect(start(own)).rejects.toThrow('so none starts inside it');
      expect(held.sent).toHaveLength(sent);
    });
    expect(held.released).toEqual([true]);
  });

  it('but transactions that end and a read alone, one after another on a held connection, all run and it is given back', async () => {
    const held = connection(null);
    await databaseOf(3, logger(), held)
      .connection()
      .execute(async (own) => {
        await own.transaction().execute((tx) => one(tx));
        await expect(own.transaction().execute(() => Promise.reject(new Error('the work failed')))).rejects.toThrow(
          'the work failed',
        );
        expect(await readAloneOnOneTrip(own, sql`select 1 as answer`)).toEqual([{ answer: 1 }]);
        await own.transaction().execute((tx) => one(tx));
      });
    expect(held.sent.filter((text) => text === 'commit' || text === 'rollback')).toEqual([
      'commit',
      'rollback',
      'commit',
      'commit',
    ]);
    expect(held.released).toEqual([undefined]);
  });

  it('a commit answered as a rollback says so, runs nothing that waited, and gives the connection back', async () => {
    const undone = connection(null, { commitAnswer: 'ROLLBACK' });
    const waited = vi.fn();
    await expect(
      limitedTransaction(databaseOf(3, logger(), undone), async (tx) => {
        expect(await afterCommit(tx, waited)).toBe(true);
      }),
    ).rejects.toThrow('The transaction was rolled back, not committed');
    expect(waited).not.toHaveBeenCalled();
    expect(undone.released).toEqual([undefined]);
  });

  it.each(opened)('%s: but one rolled back cleanly is given back', async (_name, open) => {
    const clean = connection(null);
    await expect(
      open(databaseOf(3, logger(), clean), () => Promise.reject(new Error('the work failed'))),
    ).rejects.toThrow('the work failed');
    expect(clean.sent.at(-1)).toBe('rollback');
    expect(clean.released).toEqual([undefined]);
  });
});

describe('a limit on an answer, for a connection dead without a word (4D2e E6)', () => {
  it('reaches every trip of a transaction opened with one: the start, the statements and the commit', async () => {
    const clean = connection(null);
    await withTenant(databaseOf(3, logger(), clean), ORG, (tx) => one(tx), { limited: true, answeredWithinMs: 5000 });
    expect(clean.limits).toEqual([5000, 5000, 5000]);
  });

  it('reaches a limited transaction with no organisation too', async () => {
    const clean = connection(null);
    await limitedTransaction(databaseOf(3, logger(), clean), (tx) => one(tx), { answeredWithinMs: 5000 });
    expect(clean.limits).toEqual([5000, 5000, 5000]);
  });

  it('reaches the rollback of one that fails on its own', async () => {
    const clean = connection(null);
    await expect(
      withTenant(
        databaseOf(3, logger(), clean),
        ORG,
        async (tx) => {
          await one(tx);
          throw new Error('the work failed');
        },
        { limited: true, answeredWithinMs: 5000 },
      ),
    ).rejects.toThrow('the work failed');
    expect(clean.limits).toEqual([5000, 5000, 5000]);
    expect(clean.sent.at(-1)).toBe('rollback');
  });

  it('changes nothing for a transaction opened without one, as every request is', async () => {
    const clean = connection(null);
    await withTenant(databaseOf(3, logger(), clean), ORG, (tx) => one(tx));
    expect(clean.limits).toEqual([undefined, undefined, undefined]);
    const limited = connection(null);
    await limitedTransaction(databaseOf(3, logger(), limited), (tx) => one(tx));
    expect(limited.limits).toEqual([undefined, undefined, undefined]);
  });

  it('closes the connection whose commit went unanswered, not gives it back', async () => {
    const clean = connection(null, { commitRefusal: new Error('Query read timeout') });
    await expect(
      withTenant(databaseOf(3, logger(), clean), ORG, (tx) => one(tx), { limited: true, answeredWithinMs: 5000 }),
    ).rejects.toThrow('Query read timeout');
    expect(clean.released).toEqual([true]);
    expect(clean.sent.at(-1)).not.toBe('rollback');
  });
});

describe('a read alone on one trip (4D2e C5)', () => {
  const READ = 'select 1 as answer';
  const reading = (db: Kysely<unknown>) => readAloneOnOneTrip(db, sql`select 1 as answer`);

  /** The stand-in, its statements `fails` picks refused with `error`. */
  const failingAt = (stand: Stand, fails: (text: string) => boolean, error: Error): Stand => {
    const { query } = stand.client as unknown as { query: (asked: Asked) => Promise<unknown> };
    (stand.client as unknown as { query: unknown }).query = (asked: Asked) =>
      fails(textOf(asked)) ? Promise.reject(error) : query(asked);
    return stand;
  };

  it('writes the start, the read and the commit before any answer is read, in that order', async () => {
    const sent: string[] = [];
    const answer = Promise.withResolvers<undefined>();
    const client = {
      query: async (asked: Asked) => {
        const text = textOf(asked);
        sent.push(text);
        await answer.promise;
        return text.includes('; ')
          ? [{ rows: [] }, { rows: [{ org_id: null, search_path: PINNED }] }, { rows: [{}] }]
          : { command: 'SELECT', rows: text === READ ? [{ answer: 1 }] : [] };
      },
      release: () => undefined,
    };
    const stand = { client: client as unknown as pg.PoolClient, sent, limits: [], released: [] };

    const answered = reading(databaseOf(1, logger(), stand));
    // Nothing has been answered, and all three have gone.
    await vi.waitFor(() => {
      expect(sent).toHaveLength(3);
    });
    answer.resolve(undefined);

    expect(await answered).toEqual([{ answer: 1 }]);
    expect(sent).toEqual([
      `start transaction isolation level read committed read only; ${CHECK}; select pg_catalog.set_config('statement_timeout', '10s', true) as statement_timeout`,
      READ,
      'commit',
    ]);
  });

  /** A stand-in whose start sets the organisation `setting` reads back, and that answers every other statement as READ's. */
  const settingBack = (setting: string) => {
    const sent: string[] = [];
    const released: unknown[] = [];
    const client = {
      query: (asked: Asked) => {
        const text = textOf(asked);
        sent.push(text);
        return Promise.resolve(
          text.includes('; ')
            ? [{ rows: [] }, { rows: [{ org_id: null, search_path: PINNED }] }, { rows: [{ org_id: setting }] }]
            : { command: 'SELECT', rows: [{ answer: 1 }] },
        );
      },
      release: (closed?: boolean) => {
        released.push(closed);
      },
    };
    return { client: client as unknown as pg.PoolClient, sent, limits: [], released };
  };

  it('reads under an organisation, set with the start, its lock waits bounded first when asked, on the one trip (AG1)', async () => {
    const stand = settingBack(ORG);
    const read = readAloneOnOneTrip(databaseOf(1, logger(), stand), sql`select 1 as answer`, {
      orgId: ORG.toUpperCase(),
      lockWaitBounded: true,
    });

    expect(await read).toEqual([{ answer: 1 }]);
    expect(stand.sent).toHaveLength(4);
    expect(stand.sent[0]).toContain(`pg_catalog.set_config('app.org_id', '${ORG}', true) as org_id`);
    expect(stand.sent[1]).toContain("pg_catalog.set_config('lock_timeout', '5s', true)");
    expect(stand.sent.slice(2)).toEqual([READ, 'commit']);
  });

  it('refuses a read whose organisation setting didn’t take, its answer never used, and closes the connection', async () => {
    const stand = settingBack('0199a000-0000-7000-8000-0000000000ff');

    await expect(
      readAloneOnOneTrip(databaseOf(1, logger(), stand), sql`select 1 as answer`, { orgId: ORG }),
    ).rejects.toThrow(new TenantContextError("the organisation setting didn't take"));
    expect(stand.released).toEqual([true]);
    await expect(
      readAloneOnOneTrip(databaseOf(1, logger(), settingBack(ORG)), sql`select 1`, { orgId: 'not-an-id' }),
    ).rejects.toThrow(new TenantContextError('the organisation ID is not a UUID'));
  });

  it('closes a connection left with a tenant, using nothing it answered, and reads on the next', async () => {
    const poisoned = connection(ORG);
    const clean = connection(null);
    const log = logger();

    expect(await reading(databaseOf(3, log, poisoned, clean))).toEqual([{ answer: 1 }]);
    expect(poisoned.released).toEqual([true]);
    expect(clean.released).toEqual([undefined]);
    expect(log.capture.lines()).toMatchObject([{ level: 'error', event: 'db.tenant.leftover_discarded', attempt: 1 }]);
    expect(log.capture.text).not.toContain(ORG);
  });

  it('closes a connection whose search path was changed, the same way', async () => {
    const moved = connection(null, { searchPath: 'public' });
    const clean = connection(null);
    const log = logger();

    expect(await reading(databaseOf(3, log, moved, clean))).toEqual([{ answer: 1 }]);
    expect(moved.released).toEqual([true]);
    expect(log.capture.lines()).toMatchObject([{ event: 'db.tenant.leftover_discarded' }]);
  });

  it('gives up after the allowed tries, answering nothing', async () => {
    const tries = [connection(ORG), connection(ORG)];

    await expect(reading(databaseOf(2, logger(), ...tries))).rejects.toThrow(
      new TenantContextError('no sound connection after 2 tries'),
    );
  });

  it('closes a connection whose trip failed, and gives back the failure', async () => {
    const failed = connection(new Error('the connection dropped'));

    await expect(reading(databaseOf(3, logger(), failed))).rejects.toThrow('the connection dropped');
    expect(failed.released).toEqual([true]);
  });

  it('closes a connection whose read failed, giving back the failure', async () => {
    const refused = new Error('the read was refused');
    const stand = failingAt(connection(null), (text) => text === READ, refused);

    await expect(reading(databaseOf(3, logger(), stand))).rejects.toThrow(refused);
    expect(stand.released).toEqual([true]);
  });

  it('closes a connection whose start failed, whatever the read answered', async () => {
    const refused = new Error('the start was refused');
    const stand = failingAt(connection(null), (text) => text.startsWith('start'), refused);

    await expect(reading(databaseOf(3, logger(), stand))).rejects.toThrow(refused);
    expect(stand.released).toEqual([true]);
  });

  it('judges a poisoned connection before its failed commit: logged, closed, and read on the next', async () => {
    const poisoned = failingAt(
      connection(ORG),
      (text) => text === 'commit',
      new Error('the connection dropped at the commit'),
    );
    const log = logger();

    expect(await reading(databaseOf(3, log, poisoned, connection(null)))).toEqual([{ answer: 1 }]);
    expect(log.capture.lines()).toMatchObject([{ event: 'db.tenant.leftover_discarded', attempt: 1 }]);
  });

  it('closes a connection whose commit failed, answering nothing though the read answered', async () => {
    const dropped = new Error('the connection dropped at the commit');
    const stand = failingAt(connection(null), (text) => text === 'commit', dropped);

    await expect(reading(databaseOf(3, logger(), stand))).rejects.toThrow(dropped);
    expect(stand.released).toEqual([true]);
  });

  it('runs on no database createDatabase didn’t make: nothing would check its connection', async () => {
    await expect(reading(elsewhere())).rejects.toThrow(new TenantContextError('not a checked connection'));
  });
});

describe("a database createDatabase didn't make", () => {
  it('runs no tenant work, as it could not set the organisation', async () => {
    let ran = false;
    await expect(
      withTenant(elsewhere(), ORG, () => {
        ran = true;
        return Promise.resolve();
      }),
    ).rejects.toThrow(new TenantContextError("this database can't set an organisation"));
    expect(ran).toBe(false);
  });

  it('still runs a limited transaction, the limit set by a statement of its own', async () => {
    const seen: string[] = [];
    expect(await limitedTransaction(elsewhere(seen), () => Promise.resolve('read'))).toBe('read');
    expect(seen).toEqual(["select pg_catalog.set_config('statement_timeout', $1, true)"]);
  });
});

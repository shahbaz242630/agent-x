// ADR-005 §2, §4: tenant data is reached only inside withTenant. Every tenant
// table has forced row-level security with one policy, which lets a query see
// or write a row only when the row's org_id equals the `app.org_id` setting:
//
//   org_id = nullif(pg_catalog.current_setting('app.org_id', true), '')::uuid
//
// withTenant opens a transaction and sets `app.org_id` for that transaction
// only (set_config's third argument). The setting is gone at commit or
// rollback, so a pooled connection doesn't carry it to the next caller. With
// no setting, or an empty one, the policy matches no rows: it fails closed.
//
// SEC-TEN-06: a setting made for the whole session (by a bug or injected SQL
// inside the work, or before a connection was opened) would outlive the
// transaction. So every connection is checked when it is opened, and again
// each time it is taken from the pool, before its first statement. This is the
// only product file that names the setting (lint), and pg_catalog is named
// explicitly, so no other function called set_config can stand in.
//
// 4D2d P11: the checks travel with the statements they guard, a round trip
// fewer each. A transaction's start carries the connection's check and the
// organisation's setting with its read-back; its commit carries the read-back
// before commit, which refuses the commit in the database itself.
import { AsyncLocalStorage } from 'node:async_hooks';

import {
  type CompiledQuery,
  type DatabaseConnection,
  type Driver,
  type Kysely,
  PostgresDialect,
  type QueryExecutorProvider,
  type QueryResult,
  type RawBuilder,
  sql,
  type Transaction,
  type TransactionSettings,
} from 'kysely';
import pg from 'pg';

import type { Logger } from '../observability/index.ts';
import {
  createOrganisationShares,
  isAgentTraffic,
  OrganisationBusy,
  POOL_WAIT_WORDS,
  PoolWaitRanOut,
  type OrganisationShares,
} from './organisation-shares.ts';
import { UUID } from './patterns.ts';
import { PINNED_SEARCH_PATH_VALUE } from './search-path.ts';
import { timedPoolWait, timedTrip } from './statement-times.ts';

/**
 * The tenant policy's expression as `pg_get_expr` prints it back, which the
 * live schema guard (A3e-1b) compares every tenant table's policy with.
 *
 * It lives here because this is the one product file allowed to name the
 * setting (lint), and the policy is the other half of what withTenant sets:
 * the two have to say the same thing or the walls don't hold. How Postgres
 * prints it can differ between major versions, so schema-guard.db.test.ts
 * proves this is what the server really says on each version we support — a
 * future major that words it differently fails there, never silently.
 */
export const TENANT_POLICY_EXPRESSION =
  "(org_id = (NULLIF(current_setting('app.org_id'::text, true), ''::text))::uuid)";

export class TenantContextError extends Error {
  constructor(problem: string) {
    super(`Tenant context refused: ${problem}`);
    this.name = 'TenantContextError';
  }
}

/**
 * Open while withTenant's transaction runs, to refuse a second withTenant
 * inside it. Callbacks the work starts (a timer, say) inherit the scope, so it
 * is closed when the transaction ends: after that they may use withTenant.
 */
const insideTenant = new AsyncLocalStorage<{ open: boolean }>();

/**
 * The organisation withTenant set, in lower case, for each transaction it has
 * open (4D2d P1, decision 41). assertTenant compares with this instead of
 * asking the database each time; a transaction withTenant didn't open (or a
 * handle made from one, a different object) is still asked the database.
 */
const tenantOf = new WeakMap<object, string>();

/**
 * A transaction withTenant or limitedTransaction is about to open, which the
 * driver opens with its settings in the start's own round trip (4D2d P11). The
 * first transaction begun in its scope takes it, so one begun inside the work
 * (another connection's) opens as a plain one.
 */
interface Opening {
  /** The organisation, in lower case; none for a plain limited transaction, which is `limited`: an opening sets one or both. */
  readonly tenant: string | undefined;
  readonly limited: boolean;
  /** Outside the organisation's share of the connections, though an agent's request: its integrity hold and its activity row must not queue. */
  readonly unshared: boolean;
  /** The app's own limit on each statement's answer, for a connection dead without a word: closed, not given back. */
  readonly answeredWithinMs: number | undefined;
  taken: boolean;
}

const opening = new AsyncLocalStorage<Opening>();

/**
 * For a background job's connections, past which one is taken for dead without a word and closed (`answeredWithinMs`):
 * three times the database's own limit on a statement. Requests open their transactions with no such limit.
 */
export const JOB_ANSWER_WITHIN_MS = 30_000;

/**
 * Runs `work` in one READ COMMITTED transaction scoped to the organisation.
 * The orgId must come from the server (the authenticated principal or the
 * directory), never from the request (ADR-005 §5). It commits when `work`
 * resolves and rolls back when it throws. It can't be nested: a second
 * withTenant inside `work` would open another transaction on another
 * connection, committed separately, and under load every connection could
 * end up waiting on another. `limited`: every statement is limited as
 * limitStatements limits them, set with the organisation in one round trip
 * (4D2d P4). `unshared`: outside the organisation's share of the connections
 * (organisation-shares.ts) though an agent's request: for its integrity hold and activity row.
 */
export async function withTenant<Schema, Result>(
  db: Kysely<Schema>,
  orgId: string,
  work: (tx: Transaction<Schema>) => Promise<Result>,
  {
    limited = false,
    unshared = false,
    answeredWithinMs,
  }: { readonly limited?: boolean; readonly unshared?: boolean; readonly answeredWithinMs?: number } = {},
): Promise<Result> {
  // Checked before the transaction opens; the ID itself is never echoed.
  if (!UUID.test(orgId)) throw new TenantContextError('the organisation ID is not a UUID');
  if (insideTenant.getStore()?.open === true) {
    throw new TenantContextError('withTenant was called inside another withTenant; pass the transaction on instead');
  }
  const scope = { open: true };
  const tenant = orgId.toLowerCase();
  const asked: Opening = { tenant, limited, unshared, answeredWithinMs, taken: false };
  try {
    return await insideTenant.run(scope, () =>
      openedWith(db, asked, async (tx) => {
        // The driver set the organisation and read it back with the start (decision 41), and reads
        // it back again with the commit. Only createDatabase's driver does: with any other, nothing
        // would be walled to the organisation, so nothing runs.
        if (!asked.taken) throw new TenantContextError("this database can't set an organisation");
        tenantOf.set(tx, tenant);
        try {
          return await work(tx);
        } finally {
          tenantOf.delete(tx);
        }
      }),
    );
  } finally {
    scope.open = false;
  }
}

/**
 * Runs `work` in one READ COMMITTED transaction with no organisation, each
 * statement limited as limitStatements limits them, set with the start in one
 * round trip (4D2d P11): a read across organisations, such as the directory's.
 */
export function limitedTransaction<Schema, Result>(
  db: Kysely<Schema>,
  work: (tx: Transaction<Schema>) => Promise<Result>,
  { answeredWithinMs }: { readonly answeredWithinMs?: number } = {},
): Promise<Result> {
  const asked: Opening = { tenant: undefined, limited: true, unshared: true, answeredWithinMs, taken: false };
  return openedWith(db, asked, async (tx) => {
    // Another driver: the limit in a round trip of its own.
    if (!asked.taken) await limitStatements(tx);
    return work(tx);
  });
}

/**
 * One READ COMMITTED transaction, opened with `asked`. READ COMMITTED is
 * Postgres's default, but the default can be changed per server, database or
 * role; the locking rules in ADR-006 rely on it.
 */
function openedWith<Schema, Result>(
  db: Kysely<Schema>,
  asked: Opening,
  work: (tx: Transaction<Schema>) => Promise<Result>,
): Promise<Result> {
  return opening.run(asked, () => db.transaction().setIsolationLevel('read committed').execute(work));
}

/**
 * Refuses unless the transaction carries this organisation as its tenant,
 * which only withTenant sets (lint keeps the setting's name in this file).
 * Row security shows another tenant's rows as no rows at all, so work that
 * only reads, such as checking an audit chain, would take a wrong tenant's
 * view for an empty record.
 *
 * Inside a transaction withTenant opened, it compares with what withTenant
 * set, with no round trip: withTenant reads the setting back at the start and
 * again before commit (decision 41), so a setting changed and put back in
 * between goes unseen here. Any other transaction is asked.
 */
export async function assertTenant<Schema>(tx: Transaction<Schema>, orgId: string): Promise<void> {
  const tenant = tenantOf.get(tx) ?? (await settingOf(tx));
  if (!UUID.test(orgId) || !sameTenant(tenant, orgId.toLowerCase())) {
    throw new TenantContextError("the transaction isn't withTenant's for this organisation");
  }
}

/**
 * The organisation the transaction is withTenant's for, in lower case, or
 * undefined in any other: for a read that must know which chain it checks
 * (the audit trail's eventsSinceChecked) without being told.
 */
export async function tenantOfTransaction<Schema>(tx: Transaction<Schema>): Promise<string | undefined> {
  const tenant = tenantOf.get(tx) ?? (await settingOf(tx));
  return UUID.test(tenant) ? tenant.toLowerCase() : undefined;
}

/** The transaction's organisation setting as the database holds it, or '' for none. */
async function settingOf<Schema>(tx: Transaction<Schema>): Promise<string> {
  const { rows } = await sql<{ org_id: string | null }>`
    select pg_catalog.current_setting('app.org_id', true) as org_id
  `.execute(tx);
  return rows[0]?.org_id ?? '';
}

/** Whether a setting names the organisation, given in lower case. */
function sameTenant(setting: string | null | undefined, tenant: string): boolean {
  return (setting ?? '').toLowerCase() === tenant;
}

/** The longest a request's statement runs: a hung read gives its connection back, and the request fails rather than hangs. */
export const STATEMENT_SECONDS = 10;
const STATEMENT_TIMEOUT = `${String(STATEMENT_SECONDS)}s`;

/**
 * Limits every later statement of the transaction to STATEMENT_SECONDS, a wait
 * for a lock included, until the transaction ends: what a request's work sets
 * first, so the app layer needs no SQL of its own. withTenant's `limited`
 * sets the same with the organisation, and limitedTransaction with the start.
 */
export async function limitStatements<Schema>(tx: Transaction<Schema>): Promise<void> {
  await sql`select pg_catalog.set_config('statement_timeout', ${STATEMENT_TIMEOUT}, true)`.execute(tx);
}

/**
 * Limits every later statement of the transaction, and its wait for a lock, to
 * these milliseconds, shorter than limitStatements: for work a caller gives a
 * deadline of its own, which cancels nothing (the jobs' lease, 0068).
 */
export async function limitStatementsTo<Schema>(
  tx: Transaction<Schema>,
  { statementMs, lockMs }: { readonly statementMs: number; readonly lockMs: number },
): Promise<void> {
  await sql`select pg_catalog.set_config('statement_timeout', ${String(statementMs)}, true),
                   pg_catalog.set_config('lock_timeout', ${String(lockMs)}, true)`.execute(tx);
}

/**
 * Runs `work` in the caller's transaction inside a savepoint named `name`, its statements and lock waits limited to
 * these milliseconds for it alone, the transaction's own limits put back after either way. A failure rolls back to the
 * savepoint alone and is thrown, the transaction still usable: for a step that must never undo what came before it (a
 * hold's mark). On success the savepoint is left for the commit to end, a trip fewer. Never nested: an inner call
 * overwrites the saved limits, so the outer one would put back the inner bounds.
 */
export async function inBoundedSavepoint<Schema, Result>(
  tx: Transaction<Schema>,
  name: string,
  { statementMs, lockMs }: { readonly statementMs: number; readonly lockMs: number },
  work: () => Promise<Result>,
): Promise<Result> {
  const savepoint = sql.id(name);
  // The transaction's own limits kept in settings of this transaction, outside the savepoint, to be put back from.
  await sql`select pg_catalog.set_config('agentx.was_lock_timeout', pg_catalog.current_setting('lock_timeout'), true),
    pg_catalog.set_config('agentx.was_statement_timeout', pg_catalog.current_setting('statement_timeout'), true)`.execute(
    tx,
  );
  await sql`savepoint ${savepoint}`.execute(tx);
  try {
    await limitStatementsTo(tx, { statementMs, lockMs });
    return await work();
  } catch (error) {
    await sql`rollback to savepoint ${savepoint}`.execute(tx);
    throw error;
  } finally {
    await sql`select
      pg_catalog.set_config('statement_timeout', pg_catalog.current_setting('agentx.was_statement_timeout'), true),
      pg_catalog.set_config('lock_timeout', pg_catalog.current_setting('agentx.was_lock_timeout'), true)`.execute(tx);
  }
}

/**
 * Raises the idle limit (database.ts) for this transaction alone, to past a load
 * phase, for the load test's stuck organisation, which holds its rows open for a
 * whole phase on purpose, and for nothing in the product. Still a limit: a hung
 * run must not hold back dead rows' clean-up for ever. 60 minutes: Stage G's
 * neighbours step holds for 20 and more (S179: at 15 the hold ended mid-step).
 */
export async function holdOpenOnPurpose<Schema>(tx: Transaction<Schema>): Promise<void> {
  await sql`select pg_catalog.set_config('idle_in_transaction_session_timeout', '60min', true)`.execute(tx);
}

/**
 * An expression that bounds how long the rest of the transaction waits for a
 * lock to 5 seconds, unless a shorter limit is set already, which is kept
 * (Postgres's `0` is no limit at all): set for the transaction alone, as SET
 * LOCAL sets it, inside a statement of the caller's (an idempotency claim's,
 * 4D2d P8). Its own value is never read.
 */
export function lockWaitBounded(): RawBuilder<unknown> {
  return sql`case when (pg_catalog.current_setting('lock_timeout')::interval = interval '0'
      or pg_catalog.current_setting('lock_timeout')::interval > interval '5 seconds') is not false
    then pg_catalog.set_config('lock_timeout', '5s', true) end`;
}

/** A lock's name, `agentx.<scope>:<id>…` with the IDs in lower case, so every taker of one lock names it alike. */
export const lockName = (scope: string, ...ids: readonly string[]): string =>
  `agentx.${scope}:${ids.map((id) => id.toLowerCase()).join(':')}`;

/**
 * Takes the lock lockName names until the transaction ends, waiting while
 * another transaction holds it: what serialises work no one row stands for,
 * such as two adds taking the last of a day's budget (ADR-006 §6).
 */
export async function holdTransactionLock<Schema>(
  tx: Transaction<Schema>,
  scope: string,
  ...ids: readonly string[]
): Promise<void> {
  const name = lockName(scope, ...ids);
  await sql`select pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(${name}, 0))`.execute(tx);
}

/** Every decision's side of the lock a freeze or a policy change takes (ADR-006 level 1a). */
export const ORGANISATION_BRAKE = 'organisation-brake';
/** Every decision and key check's side of the lock a change to an agent, its keys or its mandates takes (level 1b). */
export const AGENT_BRAKE = 'agent-brake';
/** Every decision's side of the lock a change to the funding source it names takes (level 1c). */
export const SOURCE_BRAKE = 'source-brake';
/**
 * The longest a brake waits for each lock. Past a statement's limit, as that is how long one inside can really take:
 * a decision queued behind another for a stuck supplier's row waits its 5 s for the row's queue, then 5 s more on its
 * holder, each wait timed alone (measured, S168: at 8 s a freeze behind them failed every time). New ones line up
 * behind the brake from its first moment, so what it waits for is only those already inside. It doesn't cover the
 * longest one inside: a decision can also wait on its agent's new zone (a first decision's), its month's and the chain
 * head's locks while it holds the shared side, each up to its own bound. Then the stop answers busy, honestly, with nothing changed, and pressing it again usually lands.
 */
const BRAKE_WAIT_SECONDS = STATEMENT_SECONDS + 2;
const BRAKE_WAIT = `${String(BRAKE_WAIT_SECONDS)}s`;
/** A brake's own limit on a statement, past its wait, so that the wait runs out as a lock's. */
const BRAKE_STATEMENT = `${String(BRAKE_WAIT_SECONDS + 3)}s`;
/** A stop's bound on its waits, in a statement of their own. */
const STOP_WAITS = sql`select pg_catalog.set_config('lock_timeout', ${BRAKE_WAIT}, true),
  pg_catalog.set_config('statement_timeout', ${BRAKE_STATEMENT}, true)`;
/**
 * A routine change's bound on its waits (a policy, a draft, a consent choice): under a decision's 5 s, so that decisions
 * queued behind it outlast it and go on, and one change can't turn away a whole organisation's or agent's traffic.
 */
const ROUTINE_WAITS = sql`select pg_catalog.set_config('lock_timeout', '3s', true)`;

/**
 * The shared side of a brake, a statement of its own ahead of what it guards, so that the read behind it takes its
 * snapshot only once the wait is over (S157). Why a brake and not the row's own lock: a row's FOR SHARE doesn't queue
 * behind a waiting FOR NO KEY UPDATE while its holders only hold locks, so a stream of them starves it, each new holder
 * restarting its wait; an advisory lock honours whoever waits first. Takes no transaction ID.
 */
export const brakeShared = (scope: string, ...ids: readonly string[]): RawBuilder<unknown> =>
  sql`select pg_catalog.pg_advisory_xact_lock_shared(pg_catalog.hashtextextended(${lockName(scope, ...ids)}, 0))`;

/**
 * Holds the exclusive side of the brake `name` gives for the rest of the transaction: new takers of its shared side
 * line up behind it, those inside drain. Its wait is bounded to BRAKE_WAIT_SECONDS, as is every lock's after it here, on
 * the lock's own trip. That is a wait's bound and not the brake's whole: a statement behind it is held to BRAKE_STATEMENT.
 * First in a transaction, its key's claim and that brake's own alone before it: it never waits holding a row.
 */
export async function holdBrakeNamed<Schema>(
  tx: Transaction<Schema>,
  name: RawBuilder<unknown> | string,
  waits: RawBuilder<unknown> = STOP_WAITS,
): Promise<void> {
  await sendTogether(tx, [
    waits,
    sql`select pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(${name}, 0))`,
  ]);
}

/** holdBrakeNamed for a routine change: its waits, and its brake's, are ROUTINE_WAITS'. */
export const holdRoutineBrakeNamed = <Schema>(
  tx: Transaction<Schema>,
  name: RawBuilder<unknown> | string,
): Promise<void> => holdBrakeNamed(tx, name, ROUTINE_WAITS);

/** holdBrakeNamed for a brake named by its scope and IDs. */
export const holdBrake = <Schema>(tx: Transaction<Schema>, scope: string, ...ids: readonly string[]): Promise<void> =>
  holdBrakeNamed(tx, lockName(scope, ...ids));

/**
 * Several brakes of one scope, in the order given (ADR-006 §6: member removal alone holds more than one), their waits
 * together bounded to one brake's BRAKE_WAIT_SECONDS: each waits only what the ones before it left (AG4, S202), so a
 * removal across many busy agents answers busy as soon as one stop would, not a brake's wait per agent later. The
 * last statement puts a stop's own bounds back for what follows.
 */
export async function holdBrakesWithin<Schema>(
  tx: Transaction<Schema>,
  scope: string,
  each: readonly (readonly string[])[],
): Promise<void> {
  if (each.length === 0) return;
  const ends = performance.now() + BRAKE_WAIT_SECONDS * 1000;
  for (const ids of each) {
    const left = `${String(Math.max(1, Math.floor(ends - performance.now())))}ms`;
    await holdBrakeNamed(
      tx,
      lockName(scope, ...ids),
      sql`select pg_catalog.set_config('lock_timeout', ${left}, true),
        pg_catalog.set_config('statement_timeout', ${BRAKE_STATEMENT}, true)`,
    );
  }
  await STOP_WAITS.execute(tx);
}

/**
 * A statement of its own that bounds the rest of the transaction's waits as a claim's does, for one with no claim:
 * so a read behind a brake waiting is told busy, not cut off by a statement's limit.
 */
export const lockWaitBoundedAlone = (): RawBuilder<unknown> => sql`select ${lockWaitBounded()}`;

/**
 * What a connection must carry before any work runs on it: no tenant, and the
 * `search_path` the startup packet pinned. Both come back from one statement,
 * so checking the second costs no extra round trip on a pooled connection.
 */
interface ConnectionState {
  /** Its `app.org_id` setting, or '' for none. */
  readonly tenant: string;
  /** Its `search_path`, which the startup packet pins to PINNED_SEARCH_PATH_VALUE. */
  readonly searchPath: string;
}

/** Both settings in one statement, so the search_path costs no extra round trip. */
const CONNECTION_STATE =
  "select pg_catalog.current_setting('app.org_id', true) as org_id, pg_catalog.current_setting('search_path', true) as search_path";

/** A state row as the database gave it. */
type StateRow = { org_id?: string | null; search_path?: string | null } | undefined;

function stateFrom(row: StateRow): ConnectionState {
  return { tenant: row?.org_id ?? '', searchPath: row?.search_path ?? '' };
}

async function stateOf(client: pg.ClientBase): Promise<ConnectionState> {
  const { rows } = await client.query<{ org_id: string | null; search_path: string | null }>(CONNECTION_STATE);
  return stateFrom(rows[0]);
}

/**
 * The reason a connection can't be used, or undefined when it is sound.
 *
 * A connection must start with no tenant. One could arrive with a tenant
 * already set, by PGOPTIONS in the environment or by ALTER ROLE or ALTER
 * DATABASE … SET, which points at tampering or a bad setting.
 *
 * Its search_path must be the pinned one, exactly (A3e). The startup packet's
 * setting beats a setting on the database or the role, so this holds unless the
 * pin was dropped from poolConfig or something in the session changed it — and
 * with any other schema in front of pg_catalog, a planted function or operator
 * could stand in for one of Postgres's own, which is how canonical text (and
 * so a state seal) could be made to read alike for two different values.
 *
 * Compared whole rather than by parts: a path that merely *contains* pg_catalog
 * would pass while another schema sat in front of it, and `pg_temp` must keep
 * its place at the end (search-path.ts says why).
 */
function unusable({ tenant, searchPath }: ConnectionState): string | undefined {
  if (tenant !== '') {
    return 'it already carries an organisation (from PGOPTIONS, or ALTER ROLE or ALTER DATABASE ... SET)';
  }
  if (searchPath !== PINNED_SEARCH_PATH_VALUE) {
    // The path itself is not echoed: it names schemas, and the line is enough to find it.
    return `its search_path is not the pinned ${PINNED_SEARCH_PATH_VALUE}`;
  }
  return undefined;
}

/**
 * A new connection must be sound before anything runs on it. The pool runs
 * this on each new connection and closes the connection if it throws.
 */
export async function refuseTenantPreset(client: pg.ClientBase): Promise<void> {
  const problem = unusable(await stateOf(client));
  if (problem !== undefined) {
    throw new TenantContextError(`a new database connection is refused: ${problem}, so it is closed unused`);
  }
}

/**
 * The SQLSTATE the commit's read-back raises (division_by_zero), so the
 * driver knows its refusal: nothing else in the commit's round trip divides.
 */
const TENANT_CHANGED = '22012';

/**
 * The read-back before commit, in the commit's own round trip: it raises when
 * the setting no longer names the organisation, so the commit after it never
 * runs and the transaction is rolled back. The ID is written into the text
 * (a round trip of several statements takes no parameters). A plain select,
 * not a DO block: pg_stat_statements folds its constants into one entry,
 * where a DO block would keep one an organisation (P11 review). The setting
 * is read at run time, so the planner can't divide early.
 */
function stillTenant(tenant: string): string {
  return `select 1 / (case when pg_catalog.lower(pg_catalog.current_setting('app.org_id', true)) is distinct from '${written(tenant)}' then 0 else 1 end) as unchanged`;
}

/** What the start sets with it, in a statement of its own: the organisation, the statements' limit, or both. */
function startSettings({ tenant, limited }: Pick<Opening, 'tenant' | 'limited'>): string {
  const settings = [
    ...(tenant === undefined ? [] : [`pg_catalog.set_config('app.org_id', '${written(tenant)}', true) as org_id`]),
    ...(limited
      ? [`pg_catalog.set_config('statement_timeout', '${STATEMENT_TIMEOUT}', true) as statement_timeout`]
      : []),
  ];
  return `select ${settings.join(', ')}`;
}

/**
 * The organisation's ID to write into a statement's text: a UUID in lower
 * case, which nothing can break out of. Only withTenant's checked ID reaches
 * here; checked again, as text is no parameter.
 */
function written(tenant: string): string {
  if (!UUID.test(tenant) || tenant !== tenant.toLowerCase()) throw new TenantContextError('not a UUID in lower case');
  return tenant;
}

/** A trip with the app's own limit on its answer. The types leave out pg's `query_timeout`, on a statement or a connection alike. */
const underLimit = (text: string, values: unknown[] | undefined, within: number | undefined): pg.QueryConfig =>
  ({ text, values, query_timeout: within }) as pg.QueryConfig;

/** A transaction's start, as Kysely's own driver writes it. */
function startOf({ isolationLevel, accessMode }: TransactionSettings): string {
  if (isolationLevel === undefined && accessMode === undefined) return 'begin';
  return [
    'start transaction',
    ...(isolationLevel === undefined ? [] : [`isolation level ${isolationLevel}`]),
    ...(accessMode === undefined ? [] : [accessMode]),
  ].join(' ');
}

/**
 * The start, with the connection's check and the opening's settings, in one text. Several statements take the
 * simple protocol, which answers each in turn: the start, the check (answers[1]), the settings (answers[2]).
 */
function startSent(
  client: pg.PoolClient,
  settings: TransactionSettings,
  asked: Pick<Opening, 'tenant' | 'limited'> | undefined,
  answeredWithinMs?: number,
): Promise<pg.QueryResult[]> {
  const statements = [startOf(settings), CONNECTION_STATE, ...(asked === undefined ? [] : [startSettings(asked)])];
  // eslint-disable-next-line agentx/no-string-built-sql -- partner S162: fixed text but for the organisation's ID, a lower-case UUID checked by written().
  return client.query(underLimit(statements.join('; '), undefined, answeredWithinMs)) as unknown as Promise<
    pg.QueryResult[]
  >;
}

/** What a query answered, as Kysely's own driver gives it back. */
function resultOf<R>(result: pg.QueryResult): QueryResult<R> {
  const rows = result.rows as R[];
  return ['INSERT', 'UPDATE', 'DELETE', 'MERGE'].includes(result.command)
    ? { numAffectedRows: BigInt(result.rowCount ?? 0), rows }
    : { rows };
}

/**
 * Any rollback a statement's text names (or ABORT, its other name): a savepoint's undoes part of the transaction, which
 * afterCommit must know. Matched anywhere in the text, so a word in a literal counts too: wider is only safer.
 */
const UNDOING = /\b(?:rollback|abort)\b/i;

const READ_ALONE: TransactionSettings = { isolationLevel: 'read committed', accessMode: 'read only' };

/** The opening the first transaction begun in its scope takes, or none. */
function taken(): Opening | undefined {
  const asked = opening.getStore();
  if (asked === undefined || asked.taken) return undefined;
  asked.taken = true;
  return asked;
}

/**
 * A pool connection that is checked before its first statement: with the
 * start, when that is a transaction's. One that carries a tenant or a changed
 * search_path was given a session-wide setting by an earlier caller, which is
 * a bug or an attack: it is closed (so any other session settings go with
 * it), the event is logged, and another connection is taken. New connections
 * are checked on opening, so after at most `attempts` tries one is sound, or
 * the pool is failing and the error says so.
 */
class CheckedConnection implements DatabaseConnection {
  readonly #pool: pg.Pool;
  readonly #logger: Logger;
  readonly #attempts: number;
  #client: pg.PoolClient | undefined;
  #checked = false;
  /** Closed rather than given back at release: a check failed on it, or its start did. */
  #broken = false;
  /** The organisation of the transaction open on it, to read back with the commit. */
  #tenant: string | undefined;
  /** Gives back the organisation's share of the connections this one came from, if it did. */
  readonly #leaveShare: () => void;
  /** The opening's limit on an answer, in its transaction. */
  #answeredWithinMs: number | undefined;
  /** What runs once the open transaction commits (afterCommit), each with `#undoing` as it was when given. */
  #onCommit: { readonly run: () => void; readonly undoing: number }[] = [];
  /** Whether a transaction is open on it, begun and not yet ended. */
  #inTransaction = false;
  /**
   * Whether the server may still hold a transaction open on it: from the start until a commit or a rollback is answered.
   * Never given back so (DT6): Kysely sends no rollback for work failed by an ended transaction's handle, and a
   * rollback's own trip can fail. Closing it is what ends the transaction, its locks with it.
   */
  #unended = false;
  /** How many statements sent on this connection could undo part of a transaction (any `rollback`: a savepoint's). */
  #undoing = 0;

  constructor(pool: pg.Pool, logger: Logger, attempts: number, client: pg.PoolClient, leaveShare: () => void) {
    this.#pool = pool;
    this.#logger = logger;
    this.#attempts = attempts;
    this.#client = client;
    this.#leaveShare = leaveShare;
  }

  async executeQuery<R>(query: CompiledQuery): Promise<QueryResult<R>> {
    if (!this.#checked) {
      await this.#sound(async (client) => ({ problem: unusable(await stateOf(client)), value: undefined }));
    }
    return resultOf<R>(await timedTrip(() => this.#written(query)));
  }

  /**
   * One read in a read-only transaction of its own, on one trip (4D2e C5): the start with the connection's check and
   * the statements' limit, the read with its values bound, and the commit, all written before any answer is read.
   * The commit goes without waiting to see the check's answer, which sendTogether's rule forbids for a transaction
   * that writes: this one can't, so its commit keeps nothing. The check is judged first, whatever the read answered:
   * a connection that fails it is closed and logged, its answer or failure never used, and the read goes again on the
   * next. A read that fails on a sound one has the commit answered as a rollback, and its failure is what comes back,
   * on a connection then closed. `tenant`: read under that organisation's wall, set with the start, and its read-back
   * judged after the trip: one that didn't take is refused, the answer never used (nothing was written to keep).
   */
  async readAlone<R>(query: CompiledQuery<R>, { tenant, first }: ReadAloneUnder = {}): Promise<QueryResult<R>> {
    this.#refuseInsideUnended();
    const read = await this.#sound(async (client) => {
      const [started, , answered, ended] = await Promise.allSettled([
        startSent(client, READ_ALONE, { tenant, limited: true }),
        first === undefined ? undefined : this.#written(first),
        this.#written(query),
        client.query('commit'),
      ]);
      if (started.status === 'rejected') throw started.reason;
      const problem = unusable(stateFrom(started.value[1]?.rows[0] as StateRow));
      if (problem === undefined && ended.status === 'rejected') throw ended.reason;
      const setting = (started.value[2]?.rows[0] as StateRow)?.org_id;
      if (problem === undefined && tenant !== undefined && !sameTenant(setting, tenant)) {
        throw new TenantContextError("the organisation setting didn't take");
      }
      return { problem, value: answered };
    });
    if (read.status === 'rejected') {
      this.#broken = true;
      throw read.reason;
    }
    return resultOf<R>(read.value);
  }

  /**
   * The statements in order, on one trip: each is written before any answer is
   * read. One that fails fails those behind it, and its failure is what comes back:
   * so in a transaction only, whose start checked this connection. Outside one, a
   * failure would leave those before it kept and those behind it still to answer.
   */
  async executeTogether(queries: readonly CompiledQuery[]): Promise<QueryResult<unknown>[]> {
    if (!this.#checked) throw new TenantContextError('statements go together only inside a transaction');
    const answers = await timedTrip(() => Promise.all(queries.map((query) => this.#written(query))));
    return answers.map((answer) => resultOf<unknown>(answer));
  }

  streamQuery<R>(): AsyncIterableIterator<QueryResult<R>> {
    throw new Error('streaming is not used');
  }

  /**
   * Refuses a transaction, a read alone's too, inside one not seen to end, on one held connection (`connection()`):
   * Postgres would only warn, and this one's commit would keep the other's writes. A caller holding a connection must
   * send nothing more on it once a transaction on it has failed: a plain statement can't be told from the transaction's
   * own here, so it isn't refused, and would run inside whatever was left open.
   */
  #refuseInsideUnended(): void {
    if (!this.#unended) return;
    this.#broken = true;
    throw new Error('The transaction before this one on the connection was not seen to end, so none starts inside it');
  }

  /** The start, with the connection's check and the opening's settings, in one round trip. */
  async begin(settings: TransactionSettings, asked: Opening | undefined): Promise<void> {
    this.#refuseInsideUnended();
    this.#answeredWithinMs = asked?.answeredWithinMs;
    this.#onCommit = [];
    this.#inTransaction = true;
    this.#unended = true;
    const set = await this.#sound(async (client) => {
      const answers = await startSent(client, settings, asked, asked?.answeredWithinMs);
      // A connection closed for its state ends the transaction just begun on it.
      return { problem: unusable(stateFrom(answers[1]?.rows[0] as StateRow)), value: answers[2]?.rows[0] as StateRow };
    });
    if (asked?.tenant === undefined) return;
    // The read-back at the start (decision 41). It can't differ today (the setting has no check hook).
    if (!sameTenant(set?.org_id, asked.tenant)) {
      this.#broken = true;
      throw new TenantContextError("the organisation setting didn't take");
    }
    this.#tenant = asked.tenant;
  }

  /** The commit, after the read-back before it when an organisation was set, in one round trip. */
  async commit(): Promise<void> {
    const tenant = this.#tenant;
    this.#tenant = undefined;
    const waiting = this.#onCommit;
    this.#onCommit = [];
    this.#inTransaction = false;
    if (tenant === undefined) {
      this.#committed(await timedTrip(() => this.#trip('commit'), 'commit'), waiting);
      return;
    }
    try {
      this.#committed(await timedTrip(() => this.#trip(`${stillTenant(tenant)}; commit`), 'commit'), waiting);
    } catch (error) {
      // Changed and put back in between is not seen here; row security still walls each statement to the setting it ran under.
      if (error instanceof Error && (error as { code?: unknown }).code === TENANT_CHANGED) {
        throw new TenantContextError(
          'the organisation setting changed inside the transaction, so nothing it wrote is kept',
        );
      }
      throw error;
    }
  }

  /**
   * Runs `run` once the open transaction commits (afterCommit), unless a statement that could undo part of it is sent
   * from here on. Says whether it is kept: only inside a transaction this connection began.
   */
  onCommit(run: () => void): boolean {
    if (!this.#inTransaction) return false;
    this.#onCommit.push({ run, undoing: this.#undoing });
    return true;
  }

  /**
   * After the commit's trip: thrown where the server didn't answer COMMIT (a transaction a failed statement aborted
   * answers ROLLBACK, with no error), so a caller whose work swallowed that failure isn't told it was kept. Then what
   * was waiting runs, where nothing that could undo part of it was sent since it was given. One that throws is said,
   * never thrown: the transaction is committed whatever it does.
   */
  #committed(answer: pg.QueryResult | pg.QueryResult[], waiting: readonly { run: () => void; undoing: number }[]) {
    this.#unended = false;
    const last = Array.isArray(answer) ? answer.at(-1) : answer;
    if (last?.command !== 'COMMIT') {
      throw new Error('The transaction was rolled back, not committed: a statement in it failed, so nothing is kept');
    }
    for (const { run, undoing } of waiting) {
      if (undoing !== this.#undoing) continue;
      try {
        run();
      } catch (error) {
        this.#logger.error('db.after_commit_failed', { err: error });
      }
    }
  }

  async rollback(): Promise<void> {
    this.#tenant = undefined;
    this.#onCommit = [];
    this.#inTransaction = false;
    // Gone unanswered: it would wait as long again behind that statement. Closing it rolls back.
    if (this.#broken) return;
    await timedTrip(() => this.#trip('rollback'));
    this.#unended = false;
  }

  release(): void {
    const client = this.#client;
    this.#client = undefined;
    try {
      client?.release(this.#broken || this.#unended ? true : undefined);
    } finally {
      this.#leaveShare();
    }
  }

  #written(query: CompiledQuery): Promise<pg.QueryResult> {
    return this.#trip(query.sql, [...query.parameters]);
  }

  /**
   * One trip of the transaction, under the opening's limit on its answer if it has one. pg gives up on the answer and
   * leaves the statement running, so a connection that went unanswered is closed, never given back.
   */
  #trip(text: string, values?: unknown[]): Promise<pg.QueryResult> {
    const client = this.#taken();
    const within = this.#answeredWithinMs;
    // Counted before it is sent, so one that fails counts too: what was waiting for the commit never runs after it.
    if (UNDOING.test(text)) this.#undoing += 1;
    // eslint-disable-next-line agentx/no-string-built-sql -- fixed text, or Kysely's compiled query with its values bound as parameters: what Kysely's own driver sends, with the opening's limit where it has one.
    const answer = client.query(underLimit(text, values, within));
    if (within === undefined) return answer;
    return answer.catch((error: unknown) => {
      this.#broken = true;
      throw error;
    });
  }

  #taken(): pg.PoolClient {
    if (this.#client === undefined) throw new TenantContextError('the connection was already given back');
    return this.#client;
  }

  /**
   * Runs `trip`, which checks the connection, until one is sound: one that
   * isn't is closed, logged and replaced. A trip that fails closes it too.
   */
  async #sound<T>(trip: (client: pg.PoolClient) => Promise<{ problem: string | undefined; value: T }>): Promise<T> {
    for (let attempt = 1; attempt <= this.#attempts; attempt += 1) {
      let answer: { problem: string | undefined; value: T };
      try {
        answer = await timedTrip(() => trip(this.#taken()));
      } catch (error) {
        this.#broken = true;
        throw error;
      }
      if (answer.problem === undefined) {
        this.#checked = true;
        return answer.value;
      }
      this.#taken().release(true);
      this.#client = undefined;
      this.#logger.error('db.tenant.leftover_discarded', { attempt, problem: answer.problem });
      if (attempt < this.#attempts) this.#client = await connectionFrom(this.#pool, this.#logger);
    }
    throw new TenantContextError(`no sound connection after ${String(this.#attempts)} tries`);
  }
}

function checked(connection: DatabaseConnection): CheckedConnection {
  if (!(connection instanceof CheckedConnection)) throw new TenantContextError('not a checked connection');
  return connection;
}

/**
 * Runs `hook` once the transaction `tx` commits (AT13h), on createDatabase's connections: never where it rolls back or
 * its commit fails, nor where any statement that could undo part of it (a savepoint's rollback, whoever sends it) is
 * sent on it from here on, so what the hook believes was written before it was given is what committed. No trip.
 * Says whether it is kept: not for a handle that isn't a transaction, nor on any other driver.
 */
export async function afterCommit(
  tx: Pick<Kysely<unknown>, 'isTransaction' | 'getExecutor'>,
  hook: () => void,
): Promise<boolean> {
  if (!tx.isTransaction) return false;
  return tx
    .getExecutor()
    .provideConnection((connection) =>
      Promise.resolve(connection instanceof CheckedConnection && connection.onCommit(hook)),
    );
}

/** A statement sendTogether takes. */
export interface SentTogether {
  compile(executorProvider: QueryExecutorProvider): CompiledQuery;
}

/** What each of the statements sent together answered, in their order. */
export type AnswersOf<Statements extends readonly SentTogether[]> = {
  -readonly [At in keyof Statements]: QueryResult<unknown>;
};

/**
 * The statements on one trip of the transaction's connection, in the order
 * given (4D2d P16). Kysely holds each of a transaction's statements back for
 * the answer before it, so they go together only through here. For statements
 * none of whose text needs an answer to one before it. An answer checked in
 * code is checked after the trip, so a commit never goes on one.
 */
export function sendTogether<Schema, const Statements extends readonly SentTogether[]>(
  tx: Transaction<Schema>,
  statements: Statements,
): Promise<AnswersOf<Statements>> {
  const queries = statements.map((statement) => statement.compile(tx));
  return tx.getExecutor().provideConnection((connection) => checked(connection).executeTogether(queries)) as Promise<
    AnswersOf<Statements>
  >;
}

/**
 * One read across organisations, on one connection of its own and one trip
 * (4D2e C5): CheckedConnection.readAlone. Never in a transaction: it opens its
 * own. Only createDatabase's pool writes the three together; on any other the
 * answers are the same, on three trips.
 */
export async function readAloneOnOneTrip<Schema, Row>(
  db: Kysely<Schema>,
  read: { compile(executorProvider: QueryExecutorProvider): CompiledQuery<Row> },
  { orgId, lockWaitBounded = false }: { readonly orgId?: string; readonly lockWaitBounded?: boolean } = {},
): Promise<readonly Row[]> {
  if (db.isTransaction) throw new TenantContextError('a read alone opens its own transaction');
  if (orgId !== undefined && !UUID.test(orgId)) throw new TenantContextError('the organisation ID is not a UUID');
  const under: ReadAloneUnder = {
    tenant: orgId?.toLowerCase(),
    ...(lockWaitBounded ? { first: lockWaitBoundedAlone().compile(db) } : {}),
  };
  const query = read.compile(db);
  const { rows } = await db
    .getExecutor()
    .provideConnection((connection) => checked(connection).readAlone(query, under));
  return rows;
}

/** Where a read alone reads: under one organisation's wall, or across them; and a statement before it, if any. */
interface ReadAloneUnder {
  readonly tenant?: string | undefined;
  readonly first?: CompiledQuery;
}

/** What one organisation's read in readEachTenant came to: its rows, or why it failed. */
type TenantRead<Row> = { readonly rows: readonly Row[] } | { readonly failed: unknown };

/** A read readEachTenant sends for one organisation: one statement, its values bound. */
interface TenantStatement<Row> {
  compile(executorProvider: QueryExecutorProvider): CompiledQuery<Row>;
}

/** The setting made for one organisation, and given back by the same statement: the read-back. */
const tenantSet = (tenant: string) =>
  sql<{ org_id: string | null }>`select pg_catalog.set_config('app.org_id', ${tenant}, true) as org_id`;

/** The setting a set_config statement gave back. */
const settingIn = (answer: QueryResult<unknown> | undefined): string | undefined =>
  (answer?.rows[0] as { readonly org_id?: string } | undefined)?.org_id;

/** The setting emptied at the end, before the commit: no organisation's wall outlives its read, whatever comes after. */
const tenantCleared = sql<{ org_id: string | null }>`select pg_catalog.set_config('app.org_id', '', true) as org_id`;

/**
 * The same read for many organisations, each under its own wall, in one transaction and one trip (4D2e E8, ADR-005 §2's
 * named exception): one limitedTransaction with no organisation, then for each in turn its setting, transaction-scoped
 * as withTenant's, and its read, all through the pipeline, and last the setting emptied. Each setting's read-back is
 * checked, so one that didn't take fails the transaction, and with it every read. No right, table or function is
 * added, and no role passes row security: a read sees only the organisation set before it, as under withTenant.
 *
 * A transaction that fails, any of its reads or a read-back, is tried again singly, each organisation in a withTenant
 * of its own, so one organisation's failing read fails no other. A retry that gets no answer from the database (a
 * trip's limit run out, a connection lost) fails the rest of them with it, rather than each waiting out its own limit.
 * The answers come back in the order given. Never inside withTenant; an organisation named twice is refused.
 */
export async function readEachTenant<Schema, Item extends { readonly orgId: string }, Row>(
  db: Kysely<Schema>,
  items: readonly Item[],
  read: (item: Item) => TenantStatement<Row>,
  { answeredWithinMs }: { readonly answeredWithinMs?: number } = {},
): Promise<readonly { readonly item: Item; readonly read: TenantRead<Row> }[]> {
  if (insideTenant.getStore()?.open === true) {
    throw new TenantContextError('readEachTenant was called inside withTenant, which walls the transaction to one');
  }
  const asked = items.map((item) => {
    if (!UUID.test(item.orgId)) throw new TenantContextError('an organisation ID is not a UUID');
    return { item, tenant: item.orgId.toLowerCase() };
  });
  if (new Set(asked.map(({ tenant }) => tenant)).size !== asked.length) {
    throw new TenantContextError('an organisation is named twice');
  }
  if (asked.length === 0) return [];
  try {
    return await limitedTransaction(
      db,
      async (tx) => {
        const statements = asked.flatMap(({ item, tenant }) => [tenantSet(tenant), read(item)]);
        const answers = await sendTogether(tx, [...statements, tenantCleared]);
        if (!sameTenant(settingIn(answers.at(-1)), '')) {
          throw new TenantContextError("the organisation setting didn't clear");
        }
        return asked.map(({ item, tenant }, index) => {
          const rows = answers[2 * index + 1];
          if (!sameTenant(settingIn(answers[2 * index]), tenant) || rows === undefined) {
            throw new TenantContextError("the organisation setting didn't take");
          }
          return { item, read: { rows: rows.rows as Row[] } };
        });
      },
      answeredWithinMs === undefined ? {} : { answeredWithinMs },
    );
  } catch {
    return readSingly(db, asked, read, answeredWithinMs);
  }
}

/** readEachTenant's retry: each organisation in a withTenant of its own, until the database itself gives no answer. */
async function readSingly<Schema, Item extends { readonly orgId: string }, Row>(
  db: Kysely<Schema>,
  asked: readonly { readonly item: Item; readonly tenant: string }[],
  read: (item: Item) => TenantStatement<Row>,
  answeredWithinMs: number | undefined,
): Promise<readonly { readonly item: Item; readonly read: TenantRead<Row> }[]> {
  const answers: { item: Item; read: TenantRead<Row> }[] = [];
  let unanswered: { readonly failed: unknown } | undefined;
  for (const { item, tenant } of asked) {
    if (unanswered !== undefined) {
      answers.push({ item, read: unanswered });
      continue;
    }
    try {
      const { rows } = await withTenant(
        db,
        tenant,
        (tx): Promise<QueryResult<Row>> => tx.executeQuery(read(item).compile(tx)),
        { limited: true, unshared: true, ...(answeredWithinMs === undefined ? {} : { answeredWithinMs }) },
      );
      answers.push({ item, read: { rows } });
    } catch (error) {
      // Postgres's own answer is this read's; anything else is the database's, and every read after would meet it too.
      if (!(error instanceof pg.DatabaseError) && !(error instanceof TenantContextError))
        unanswered = { failed: error };
      answers.push({ item, read: { failed: error } });
    }
  }
  return answers;
}

/** A connection from the pool, with a full pool's wait run out said as such, its own line (S161: busy, never a 500). */
async function connectionFrom(pool: pg.Pool, logger: Logger): Promise<pg.PoolClient> {
  try {
    return await timedPoolWait(() => pool.connect());
  } catch (error) {
    if (!(error instanceof Error) || error.message !== POOL_WAIT_WORDS) throw error;
    logger.warn('db.pool_wait_ran_out');
    throw new PoolWaitRanOut(error);
  }
}

/** Kysely's driver for the pool, each connection checked and each transaction opened and closed as above. */
class CheckedDriver implements Driver {
  readonly #pool: pg.Pool;
  readonly #logger: Logger;
  readonly #attempts: number;
  readonly #shares: OrganisationShares | undefined;

  constructor(pool: pg.Pool, logger: Logger, attempts: number, shares: OrganisationShares | undefined) {
    this.#pool = pool;
    this.#logger = logger;
    this.#attempts = attempts;
    this.#shares = shares;
  }

  async init(): Promise<void> {
    // The pool is made by the caller.
  }

  async acquireConnection(): Promise<DatabaseConnection> {
    const leaveShare = await this.#enteredShare();
    try {
      const client = await connectionFrom(this.#pool, this.#logger);
      return new CheckedConnection(this.#pool, this.#logger, this.#attempts, client, leaveShare);
    } catch (error) {
      leaveShare();
      throw error;
    }
  }

  /**
   * The share of the organisation whose transaction this connection is for, when
   * an agent's request opens it: waited for holding no connection, past its bound
   * answered busy. Only the transaction withTenant is opening: one begun inside its
   * work has no share to wait for, so nothing holding a share can wait on its own.
   */
  async #enteredShare(): Promise<() => void> {
    const asked = opening.getStore();
    const shares = this.#shares;
    const organisation = asked?.tenant;
    if (
      shares === undefined ||
      organisation === undefined ||
      asked?.taken === true ||
      asked?.unshared === true ||
      !isAgentTraffic()
    ) {
      return () => undefined;
    }
    try {
      await timedPoolWait(() => shares.enter(organisation));
    } catch (error) {
      if (error instanceof OrganisationBusy) {
        this.#logger.child({ orgId: organisation }).warn('db.organisation_busy', { waitedMs: error.waitedMs });
      }
      throw error;
    }
    return () => {
      shares.leave(organisation);
    };
  }

  beginTransaction(connection: DatabaseConnection, settings: TransactionSettings): Promise<void> {
    return checked(connection).begin(settings, taken());
  }

  commitTransaction(connection: DatabaseConnection): Promise<void> {
    return checked(connection).commit();
  }

  rollbackTransaction(connection: DatabaseConnection): Promise<void> {
    return checked(connection).rollback();
  }

  releaseConnection(connection: DatabaseConnection): Promise<void> {
    checked(connection).release();
    return Promise.resolve();
  }

  async destroy(): Promise<void> {
    await this.#pool.end();
  }
}

/**
 * Postgres for Kysely, through the pool, with every connection checked before
 * its first statement and every transaction opened and committed with the
 * checks that guard it (4D2d P11). `attempts`: how many connections to try
 * before giving up, every idle one and then a new one. `organisationShare`: the
 * most an organisation's transactions may hold at once; none, no limit.
 */
export function tenantCheckedDialect(
  pool: pg.Pool,
  logger: Logger,
  attempts: number,
  organisationShare?: number,
): PostgresDialect {
  const shares = organisationShare === undefined ? undefined : createOrganisationShares(organisationShare);
  return new (class extends PostgresDialect {
    override createDriver(): Driver {
      return new CheckedDriver(pool, logger, attempts, shares);
    }
  })({ pool });
}

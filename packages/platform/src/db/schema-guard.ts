// A3e-1b (ADR-012 §2, SEC-DB-10): the running database's security-relevant
// catalogue, checked against what the migrations built — by the app itself, as
// the app role, on the app's own pool.
//
// **Why this exists.** The audit chain and the signed state both read the
// database through the very machinery an owner-level attacker can rewrite, so
// neither can see the rewrite. `agentx_owner` is no superuser, but it owns the
// tables, and on a real server (S32) every one of these worked:
//
//   ALTER POLICY tenant_isolation ON audit.events USING (true)  -- the wall goes
//   CREATE TRIGGER … BEFORE INSERT ON audit.events              -- a planted trigger
//   CREATE RULE … DO INSTEAD NOTHING                            -- a planted rule
//   ALTER TABLE audit.events NO FORCE ROW LEVEL SECURITY        -- the owner stops obeying it
//   GRANT UPDATE ON audit.events TO agentx_app                  -- a widened right
//   ALTER TABLE … RENAME; CREATE VIEW audit.events AS …         -- a table swapped for a view
//
// Each one changes what a query means while every row, hash and MAC still
// checks out. This is where they are seen.
//
// **What it is checked against.** SCHEMA_POLICY and the rules below, which ship
// in the image CI signs and a deploy verifies. The expectation must never live
// in the database, because the database is the thing the attacker controls.
// CI-06 checks the same policy against a freshly migrated database on Postgres
// 16 and 18, so the rules can't drift from db/migrations without CI going red.
//
// **CHECK constraints** are held to built-checks.json, every one a freshly
// migrated database has, written by built-checks.db.test.ts, never by hand, so
// a new migration needs no pin here and CI goes red until the file is refreshed.
// Each is compared as Postgres prints it, in this process, with no cast read.
//
// **Primary keys and unique constraints** are held to built-keys.json the same way
// (4D2e E8 review): one dropped lets two rows share a number, which a count of rows
// can't tell from one, and one planted can refuse the very event that sets a hold.
//
// **Tables** are named in built-tables.json, written the same way. A release's new
// table is not in the file of the image before it, so to that image it has no
// walls, or the wrong rights, the moment the migration ends: that is release-shaped
// drift (schema-check.ts), for its own shape alone. It must be a plain table of the
// owner's: anything else no migration of ours makes, and PUBLIC's rights and rewrite
// rules aren't its shape. A table the file names is held at once, as ever. One gone
// from the live database means a new name may be a known table renamed, with its
// walls stripped to wait out one run: then a new table's shape is the alarm at once.
// A release renaming a table keeps its walls, so raises nothing that way.
//
// **A trigger on a table already built** can't be judged by its shape as a new
// table is: any trigger on a known table is the alarm at once, and that must stay,
// as a planted one is the attack. So the image before a migration has to know the
// trigger exactly, or it raises a false tamper alarm when the migration ends. That
// knowledge can't come with the migration, as the image running then is older: it
// lands first, in coming.json's triggers, and reaches a release, and only then the
// migration may run. Each entry is compared whole as Postgres prints it, and its
// function by hash: release-shaped when exact, and anything else the alarm at once.
//
// **A guard function's body replaced** (CREATE OR REPLACE) is the same: any body but
// the one its migration wrote is the alarm at once, as a rewritten guard is the attack.
// So the next release's body lands first too, in coming.json's bodies, beside the one
// held now: the exact hash release-shaped, any other the alarm at once (decision 49).
//
// **A right granted to the operator's role on a table already built** is the same again
// (OR2b): the role holds exactly its list, and a right more is the alarm at once. So the
// next release's right lands first, in coming.json's operatorRights, as this file prints
// it (`SELECT on column identity.registered_contacts.id`): held, and not handed on, it is
// release-shaped; any other right, or one the operator may grant on, the alarm at once.
// tooling/checks/migration-order.test.ts refuses a migration whose trigger, body or
// operator's right the release before it didn't carry as coming, and an entry left behind
// once built.
//
// **What it can read.** Everything here is readable by an ordinary role —
// checked on 16 and 18 before it was written (pg_class, pg_namespace,
// pg_attribute, pg_policy, pg_trigger, pg_rewrite, pg_cast, pg_db_role_setting,
// pg_constraint, pg_proc, pg_database; pg_authid is not, and is not needed). So no SECURITY DEFINER helper is
// required, which CI-06 forbids anyway.
//
// **What it deliberately does not do.** It never writes, never creates a
// reference object (the app role may not), and never echoes a value from the
// database into a problem — a problem names the rule and the object, so a log
// line can't carry tampered text out.
import { type Kysely, sql } from 'kysely';

import BUILT_CHECKS from './built-checks.json' with { type: 'json' };
import BUILT_KEYS from './built-keys.json' with { type: 'json' };
import BUILT_TABLES from './built-tables.json' with { type: 'json' };
import COMING from './coming.json' with { type: 'json' };
import { SCHEMA_POLICY, type SchemaPolicy } from './schema-policy.ts';
import { OWN_COLUMNS, type SignedStateTable } from './signed-rows.ts';
import { TENANT_POLICY_EXPRESSION } from './tenant.ts';

/** The name every tenant table's one policy has (ADR-005 §2). */
const TENANT_POLICY = 'tenant_isolation';

/**
 * The name of the one other policy a table may have: a fill-in table's
 * retention (B1e), restrictive, for DELETE, beside its tenant policy.
 */
const RETENTION_POLICY = 'retention';

/**
 * A retention policy's expression as Postgres prints it (16 and 18 alike):
 * the migration writes `column < pg_catalog.now() - pg_catalog.make_interval(days => N)`.
 */
export function retentionPolicyExpression({
  column,
  days,
}: {
  readonly column: string;
  readonly days: number;
}): string {
  return `(${column} < (now() - make_interval(days => ${String(days)})))`;
}

/** The one trigger our schema is allowed, and the function it must call (0004_state_rules.sql, ADR-007 §1.1). */
const STATUS_GUARD = 'status_guard';
const STATUS_GUARD_FUNCTION = 'state_rules.guard_status';

/**
 * When the status guard must fire: BEFORE INSERT OR UPDATE, FOR EACH ROW.
 * Postgres's `tgtype` bits are ROW 1, BEFORE 2, INSERT 4, DELETE 8, UPDATE 16,
 * so 1 + 2 + 4 + 16 = 23.
 *
 * **The name and the function are not enough.** The owner can drop the guard
 * and put back one called `status_guard`, calling the same `guard_status`, but
 * BEFORE INSERT only — and every *move* between statuses then goes unchecked,
 * along with the key columns the guard holds still. Found by the A3e-1b review.
 */
const STATUS_GUARD_TYPE = 23;

/** What 0004 pins on the guard function, so no name inside it resolves anywhere else. */
const PINNED_FUNCTION_CONFIG = 'search_path=pg_catalog';

/**
 * The SHA-256 of `state_rules.guard_status`'s body, as 0004_state_rules.sql
 * wrote it. The owner can CREATE OR REPLACE the function without touching a
 * single table, and nothing else here would see it; comparing the hash covers
 * the whole body without this file carrying a copy. schema-guard.db.test.ts
 * proves this is the body on a freshly migrated database, so a change to 0004
 * fails there rather than on staging.
 */
const STATUS_GUARD_BODY = '52692e2d94ac490ceb626cc10024e4bb75fff4484ebd80fdf518cd34405cf246';

/**
 * The other trigger our schema is allowed: the made-once guard (0032, E1-1),
 * on an authority table whose rows are made once and never changed (a
 * supplier's version). It refuses any update to a row whose first signed
 * state is recorded. It fires BEFORE UPDATE, FOR EACH ROW (1 + 2 + 16 = 19),
 * with no arguments, and its body is held by hash, as the status guard's is.
 */
const MADE_ONCE = 'made_once';
const MADE_ONCE_FUNCTION = 'state_rules.guard_made_once';
const MADE_ONCE_TYPE = 19;
const MADE_ONCE_BODY = '74904ebce12044079ee9e3169534ecbe6e82264f57527cc05d0393ba90531df0';

/**
 * The third: the fixed-at-creation guard (0035, Phase 2 B1), on an authority
 * table some of whose columns never change once the row is added (a
 * mandate's agent, time zone and split window). It fires BEFORE
 * UPDATE, FOR EACH ROW (19), handed exactly the columns the authority list
 * names for the table, and its body is held by hash.
 */
const FIXED = 'fixed_at_creation';
const FIXED_FUNCTION = 'state_rules.guard_fixed';
const FIXED_TYPE = 19;
const FIXED_BODY = '5d9decba2ea16c3f750767c201fa71a0afc1e98f2ec4b0d0c31815ece36c0c4b';

/** A guard written for one table alone: its trigger, function, when it fires and its body's hash. */
interface TableGuard {
  readonly table: string;
  readonly name: string;
  readonly function: string;
  readonly type: number;
  readonly body: string;
}

/**
 * The guards written for one table alone (0039, Phase 2 D1): each on its
 * table by its name, calling its function with no arguments, firing as
 * written (BEFORE, FOR EACH ROW: 19 on UPDATE, 23 on INSERT or UPDATE), its
 * body held by hash.
 */
const TABLE_GUARDS: readonly TableGuard[] = [
  {
    // A request leaves VALIDATING only where its decision leads.
    table: 'spend_requests.requests',
    name: 'decided_move',
    function: 'spend_requests.guard_decided_move',
    type: 19,
    body: '8d0507da95a4277aaa641df8d889d72120be2baeefb9be8f5966b40191d94280',
  },
  {
    // A request's mandate version moves only while pending, its status unchanged, to its mandate's waiting version
    // (0047, E4) or, for a carry past 20, its version in force (0055, Phase 4 A3).
    table: 'spend_requests.requests',
    name: 'carried_version',
    function: 'spend_requests.guard_carried_version',
    type: 19,
    body: '74a3f6a55278f43bc05ab3855b82cb9dcc13a6291e2f9da7f1d1669484f1f198',
  },
  {
    // An order claimed for a request holding capacity, with its supplier's payee key; released once, after its request
    // ends (a handed-off one's after its payment failed or was cancelled: 0060, Phase 4 C3).
    table: 'spend_requests.order_claims',
    name: 'claim_guard',
    function: 'spend_requests.guard_claim',
    type: 23,
    body: 'e183d7fba80e4b6c79b6c16d2fbed8d6538226a60d454e419c60a983abb5623b',
  },
  {
    // An agent's period is only locked, never changed (0040).
    table: 'limit_reservations.agent_periods',
    name: 'period_lock_only',
    function: 'limit_reservations.guard_period',
    type: 19,
    body: 'dbae7bca1942da16d78a8b0aef8e281c3e422636cbc50d788d58cf464f354aac',
  },
  {
    // A reservation born HELD in the agent's month, moved only along its machine, settled once at its end (0040).
    table: 'limit_reservations.reservations',
    name: 'reservation_moves',
    function: 'limit_reservations.guard_reservation',
    type: 23,
    body: 'd6e2d63604045e005281804090ea9ce483a5329bb6add5a4292516f96e868b77',
  },
  {
    // A background download's month born waiting, moved only along its machine, a try counted by each claim alone,
    // a lapsed lease lost to its builder, never changed once ready or failed (0053, L5c).
    table: 'activity_exports.files',
    name: 'file_moves',
    function: 'activity_exports.guard_file',
    type: 23,
    body: 'f7d33bff47f92142be7a75203fb1b4a40315e3f02625e9f87cc7a8111b1e32e8',
  },
  {
    // spend-requests' rule on a reservation: for a request just decided to hold capacity, exactly what it asked;
    // released only once it has ended, blocked or finalised only once handed off (0040, D2's review); a handed-off
    // one's only as its payment is (0060, Phase 4 C3).
    table: 'limit_reservations.reservations',
    name: 'held_for_its_request',
    function: 'spend_requests.guard_held_for_request',
    type: 23,
    body: '6a8ccc6175211c502201b27730484333c9207be8e3be7c7b3497a13ad9ddee1e',
  },
  {
    // A bank consent's renewal settled once: no update touches one with an outcome (0126, Phase 5 5B3b).
    table: 'funding_sources.renewals',
    name: 'renewal_settled_once',
    function: 'funding_sources.guard_renewal_settled_once',
    type: 19,
    body: 'da8d080145fb990191d7279da20609a6595a2a27dccb48eaa64a7a4be3ffc873',
  },
];

/**
 * The one function that is no trigger: an order's canonical form (0067, PL-39), which `order_key` is generated by.
 * Its body holds the Unicode case-fold table, so a change to it would quietly let one order be claimed twice.
 */
const ORDER_KEY_FUNCTION = 'spend_requests.order_key_of';
const ORDER_FOLD_BODY = 'bb6d9bf53645d25b221df7960884a98a1f8054002f2d2d480ea64246a726eabe';

/**
 * A trigger a migration adds to a table already built, as `pg_get_triggerdef` prints it: that one text holds its name,
 * table, events, deferral, condition, function and arguments. Its function is held to the SHA-256 of its body.
 */
export interface WrittenTrigger {
  readonly table: string;
  readonly name: string;
  readonly definition: string;
  readonly function: string;
  readonly body: string;
}

const MARK_FUNCTION = 'directory.mark_org_work';
const MARK_BODY = '6cae37308679fd17975fca6e78aa25f031395080196fb037e0d947ae2b868229';

/**
 * Which organisation has which job waiting (0072, 4D2e D6): deferred, so each fires inside COMMIT. On every write, on a
 * row already made alone (`UPDATE`), or on a new row alone (`INSERT`); while its condition holds, or (null) on each one.
 */
const markTrigger = (
  table: string,
  name: string,
  condition: string | null,
  job: string,
  wait: string,
  on: 'INSERT OR UPDATE' | 'UPDATE' | 'INSERT' = 'INSERT OR UPDATE',
): WrittenTrigger => {
  const when = condition === null ? '' : ` WHEN (${condition})`;
  return {
    table,
    name,
    definition: `CREATE CONSTRAINT TRIGGER ${name} AFTER ${on} ON ${table} DEFERRABLE INITIALLY DEFERRED FOR EACH ROW${when} EXECUTE FUNCTION ${MARK_FUNCTION}('${job}', '${wait}')`,
    function: MARK_FUNCTION,
    body: MARK_BODY,
  };
};

/** A row moved to a new version in force, as Postgres prints it: only an update has one before it. */
const NEW_VERSION = '(new.current_version_id IS DISTINCT FROM old.current_version_id)';

/** The request voids' look, due at once, as what a pending request was decided under is written. */
const voidsMark = (table: string, condition: string | null) =>
  markTrigger(table, 'marks_request_voids', condition, 'request_voids', '0 seconds', 'UPDATE');

/** The marks' triggers (0072, 0073, 0075, 0077): on the tables they name, and each as written. */
export const MARK_TRIGGERS: readonly WrittenTrigger[] = [
  markTrigger(
    'spend_requests.requests',
    'marks_hand_off',
    "(new.status = ANY (ARRAY['APPROVED'::text, 'INSTRUCTION_READY'::text]))",
    'hand_off',
    '0 seconds',
  ),
  markTrigger(
    'transactions.transactions',
    'marks_hand_off_sweep',
    "(new.status = 'SUBMISSION_PENDING'::text)",
    'hand_off_sweep',
    '10 minutes',
  ),
  markTrigger(
    'transactions.transactions',
    'marks_payment_check',
    "(new.status = ANY (ARRAY['SUBMISSION_PENDING'::text, 'SUBMITTED'::text, 'PROCESSING'::text, 'UNKNOWN'::text]))",
    'payment_check',
    '0 seconds',
  ),
  // 0073 (4D2e D8): a request waiting for approval marks its expiry a day on, the shortest wait; a mandate open or
  // suspended marks its expiry's look at once, which reads its version's end.
  markTrigger(
    'spend_requests.requests',
    'marks_request_expiry',
    "(new.status = 'APPROVAL_REQUIRED'::text)",
    'request_expiry',
    '24 hours',
  ),
  markTrigger(
    'mandates.mandates',
    'marks_mandate_expiry',
    "(new.status = ANY (ARRAY['ACTIVE'::text, 'SUSPENDED'::text]))",
    'mandate_expiry',
    '0 seconds',
  ),
  // 0075 (4D2e D9): the request voids' look, at once: an organisation, agent or mandate written while not active, an
  // organisation lifted (an unfreeze may cancel), a supplier while not verified or lifted (a reactivation may cancel) (0032's CHECK holds a verified one to its version, so a new version is written while
  // not verified), a mandate moved to a new version, and a source on any write (its consent's end is the job's too,
  // the visit settling the mark to it). Each on updates alone: every signed write, a new row's too, points its row
  // at its event with an update in the same transaction (signed-rows.ts pointSignedRow). The waiting rejections' on any write of a
  // policy (a version made), and the carry rest's on a mandate's new version.
  voidsMark('organizations.organizations', "((new.status <> 'ACTIVE'::text) OR (old.status <> 'ACTIVE'::text))"),
  voidsMark('agents.agents', "(new.status <> 'ACTIVE'::text)"),
  voidsMark('mandates.mandates', `((new.status <> 'ACTIVE'::text) OR ${NEW_VERSION})`),
  voidsMark('funding_sources.sources', null),
  voidsMark('suppliers.suppliers', "((new.status <> 'VERIFIED'::text) OR (old.status <> 'VERIFIED'::text))"),
  markTrigger('mandates.policies', 'marks_waiting_rejections', null, 'waiting_rejections', '0 seconds', 'UPDATE'),
  markTrigger('mandates.mandates', 'marks_carry_rest', NEW_VERSION, 'carry_rest', '0 seconds', 'UPDATE'),
  // 0077 (4D2e D10): the factor removals' a day on, the cooling-off's length, as a reset comes to cool off (a reset is
  // born a draft); the background downloads' at once as a month is asked for (a month is born waiting, and every later
  // move is the builder's own, which settles the mark after its run).
  markTrigger(
    'identity.factor_resets',
    'marks_factor_removals',
    "(new.status = 'COOLING_OFF'::text)",
    'factor_removals',
    '24 hours',
    'UPDATE',
  ),
  markTrigger(
    'activity_exports.files',
    'marks_background_downloads',
    null,
    'background_downloads',
    '0 seconds',
    'INSERT',
  ),
];

/**
 * The operator's events added by its role alone (PL-57): on both chains, an event in the operator's name from any
 * role but the operator's and the owner's (E10's repair puts original rows back as the owner, who could drop the
 * trigger anyway: the threat is the API's role) is refused as it is inserted, before a reader ever has to refuse it unsigned. 0080
 * writes it, after 0079's image knew it as coming.
 */
const OPERATOR_EVENTS_FUNCTION = 'audit.operator_events_by_operator';
const OPERATOR_EVENTS_BODY = 'b462c31ce668bcdd0308bd2fa6bc4ce1b3aab20c1e991e200996c05a27fbede7';
const OPERATOR_EVENT_TABLES = ['audit.events', 'platform_controls.audit_events'] as const;

/** The rule's trigger on one chain's events, as Postgres prints it: before each insert naming the operator. */
function operatorEventsTrigger(table: string): WrittenTrigger {
  return {
    table,
    name: 'operator_events_by_operator',
    definition: `CREATE TRIGGER operator_events_by_operator BEFORE INSERT ON ${table} FOR EACH ROW WHEN ((new.actor_id = 'operator'::text)) EXECUTE FUNCTION ${OPERATOR_EVENTS_FUNCTION}()`,
    function: OPERATOR_EVENTS_FUNCTION,
    body: OPERATOR_EVENTS_BODY,
  };
}

/** The operator's rule's triggers (0080), one on each chain's events. */
export const OPERATOR_EVENT_TRIGGERS: readonly WrittenTrigger[] = OPERATOR_EVENT_TABLES.map(operatorEventsTrigger);

/**
 * A membership's grant summary kept in step with it (OR1b, 0089): a commit refused where a membership's signed version
 * moved past a summary that was in step with it. 0089 writes it, after 0088's image knew it as coming.
 */
export const GRANTS_IN_STEP_TRIGGER: WrittenTrigger = {
  table: 'identity.memberships',
  name: 'grants_in_step',
  definition:
    'CREATE CONSTRAINT TRIGGER grants_in_step AFTER UPDATE OF state_version ON identity.memberships DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN ((old.state_version IS DISTINCT FROM new.state_version)) EXECUTE FUNCTION identity.grants_in_step()',
  function: 'identity.grants_in_step',
  body: 'f7810e7a6ce09e59b2c9e82c00b096d69cab1f162964b27a127ef62d53f97052',
};

/** Every trigger a migration added to a table already built, as written: the marks', the operator's rule's, OR1b's. */
export const BUILT_TRIGGERS: readonly WrittenTrigger[] = [
  ...MARK_TRIGGERS,
  ...OPERATOR_EVENT_TRIGGERS,
  GRANTS_IN_STEP_TRIGGER,
];

/**
 * The triggers the next release's migration adds (this file's header): known here, so that this image reads them as
 * a release's and no one else's trigger as one. They leave this list for good with the migration that makes them.
 * Kept in coming.json, so the CI check reads the list as an earlier commit had it, without running that commit.
 */
const COMING_TRIGGERS: readonly WrittenTrigger[] = COMING.triggers;

/** A guard function's body as the next release's migration writes it: the function by name, the body by SHA-256. */
export interface ComingBody {
  readonly function: string;
  readonly body: string;
}

/**
 * The bodies the next release's migration writes over functions this image knows (this file's header), each beside
 * the body held now, never in its place. They leave the list for good with the migration that writes them.
 */
const COMING_BODIES: readonly ComingBody[] = COMING.bodies;

/**
 * The rights the next release's migration grants the operator's role on tables this image knows (this file's header),
 * each as operatorProblems prints it. They leave the list for good with the migration that grants them, into
 * SCHEMA_POLICY's operatorRights.
 */
const COMING_OPERATOR_RIGHTS: readonly string[] = COMING.operatorRights;

/** The functions our schemas may hold, each with the SHA-256 of the body its migration wrote. */
const GUARD_BODIES: ReadonlyMap<string, string> = new Map([
  [STATUS_GUARD_FUNCTION, STATUS_GUARD_BODY],
  [MADE_ONCE_FUNCTION, MADE_ONCE_BODY],
  [FIXED_FUNCTION, FIXED_BODY],
  [ORDER_KEY_FUNCTION, ORDER_FOLD_BODY],
  ...TABLE_GUARDS.map((guard) => [guard.function, guard.body] as const),
]);

/**
 * Whether the status guard's arguments are the shape 0004 gives it: the status
 * a row is born in, then one FROM>TO for each move the machine allows.
 *
 * **Read by hand rather than by regular expression.** The first draft matched
 * the printed definition with a pattern whose nested quantifiers could
 * backtrack exponentially, and the text comes from the database — the one thing
 * an attacker here owns. A regular expression runs to completion on the event
 * loop, so a trigger defined to be pathological would have hung the whole
 * process, not merely the check, and the deadline could never fire because
 * nothing else would run. Found by CodeQL on the A3e-1b branch.
 *
 * Whether the arguments are the right ones *for that table's machine* is
 * A3c-1's question, which has the machine to compare them with; this is only
 * that they still look like a guard's.
 */
function guardArgumentsWellFormed(definition: string): boolean {
  const call = `${STATUS_GUARD_FUNCTION}(`;
  const open = definition.lastIndexOf(call);
  if (open === -1 || !definition.endsWith(')')) return false;
  const inside = definition.slice(open + call.length, -1);
  const parts = inside.split(', ');
  return parts.every((part, index) => {
    if (part.length < 3 || !part.startsWith("'") || !part.endsWith("'")) return false;
    const value = part.slice(1, -1);
    if (value === '' || value.includes("'")) return false;
    // The first is the first status; every later one is a move, FROM>TO.
    if (index === 0) return !value.includes('>');
    const move = value.split('>');
    return move.length === 2 && move[0] !== '' && move[1] !== '';
  });
}

/**
 * The rights the app role may hold on a table in an append-only schema, and on
 * one of the listed exceptions. Decoded privilege by privilege rather than
 * compared as a printed access list: Postgres 18 prints a MAINTAIN privilege
 * that 16 does not, so the raw text differs between versions for an unchanged
 * table.
 */
const APPEND_ONLY_RIGHTS = ['SELECT', 'INSERT'] as const;
const EXCEPTION_RIGHTS = ['SELECT', 'INSERT', 'UPDATE'] as const;

/**
 * The rights the app role may hold on any other table, tenant or global:
 * reading and writing rows, through the table's policies where it has them.
 * Never TRUNCATE, which empties a table past row security, every
 * organisation's rows at once; nor TRIGGER, REFERENCES or MAINTAIN, which would
 * let it plant a trigger, point a key at the rows, or lock and reindex them
 * (A3f-1; CI-06 holds the migrations to the same list).
 */
const APP_ROW_RIGHTS = ['SELECT', 'INSERT', 'UPDATE', 'DELETE'] as const;

/**
 * The rights the app role may hold on a narrow table as a whole: adding rows
 * and reading them. It changes a row only column by column, in the columns it
 * may change; UPDATE of the whole table would cover the row's identity too.
 * Never DELETE.
 * - An authority table (A3f-2) changes only in the sealed fields and the two
 *   signed-state columns, which is all record writes; a row gone takes its
 *   authority out of reach of the log that signed it (ADR-012 §2). A3c-1 holds
 *   the migrations to the same rule in CI.
 * - A fill-in table (A5b) changes only in the columns the schema policy lists:
 *   an idempotency key gone, or its hash changed, lets a retry do its write
 *   again. CI-06 holds the migrations to the same rule.
 */
const NARROW_RIGHTS = ['SELECT', 'INSERT'] as const;
/** What the app may hold on a narrow table's columns; UPDATE only on the ones it may change. */
const NARROW_COLUMN_RIGHTS = ['SELECT', 'INSERT', 'UPDATE'] as const;

/**
 * Every privilege Postgres can grant on a table: the ones the app role is
 * asked about. A privilege a later Postgres adds isn't asked about until it is
 * listed here; CI-06 refuses it in the migrations meanwhile, whatever it is.
 *
 * **MAINTAIN arrived in Postgres 17.** Asking `has_table_privilege` about it on
 * 16 is not a false answer but an error — "unrecognized privilege type" — which
 * would take the whole check down on the older version we support. So the list
 * is trimmed to what the server in front of us knows.
 */
const TABLE_RIGHTS = ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER', 'MAINTAIN'] as const;

/** The first version that knows MAINTAIN (17.0), as `server_version_num` counts. */
const MAINTAIN_FROM = 170_000;

/**
 * The privileges Postgres lets you grant on single columns. A column grant is
 * invisible to has_table_privilege — GRANT UPDATE (details) ON audit.events
 * leaves the table-level answer false — so these are asked a second way.
 */
const COLUMN_RIGHTS = new Set(['SELECT', 'INSERT', 'UPDATE', 'REFERENCES']);

/** The backup job's role, fixed by `db/bootstrap/roles.sql` (proven in tooling/checks/database-roles.test.ts). */
export const BACKUP_ROLE = 'agentx_backup';

/** The API's role, fixed by `db/bootstrap/roles.sql` likewise: the one the operator's command checks the walls for. */
export const APP_ROLE = 'agentx_app';

/** The operator's command's own role (PL-57), fixed by `db/bootstrap/operator-role.sql` likewise. */
export const OPERATOR_ROLE = 'agentx_operator';

/**
 * What the backup role may hold (ADR-005 §3), CI-06's BACKUP_MAY on the running
 * database. It bypasses row security, so one grant more than reading would let
 * it change every organisation's rows.
 */
const BACKUP_MAY: Readonly<Record<RoleRight['kind'], readonly string[]>> = {
  relation: ['SELECT'],
  column: ['SELECT'],
  schema: ['USAGE'],
  database: ['CONNECT'],
  function: [],
};

/** The oldest version we support (16.0), as `server_version_num` counts. */
const OLDEST_SUPPORTED = 160_000;

/**
 * The server's version number, read once per check, as text and turned into a
 * number here rather than cast in SQL: a cast to integer is one more thing a
 * planted cast could answer for (see PresentRow). An answer that is no version
 * we support throws, so the check fails rather than asking an older server's
 * questions of a newer one (B1d-1 review).
 */
async function serverVersion<Schema>(db: Kysely<Schema>): Promise<number> {
  const { rows } = await sql<{ version: string }>`
    select pg_catalog.current_setting('server_version_num') as version
  `.execute(db);
  const version = Number(rows[0]?.version);
  if (!Number.isInteger(version) || version < OLDEST_SUPPORTED) {
    throw new Error('The server did not give a version this check supports');
  }
  return version;
}

function rightsThisServerKnows(version: number): string[] {
  return version >= MAINTAIN_FROM ? [...TABLE_RIGHTS] : TABLE_RIGHTS.filter((right) => right !== 'MAINTAIN');
}

export interface SchemaGuardOptions {
  /** The role the app connects as; its rights are the ones checked. */
  readonly appRole: string;
  /** The role that owns the database and everything the migrations make. */
  readonly ownerRole: string;
  /** The decisions to check against. Defaults to the product's own. */
  readonly policy?: SchemaPolicy;
  /**
   * The authority tables (ADR-012 §2), from the product's own list
   * (@agentx/core/authority-tables), each held to its narrower rights. None
   * by default.
   */
  readonly authorityTables?: readonly SignedStateTable[];
  /**
   * The tables whose status the guard 0004 installs must hold (the authority
   * tables with a status machine): each must carry it. A guard dropped
   * outright is drift as a switched-off one is (the S68 audit). None by
   * default.
   */
  readonly statusGuardedTables?: readonly string[];
  /**
   * The tables whose rows are made once (0032's `made_once`): each must carry
   * the made-once guard, firing. None by default.
   */
  readonly madeOnceTables?: readonly string[];
  /**
   * The tables with columns fixed when a row is made (0035's
   * `fixed_at_creation`), by `schema.table`, each with those columns in
   * order: each must carry the guard, firing, handed exactly them. None by
   * default.
   */
  readonly fixedAtCreation?: Readonly<Record<string, readonly string[]>>;
  /** The triggers a coming migration adds to a table already built. Defaults to the product's own. */
  readonly comingTriggers?: readonly WrittenTrigger[];
  /** The bodies a coming migration writes over functions already built. Defaults to the product's own. */
  readonly comingBodies?: readonly ComingBody[];
  /** The rights a coming migration grants the operator's role on tables already built. Defaults to the product's own. */
  readonly comingOperatorRights?: readonly string[];
  /**
   * What this image was built knowing: its triggers, tables and CHECKs. Defaults to the product's own; a test names
   * another to read a database as the image before a release would.
   */
  readonly built?: {
    readonly triggers: readonly WrittenTrigger[];
    readonly tables: readonly string[];
    readonly checks: readonly Omit<CheckConstraint, 'validated'>[];
    readonly keys?: readonly KeyConstraint[];
  };
}

/**
 * One thing that differs from what the migrations built. The text names the
 * rule and the object, never a value read from the database.
 */
export type SchemaProblem = string;

/**
 * The drift found, split by what can have made it. Split here, where each is
 * found, and never by the words: a problem's text holds names the owner chooses.
 */
export interface SchemaDrift {
  readonly atOnce: readonly SchemaProblem[];
  /**
   * What a release's migration also makes to the image before it: a CHECK not
   * as built, reworded or gone, a function this image doesn't know, a table it
   * doesn't, with what that table's shape breaks, or a trigger or a function's
   * body it knows is coming.
   */
  readonly releaseShaped: readonly SchemaProblem[];
}

const inOrder = (problems: readonly SchemaProblem[]): SchemaProblem[] =>
  problems.toSorted((a, b) => (a < b ? -1 : a > b ? 1 : 0));

interface RelationRow {
  readonly name: string;
  /**
   * `schema.table` unquoted, as a module names its table and as A3c-1 reads
   * it: `name` quotes a part that needs it (a reserved word such as `user`).
   */
  readonly plain: string;
  /** Unquoted, straight from the catalogue: re-parsing it out of `name` would break on a name needing quotes. */
  readonly schema: string;
  readonly kind: string;
  readonly rls: boolean;
  readonly forced: boolean;
  readonly owner: string;
  readonly partitioned: boolean;
  readonly inherits: boolean;
}

interface PolicyRow {
  readonly table: string;
  readonly name: string;
  readonly command: string;
  /** False for a restrictive policy, which narrows what the permissive ones allow. */
  readonly permissive: boolean;
  readonly expression: string | null;
  readonly check_expression: string | null;
  /**
   * Whether the policy applies to every role. A policy written with no TO
   * clause holds the single OID 0, which is PUBLIC; naming roles instead would
   * leave every role not named with no policy at all, and forced row security
   * would then let them see everything.
   */
  readonly everyone: boolean;
}

interface TriggerRow {
  readonly table: string;
  readonly name: string;
  readonly function: string;
  readonly enabled: string;
  /** Postgres's bitmask of when the trigger fires. */
  readonly type: number;
  /** The whole CREATE TRIGGER, which carries the arguments the guard is given. */
  readonly definition: string;
  /** It fires on an update of the columns it names only (`UPDATE OF …`), not of any. */
  readonly on_columns: boolean;
  /** It fires only when its WHEN condition holds. */
  readonly conditional: boolean;
}

interface FunctionRow {
  readonly name: string;
  readonly definer: boolean;
  readonly owner: string;
  readonly config: string | null;
  readonly body: string;
}

interface RuleRow {
  readonly table: string;
  readonly name: string;
}

interface IndexRow {
  readonly table: string;
  readonly name: string;
  readonly is_unique: boolean;
  readonly is_valid: boolean;
  /** Its condition as Postgres prints it, or null for an index that isn't partial. */
  readonly predicate: string | null;
  /** Its key columns in order, each as pg_get_indexdef prints it. */
  readonly key_columns: string[];
}

interface GrantRow {
  readonly table: string;
  readonly privilege: string;
  /** Held on the whole table, or on at least one of its columns. */
  readonly level: 'table' | 'column';
}

interface PublicGrantRow {
  readonly table: string;
  readonly privilege: string;
}

interface ColumnRow {
  readonly table: string;
  readonly column: string;
}

/** One column of a foreign key, in the key's order, with the column it points at. */
interface ForeignKeyRow {
  readonly table: string;
  /** The key's name, which is unique on its table. */
  readonly name: string;
  readonly target: string;
  readonly column: string;
  readonly target_column: string;
  /**
   * False for a key added NOT VALID and never validated, whose rows from
   * before may break it, and for one made NOT ENFORCED (Postgres 18 on), which
   * Postgres always marks not valid, and whose triggers it drops.
   */
  readonly validated: boolean;
  /** Whether it has triggers, and every one Postgres made to enforce it still fires. */
  readonly triggers_on: boolean;
  /**
   * Whether this column is NOT NULL, validated: a key skips a row whose column
   * is null, so a null org_id would be an organisation the directory's list
   * leaves out (B1d-1 review).
   */
  readonly not_null: boolean;
}

/** A CHECK constraint on one of our tables, as a migrated database and the running one print it. */
export interface CheckConstraint {
  readonly table: string;
  readonly name: string;
  readonly expression: string;
  /** False for one added NOT VALID, and for one made NOT ENFORCED (Postgres 18 on), which Postgres marks not valid too. */
  readonly validated: boolean;
}

/**
 * A primary key or unique constraint, as pg_get_constraintdef prints it (its kind and columns), or a unique index no
 * constraint stands on, as pg_get_indexdef prints it.
 */
export interface KeyConstraint {
  readonly table: string;
  readonly name: string;
  readonly definition: string;
}

/** One right granted to the backup role or the operator's, on the object the problem names. */
interface RoleRight {
  readonly kind: 'relation' | 'column' | 'schema' | 'database' | 'function';
  readonly object: string;
  readonly privilege: string;
  /** Held WITH GRANT OPTION, which lets the role hand the right on to any other. */
  readonly grantable: boolean;
}

/**
 * A yes-or-no answered in SQL. The count is compared to zero on the server and
 * comes back as a boolean, so nothing here goes through a cast to text.
 *
 * **That matters more than it looks.** The first draft of this file asked for
 * `count(*)::text`, and the database test that plants `CREATE CAST (bigint AS
 * text)` made that read return the planted function's answer instead of the
 * number — so the check for planted casts was itself blinded by a planted cast,
 * and reported nothing. Found by that test, S32.
 */
interface PresentRow {
  readonly present: boolean;
}

interface SchemaRow {
  readonly name: string;
  readonly owner: string;
}

/**
 * Our schemas: every one but Postgres's own. Postgres refuses a name starting
 * with pg_ to anyone but a superuser, so nothing can hide a table there. A
 * fragment rather than a line repeated in each query, composed in by the sql
 * tag, so every query below asks exactly the same question.
 */
const OURS = sql`n.nspname not in ('pg_catalog', 'information_schema') and not pg_catalog.starts_with(n.nspname, 'pg_')`;

/** The relation kinds that hold or show rows; anything else in our schemas is not a table at all. */
const ROW_KINDS = sql`c.relkind in ('r', 'p', 'v', 'm', 'f')`;

/** `schema.table`, quoted the way Postgres quotes an identifier that needs it. */
const QUALIFIED = sql`pg_catalog.format('%I.%I', n.nspname, c.relname)`;

/** Every relation in our schemas, with what would make it something other than a plain owned table. */
async function relations<Schema>(db: Kysely<Schema>): Promise<RelationRow[]> {
  const { rows } = await sql<RelationRow>`
    select ${QUALIFIED} as name,
           pg_catalog.concat_ws('.', n.nspname, c.relname) as plain,
           n.nspname as schema,
           c.relkind as kind,
           c.relrowsecurity as rls,
           c.relforcerowsecurity as forced,
           pg_catalog.pg_get_userbyid(c.relowner) as owner,
           c.relkind = 'p' as partitioned,
           -- relhassubclass is true if the table has, or once had, a child and
           -- never clears: the same stickiness this file avoids for
           -- relhasrules. Left in, a table that once had a partition attached
           -- and detached would refuse every start for ever, with nothing the
           -- app could do about it. pg_inherits is the accurate question.
           exists (
             select 1 from pg_catalog.pg_inherits i where i.inhrelid = c.oid or i.inhparent = c.oid
           ) as inherits
    from pg_catalog.pg_class c
    join pg_catalog.pg_namespace n on n.oid = c.relnamespace
    where ${OURS} and ${ROW_KINDS}
    order by 1
  `.execute(db);
  return [...rows];
}

/** Every relation's name, for built-tables.json. */
export async function relationNames<Schema>(db: Kysely<Schema>): Promise<string[]> {
  return (await relations(db)).map(({ name }) => name);
}

async function schemas<Schema>(db: Kysely<Schema>): Promise<SchemaRow[]> {
  const { rows } = await sql<SchemaRow>`
    select n.nspname as name, pg_catalog.pg_get_userbyid(n.nspowner) as owner
    from pg_catalog.pg_namespace n
    where ${OURS}
    order by 1
  `.execute(db);
  return [...rows];
}

async function policies<Schema>(db: Kysely<Schema>): Promise<PolicyRow[]> {
  const { rows } = await sql<PolicyRow>`
    select ${QUALIFIED} as table,
           p.polname as name,
           p.polcmd as command,
           p.polpermissive as permissive,
           pg_catalog.pg_get_expr(p.polqual, p.polrelid) as expression,
           pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) as check_expression,
           p.polroles = '{0}'::pg_catalog.oid[] as everyone
    from pg_catalog.pg_policy p
    join pg_catalog.pg_class c on c.oid = p.polrelid
    join pg_catalog.pg_namespace n on n.oid = c.relnamespace
    where ${OURS}
    order by 1, 2
  `.execute(db);
  return [...rows];
}

/**
 * Triggers someone wrote, not the ones Postgres makes for a foreign key, with
 * the function each one calls. The function matters as much as the name: a
 * planted trigger called `status_guard` that ran something else would otherwise
 * pass by its name alone.
 */
async function triggers<Schema>(db: Kysely<Schema>): Promise<TriggerRow[]> {
  const { rows } = await sql<TriggerRow>`
    select ${QUALIFIED} as table,
           t.tgname as name,
           pg_catalog.format('%I.%I', fn.nspname, f.proname) as function,
           t.tgenabled as enabled,
           t.tgtype as type,
           pg_catalog.pg_get_triggerdef(t.oid) as definition,
           pg_catalog.cardinality(t.tgattr::pg_catalog.int2[]) > 0 as on_columns,
           t.tgqual is not null as conditional
    from pg_catalog.pg_trigger t
    join pg_catalog.pg_class c on c.oid = t.tgrelid
    join pg_catalog.pg_namespace n on n.oid = c.relnamespace
    join pg_catalog.pg_proc f on f.oid = t.tgfoid
    join pg_catalog.pg_namespace fn on fn.oid = f.pronamespace
    where ${OURS} and not t.tgisinternal
    order by 1, 2
  `.execute(db);
  return [...rows];
}

/**
 * Rewrite rules on our tables, read from pg_rewrite rather than from
 * `pg_class.relhasrules`: that flag is a hint Postgres sets when a rule is made
 * and **does not clear when the rule is dropped**, so it reports a rule that is
 * no longer there (the same trap `relhassubclass` set for the A3c-1 review).
 *
 * `_RETURN` is left out: it is the rule that *is* a view, and every view on the
 * server has one. A view standing where a table should be is already caught by
 * the relation kind, and with a clearer problem than "carries a rule".
 */
async function rules<Schema>(db: Kysely<Schema>): Promise<RuleRow[]> {
  const { rows } = await sql<RuleRow>`
    select ${QUALIFIED} as table, r.rulename as name
    from pg_catalog.pg_rewrite r
    join pg_catalog.pg_class c on c.oid = r.ev_class
    join pg_catalog.pg_namespace n on n.oid = c.relnamespace
    where ${OURS} and r.rulename <> '_RETURN'
    order by 1, 2
  `.execute(db);
  return [...rows];
}

/**
 * Every function in our schemas, and what would let one act for someone else.
 *
 * Today that is 0004's status guard alone. The owner can rewrite any of them
 * with CREATE OR REPLACE, or mark one SECURITY DEFINER so it runs with the
 * owner's rights rather than the caller's, or unpin its search_path so a name
 * inside it resolves somewhere else — none of which touches a table, and none
 * of which the rest of this file would see. CI-06 forbids SECURITY DEFINER at
 * migration time; this is the same rule on the running database.
 *
 * The body is compared by its hash, so the whole of it is covered without this
 * file carrying a copy of it.
 */
async function functions<Schema>(db: Kysely<Schema>): Promise<FunctionRow[]> {
  const { rows } = await sql<FunctionRow>`
    select pg_catalog.format('%I.%I', n.nspname, p.proname) as name,
           p.prosecdef as definer,
           pg_catalog.pg_get_userbyid(p.proowner) as owner,
           pg_catalog.array_to_string(p.proconfig, ',') as config,
           pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc, 'UTF8')), 'hex') as body
    from pg_catalog.pg_proc p
    join pg_catalog.pg_namespace n on n.oid = p.pronamespace
    where ${OURS}
    order by 1
  `.execute(db);
  return [...rows];
}

/** Every index on our tables, and what would stop it holding a tenant wall up. */
async function indexes<Schema>(db: Kysely<Schema>): Promise<IndexRow[]> {
  const { rows } = await sql<IndexRow>`
    select ${QUALIFIED} as table,
           ic.relname as name,
           i.indisunique as is_unique,
           i.indisvalid as is_valid,
           pg_catalog.pg_get_expr(i.indpred, i.indrelid) as predicate,
           -- Key columns only: indkey also holds an INCLUDE payload, and a
           -- payload column separates nothing. A unique index on (id) that
           -- merely INCLUDEs org_id still makes id unique across every
           -- organisation. pg_get_indexdef answers per key column, 1-based.
           array(
             select pg_catalog.pg_get_indexdef(i.indexrelid, k.n, true)
             from pg_catalog.generate_series(1, i.indnkeyatts) as k(n)
             order by k.n
           ) as key_columns
    from pg_catalog.pg_index i
    join pg_catalog.pg_class c on c.oid = i.indrelid
    join pg_catalog.pg_class ic on ic.oid = i.indexrelid
    join pg_catalog.pg_namespace n on n.oid = c.relnamespace
    where ${OURS}
    order by 1, 2
  `.execute(db);
  return [...rows];
}

/**
 * The app role's and PUBLIC's rights, one row per privilege actually held.
 * `has_table_privilege` answers for a role through every route (a direct grant,
 * PUBLIC, or a role it is a member of), which is what matters: the question is
 * what the app can do, not how it came to be able to. The role and the list of
 * privileges are bound values, never written into the text.
 *
 * **A column grant is a second question.** `GRANT UPDATE (details) ON
 * audit.events TO agentx_app` leaves the table-level answer false while the app
 * can still rewrite that column, so the privileges Postgres allows per column
 * are asked again through has_any_column_privilege and the two are unioned.
 * Found by the A3e-1b review.
 *
 * The `::text` here, and on the bound values in updatableColumns,
 * roleSettings and roleRights, and the `'{0}'::pg_catalog.oid[]` in policies, are the only
 * ones left in this file, and they are not casts in the sense that matters:
 * they give a type to a bound parameter or a literal that arrives untyped,
 * which is an input coercion and never looks in `pg_cast`.
 * Every read of a catalogue column goes uncast, because a planted cast would
 * otherwise be able to change what this file sees — as one did in the first
 * draft (see PresentRow).
 */
async function grants<Schema>(db: Kysely<Schema>, appRole: string, version: number): Promise<GrantRow[]> {
  const known = rightsThisServerKnows(version);
  const columnWise = known.filter((right) => COLUMN_RIGHTS.has(right));
  const { rows } = await sql<GrantRow>`
    select ${QUALIFIED} as table, r.privilege, 'table' as level
    from pg_catalog.pg_class c
    join pg_catalog.pg_namespace n on n.oid = c.relnamespace
    cross join (select pg_catalog.unnest(${sql.val(known)}::text[]) as privilege) r
    where ${OURS} and ${ROW_KINDS}
      and pg_catalog.has_table_privilege(${appRole}::text, c.oid, r.privilege)
    union
    select ${QUALIFIED} as table, r.privilege, 'column' as level
    from pg_catalog.pg_class c
    join pg_catalog.pg_namespace n on n.oid = c.relnamespace
    cross join (select pg_catalog.unnest(${sql.val(columnWise)}::text[]) as privilege) r
    where ${OURS} and ${ROW_KINDS}
      and pg_catalog.has_any_column_privilege(${appRole}::text, c.oid, r.privilege)
    order by 1, 2
  `.execute(db);
  return [...rows];
}

/**
 * Rights held by PUBLIC, which is every role there is or will be.
 *
 * This cannot go through `has_table_privilege`: PUBLIC is not a role, and
 * Postgres refuses the name. It is read from the access list instead, where
 * PUBLIC is the grantee with OID 0. The app-role check above would not stand in
 * for this one either — a right PUBLIC holds that the app is *allowed* to hold
 * would pass there while every other role on the server quietly held it too.
 * The A3c-1 review found exactly that hole in its first draft.
 */
async function publicGrants<Schema>(db: Kysely<Schema>): Promise<PublicGrantRow[]> {
  const { rows } = await sql<PublicGrantRow>`
    select ${QUALIFIED} as table, acl.privilege_type as privilege
    from pg_catalog.pg_class c
    join pg_catalog.pg_namespace n on n.oid = c.relnamespace
    cross join pg_catalog.aclexplode(c.relacl) as acl
    where ${OURS} and ${ROW_KINDS} and acl.grantee = 0
    union
    -- Column grants live on the column, not the table, so relacl alone would
    -- miss GRANT SELECT (details) ON audit.events TO PUBLIC entirely.
    select ${QUALIFIED} as table, acl.privilege_type as privilege
    from pg_catalog.pg_class c
    join pg_catalog.pg_namespace n on n.oid = c.relnamespace
    join pg_catalog.pg_attribute a on a.attrelid = c.oid and a.attnum > 0 and not a.attisdropped
    cross join pg_catalog.aclexplode(a.attacl) as acl
    where ${OURS} and ${ROW_KINDS} and acl.grantee = 0
    order by 1, 2
  `.execute(db);
  return [...rows];
}

async function columns<Schema>(db: Kysely<Schema>): Promise<ColumnRow[]> {
  const { rows } = await sql<ColumnRow>`
    select ${QUALIFIED} as table, a.attname as column
    from pg_catalog.pg_attribute a
    join pg_catalog.pg_class c on c.oid = a.attrelid
    join pg_catalog.pg_namespace n on n.oid = c.relnamespace
    where ${OURS} and ${ROW_KINDS} and a.attnum > 0 and not a.attisdropped
    order by 1, a.attnum
  `.execute(db);
  return [...rows];
}

/**
 * Every foreign key from our tables, and what would stop it holding (B1d-1).
 * The owner can drop one, or re-add it NOT VALID, or (from Postgres 18) make
 * it NOT ENFORCED, which Postgres marks not valid too, all without touching a
 * row; switching off the triggers
 * that enforce it takes a superuser, a tier above, as a planted cast does.
 * One row per column, in the key's order; unnest over two arrays is SQL
 * syntax, not a function, so it takes no pg_catalog.
 */
async function foreignKeys<Schema>(db: Kysely<Schema>): Promise<ForeignKeyRow[]> {
  const { rows } = await sql<ForeignKeyRow>`
    select ${QUALIFIED} as table,
           con.conname as name,
           pg_catalog.format('%I.%I', tn.nspname, t.relname) as target,
           fa.attname as column,
           ta.attname as target_column,
           con.convalidated as validated,
           exists (select 1 from pg_catalog.pg_trigger tr where tr.tgconstraint = con.oid)
             and not exists (
               select 1 from pg_catalog.pg_trigger tr where tr.tgconstraint = con.oid and tr.tgenabled <> 'O'
             ) as triggers_on,
           -- Postgres 18 can add a NOT NULL constraint NOT VALID, which marks the
           -- column NOT NULL while rows from before may still be null; 16 has none.
           -- The same expression is in CI-06's and A3c-1's COLUMNS queries.
           fa.attnotnull and not exists (
             select 1 from pg_catalog.pg_constraint nn
             where nn.conrelid = fa.attrelid and nn.contype = 'n' and not nn.convalidated
               and nn.conkey = array[fa.attnum]
           ) as not_null
    from pg_catalog.pg_constraint con
    join pg_catalog.pg_class c on c.oid = con.conrelid
    join pg_catalog.pg_namespace n on n.oid = c.relnamespace
    join pg_catalog.pg_class t on t.oid = con.confrelid
    join pg_catalog.pg_namespace tn on tn.oid = t.relnamespace
    cross join unnest(con.conkey, con.confkey) with ordinality as k(from_attnum, to_attnum, position)
    join pg_catalog.pg_attribute fa on fa.attrelid = con.conrelid and fa.attnum = k.from_attnum
    join pg_catalog.pg_attribute ta on ta.attrelid = con.confrelid and ta.attnum = k.to_attnum
    where ${OURS} and con.contype = 'f'
    order by 1, 2, k.position
  `.execute(db);
  return [...rows];
}

/**
 * Every CHECK constraint on our tables. Compared here, not in SQL, and read
 * uncast (see PresentRow): the owner can drop or reword one, or re-add it NOT
 * VALID, without touching a row. A table's status or amount rule goes that way.
 */
export async function checkConstraints<Schema>(db: Kysely<Schema>): Promise<CheckConstraint[]> {
  const { rows } = await sql<CheckConstraint>`
    select ${QUALIFIED} as table,
           con.conname as name,
           pg_catalog.pg_get_expr(con.conbin, con.conrelid) as expression,
           con.convalidated as validated
    from pg_catalog.pg_constraint con
    join pg_catalog.pg_class c on c.oid = con.conrelid
    join pg_catalog.pg_namespace n on n.oid = c.relnamespace
    where ${OURS} and con.contype = 'c'
    order by 1, 2
  `.execute(db);
  return [...rows];
}

/** Every primary key and unique constraint in our schemas, as Postgres prints it. */
export async function keyConstraints<Schema>(db: Kysely<Schema>): Promise<KeyConstraint[]> {
  // And every whole unique index no constraint stands on (a planted `create unique index` makes no constraint), as
  // pg_get_indexdef prints it: one a constraint stands on is that constraint's, named once. A partial one is the
  // schema policy's (partialUniqueIndexes), held there whole; plain indexes aren't keys.
  const { rows } = await sql<KeyConstraint>`
    select ${QUALIFIED} as table,
           con.conname as name,
           pg_catalog.pg_get_constraintdef(con.oid) as definition
    from pg_catalog.pg_constraint con
    join pg_catalog.pg_class c on c.oid = con.conrelid
    join pg_catalog.pg_namespace n on n.oid = c.relnamespace
    where ${OURS} and con.contype in ('p', 'u')
    union all
    select ${QUALIFIED} as table,
           ic.relname as name,
           pg_catalog.pg_get_indexdef(i.indexrelid) as definition
    from pg_catalog.pg_index i
    join pg_catalog.pg_class ic on ic.oid = i.indexrelid
    join pg_catalog.pg_class c on c.oid = i.indrelid
    join pg_catalog.pg_namespace n on n.oid = c.relnamespace
    where ${OURS} and i.indisunique and i.indpred is null
      and not exists (select from pg_catalog.pg_constraint k where k.conindid = i.indexrelid and k.conrelid = i.indrelid)
    order by 1, 2
  `.execute(db);
  return [...rows];
}

/**
 * Every right a role (the backup's, the operator's) was granted on what the database owner can grant:
 * our tables, sequences, columns, schemas and functions, and this database. Read
 * from the access lists, as publicGrants reads PUBLIC's, so a privilege a later
 * Postgres adds (as 17 added MAINTAIN) is seen with no list here to update.
 */
async function roleRights<Schema>(db: Kysely<Schema>, role: string): Promise<RoleRight[]> {
  const { rows } = await sql<RoleRight>`
    with held_by as (select r.oid from pg_catalog.pg_roles r where r.rolname = ${role}::text)
    select 'relation' as kind, ${QUALIFIED} as object, acl.privilege_type as privilege, acl.is_grantable as grantable
    from pg_catalog.pg_class c
    join pg_catalog.pg_namespace n on n.oid = c.relnamespace
    cross join pg_catalog.aclexplode(c.relacl) as acl
    where ${OURS} and (${ROW_KINDS} or c.relkind = 'S') and acl.grantee in (select b.oid from held_by b)
    union all
    select 'column', pg_catalog.format('column %I.%I.%I', n.nspname, c.relname, a.attname), acl.privilege_type,
           acl.is_grantable
    from pg_catalog.pg_class c
    join pg_catalog.pg_namespace n on n.oid = c.relnamespace
    join pg_catalog.pg_attribute a on a.attrelid = c.oid and a.attnum > 0 and not a.attisdropped
    cross join pg_catalog.aclexplode(a.attacl) as acl
    where ${OURS} and ${ROW_KINDS} and acl.grantee in (select b.oid from held_by b)
    union all
    select 'schema', pg_catalog.format('schema %I', n.nspname), acl.privilege_type, acl.is_grantable
    from pg_catalog.pg_namespace n
    cross join pg_catalog.aclexplode(n.nspacl) as acl
    where ${OURS} and acl.grantee in (select b.oid from held_by b)
    union all
    select 'function', pg_catalog.format('function %I.%I', n.nspname, p.proname), acl.privilege_type, acl.is_grantable
    from pg_catalog.pg_proc p
    join pg_catalog.pg_namespace n on n.oid = p.pronamespace
    cross join pg_catalog.aclexplode(p.proacl) as acl
    where ${OURS} and acl.grantee in (select b.oid from held_by b)
    union all
    select 'database', 'this database', acl.privilege_type, acl.is_grantable
    from pg_catalog.pg_database d
    cross join pg_catalog.aclexplode(d.datacl) as acl
    where d.datname = pg_catalog.current_database() and acl.grantee in (select b.oid from held_by b)
  `.execute(db);
  return [...rows];
}

/** A foreign key whole: its rows, gathered in order. */
interface ForeignKey {
  readonly table: string;
  readonly target: string;
  readonly columns: readonly string[];
  readonly targetColumns: readonly string[];
  readonly holds: { readonly validated: boolean; readonly triggers_on: boolean };
  /** Whether every one of its columns is NOT NULL. */
  readonly notNull: boolean;
}

function wholeKeys(rows: readonly ForeignKeyRow[]): ForeignKey[] {
  const keys = new Map<string, ForeignKey & { columns: string[]; targetColumns: string[]; notNull: boolean }>();
  for (const row of rows) {
    // A table's key names are unique on it.
    const id = JSON.stringify([row.table, row.name]);
    const key = keys.get(id) ?? {
      table: row.table,
      target: row.target,
      columns: [],
      targetColumns: [],
      holds: { validated: row.validated, triggers_on: row.triggers_on },
      notNull: true,
    };
    key.columns.push(row.column);
    key.notNull &&= row.not_null;
    key.targetColumns.push(row.target_column);
    keys.set(id, key);
  }
  return [...keys.values()];
}

/**
 * Every column the app role may UPDATE, through any route: a column grant, the
 * whole table's, PUBLIC or a role it is a member of. has_any_column_privilege
 * says only that some column is writable; an authority table needs to know
 * which (A3f-2).
 */
async function updatableColumns<Schema>(db: Kysely<Schema>, appRole: string): Promise<ColumnRow[]> {
  const { rows } = await sql<ColumnRow>`
    select ${QUALIFIED} as table, a.attname as column
    from pg_catalog.pg_attribute a
    join pg_catalog.pg_class c on c.oid = a.attrelid
    join pg_catalog.pg_namespace n on n.oid = c.relnamespace
    where ${OURS} and ${ROW_KINDS} and a.attnum > 0 and not a.attisdropped
      and pg_catalog.has_column_privilege(${appRole}::text, c.oid, a.attnum, 'UPDATE')
    order by 1, a.attnum
  `.execute(db);
  return [...rows];
}

/**
 * Casts beyond the ones Postgres ships. A planted cast on a built-in type could
 * make a stored value and the app's value read alike, which is how canonical
 * text (and so a state seal) could be made to match for two different values.
 * Only a superuser or a type's owner can create one — `agentx_owner` was
 * refused `CREATE CAST (bigint AS text)` on a real server (S32) — so this
 * watches a tier above the database owner. Everything Postgres ships has an
 * OID below FirstNormalObjectId; anything at or above it was made later.
 */
async function plantedCasts<Schema>(db: Kysely<Schema>): Promise<boolean> {
  const { rows } = await sql<PresentRow>`
    select pg_catalog.count(*) > 0 as present from pg_catalog.pg_cast where oid >= 16384
  `.execute(db);
  return rows[0]?.present === true;
}

/**
 * Settings that would reach a session of ours: one pinned to this database
 * (whatever role it names), or one pinned cluster-wide to a role we connect as.
 *
 * `pg_db_role_setting` is a **shared** catalogue — it covers the whole server,
 * not this database — so the scope has to be exact. A setting on our role *in
 * another database* reaches nothing of ours and is deliberately not flagged;
 * an early draft matched any role setting anywhere and reported another test's
 * database as drift in ours.
 *
 * A `search_path` set this way is the trap A3e-1a pins against, so one can no
 * longer take effect; its presence is still a sign someone tried, and another
 * setting (a statement timeout, an isolation level) could change how a
 * statement behaves.
 */
async function roleSettings<Schema>(db: Kysely<Schema>, roles: readonly string[]): Promise<boolean> {
  const { rows } = await sql<PresentRow>`
    select pg_catalog.count(*) > 0 as present
    from pg_catalog.pg_db_role_setting s
    where s.setdatabase = (
            select d.oid from pg_catalog.pg_database d where d.datname = pg_catalog.current_database()
          )
       or (
            s.setdatabase = 0
            and s.setrole in (
              select r.oid from pg_catalog.pg_roles r where r.rolname = any(${sql.val([...roles])}::text[])
            )
          )
  `.execute(db);
  return rows[0]?.present === true;
}

/**
 * Whether this database or either role has a connection limit of its own. The
 * owner can set one on its database, and Postgres answers it with the same
 * "too many connections" as a full server, which the check treats as a warning
 * for a time (schema-check.ts): so setting one is a change this check names.
 */
async function connectionLimits<Schema>(db: Kysely<Schema>, roles: readonly string[]): Promise<boolean> {
  const { rows } = await sql<PresentRow>`
    select (
      exists (
        select from pg_catalog.pg_database d
        where d.datname = pg_catalog.current_database() and d.datconnlimit <> -1
      )
      or exists (
        select from pg_catalog.pg_roles r
        where r.rolname = any(${sql.val([...roles])}::text[]) and r.rolconnlimit <> -1
      )
    ) as present
  `.execute(db);
  return rows[0]?.present === true;
}

const quoted = (name: string): string => `"${name}"`;

type FillInSweep = NonNullable<SchemaPolicy['fillInTables'][string]['sweptAfter']>;

/**
 * A table's retention policy (named `retention`): there, restrictive, for DELETE, applying to every role, reading as its entry says,
 * with no WITH CHECK (DELETE has none).
 */
function retentionProblems(table: string, found: readonly PolicyRow[], sweep: FillInSweep): SchemaProblem[] {
  // Postgres names a table's policies uniquely, so there is one at most.
  const [one] = found;
  if (one === undefined) return [`${table} has lost its ${RETENTION_POLICY} policy`];
  const problems: SchemaProblem[] = [];
  if (one.permissive) problems.push(`${table}'s ${RETENTION_POLICY} policy is no longer restrictive`);
  // 'd' is DELETE.
  if (one.command !== 'd') problems.push(`${table}'s ${RETENTION_POLICY} policy no longer covers DELETE alone`);
  if (!one.everyone) problems.push(`${table}'s ${RETENTION_POLICY} policy is limited to named roles`);
  if (one.expression !== retentionPolicyExpression(sweep)) {
    problems.push(`${table}'s ${RETENTION_POLICY} policy reads differently`);
  }
  if (one.check_expression !== null) problems.push(`${table}'s ${RETENTION_POLICY} policy has a WITH CHECK`);
  return problems;
}

/** Each table's columns, in the order the rows list them. */
function columnsByTable(rows: readonly ColumnRow[]): Map<string, string[]> {
  const byTable = new Map<string, string[]>();
  for (const { table, column } of rows) byTable.set(table, [...(byTable.get(table) ?? []), column]);
  return byTable;
}

/** Two column lists alike, in order. */
const same = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((each, index) => each === b[index]);

const checkNamed = ({ table, name }: Pick<CheckConstraint, 'table' | 'name'>): string =>
  `${table}'s CHECK constraint ${quoted(name)}`;

/**
 * The running CHECK constraints against the ones the migrations built: each
 * still there and reading the same, and none added beside them (a planted one
 * can refuse the very event that would set a hold).
 */
function builtCheckProblems(
  live: readonly CheckConstraint[],
  built: readonly Omit<CheckConstraint, 'validated'>[],
): SchemaProblem[] {
  const id = ({ table, name }: Pick<CheckConstraint, 'table' | 'name'>): string => JSON.stringify([table, name]);
  const liveById = new Map(live.map((one) => [id(one), one]));
  const builtIds = new Set(built.map(id));
  const problems: SchemaProblem[] = [];
  for (const one of built) {
    const found = liveById.get(id(one));
    if (found === undefined) problems.push(`${checkNamed(one)} is not there`);
    else if (found.expression !== one.expression) problems.push(`${checkNamed(one)} reads differently`);
  }
  for (const one of live) {
    if (!builtIds.has(id(one))) problems.push(`${checkNamed(one)} is not one the migrations built`);
  }
  return problems;
}

/**
 * The running keys against those the migrations built, as builtCheckProblems holds CHECK constraints: one added is
 * named only on a table the migrations built, as a new release's table, or a test's own, is judged by its shape.
 */
function builtKeyProblems(
  live: readonly KeyConstraint[],
  built: readonly KeyConstraint[],
  builtTables: ReadonlySet<string>,
  partial: SchemaPolicy['partialUniqueIndexes'],
): SchemaProblem[] {
  const id = ({ table, name }: Pick<KeyConstraint, 'table' | 'name'>): string => JSON.stringify([table, name]);
  // A listed partial index's name is the policy's to hold, whatever stands under it: said once, there.
  const policyHolds = new Set(partial.map(id));
  const named = ({ table, name }: KeyConstraint): string => `${table}'s key ${quoted(name)}`;
  const liveById = new Map(live.map((one) => [id(one), one]));
  const builtIds = new Set(built.map(id));
  return [
    ...built.flatMap((one) => {
      const found = liveById.get(id(one));
      if (found === undefined) return [`${named(one)} is not there`];
      return found.definition === one.definition ? [] : [`${named(one)} reads differently`];
    }),
    ...live
      .filter((one) => builtTables.has(one.table) && !builtIds.has(id(one)) && !policyHolds.has(id(one)))
      .map((one) => `${named(one)} is not one the migrations built`),
  ];
}

/** Each right the backup role holds beyond reading, and each it could hand on. */
function backupProblems({ kind, object, privilege, grantable }: RoleRight): SchemaProblem[] {
  return [
    ...(BACKUP_MAY[kind].includes(privilege) ? [] : [`${BACKUP_ROLE} may ${privilege} on ${object}`]),
    ...(grantable ? [`${BACKUP_ROLE} may grant ${privilege} on ${object}`] : []),
  ];
}

/**
 * The operator's role holding exactly its list (PL-57): a right more is one no
 * command needs, or one handed on; a right gone, a command that fails, or the
 * list and the database no longer the same release's. Each problem with the
 * table it is on, if any, so one on a table a release made or took away can be
 * held as that release's (a table renamed keeps its rights under its new name).
 * A right held that a coming migration grants (`coming`) is that release's too,
 * as long as it can't be handed on (OR2b).
 */
function operatorProblems(
  held: readonly RoleRight[],
  listed: readonly string[],
  coming: readonly string[],
): readonly { readonly problem: SchemaProblem; readonly table: string | undefined; readonly coming?: true }[] {
  const rights = new Set(held.map(({ object, privilege }) => `${privilege} on ${object}`));
  const tableOf = (object: string): string | undefined => {
    if (object.startsWith('column ')) return object.slice('column '.length).split('.').slice(0, 2).join('.');
    return object.includes(' ') ? undefined : object;
  };
  return [
    ...held.flatMap(({ object, privilege, grantable }) => {
      const right = `${privilege} on ${object}`;
      const table = tableOf(object);
      return [
        ...(listed.includes(right)
          ? []
          : [
              {
                problem: `${OPERATOR_ROLE} may ${right}`,
                table,
                ...(coming.includes(right) && !grantable ? { coming: true as const } : {}),
              },
            ]),
        ...(grantable ? [{ problem: `${OPERATOR_ROLE} may grant ${right}`, table }] : []),
      ];
    }),
    ...listed
      .filter((right) => !rights.has(right))
      .map((right) => ({
        problem: `${OPERATOR_ROLE} no longer holds ${right}`,
        table: tableOf(right.slice(right.indexOf(' on ') + ' on '.length)),
      })),
  ];
}

/** Each of our schemas owned by a role other than ours. */
function schemaOwnerProblems(allSchemas: readonly SchemaRow[], ownerRole: string): SchemaProblem[] {
  // `public` is Postgres's own schema, not one our migrations make: since
  // version 15 it belongs to the built-in `pg_database_owner`, which *is* the
  // database's owner by definition. 0001_baseline.sql takes every right on it
  // away from PUBLIC and no module uses it, and the pinned search_path means
  // nothing unqualified reaches it either way.
  const OWNS = new Set([ownerRole, 'pg_database_owner']);
  return allSchemas
    .filter((schema) => !OWNS.has(schema.owner))
    .map((schema) => `schema ${quoted(schema.name)} is owned by another role`);
}

/** A table's own shape: a plain table, ours, and walled by row-level security unless it is a global table. */
function relationProblems(relation: RelationRow, ownerRole: string, isGlobal: boolean): SchemaProblem[] {
  const name = relation.name;
  const problems: SchemaProblem[] = [];
  // A view or a foreign table in place of a table means every read now goes
  // somewhere else, with the policies of whatever it points at.
  if (relation.kind !== 'r') problems.push(`${name} is no longer a plain table`);
  if (relation.partitioned) problems.push(`${name} is partitioned`);
  if (relation.inherits) problems.push(`${name} is in an inheritance tree`);
  if (relation.owner !== ownerRole) problems.push(`${name} is owned by another role`);
  if (isGlobal) return problems;
  if (!relation.rls) problems.push(`${name} does not have row-level security enabled`);
  // Without FORCE, the table's owner is not subject to its own policies.
  if (!relation.forced) problems.push(`${name} does not have row-level security forced`);
  return problems;
}

/**
 * Policies: a tenant table has exactly the tenant policy, and its expression
 * is the one ADR-005 §2 gives. A fill-in table with a retention has its
 * retention policy too, exactly as its entry says, and no other (B1e).
 */
function policyProblems(
  allRelations: readonly RelationRow[],
  allPolicies: readonly PolicyRow[],
  globalTables: ReadonlySet<string>,
  sweptAfter: (table: string) => FillInSweep | undefined,
): SchemaProblem[] {
  const problems: SchemaProblem[] = [];
  const retentionPolicies = new Set<PolicyRow>();
  const byTable = new Map<string, PolicyRow[]>();
  for (const one of allPolicies) byTable.set(one.table, [...(byTable.get(one.table) ?? []), one]);
  for (const relation of allRelations) {
    const forTable = byTable.get(relation.name) ?? [];
    const isGlobal = globalTables.has(relation.name);
    const sweep = isGlobal ? undefined : sweptAfter(relation.name);
    if (sweep !== undefined) {
      for (const one of forTable) if (one.name === RETENTION_POLICY) retentionPolicies.add(one);
    }
    problems.push(...tablePolicyProblems(relation.name, forTable, isGlobal, sweep));
  }

  // Every tenant policy is also compared with the others. This needs no
  // constant and so no version to be right about: rewriting one table's wall
  // makes it differ from the rest, which is the attack as it would really
  // happen.
  const expressions = new Set(
    allPolicies
      .filter((one) => !globalTables.has(one.table) && !retentionPolicies.has(one))
      .map((one) => one.expression ?? ''),
  );
  if (expressions.size > 1) problems.push('the tenant policies no longer all read the same way');
  return problems;
}

/** One table's policies: none on a global table; otherwise its retention policy if it is swept, and the tenant policy. */
function tablePolicyProblems(
  table: string,
  found: readonly PolicyRow[],
  isGlobal: boolean,
  sweep: FillInSweep | undefined,
): SchemaProblem[] {
  if (isGlobal) return found.length > 0 ? [`${table} is a global table but carries a policy`] : [];
  if (sweep === undefined) return tenantPolicyProblems(table, found);
  const retention = found.filter((one) => one.name === RETENTION_POLICY);
  const rest = found.filter((one) => one.name !== RETENTION_POLICY);
  return [...retentionProblems(table, retention, sweep), ...tenantPolicyProblems(table, rest)];
}

/** A tenant table's one policy: the tenant policy, for every command and every role, reading as ADR-005 §2 gives. */
function tenantPolicyProblems(table: string, found: readonly PolicyRow[]): SchemaProblem[] {
  if (found.length !== 1) return [`${table} does not have exactly one row-security policy`];
  const [one] = found as readonly [PolicyRow];
  const problems: SchemaProblem[] = [];
  if (one.name !== TENANT_POLICY) problems.push(`${table}'s policy is not ${TENANT_POLICY}`);
  // '*' is ALL: one policy covering select, insert, update and delete alike.
  if (one.command !== '*') problems.push(`${table}'s policy no longer covers every command`);
  if (!one.everyone) problems.push(`${table}'s policy is limited to named roles`);
  if (one.expression !== TENANT_POLICY_EXPRESSION) problems.push(`${table}'s policy reads differently`);
  if (one.check_expression !== null && one.check_expression !== TENANT_POLICY_EXPRESSION) {
    problems.push(`${table}'s policy writes differently`);
  }
  return problems;
}

/**
 * Functions: the guards and the order key above are the only ones our schemas hold, and each must still be the function its migration wrote,
 * running with its caller's rights and looking names up where it pinned them.
 */
function functionProblems(fn: FunctionRow, ownerRole: string): SchemaProblem[] {
  const problems: SchemaProblem[] = [];
  if (fn.definer) problems.push(`${fn.name} runs with its owner's rights`);
  if (fn.owner !== ownerRole) problems.push(`${fn.name} is owned by another role`);
  if (fn.config !== PINNED_FUNCTION_CONFIG) problems.push(`${fn.name} does not pin its search_path`);
  return problems;
}

/** The bodies each function may hold: the one its migration wrote, and those a coming migration writes. */
export interface KnownBodies {
  readonly written: ReadonlyMap<string, string>;
  readonly coming: ReadonlyMap<string, ReadonlySet<string>>;
}

/**
 * How a function reads against the bodies known: one this image doesn't know, the body its
 * migration wrote, the next release's body exactly (release-shaped), or any other (the alarm at once).
 */
export function bodyReads(
  fn: { readonly name: string; readonly body: string },
  { written, coming }: KnownBodies,
): 'unknown' | 'as written' | 'coming' | 'other' {
  const body = written.get(fn.name);
  if (body === undefined) return 'unknown';
  if (fn.body === body) return 'as written';
  return coming.get(fn.name)?.has(fn.body) === true ? 'coming' : 'other';
}

/**
 * The bodies known, from those the migrations wrote and those coming. A coming trigger's function this image doesn't
 * know is a new one, held to its body as the rest are; one it knows gets a coming body beside the one it holds, never
 * one in its place, so a coming trigger can't loosen what a known function must be.
 */
export function knownBodies(
  written: ReadonlyMap<string, string>,
  comingTriggers: readonly ComingBody[],
  comingBodies: readonly ComingBody[],
): KnownBodies {
  const all = new Map(written);
  for (const one of comingTriggers) if (!all.has(one.function)) all.set(one.function, one.body);
  const coming = new Map<string, Set<string>>();
  for (const one of [...comingTriggers, ...comingBodies]) {
    if (all.get(one.function) === one.body) continue;
    coming.set(one.function, (coming.get(one.function) ?? new Set<string>()).add(one.body));
  }
  return { written: all, coming };
}

/**
 * The only triggers our schema has are the status guard 0004 installs, the
 * made-once guard 0032 installs, the fixed-at-creation guard 0035 installs
 * and the table guards 0039, 0040 and 0047 install, and each must still be that guard: a
 * planted trigger given its name would otherwise pass on its name alone. A
 * switched-off guard is drift too — Postgres keeps the row and stops running
 * it, which is tampering that leaves no trace in the table.
 */
function triggerProblems(
  trigger: TriggerRow,
  fixedCalls: ReadonlyMap<string, string>,
  writtenTriggers: readonly WrittenTrigger[],
): SchemaProblem[] {
  const written = writtenTriggers.find((one) => one.table === trigger.table && one.name === trigger.name);
  if (written !== undefined) return writtenTriggerProblems(trigger, written);
  const own = TABLE_GUARDS.find(
    (guard) => guard.table === trigger.table && guard.name === trigger.name && guard.function === trigger.function,
  );
  if (own !== undefined) return tableGuardProblems(trigger, own);
  if (trigger.name === MADE_ONCE && trigger.function === MADE_ONCE_FUNCTION) return madeOnceProblems(trigger);
  if (trigger.name === FIXED && trigger.function === FIXED_FUNCTION) return fixedProblems(trigger, fixedCalls);
  if (trigger.name !== STATUS_GUARD || trigger.function !== STATUS_GUARD_FUNCTION) {
    return [`${trigger.table} carries the trigger ${quoted(trigger.name)}`];
  }
  return statusGuardProblems(trigger);
}

/**
 * A guard put back to fire on some columns only (`UPDATE OF …`), or only
 * when a WHEN condition holds, keeps its name, function and events while
 * leaving every other change unchecked (the #220 review).
 */
function narrowedProblems(trigger: TriggerRow, name: string): SchemaProblem[] {
  const problems: SchemaProblem[] = [];
  if (trigger.on_columns) problems.push(`${trigger.table}'s ${name} fires on some columns only`);
  if (trigger.conditional) problems.push(`${trigger.table}'s ${name} fires only when a condition holds`);
  return problems;
}

/** A trigger held to the whole of how its migration wrote it, and firing. */
function writtenTriggerProblems(trigger: TriggerRow, { name, definition }: WrittenTrigger): SchemaProblem[] {
  return [
    ...(trigger.definition === definition ? [] : [`${trigger.table}'s ${name} is not the trigger its migration wrote`]),
    ...(trigger.enabled === 'O' ? [] : [`${trigger.table}'s ${name} is switched off`]),
  ];
}

/** The made-once guard, still as 0032 wrote it and firing. */
function madeOnceProblems(trigger: TriggerRow): SchemaProblem[] {
  const problems: SchemaProblem[] = [];
  // One that fires at other times, or is handed arguments, is not the guard 0032 wrote.
  if (trigger.type !== MADE_ONCE_TYPE || !trigger.definition.endsWith(`${MADE_ONCE_FUNCTION}()`)) {
    problems.push(`${trigger.table}'s ${MADE_ONCE} fires at other times`);
  }
  problems.push(...narrowedProblems(trigger, MADE_ONCE));
  if (trigger.enabled !== 'O') problems.push(`${trigger.table}'s ${MADE_ONCE} is switched off`);
  return problems;
}

/** A table's own guard, still as its migration wrote it and firing. */
function tableGuardProblems(trigger: TriggerRow, guard: TableGuard): SchemaProblem[] {
  const problems: SchemaProblem[] = [];
  if (trigger.type !== guard.type || !trigger.definition.endsWith(`${guard.function}()`)) {
    problems.push(`${trigger.table}'s ${guard.name} fires at other times`);
  }
  problems.push(...narrowedProblems(trigger, guard.name));
  if (trigger.enabled !== 'O') problems.push(`${trigger.table}'s ${guard.name} is switched off`);
  return problems;
}

/** A fixed-at-creation guard handed column names, quoted, one or more. */
const FIXED_CALL = /state_rules\.guard_fixed\('[a-z][a-z0-9_]*'(?:, '[a-z][a-z0-9_]*')*\)$/;

/**
 * The fixed-at-creation guard, still as 0035 wrote it and firing. On a table
 * the authority list names, it is handed exactly that table's columns: one
 * handed fewer would let the others change. Elsewhere it only holds more
 * still, so column names are all it needs.
 */
function fixedProblems(trigger: TriggerRow, fixedCalls: ReadonlyMap<string, string>): SchemaProblem[] {
  const problems: SchemaProblem[] = [];
  const call = fixedCalls.get(trigger.table);
  if (call === undefined ? !FIXED_CALL.test(trigger.definition) : !trigger.definition.endsWith(call)) {
    problems.push(`${trigger.table}'s ${FIXED} is given other columns`);
  }
  if (trigger.type !== FIXED_TYPE) problems.push(`${trigger.table}'s ${FIXED} fires at other times`);
  problems.push(...narrowedProblems(trigger, FIXED));
  if (trigger.enabled !== 'O') problems.push(`${trigger.table}'s ${FIXED} is switched off`);
  return problems;
}

/** The status guard, still as 0004 installs it and firing. */
function statusGuardProblems(trigger: TriggerRow): SchemaProblem[] {
  const problems = narrowedProblems(trigger, STATUS_GUARD);
  // A guard that fires on fewer events than 0004 installs leaves the moves it
  // no longer sees unchecked, while still passing on its name.
  if (trigger.type !== STATUS_GUARD_TYPE) problems.push(`${trigger.table}'s ${STATUS_GUARD} fires at other times`);
  else if (!guardArgumentsWellFormed(trigger.definition)) {
    problems.push(`${trigger.table}'s ${STATUS_GUARD} is given other arguments`);
  }
  // Postgres keeps a switched-off trigger's row and stops running it, which
  // is tampering that leaves no trace in the table itself.
  if (trigger.enabled !== 'O') problems.push(`${trigger.table}'s ${STATUS_GUARD} is switched off`);
  return problems;
}

/** Each listed table that is there but carries no trigger by the guard's name. */
function missingGuardProblems(
  tables: readonly string[],
  name: string,
  allRelations: readonly RelationRow[],
  allTriggers: readonly TriggerRow[],
): SchemaProblem[] {
  const problems: SchemaProblem[] = [];
  for (const table of tables) {
    const relation = allRelations.find((each) => each.plain === table);
    // Any trigger by another name is reported above as a trigger our schema should not hold.
    const guards = allTriggers.filter((trigger) => trigger.table === relation?.name && trigger.name === name);
    if (relation !== undefined && guards.length === 0) problems.push(`${relation.name} carries no ${name}`);
  }
  return problems;
}

/**
 * Indexes. A plain index missing is a matter of speed, so it is not checked
 * here, and nor is one not valid, which is all a plain index is while a
 * migration builds it concurrently, or after such a build failed (the next run
 * of that migration replaces it); a **unique** one is a wall. An invalid one
 * enforces nothing while still being listed, a partial one enforces nothing outside its condition
 * (but one the schema policy lists, exactly), and a unique key that leaves
 * org_id out would make two organisations collide (SEC-TEN-05, which CI-06
 * checks at migration time — this is the same rule on the running database).
 */
function indexProblems(
  index: IndexRow,
  isGlobal: boolean,
  allowedPartial: SchemaPolicy['partialUniqueIndexes'],
): SchemaProblem[] {
  if (!index.is_unique) return [];
  const problems: SchemaProblem[] = [];
  if (!index.is_valid) problems.push(`${index.table}'s index ${quoted(index.name)} is not valid`);
  if (index.predicate !== null) problems.push(...partialIndexProblems(index, allowedPartial));
  if (!isGlobal && !index.key_columns.includes('org_id')) {
    problems.push(`${index.table}'s unique index ${quoted(index.name)} does not cover org_id`);
  }
  return problems;
}

/**
 * A partial unique index stands only as the schema policy lists it (E2-1a):
 * found by its table and name, then held to the listed key columns, in order,
 * and to the listed condition as Postgres prints it.
 */
function partialIndexProblems(index: IndexRow, allowedPartial: SchemaPolicy['partialUniqueIndexes']): SchemaProblem[] {
  const named = `${index.table}'s unique index ${quoted(index.name)}`;
  const listed = allowedPartial.find((entry) => entry.table === index.table && entry.name === index.name);
  if (listed === undefined) return [`${named} is partial`];
  const problems: SchemaProblem[] = [];
  if (!same(index.key_columns, listed.columns)) problems.push(`${named} is partial on other columns than listed`);
  if (index.predicate !== listed.predicate) problems.push(`${named} is partial on another condition than listed`);
  return problems;
}

/**
 * Each partial unique index the schema policy lists, still there as one
 * (E2-1b): one dropped, or made again whole or not unique, leaves nothing for
 * the rule above to hold, so the wall it was (one supplier per payee) is gone.
 */
function missingPartialProblems(
  allowedPartial: SchemaPolicy['partialUniqueIndexes'],
  allIndexes: readonly IndexRow[],
): SchemaProblem[] {
  return allowedPartial
    .filter(
      (listed) =>
        !allIndexes.some(
          (index) =>
            index.table === listed.table && index.name === listed.name && index.is_unique && index.predicate !== null,
        ),
    )
    .map((listed) => `${listed.table}'s partial unique index ${quoted(listed.name)} is missing`);
}

/**
 * Tables held to narrower rights than a tenant table's, by the name the rest
 * of this check uses, each with the columns the app may change:
 * - an authority table (A3f-2): its sealed fields and its two signed-state
 *   columns, which is all record writes. Listed by its plain name, as the
 *   module wrote it and as CI's A3c-1 check matches it;
 * - a fill-in table (A5b): the columns the schema policy lists, by the name
 *   Postgres quotes. CI-06 checks the list itself (a reason, a tenant table
 *   outside the append-only schemas, only columns granted), and the policy
 *   reaches a server only through CI, so it is taken as it stands here.
 * A table on both lists may change only in the columns both allow.
 */
function narrowTables(
  allRelations: readonly RelationRow[],
  authorityTables: readonly SignedStateTable[],
  fillInTables: SchemaPolicy['fillInTables'],
  known: ReadonlySet<string>,
): { narrow: Map<string, ReadonlySet<string>>; problems: SchemaProblem[] } {
  const problems: SchemaProblem[] = [];
  const byPlainName = new Map(allRelations.map((relation) => [relation.plain, relation.name]));
  const narrow = new Map<string, ReadonlySet<string>>();
  for (const table of authorityTables) {
    const name = byPlainName.get(table.table);
    if (name === undefined) problems.push(`${table.table} is listed as an authority table but is not there`);
    else narrow.set(name, new Set([...table.fields.map((field) => field.column), ...OWN_COLUMNS]));
  }
  for (const [name, entry] of Object.entries(fillInTables)) {
    const asAuthority = narrow.get(name);
    if (!known.has(name)) {
      problems.push(`${name} is listed as a fill-in table but is not there`);
    } else if (asAuthority === undefined) {
      narrow.set(name, new Set(entry.columns));
    } else {
      problems.push(`${name} is listed as both an authority table and a fill-in table`);
      narrow.set(name, new Set(entry.columns.filter((column) => asAuthority.has(column))));
    }
  }
  return { narrow, problems };
}

/** The append-only schemas, and the tables in them held wider (exceptions) or narrower (read only, PL-57). */
interface AppendOnlyKinds {
  readonly schemas: ReadonlySet<string>;
  readonly exceptions: ReadonlySet<string>;
  readonly readsOnly: ReadonlySet<string>;
}

/** The rights a table not held narrower may hold: its global-table entry's, or its schema's kind's. */
function allowedRights(
  relation: RelationRow,
  entry: SchemaPolicy['globalTables'][string] | undefined,
  kinds: AppendOnlyKinds,
): Set<string> {
  if (entry?.appMay !== undefined) {
    // A table changed in part only may hold UPDATE on its listed columns, checked below.
    return new Set<string>(entry.appMayUpdate === undefined ? entry.appMay : [...entry.appMay, 'UPDATE']);
  }
  if (!kinds.schemas.has(relation.schema)) return new Set<string>(APP_ROW_RIGHTS);
  if (kinds.readsOnly.has(relation.name)) return new Set<string>(['SELECT']);
  return new Set<string>(kinds.exceptions.has(relation.name) ? EXCEPTION_RIGHTS : APPEND_ONLY_RIGHTS);
}

/** Each right the app role holds on a table not held narrower that its allow-list leaves out. */
function heldRightsProblems(
  allRelations: readonly RelationRow[],
  narrow: ReadonlyMap<string, ReadonlySet<string>>,
  allGrants: readonly GrantRow[],
  policy: SchemaPolicy,
  appRole: string,
): SchemaProblem[] {
  const held = new Map<string, Set<string>>();
  for (const grant of allGrants) {
    held.set(grant.table, (held.get(grant.table) ?? new Set()).add(grant.privilege));
  }
  const kinds: AppendOnlyKinds = {
    schemas: new Set(policy.appendOnlySchemas),
    exceptions: new Set(Object.keys(policy.appendOnlyExceptions)),
    readsOnly: new Set(Object.keys(policy.appReadsOnly)),
  };
  const problems: SchemaProblem[] = [];
  for (const relation of allRelations) {
    // Held to their own list, below.
    if (narrow.has(relation.name)) continue;
    // A global table that names its rights is held to them, on the table and
    // on each column alike (B1d-1): the directory's list is added to and read.
    const entry = Object.hasOwn(policy.globalTables, relation.name) ? policy.globalTables[relation.name] : undefined;
    const allowed = allowedRights(relation, entry, kinds);
    for (const right of held.get(relation.name) ?? []) {
      if (!allowed.has(right)) problems.push(`${appRole} may ${right} on ${relation.name}`);
    }
  }
  return problems;
}

/**
 * A narrow table: rows added and read, and changed only in the columns it
 * may change, each granted on its own.
 */
function narrowRightsProblems(
  name: string,
  mayChange: ReadonlySet<string>,
  allGrants: readonly GrantRow[],
  writableColumns: readonly string[],
  sweep: FillInSweep | undefined,
  appRole: string,
): SchemaProblem[] {
  const problems: SchemaProblem[] = [];
  const grantsOn = allGrants.filter((grant) => grant.table === name);
  const onTable = new Set(grantsOn.filter((grant) => grant.level === 'table').map((grant) => grant.privilege));
  // A fill-in table with a retention may be deleted from too: its retention policy holds each DELETE (B1e).
  const tableMay: readonly string[] = sweep === undefined ? NARROW_RIGHTS : [...NARROW_RIGHTS, 'DELETE'];
  for (const right of onTable) {
    if (!tableMay.includes(right)) problems.push(`${appRole} may ${right} on ${name}`);
  }
  for (const grant of grantsOn) {
    // A right on the whole table shows on its columns too; it is named once, above.
    if (grant.level !== 'column' || onTable.has(grant.privilege)) continue;
    if (!(NARROW_COLUMN_RIGHTS as readonly string[]).includes(grant.privilege)) {
      problems.push(`${appRole} may ${grant.privilege} on columns of ${name}`);
    }
  }
  for (const column of writableColumns) {
    if (!mayChange.has(column)) problems.push(`${appRole} may UPDATE ${name}'s column ${quoted(column)}`);
  }
  return problems;
}

/**
 * A global table changed in part only (B2-1): UPDATE on its listed columns,
 * each granted on its own, never on the whole table or any other column.
 */
function partialUpdateProblems(
  globalEntries: SchemaPolicy['globalTables'],
  allGrants: readonly GrantRow[],
  writableIn: ReadonlyMap<string, readonly string[]>,
  appRole: string,
): SchemaProblem[] {
  const problems: SchemaProblem[] = [];
  for (const [name, entry] of Object.entries(globalEntries)) {
    if (entry.appMayUpdate === undefined) continue;
    if (allGrants.some((grant) => grant.table === name && grant.level === 'table' && grant.privilege === 'UPDATE')) {
      problems.push(`${appRole} may UPDATE on ${name}`);
    }
    for (const column of writableIn.get(name) ?? []) {
      if (!entry.appMayUpdate.includes(column))
        problems.push(`${appRole} may UPDATE ${name}'s column ${quoted(column)}`);
    }
  }
  return problems;
}

/**
 * Global tables are listed with their exact columns, so a new one is a
 * reviewed change rather than something that appears. Every other table has
 * an org_id.
 */
function columnProblems(
  allColumns: readonly ColumnRow[],
  globalEntries: SchemaPolicy['globalTables'],
  allRelations: readonly RelationRow[],
  globalTables: ReadonlySet<string>,
): SchemaProblem[] {
  const problems: SchemaProblem[] = [];
  const columnsOf = columnsByTable(allColumns);
  for (const [name, entry] of Object.entries(globalEntries)) {
    const live = columnsOf.get(name);
    if (live === undefined) continue;
    if (live.join(',') !== [...entry.columns].join(',')) problems.push(`${name} no longer has exactly its columns`);
  }
  for (const relation of allRelations) {
    if (globalTables.has(relation.name)) continue;
    if (!(columnsOf.get(relation.name) ?? []).includes('org_id')) problems.push(`${relation.name} has no org_id`);
  }
  return problems;
}

/**
 * A foreign key something rests on: still there, from exactly its columns to
 * exactly the ones it points at, and holding. Any number of keys may match;
 * one that holds is enough. Its columns must be NOT NULL too: a key lets a row
 * with a null column through unchecked.
 */
function requiredKeyProblems(
  required: SchemaPolicy['requiredForeignKeys'][number],
  keys: readonly ForeignKey[],
): SchemaProblem[] {
  const problems: SchemaProblem[] = [];
  const named = `${required.table}'s foreign key to ${required.references}`;
  const matching = keys.filter(
    (key) =>
      key.table === required.table &&
      key.target === required.references &&
      same(key.columns, required.columns) &&
      same(key.targetColumns, required.referencedColumns),
  );
  const [first] = matching;
  if (first === undefined) problems.push(`${named} is not there`);
  else if (!matching.some(({ holds }) => holds.validated && holds.triggers_on)) {
    if (!first.holds.validated) problems.push(`${named} is not validated`);
    if (!first.holds.triggers_on) problems.push(`${named} has its triggers missing or switched off`);
  }
  if (first !== undefined && !first.notNull) problems.push(`${named} has a column that may be null`);
  return problems;
}

/**
 * Everything about the live database that differs from what the migrations
 * built. An empty list means no drift. It never throws for a difference: a
 * database that refuses the read throws, and the caller treats that as a failed
 * check in its own right.
 */
export async function liveSchemaDrift<Schema>(
  db: Kysely<Schema>,
  {
    appRole,
    ownerRole,
    policy = SCHEMA_POLICY,
    authorityTables = [],
    statusGuardedTables = [],
    madeOnceTables = [],
    fixedAtCreation = {},
    comingTriggers = COMING_TRIGGERS,
    comingBodies = COMING_BODIES,
    comingOperatorRights = COMING_OPERATOR_RIGHTS,
    built: { triggers: writtenTriggers, tables: builtTables, checks: builtChecks, keys: builtKeys = BUILT_KEYS } = {
      triggers: BUILT_TRIGGERS,
      tables: BUILT_TABLES,
      checks: BUILT_CHECKS,
    },
  }: SchemaGuardOptions,
): Promise<SchemaDrift> {
  // One after another on one connection: this check must not be what fills a full server (run day 5, S168 review).
  const reading = async (one: Kysely<Schema>) => {
    const version = await serverVersion(one);
    return [
      await relations(one),
      await schemas(one),
      await policies(one),
      await triggers(one),
      await functions(one),
      await rules(one),
      await indexes(one),
      await grants(one, appRole, version),
      await publicGrants(one),
      await columns(one),
      await updatableColumns(one, appRole),
      await plantedCasts(one),
      await roleSettings(one, [appRole, ownerRole, OPERATOR_ROLE]),
      await foreignKeys(one),
      await connectionLimits(one, [appRole, ownerRole]),
      await checkConstraints(one),
      await roleRights(one, BACKUP_ROLE),
      await roleRights(one, OPERATOR_ROLE),
      await keyConstraints(one),
    ] as const;
  };
  const [
    allRelations,
    allSchemas,
    allPolicies,
    allTriggers,
    allFunctions,
    allRules,
    allIndexes,
    allGrants,
    forPublic,
    allColumns,
    writable,
    casts,
    settings,
    allForeignKeys,
    limited,
    allChecks,
    backupHeld,
    operatorHeld,
    allKeys,
  ] = await db.connection().execute((one) => reading(one));

  const globalTables = new Set(Object.keys(policy.globalTables));
  const known = new Set(allRelations.map((relation) => relation.name));
  const sweptAfter = (table: string): FillInSweep | undefined =>
    Object.hasOwn(policy.fillInTables, table) ? policy.fillInTables[table]?.sweptAfter : undefined;
  const { narrow, problems: listing } = narrowTables(allRelations, authorityTables, policy.fillInTables, known);
  const writableIn = columnsByTable(writable);
  const keys = wholeKeys(allForeignKeys);
  // Each listed table's guard call as Postgres prints it, by the name its triggers carry.
  const fixedCalls = new Map(
    Object.entries(fixedAtCreation).flatMap(([table, fixed]) => {
      const relation = allRelations.find((each) => each.plain === table);
      const columns = fixed.map((column) => "'" + column + "'").join(', ');
      const call = `${FIXED_FUNCTION}(${columns})`;
      return relation === undefined ? [] : [[relation.name, call] as const];
    }),
  );

  // A table a release may just have made. Only a plain table of the owner's: the rest stays the alarm at once.
  const namedAsBuilt = new Set(builtTables);
  const newTables = allRelations.filter(
    (one) => !namedAsBuilt.has(one.name) && one.kind === 'r' && !one.inherits && one.owner === ownerRole,
  );
  const isNew = new Set(newTables.map(({ name }) => name));
  const gone = builtTables.filter((name) => !known.has(name));
  // A right of the operator's on a table a release made, or one it took away, is that release's, as the table is;
  // so is one a coming migration grants (OR2b).
  const byRelease = ({ table, coming }: { readonly table: string | undefined; readonly coming?: true }): boolean =>
    coming === true || (table !== undefined && (isNew.has(table) || gone.includes(table)));
  const operatorRightsDrift = operatorProblems(operatorHeld, policy.operatorRights, comingOperatorRights);
  // A coming trigger only when exact and firing as written; any other falls to the rules below, the alarm at once.
  const comingDefinitions = new Set(comingTriggers.map(({ definition }) => definition));
  const isComing = ({ definition, enabled }: TriggerRow): boolean =>
    comingDefinitions.has(definition) && enabled === 'O';
  const held = knownBodies(
    new Map([...GUARD_BODIES, ...writtenTriggers.map((one) => [one.function, one.body] as const)]),
    comingTriggers,
    comingBodies,
  );
  const bodiesRead = (as: ReturnType<typeof bodyReads>): FunctionRow[] =>
    allFunctions.filter((fn) => bodyReads(fn, held) === as);
  /** What a table's own shape breaks: the same rules, for those that stand and those new. */
  const shapeProblems = (
    tables: readonly RelationRow[],
    ofThese: (table: string) => boolean,
    listed: SchemaPolicy['globalTables'],
  ): SchemaProblem[] => [
    ...tables.flatMap((relation) => relationProblems(relation, ownerRole, globalTables.has(relation.name))),
    ...policyProblems(
      tables,
      allPolicies.filter((one) => ofThese(one.table)),
      globalTables,
      sweptAfter,
    ),
    ...allTriggers
      .filter((one) => ofThese(one.table) && !isComing(one))
      .flatMap((trigger) => triggerProblems(trigger, fixedCalls, writtenTriggers)),
    ...allIndexes
      .filter((one) => ofThese(one.table))
      .flatMap((index) => indexProblems(index, globalTables.has(index.table), policy.partialUniqueIndexes)),
    ...heldRightsProblems(tables, narrow, allGrants, policy, appRole),
    ...columnProblems(allColumns, listed, tables, globalTables),
  ];

  const newShape = shapeProblems(newTables, (table) => isNew.has(table), {});

  const problems: SchemaProblem[] = [
    ...schemaOwnerProblems(allSchemas, ownerRole),
    ...(gone.length === 0 ? [] : newShape),
    ...policy.tablesThatStay.filter((name) => !known.has(name)).map((name) => `${name} must be there`),
    ...shapeProblems(
      allRelations.filter((one) => !isNew.has(one.name)),
      (table) => !isNew.has(table),
      policy.globalTables,
    ),
    ...[...globalTables]
      .filter((listed) => !known.has(listed))
      .map((listed) => `${listed} is listed as a global table but is not there`),
    ...allFunctions.flatMap((fn) => functionProblems(fn, ownerRole)),
    ...bodiesRead('other').map((fn) => `${fn.name} is not the function the migration wrote`),
    // A rewrite rule can turn any statement into a different one, silently.
    ...allRules.map((rule) => `${rule.table} carries the rewrite rule ${quoted(rule.name)}`),
    // And each table whose status it holds must still carry it: one dropped leaves no trigger to find above.
    // The same for each table whose rows are made once.
    ...missingGuardProblems(statusGuardedTables, STATUS_GUARD, allRelations, allTriggers),
    ...missingGuardProblems(madeOnceTables, MADE_ONCE, allRelations, allTriggers),
    ...missingGuardProblems(Object.keys(fixedAtCreation), FIXED, allRelations, allTriggers),
    ...[...TABLE_GUARDS, ...writtenTriggers].flatMap((guard) =>
      missingGuardProblems([guard.table], guard.name, allRelations, allTriggers),
    ),
    ...missingPartialProblems(policy.partialUniqueIndexes, allIndexes),
    // Rights: an allow-list, so a privilege nobody thought about is a problem
    // rather than an omission.
    ...listing,
    ...[...narrow].flatMap(([name, mayChange]) =>
      narrowRightsProblems(name, mayChange, allGrants, writableIn.get(name) ?? [], sweptAfter(name), appRole),
    ),
    ...partialUpdateProblems(policy.globalTables, allGrants, writableIn, appRole),
    // Nothing in our schemas is PUBLIC's, whatever the privilege: a right every
    // role holds reaches the app as well, and reaches every role made later.
    ...forPublic.map((grant) => `PUBLIC may ${grant.privilege} on ${grant.table}`),
    ...policy.requiredForeignKeys.flatMap((required) => requiredKeyProblems(required, keys)),
    ...allChecks.filter(({ validated }) => !validated).map((one) => `${checkNamed(one)} is not validated`),
    ...backupHeld.flatMap(backupProblems),
    ...operatorRightsDrift.filter((one) => !byRelease(one)).map(({ problem }) => problem),
  ];

  if (casts) problems.push('the database carries a cast Postgres did not ship');
  if (settings) problems.push('a setting is pinned to this database or to a role');
  if (limited) problems.push('a connection limit is set on this database or on a role');

  return {
    atOnce: inOrder(problems),
    releaseShaped: inOrder([
      ...builtCheckProblems(allChecks, builtChecks),
      ...builtKeyProblems(allKeys, builtKeys, new Set(builtTables), policy.partialUniqueIndexes),
      ...bodiesRead('unknown').map((fn) => `${fn.name} is a function our schemas should not hold`),
      ...bodiesRead('coming').map((fn) => `${fn.name} holds the body a coming migration writes`),
      ...allTriggers.filter(isComing).map((one) => `${one.table} carries ${quoted(one.name)}, a coming trigger`),
      ...(gone.length === 0 ? newShape : []),
      ...gone.map((name) => `${name} is a table the migrations built, and is not there`),
      ...operatorRightsDrift.filter(byRelease).map(({ problem }) => problem),
    ]),
  };
}

/** All the drift as one list, in order: what a start refuses on, and what the tamper suites ask for. */
export async function liveSchemaProblems<Schema>(
  db: Kysely<Schema>,
  options: SchemaGuardOptions,
): Promise<SchemaProblem[]> {
  const { atOnce, releaseShaped } = await liveSchemaDrift(db, options);
  return inOrder([...atOnce, ...releaseShaped]);
}

// The organisation audit chains in Postgres (ADR-011 §3): schema `audit`, one
// chain per organisation. Recording and checking follow the steps in
// @agentx/platform/audit-chain, given a store over these tables.
//
// Recording an event locks the organisation's chain head, and ADR-006 §6 puts
// that lock last of all: work that records an event takes its other locks
// first. The app role can only add events and read them (SEC-EVD-01); the
// head is the one row it changes.
//
// Everything read back is checked as untrusted: the database owner could have
// changed any of it, or its column types. Each event's details are stored as
// the exact JSON text that was sealed, so a change that keeps their meaning
// (a key moved, a number written another way) still shows.
//
// An event whose details carry a state seal is a signed-state event (ADR-012
// §2, @agentx/platform/audit-chain/signed-state): the latest one for an object
// is what the object's authority fields must equal. It is found by the object
// in the log itself, never from a pointer the row keeps. It is believed only
// with every later event about the object, read in the same statement as the
// chain's head: each must be sealed, and none past the head. So an edit to any
// of them (the newest signed one stripped of its seal, say) shows at once,
// not only at the next chain check. And a chain holding any event past its
// head, which refuses every new event (the integrity hold's among them), is
// read as broken for every object, so a hold kept from being set is never
// read as clear.
//
// The integrity hold's own events are recorded only by the audit module's
// signed states (recordHoldEvent): `record` refuses its subject type, so no
// other module can write an event the hold is read from.
//
// A state seal goes through this trail only from the audit module's signed
// states: record, recordAlong and recordAllAlong refuse one on an event
// signedEvent did not mark. That is this trail's rule and no more. appendEvents,
// sealState and stateSealDetails are exported from @agentx/platform/audit-chain,
// so code with the keys and a connection could seal and append past it. The
// boundary rule audit-chain-only-where-a-chain-is-kept holds the other modules
// off that package; platform-controls, which keeps its own chain, and the apps,
// which are no modules, are not held by it.
//
// The object's newest signed events deleted or moved below the anchor, older
// than the last 1,000 of the chain, with its row rolled back to an older
// genuine version, leave every seal true (decisions 1 and 2b): the anchor
// check's walk keeps where each object's newest signed event was (the signed
// states' digest, AT13; @agentx/platform/audit-chain's digest-log.ts), and a
// trail given it reads an object whose newest signed event here is older than
// that, or none, as broken at that place. In memory: no trip. An object signed
// past the anchor isn't in it yet; the next check of the chain sees to that.
//
// Nor is one whose events all went with the chain's end not yet anchored, cut
// off by the owner with an earlier sealed head put back (AT13f): no seal fails,
// no walk finds a gap, and the object reads as never made. So every read here
// beside the chain's head also holds that head to the highest this process has
// seen the chain at (the digest's `heads`, asked before the statement as the
// object's place is): a head below it, none, one not sealed, or another event at
// its place (read in the same statement, by the events' key) is the chain cut
// back, broken there for every object it reads, unless the object is broken on
// its own already. A read from a transaction that hasn't moved the head raises
// it: such a read sees only what is committed, so nothing it raises can be rolled
// back. In memory, with no trip.
//
// A write raises it too (AT13h), to the head it moved the chain to, once its
// transaction commits (afterCommit, in the commit's own handling: no trip), and
// only where nothing that could undo part of the transaction (a savepoint's
// rollback, the idempotency claim's among them) was sent after the write was
// begun: so the newest events this process wrote are held from their commit,
// not from its next read. Asked before the head is locked, so a rebase after it
// sets the head aside, as a read's. And only where the head's lock showed the
// chain still ran through the head held to (heldThrough, the hash there read in
// the lock's own statement, S208): a write on a chain cut back goes on from the
// cut, and raising it would hide the cut from every read after.
//
// What this read can't see: a later event about the object deleted, or moved
// to another object or organisation, which the chain's check and anchor find;
// an event sealed with a key the app still holds, though rotated out, which
// only the chain's check refuses; and the table's owner rewriting its row
// security so that this query alone skips an event, which leaves the chain
// check blind too. The live schema guard (A3e-1b) and the owner-login alert
// (A3e-2) cover that; owner-tamper.db.test.ts shows the guard naming it.
//
// Events about an authority object are its state changes, few in its life;
// activity goes against other subjects (the rule in signed-states.ts). So the
// read is capped: past that many later events it throws rather than slow
// every decision, and rather than report the object broken, which would raise
// an alarm over nothing but volume.
import {
  type AnchorPoint,
  appendEvents,
  CHAIN_START,
  type Chain,
  type ChainBatchWriter,
  ChainBroken,
  type ChainEdgeReader,
  type ChainEdges,
  type ChainHead,
  type ChainProbe,
  type ChainProblem,
  type ChainReader,
  type ChainReport,
  type ChainStep,
  type CheckedPoint,
  headCutBelow,
  type HeadSeen,
  type HeadWatch,
  heldThrough,
  heldToWitnessed,
  placesOf,
  raiseWritten,
  clockOf,
  countIn,
  countStep,
  edgesIn,
  entryIsSealed,
  headFields,
  headIsSealed,
  LAST_COUNTED,
  OPERATOR_ID,
  operatorSignature,
  passStep,
  probeEdges,
  sealedSigned,
  type SignedSeen,
  type StateDigest,
  type StateSeal,
  stateSealIn,
  type StoredEntry,
  subjectKey,
  verifyChain,
  verifyFromAnchor,
  walkLast,
  watchingPlaces,
} from '@agentx/platform/audit-chain';
import {
  afterCommit,
  chainHeadWritten,
  type AnswersOf,
  assertTenant,
  type GatheredRead,
  timedLock,
  JOB_ANSWER_WITHIN_MS,
  readEachTenant,
  sendTogether,
  type SentTogether,
  tenantOfTransaction,
  withTenant,
} from '@agentx/platform/db';
import type { KeyProvider } from '@agentx/platform/keys';
import { hidesField } from '@agentx/platform/observability';
import { type Kysely, type QueryResult, type RawBuilder, sql, type Transaction } from 'kysely';

import { canonicalDetails, type IdGenerator, UUID } from '../../../shared-kernel/index.ts';
import {
  actorAsKept,
  type ActorType,
  type AuditActor,
  type AuditEvent,
  AuditEventRefused,
  type AuditSubjectKey,
  checkedEvent,
  eventContent,
  subjectKeyProblems,
  subjectTypeProblems,
} from '../domain/event.ts';
import { HISTORY_CHECK_SUBJECT, HOLD_SUBJECT, INVESTIGATION_SUBJECT } from '../domain/integrity-hold.ts';
import type { AuditTables } from './tables.ts';
import { type TrackedBefore, trackedBeforeIn } from './state-trail.ts';
import { witnessClassOf } from './witness-class.ts';
import { type EventSeen, MOST_WALKED_WITHIN, type ReadAhead, walkWithin, type WithinWalk } from './chain-frontier.ts';
import { chainWitness, noteCommitted, witnessedWrite, wroteTo } from './witnessing.ts';

/** A transaction on the audit tables, opened by withTenant for the organisation. */
export type AuditTransaction = Transaction<AuditTables>;

export interface RecordedAuditEvent {
  readonly id: string;
  readonly seq: bigint;
  readonly recordedAt: Date;
}

/** A read that can't be believed: `seq` is where, when it could be read. */
interface BrokenRead {
  readonly kind: 'broken';
  readonly seq?: bigint;
}

/**
 * An object's latest signed state, as the log holds it:
 * - `none`: no event about the object carries a state seal. For an object
 *   that exists, that is tampering too (its only seal stripped), never "not
 *   signed yet": verifiedState (signed-states.ts) denies it and raises the alarm
 * - `signed`: the latest one, whole: its seal, the version it made, its ID and place
 * - `broken`: it can't be believed: it or a later event about the object can't
 *   be read, fails its own hash or MAC, or lies past the chain's head; any
 *   event of the chain lies past the head, or there is no head for the events
 *   there are; the head itself fails its MAC; or the seal in its details is
 *   malformed.
 *   Someone past the app changed or forged it. `seq` is where, when it could
 *   be read.
 */
export type LatestSignedState =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'signed';
      readonly id: string;
      readonly seq: bigint;
      readonly recordedAt: Date;
      readonly version: number;
      readonly seal: StateSeal;
      /** Its action, and the earlier events it names (state-trail.ts): none for one recorded before the names. */
      readonly action: string;
      readonly tracked: TrackedBefore | undefined;
    }
  | BrokenRead;

/**
 * An object latestSignedStates can't judge now: more than LATER_EVENTS_READ
 * events about it since its newest signed one (latestSignedState's
 * TooManyEventsAboutObject). Not a tamper sign (partner decision 5, Phase 3):
 * a list leaves it out and says so, any other read is refused (A1b).
 */
interface BackloggedRead {
  readonly kind: 'backlog';
}

const BACKLOGGED: BackloggedRead = Object.freeze({ kind: 'backlog' });

/** An event to find: by its own ID, or as the one event about an object recorded once. */
export type EventToFind = { readonly eventId: string } | { readonly onlyAbout: AuditSubjectKey };

/** An event read back whole: its ID, its place in the chain, when it was recorded and what it says. */
export interface ReadEvent {
  readonly id: string;
  readonly seq: bigint;
  readonly recordedAt: Date;
  readonly event: AuditEvent;
}

/**
 * One event, found by its ID or its object (recordedEvent):
 * - `none`: no event of the organisation's has that ID, or is about that object
 * - `recorded`: the event, whole, sealed and no later than the chain's head
 * - `broken`: it can't be believed: it can't be read or fails its own hash or
 *   MAC, it lies past the head, or the chain holds any event past its head or
 *   has no head for the events there are (as latestSignedState reads a chain)
 */
export type RecordedEventCheck = { readonly kind: 'none' } | ({ readonly kind: 'recorded' } & ReadEvent) | BrokenRead;

/**
 * Every event about objects of some types (recordedEvents), in chain order:
 * `recorded`, each whole as recordedEvent believes one; or `broken`, at the
 * first that isn't, or where the chain holds an event past its head.
 */
export type RecordedEventsCheck = { readonly kind: 'recorded'; readonly events: readonly ReadEvent[] } | BrokenRead;

/** A page of the organisation's whole log (logPage), newest first, each event with its chain links. */
export interface LogPageToRead {
  /** Recorded at or after it. */
  readonly from: Date;
  /** Recorded before it. */
  readonly to: Date;
  /** Only these actions, when named. */
  readonly actions?: readonly string[] | undefined;
  /** Only this actor's, when named (decision 26: per person, one click). */
  readonly actor?: AuditActor | undefined;
  /**
   * Only events about one of these objects, when named (CO7's object filter;
   * a spend request's evidence, Phase 6 C2): each a type and a UUID, found on
   * 0005's index by object. None named is refused, as it would read nothing.
   */
  readonly subjects?: readonly AuditSubjectKey[] | undefined;
  /** Only events before this one in the chain: the page before's `next`. */
  readonly beforeSeq?: bigint | undefined;
  /** The most events the page holds. */
  readonly limit: number;
}

/** The log's events by one actor, as kept. */
const actorIs = ({ type, id }: AuditActor) => sql`e.actor_type = ${type} and e.actor_id = ${id}`;

/**
 * The log's events about any of `subjects`, each checked as an event's own
 * object is (a type, a UUID) before the log is read: the pairs as rows, so 0005's
 * index by object finds each one's events.
 */
export function subjectsAre(subjects: readonly AuditSubjectKey[]): RawBuilder<boolean> {
  if (subjects.length === 0) throw new RangeError('At least one object is read');
  const problems = subjects.flatMap(subjectKeyProblems);
  if (problems.length > 0) throw new AuditEventRefused(problems);
  const pairs = subjects.map(({ type, id }) => sql`(${type}, ${id}::uuid)`);
  return sql<boolean>`(e.subject_type, e.subject_id) in (${sql.join(pairs)})`;
}

/** An event a walk read (walkFrom): its place, time, subject and details as sealed. */
export interface WalkedEvent {
  readonly seq: bigint;
  readonly recordedAt: Date;
  readonly action: string;
  readonly subjectType: string;
  readonly subjectId: string;
  readonly subjectVersion: number;
  /** Its details, as the exact JSON text that was sealed. */
  readonly details: string;
}

/** The event a walk read, if it is of `actions`: its content's labelled parts (eventContent) name what it is. */
function walkedOf(entry: StoredEntry | undefined, actions: readonly string[]): WalkedEvent | undefined {
  const [, , , , action, , subjectType, subjectId, version, , details] = entry?.content ?? [];
  if (entry === undefined || typeof action !== 'string' || !actions.includes(action)) return undefined;
  if (typeof subjectType !== 'string' || typeof subjectId !== 'string' || typeof details !== 'string') return undefined;
  const subjectVersion = Number(version);
  return { seq: entry.seq, recordedAt: entry.recordedAt, action, subjectType, subjectId, subjectVersion, details };
}

/**
 * A walk's step (checkFromAnchor, passStep) and, for one that holds, each signed object its events named, with the
 * newest signed place it read (AT13): what the anchor check keeps in the signed states' digest.
 */
export type WalkedStep = ChainStep & { readonly signed?: SignedSeen };

/**
 * The walk's own reads, each event looked at as it goes for a signed state, by the rule the decisions' read finds the
 * newest by (latestWith: the seal's key in the details' text): no read of their own.
 */
function seeingSigned<Reader extends Pick<ChainReader, 'events'>>(reader: Reader, seen: Map<string, bigint>): Reader {
  return {
    ...reader,
    async events(after, upTo, limit) {
      const batch = await reader.events(after, upTo, limit);
      for (const entry of batch) {
        const subject = entry === undefined ? undefined : signedSubjectOf(entry);
        if (entry === undefined || subject === undefined) continue;
        const key = subjectKey(...subject);
        if ((seen.get(key) ?? 0n) < entry.seq) seen.set(key, entry.seq);
      }
      return batch;
    },
  };
}

/** The signed object an event is a state of (it carries a state seal): its type and ID, or none. */
function signedSubjectOf(entry: StoredEntry): readonly [string, string] | undefined {
  const [, , , , , , type, id, , , details] = entry.content;
  if (typeof type !== 'string' || typeof id !== 'string') return undefined;
  return typeof details === 'string' && details.includes(HAS_STATE_SEAL) ? [type, id] : undefined;
}

/** A step and what it saw, kept only for one that holds: a step that fails read no chain to believe. */
const walked = (step: ChainStep, seen: ReadonlyMap<string, bigint>): WalkedStep =>
  step.ok && seen.size > 0 ? { ...step, signed: seen } : step;

/** An event of the log as its page shows it: whole, with the hashes that link it into the chain, as hex. */
export interface LogEvent extends ReadEvent {
  readonly hash: string;
  readonly prevHash: string;
}

/**
 * A page of the log: `read`, its events newest first, each whole, and the
 * seq the next page starts before (null for none); or `broken`.
 */
type LogPageCheck =
  { readonly kind: 'read'; readonly events: readonly LogEvent[]; readonly next: bigint | null } | BrokenRead;

/**
 * Thrown by recordedEvents for more events than its caller's limit: a
 * history read whole or not at all, never cut short unseen.
 */
export class TooManyEventsToRead extends Error {
  constructor(limit: number) {
    super(`More than ${limit.toString()} events to read; the read is whole or not at all`);
    this.name = 'TooManyEventsToRead';
  }
}

/** The most events about an object, its newest signed one first, that one read takes. */
const LATER_EVENTS_READ = 1000;

/** The most objects latestSignedStates reads in one statement. */
const MOST_LATEST_READ = 500;

/**
 * Thrown by latestSignedState for an object with more than
 * LATER_EVENTS_READ events since its newest signed one: activity recorded
 * against the object itself, which belongs against another subject.
 */
export class TooManyEventsAboutObject extends Error {
  constructor() {
    super(
      `More than ${LATER_EVENTS_READ.toString()} events about the object since its newest signed state; activity belongs against another subject`,
    );
    this.name = 'TooManyEventsAboutObject';
  }
}

/** One organisation's chain to probe, the place it is probed against (its anchor), and the heads copies witnessed. */
interface ProbeAsked {
  readonly orgId: string;
  readonly from: CheckedPoint;
  /**
   * The heads copies witnessed above the anchor (TR-1), asked before the probe: each one's hash read in its statement. A
   * head above the chain's, or another event at a place, is the chain cut back (`cut_back`), whatever else it found.
   */
  readonly heldTo?: readonly HeadSeen[];
}

/** What the probe found of one chain, or that its read failed. */
type HeadProbe = ChainProbe | { readonly kind: 'missed'; readonly error: unknown };

/**
 * How many organisations one transaction of the probe reads, all on one trip: two statements each. 500 keeps a page's
 * answers inside a trip's limit on a slow day (measured, 4D2e E8).
 */
const PROBE_PAGE = 500;

export interface AuditTrail {
  /**
   * Adds the event to the organisation's chain, in the caller's transaction:
   * it commits or rolls back with the change it records. Takes the chain
   * head's lock, which comes last (ADR-006 §6). Throws AuditEventRefused for
   * an event that breaks the rules, a state seal among them (signedEvent), and
   * ChainBroken if the chain fails its
   * check at the head or holds events past it, so nothing more is added to a
   * chain someone has tampered with.
   */
  record(tx: AuditTransaction, orgId: string, event: AuditEvent): Promise<RecordedAuditEvent>;
  /**
   * Checks the organisation's whole chain up to its head (SEC-EVD-02), and
   * that it still holds its last anchor, which the caller must pass, undefined
   * only for a chain never anchored (SEC-DB-11). Reads only,
   * and only in withTenant's transaction for that organisation: in any other,
   * row security would show its chain as empty.
   */
  verify(tx: AuditTransaction, orgId: string, anchor: AnchorPoint | undefined): Promise<ChainReport>;
  /**
   * `verify` in a transaction of its own, withTenant's for the organisation,
   * each statement limited to 10 seconds (waits for locks included), so a stop
   * can close the pool soon after: for the anchor check of every
   * organisation's chain (B1d-2). The check keeps its own deadline too, since
   * someone who owns the database can get round this one.
   */
  verifyAlone(db: Kysely<AuditTables>, orgId: string, anchor: AnchorPoint | undefined): Promise<ChainReport>;
  /**
   * The chain checked from its last anchor (verifyFromAnchor, 4D2e E): at most
   * `most` events past it, in withTenant's transaction for the organisation,
   * limited as verifyAlone's. For a chain that moved; it reads the wall's own
   * organisation alone, so a chain it can't see reads as empty, never another's.
   * A step that holds says which signed objects it read (WalkedStep, AT13).
   */
  checkFromAnchor(
    db: Kysely<AuditTables>,
    orgId: string,
    from: CheckedPoint,
    most?: number,
    /** The heads copies witnessed (TR-1), asked before the walk: a step that doesn't pass through each is `cut_back`. */
    heldTo?: readonly HeadSeen[],
    /** Where the hashes of the events it reads recorded from `since` on are kept (TR-1: late heads held to them). */
    recent?: { readonly since: Date; readonly found: Map<bigint, Buffer> },
  ): Promise<WalkedStep>;
  /**
   * checkFromAnchor from a place a check of the organisation's own reached (S206 V4: the notice check's), keeping the
   * events of `actions` its walk read. They are given only for a step that holds, each then in its place in one
   * unbroken stretch from `from`: an event deleted, edited or planted there, even for a moment, fails the step.
   */
  walkFrom(
    db: Kysely<AuditTables>,
    orgId: string,
    from: CheckedPoint,
    most: number,
    actions: readonly string[],
    /** As checkFromAnchor's (TR-7 A2): a step that doesn't pass through each it can judge is `cut_back`, keeping nothing. */
    heldTo?: readonly HeadSeen[],
  ): Promise<{ readonly step: ChainStep; readonly kept: readonly WalkedEvent[] }>;
  /**
   * One step of a full pass over the chain's old events (passStep, 4D2e E), in a transaction as checkFromAnchor's,
   * each trip's answer limited as verifyAlone's: the anchor check runs it (E7). A step that holds says which signed
   * objects it read (WalkedStep, AT13), so a pass brings a chain anchored before the digest into it.
   */
  passStep(
    db: Kysely<AuditTables>,
    orgId: string,
    cursor: CheckedPoint,
    target: CheckedPoint,
    most: number,
    /** The places whose hashes the step keeps as it reads them (TR-1: witnessed heads confirmed on the way). */
    watch?: { readonly heads: readonly HeadSeen[]; readonly found: Map<bigint, Buffer> },
  ): Promise<WalkedStep>;
  /** Whether every event of a stretch of the chain is stored (countStep, 4D2e E), in a transaction as passStep's. */
  countStep(db: Kysely<AuditTables>, orgId: string, after: bigint, upTo: bigint): Promise<ChainProblem | undefined>;
  /** The chain's last `most` events up to `target` walked (walkLast, 4D2e E7), in a transaction as passStep's. */
  walkLast(db: Kysely<AuditTables>, orgId: string, target: CheckedPoint, most: number): Promise<ChainStep>;
  /**
   * Each organisation's chain probed against the place given (probeEdges, 4D2e E8): its edges and its last events
   * counted, one statement each under that organisation's own wall, PROBE_PAGE of them a transaction and a trip
   * (readEachTenant), `pagesAtOnce` pages at a time, each on a connection of its own. In the order given; stops
   * between pages once `signal` aborts: those not reached are not in the answer. One whose read failed is `missed`.
   */
  probeHeads(
    db: Kysely<AuditTables>,
    chains: readonly ProbeAsked[],
    signal?: AbortSignal,
    pagesAtOnce?: number,
  ): Promise<ReadonlyMap<string, HeadProbe>>;
  /**
   * Whether the organisation's chain still holds its last anchor, in one read:
   * its head not behind it, and the event anchored there the one anchored (not
   * a chain grown again on a wound-back head). Not the whole check (`verify`):
   * for a decision that must not pass a chain wound back (Tx A, ADR-012 §2),
   * in withTenant's transaction for the organisation, its head locked.
   */
  keepsAnchor(tx: AuditTransaction, orgId: string, anchor: AnchorPoint): Promise<boolean>;
  /**
   * keepsAnchor, with the chain walked from `from` (the path frontier, chain-frontier.ts: TR-1 F.3) to its head on the
   * same trip: the edges at `from` and the events past it read in statements of their own, sent together with the
   * anchor's, then re-hashed (walkWithin). More than `most` past `from` is `too_far`. Its head locked, as keepsAnchor's.
   */
  keepsAnchorWithin(
    tx: AuditTransaction,
    orgId: string,
    anchor: AnchorPoint,
    from: CheckedPoint,
    most?: number,
  ): Promise<{ readonly kept: boolean; readonly walk: WithinWalk }>;
  /**
   * record, with `statement` (a data-modifying one, given the event's ID and
   * a condition to AND to its filter: that the event was written) run in the
   * event's own write (4D2d P8): a signed row's pointer to the event. Every
   * row it gave back as JSON (undefined if they don't read as rows). Nothing
   * it changes stays if the event is refused: the transaction rolls back.
   */
  recordAlong(
    tx: AuditTransaction,
    orgId: string,
    event: AuditEvent,
    statement: (eventId: string, gate: RawBuilder<unknown>) => RawBuilder<unknown>,
  ): Promise<RecordedAuditEvent & { readonly along: readonly Readonly<Record<string, unknown>>[] | undefined }>;
  /**
   * recordAlong for events that belong together, in their order (4D2d P13):
   * the head locked once and moved once, all of them in one statement with
   * `statement`, which is given the last one's ID. They share one time. Each
   * event as recorded, and the statement's rows, as recordAlong gives them.
   */
  recordAllAlong(
    tx: AuditTransaction,
    orgId: string,
    events: readonly AuditEvent[],
    statement: (lastEventId: string, gate: RawBuilder<unknown>) => RawBuilder<unknown>,
    /**
     * `headHeld` (S206 V4): where this transaction has already moved the chain's head, go on from the head it left,
     * with no read of the head of its own: one trip, not two, for events that follow a change's own (a notice's record).
     * `also` (GM-1a, GM-1b): more data-modifying statements in the same write, given every event's ID in their order,
     * so other rows' pointers go in with their own events (a month's total and a payee's windows with its request's);
     * each one's rows in `alsoAlong`, in the same order.
     */
    options?: {
      readonly headHeld?: boolean;
      readonly also?: (eventIds: readonly string[], gate: RawBuilder<unknown>) => readonly RawBuilder<unknown>[];
    },
  ): Promise<{
    readonly recorded: readonly RecordedAuditEvent[];
    readonly along: readonly Readonly<Record<string, unknown>>[] | undefined;
    readonly alsoAlong: readonly (readonly Readonly<Record<string, unknown>>[] | undefined)[];
  }>;
  /**
   * The object's latest signed state (ADR-012 §2): of the events about it,
   * the newest whose details carry a state seal, with every later event about
   * it sealed and no event of the chain past the head (see the file's comment
   * for what it can't see). Only in withTenant's transaction for that
   * organisation, like `verify`.
   */
  latestSignedState(tx: AuditTransaction, orgId: string, subject: AuditSubjectKey): Promise<LatestSignedState>;
  /**
   * latestSignedState in one statement with the object's row, read by the
   * caller's `rowRead` (a select of that one row, which may lock it), run
   * first as a materialized CTE (4D2d P3a). Every row it gave, as it gave it.
   * The log is read on the statement's snapshot, taken before any wait for
   * the row's lock: a row changed during that wait points at an event this
   * read can't see, so a caller believes the pair only when they agree.
   */
  latestSignedStateWithRow(
    tx: AuditTransaction,
    orgId: string,
    subject: AuditSubjectKey,
    rowRead: RawBuilder<unknown>,
  ): Promise<LatestWithRow>;
  /**
   * latestSignedStateWithRow for several rows in one statement (4D2d P8):
   * gatheredRowReads' rows, read and locked in their order, each with its
   * object's latest signed state, of its table's subject type. In the order
   * given: the ID each row's read named (null for none found) and every row
   * it gave, as latestSignedStateWithRow gives them; an object with more
   * than LATER_EVENTS_READ events since its newest signed one is answered
   * `backlog`, as latestSignedStates answers one. The log is read on the
   * statement's snapshot, as latestSignedStateWithRow's.
   */
  latestSignedStatesGathered(
    tx: AuditTransaction,
    orgId: string,
    reads: readonly GatheredRead[],
  ): Promise<readonly GatheredLatest[]>;
  /**
   * latestSignedStatesGathered of at least one read, with `before` on the same trip ahead of it, in its order (4D2d
   * P17): each its own statement, so what the read's snapshot sees is what stood once `before` had its locks.
   */
  latestSignedStatesGatheredBehind<const Before extends readonly SentTogether[]>(
    tx: AuditTransaction,
    orgId: string,
    before: Before,
    reads: readonly GatheredRead[],
  ): Promise<{ readonly ahead: AnswersOf<Before>; readonly answers: readonly GatheredLatest[] }>;
  /**
   * latestSignedState for many objects of one type, in one statement: each
   * ID asked, in lower case, with its object's latest signed state, judged
   * alone as latestSignedState judges one. At most MOST_LATEST_READ objects.
   * An object with more than LATER_EVENTS_READ events since its newest signed
   * one is answered `backlog`, and the others read again without it (Phase 3
   * A1b): its caller decides whether that refuses the whole read.
   */
  latestSignedStates(
    tx: AuditTransaction,
    orgId: string,
    type: string,
    ids: readonly string[],
  ): Promise<ReadonlyMap<string, LatestSignedState | BackloggedRead>>;
  /**
   * The IDs of every object of this type the organisation's log holds any
   * event about, sealed or not, in order (a uuid, so lower case), after the ID
   * `after` (null from the start): at most `limit` and one more, so the caller
   * can tell a list cut short. For finding an object whose row is gone. Only
   * in withTenant's transaction for that organisation, like `verify`.
   */
  subjectIds(
    tx: AuditTransaction,
    orgId: string,
    type: string,
    limit: number,
    after?: string | null,
  ): Promise<string[]>;
  /**
   * The action of the newest event about the object, as the table holds it,
   * believed in nothing: no hash, MAC or head is checked, so it decides
   * nothing and raises no alarm. Only a cheap look for a job deciding whether
   * to make the verified read at all; null for none. Only in withTenant's
   * transaction for that organisation, like `verify`.
   */
  newestActionUnverified(tx: AuditTransaction, orgId: string, subject: AuditSubjectKey): Promise<string | null>;
  /**
   * One event of the organisation's, found by its own ID, or as the first
   * event about an object recorded once (an investigation of the hold): read
   * with the chain's head in one statement and believed only whole
   * (RecordedEventCheck). A second event about such an object, whole, would
   * need the app's keys. Only in withTenant's transaction for that
   * organisation, like `verify`.
   */
  recordedEvent(tx: AuditTransaction, orgId: string, find: EventToFind): Promise<RecordedEventCheck>;
  /**
   * Every event of the organisation's about an object of `subjectTypes` (and
   * only the one `subjectId` names, and of `actions` alone, when they do), in chain order, each
   * believed only whole as recordedEvent believes one, read with the chain's
   * head in one statement: a history a decision rests on (who granted a
   * member's role, ADR-012 §1; when a supplier was last verified, E3-2a).
   * Past `limit` events it throws
   * TooManyEventsToRead, unless `newest` asks for the latest alone. An event deleted from the history is the chain's
   * check's and anchor's to find, as for any read of the log. Only in
   * withTenant's transaction for that organisation, like `verify`.
   */
  recordedEvents(tx: AuditTransaction, orgId: string, find: HistoryToRead): Promise<RecordedEventsCheck>;
  /**
   * recordedEvents for each history asked, in one statement with the chain's
   * head (4D2d P8): each judged as recordedEvents judges one, in the order
   * asked. At most MOST_HISTORIES_READ.
   */
  recordedHistories(
    tx: AuditTransaction,
    orgId: string,
    finds: readonly HistoryToRead[],
  ): Promise<readonly RecordedEventsCheck[]>;
  /**
   * A page of the organisation's whole log for its admins (Phase 3 E10,
   * decision 24): every event recorded in [from, to), of `actions` and by
   * `actor` when named (decision 26), before `beforeSeq`, newest first, in one
   * statement with the chain's head (0048's and 0051's indexes). Each believed only whole, as recordedEvents believes
   * one: its MAC seals its seq and its link to the event before, so no event
   * on the page can stand anywhere else in the chain. An event deleted is the
   * chain's check's and anchor's to find, as for any read of the log. Only in
   * withTenant's transaction for that organisation.
   */
  logPage(tx: AuditTransaction, orgId: string, find: LogPageToRead): Promise<LogPageCheck>;
}

/**
 * A history to read (recordedEvents): its objects' types, one object (or
 * several: `subjectIds`, never with `subjectId`) and some actions alone if
 * named, and the most events it may hold.
 */
export interface HistoryToRead {
  readonly subjectTypes: readonly string[];
  readonly subjectId?: string;
  readonly subjectIds?: readonly string[];
  readonly actions?: readonly string[];
  readonly limit: number;
  /**
   * Only the newest `limit` events, still in chain order, and never
   * TooManyEventsToRead: for a read that rests on the latest alone, such as
   * the suspension a subject is under now (Phase 3 decision 7).
   */
  readonly newest?: true;
  /**
   * Only the oldest `limit` events, never TooManyEventsToRead: for a read
   * that pages forward, or stops at the first that counts (a cancel since a
   * request's decision, F1 G1). Never with `newest`.
   */
  readonly oldest?: true;
  /** Only events recorded after this seq: those since another event (F1 G1). */
  readonly afterSeq?: bigint;
}

/**
 * The objects a history reads (HistoryToRead), or undefined for every object
 * of its types (compared as uuids, so in any case); refuses a find that breaks
 * its rules.
 */
function objectsToRead({ subjectTypes, subjectId, subjectIds }: HistoryToRead): readonly string[] | undefined {
  const named = subjectId === undefined ? subjectIds : [subjectId];
  const problems = [
    ...subjectTypes.flatMap(subjectTypeProblems),
    ...((named ?? []).every((id) => UUID.test(id)) ? [] : ['subject.id must be a UUID']),
  ];
  if (problems.length > 0) throw new AuditEventRefused(problems);
  if (subjectTypes.length === 0) throw new RangeError('At least one subject type is read');
  if (subjectId !== undefined && subjectIds !== undefined) throw new RangeError('One object or several, not both');
  // None named would read every object's history, which a caller asking for some never means.
  if (named?.length === 0) throw new RangeError('At least one object is read');
  return named;
}

/**
 * The events a history picks (HistoryToRead), refused before any SQL if it
 * breaks its rules: one past the limit tells one cut short, and the newest
 * or oldest alone are never more than asked.
 */
interface HistoryPick {
  readonly which: RawBuilder<unknown>;
  readonly limit: number;
  readonly newest: boolean;
}

function historyPick(find: HistoryToRead): HistoryPick {
  const { subjectTypes, actions, limit, newest = false, oldest = false, afterSeq } = find;
  const objects = objectsToRead(find);
  if (!Number.isSafeInteger(limit) || limit < 1) throw new RangeError('The limit is a whole number from 1');
  if (newest && oldest) throw new RangeError('The newest events or the oldest, not both');
  const which = sql.join(
    [
      sql`e.subject_type = any(${[...subjectTypes]}::text[])`,
      ...(objects === undefined ? [] : [sql`e.subject_id = any(${[...objects]}::uuid[])`]),
      ...(actions === undefined ? [] : [sql`e.action = any(${[...actions]}::text[])`]),
      ...(afterSeq === undefined ? [] : [sql`e.seq > ${afterSeq}`]),
    ],
    sql` and `,
  );
  return { which, limit: newest || oldest ? limit : limit + 1, newest };
}

/** The organisation's chain, named by its ID in lower case, as Postgres returns a uuid. */
function chainOf(orgId: string): Chain & { readonly kind: 'organisation' } {
  if (!UUID.test(orgId)) throw new AuditEventRefused(['the organisation ID must be a UUID']);
  return { kind: 'organisation', orgId: orgId.toLowerCase() };
}

const isText = (value: unknown): value is string => typeof value === 'string';

/**
 * Finds a signed-state event by its details' text: canonical JSON, where the
 * key can only appear as a key, since quotes inside a value are escaped.
 */
export const HAS_STATE_SEAL = '"stateFingerprint":';

/** The head read alongside the events, if it is whole: readable and sealed. */
function headIsWhole(keys: KeyProvider, chain: Chain, row: Readonly<Record<string, unknown>>): ChainHead | undefined {
  const head = headFields({
    seq: row.head_seq,
    hash: row.head_hash,
    mac: row.head_mac,
    mac_key_version: row.head_mac_key_version,
  });
  return head !== undefined && headIsSealed(keys, chain, head) ? head : undefined;
}

/** The details' JSON text as an object, or nothing if it isn't one. */
export function detailsObject(text: unknown): Readonly<Record<string, unknown>> | undefined {
  if (typeof text !== 'string') return undefined;
  try {
    const parsed: unknown = JSON.parse(text);
    return typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)
      ? (parsed as Readonly<Record<string, unknown>>)
      : undefined;
  } catch {
    return undefined;
  }
}

/** What the chain sealed for a stored event, from its own columns, or nothing if one can't be read. */
export function contentOf(row: Readonly<Record<string, unknown>>): StoredEntry['content'] | undefined {
  const { actor_type: actorType, actor_id: actorId, action, subject_type: subjectType, subject_id: subjectId } = row;
  const { subject_version: subjectVersion, details } = row;
  if (![actorType, actorId, action, subjectType, subjectId, details].every(isText)) return undefined;
  if (typeof subjectVersion !== 'number') return undefined;
  return eventContent(
    {
      actor: { type: actorType as ActorType, id: actorId as string },
      action: action as string,
      subject: { type: subjectType as string, id: subjectId as string, version: subjectVersion },
    },
    details as string,
  );
}

/** The chain's head (`h`) and the first event past it (`past`), as every read of events beside the head gives them. */
const HEAD_COLUMNS = sql`h.org_id is not null as has_head, h.seq as head_seq, h.hash as head_hash, h.mac as head_mac,
  h.mac_key_version as head_mac_key_version, past.past_head, past.seen_hash`;

/**
 * The operator's signature on an event of its, and where signing started on the
 * chain (PL-57, sealedSigned): read only for the operator's events, the rare
 * ones, so every other row costs nothing. A chain with no start written by 0079
 * was started after it: its start is its first place.
 */
const OPERATOR_COLUMNS = sql`
  case when e.actor_id = ${OPERATOR_ID} then (
    select s.signature from audit.operator_signatures s where s.org_id = e.org_id and s.seq = e.seq
  ) end as signature,
  case when e.actor_id = ${OPERATOR_ID} then (
    select s.key_version from audit.operator_signatures s where s.org_id = e.org_id and s.seq = e.seq
  ) end as signature_key_version,
  case when e.actor_id = ${OPERATOR_ID} then coalesce(
    (select f.signed_from from audit.operator_signing_starts f where f.org_id = e.org_id), 1::bigint
  ) end as signed_from`;

/** An event's own columns (`e`), as stored: the anchored event's read has these alone (edges). */
const EVENT_COLUMNS = sql`e.seq, e.id, e.recorded_at, e.actor_type, e.actor_id, e.action, e.subject_type,
  e.subject_id, e.subject_version, e.details, e.prev_hash, e.hash, e.mac, e.mac_key_version,
  e.recorded_at = pg_catalog.date_trunc('milliseconds', e.recorded_at) as whole_ms`;

/**
 * Those and the operator's signature, as wholeEvent, wholeEntry, the chain's
 * check and the recovery plan's rows (chain-rows.ts) judge them.
 */
export const SIGNED_EVENT_COLUMNS = sql`${EVENT_COLUMNS}, ${OPERATOR_COLUMNS}`;

/**
 * The chain's head and the first event past it, joined to each row of a read's `from`. The head's place is compared
 * bare, a branch each for a chain with and without a head (S178): under the tenant wall a `coalesce(h.seq, 0)` isn't
 * leakproof, so Postgres filtered it after the wall instead of seeking with it, and every read walked the
 * organisation's whole log (Stage G on Azure: 38,095 rows, 1,265 pages a read, every decision slower as its log grew).
 */
export const headJoins = (
  chain: Chain & { readonly kind: 'organisation' },
  /** The heads the read is held to (AT13f, TR-1): the hash of each one's event read too, by the key, in their order. */
  heldTo: readonly HeadSeen[] = [],
): RawBuilder<unknown> => sql`
  left join audit.heads h on h.org_id = ${chain.orgId}
  cross join lateral (
    select case when h.org_id is null
      then (select pg_catalog.min(p.seq) from audit.events p where p.org_id = ${chain.orgId} and p.seq > 0)
      else (select pg_catalog.min(p.seq) from audit.events p where p.org_id = ${chain.orgId} and p.seq > h.seq)
    end as past_head,
    ${hashesAt(chain.orgId, heldTo)} as seen_hash
  ) as past`;

/**
 * The hashes of the events at the places of `heads` (TR-1), in their order, a null where there is none, at or below
 * `upTo` where given: one statement's subquery, each a seek on the events' key. A null array with none to read.
 */
function hashesAt(orgId: string, heads: readonly HeadSeen[], upTo?: RawBuilder<unknown>): RawBuilder<unknown> {
  if (heads.length === 0) return sql`null::bytea[]`;
  return sql`array(
    select (select s.hash from audit.events s
            where s.org_id = ${orgId} and s.seq = a.seq ${upTo === undefined ? sql`` : sql`and s.seq <= ${upTo}`})
    from pg_catalog.unnest(${placesOf(heads)}::bigint[]) with ordinality as a (seq, n)
    order by a.n
  )`;
}

/**
 * The events `which` picks, in chain order and at most `limit`, each beside
 * the chain's head and the first event past it, all in one statement so they
 * come from the same moment. With no event picked, one row with the head alone.
 * With `each`, the limit is each of those objects' own (Phase 3 A1b), so no
 * object's events can crowd out another's.
 */
async function eventsWithHead(
  tx: AuditTransaction,
  chain: Chain & { readonly kind: 'organisation' },
  which: RawBuilder<unknown>,
  limit: number,
  {
    each,
    newest = false,
    alongside,
    heldTo,
  }: {
    readonly each?: readonly string[];
    readonly newest?: boolean;
    readonly alongside?: RawBuilder<unknown>;
    readonly heldTo?: readonly HeadSeen[] | undefined;
  } = {},
): Promise<readonly Readonly<Record<string, unknown>>[]> {
  // The oldest events first, or the newest (HistoryToRead.newest); either way handed back in chain order, below.
  const order = newest ? sql`order by e.seq desc` : sql`order by e.seq`;
  const picked =
    each === undefined
      ? sql`select e.* from audit.events e where e.org_id = ${chain.orgId} and ${which} ${order} limit ${limit}`
      : sql`select e.* from pg_catalog.unnest(${each}::uuid[]) as a (id) cross join lateral (
          select e.* from audit.events e
          where e.org_id = ${chain.orgId} and e.subject_id = a.id and ${which} ${order} limit ${limit}
        ) as e`;
  // A caller's row, read first (it may wait for the row's lock), its rows given back as JSON on every row (rowsAlong).
  let withRow = sql``;
  let rowColumn = sql``;
  if (alongside !== undefined) {
    withRow = sql`with target_row as materialized (${alongside})`;
    rowColumn = sql`, (select pg_catalog.json_agg(pg_catalog.row_to_json(r)) from target_row r) as row_json`;
  }
  const { rows } = await sql<Record<string, unknown>>`
    ${withRow}
    select ${HEAD_COLUMNS},
           ${SIGNED_EVENT_COLUMNS}${rowColumn}
    from (values (1)) as one (x)
    ${headJoins(chain, heldTo)}
    left join lateral (${picked}) as e on true
    order by e.seq
  `.execute(tx);
  return rows;
}

/** The most histories recordedHistories (and so gatherHistories) reads in one statement: a caller with more reads them in parts. */
export const MOST_HISTORIES_READ = 8;

/**
 * Each history's events as recordedEvents picks one's (`which`, at most
 * `limit`, the newest when asked), all beside the chain's head and the first
 * event past it in one statement, as eventsWithHead reads one: each row's
 * `find` is its history's place in the list. With no event picked, one row
 * with the head alone.
 */
async function historiesWithHead(
  tx: AuditTransaction,
  chain: Chain & { readonly kind: 'organisation' },
  picks: readonly HistoryPick[],
  heldTo: readonly HeadSeen[] | undefined,
): Promise<readonly Readonly<Record<string, unknown>>[]> {
  const each = picks.map(
    ({ which, limit, newest }, find) =>
      sql`(select ${find}::integer as find, e.* from audit.events e
        where e.org_id = ${chain.orgId} and ${which} ${newest ? sql`order by e.seq desc` : sql`order by e.seq`}
        limit ${limit})`,
  );
  const { rows } = await sql<Record<string, unknown>>`
    select ${HEAD_COLUMNS}, e.find,
           ${SIGNED_EVENT_COLUMNS}
    from (values (1)) as one (x)
    ${headJoins(chain, heldTo)}
    left join lateral (${sql.join(each, sql` union all `)}) as e on true
    order by e.find, e.seq
  `.execute(tx);
  return rows;
}

/** latestSignedStateWithRow's answer: the latest signed state, and the caller's rows (undefined if they don't read as rows). */
export interface LatestWithRow {
  readonly latest: LatestSignedState;
  readonly rows: readonly Readonly<Record<string, unknown>>[] | undefined;
}

/** latestSignedStatesGathered's answer for one row: the ID its read named, its latest signed state, and its rows. */
export interface GatheredLatest {
  readonly id: string | null;
  readonly latest: LatestSignedState | BackloggedRead;
  readonly rows: readonly Readonly<Record<string, unknown>>[] | undefined;
}

/**
 * Each gathered row's object's newest signed event and every one after it,
 * at most LATER_EVENTS_READ + 1 each, beside the chain's head and the first
 * event past it, all in one statement with the rows' reads (their CTEs, run
 * first: the objects CTE reads them in order), as eventsWithHead reads one
 * object's with its row. One row at least for each object, its `item` its
 * place in the list, in the list's order.
 */
function gatheredWithHead(
  chain: Chain & { readonly kind: 'organisation' },
  reads: readonly GatheredRead[],
  heldTo: readonly HeadSeen[] | undefined,
): RawBuilder<Record<string, unknown>> {
  const each = reads.map(
    (read, item) =>
      sql`select ${item}::integer as item, ${read.subject}::text as subject_type, ${read.id} as subject_id,
        (select pg_catalog.json_agg(pg_catalog.row_to_json(r)) from ${read.name} r) as row_json`,
  );
  return sql<Record<string, unknown>>`
    with ${sql.join(reads.map(({ cte }) => cte))},
    objects as materialized (${sql.join(each, sql` union all `)})
    select o.item, o.subject_id::text as asked_id, o.row_json,
           ${HEAD_COLUMNS},
           ${SIGNED_EVENT_COLUMNS}
    from objects o
    ${headJoins(chain, heldTo)}
    left join lateral (
      select e.* from audit.events e
      where e.org_id = ${chain.orgId} and e.subject_type = o.subject_type and e.subject_id = o.subject_id
        and e.seq >= (
          select pg_catalog.max(s.seq) from audit.events s
          where s.org_id = ${chain.orgId} and s.subject_type = o.subject_type and s.subject_id = o.subject_id
            and pg_catalog.strpos(s.details, ${HAS_STATE_SEAL}) > 0
        )
      order by e.seq limit ${LATER_EVENTS_READ + 1}
    ) as e on true
    order by o.item, e.seq
  `;
}

/** Refuses reads of a subject type the log doesn't take. */
function gatheredAllowed(reads: readonly GatheredRead[]): void {
  const problems = reads.flatMap(({ subject }) => subjectTypeProblems(subject));
  if (problems.length > 0) throw new AuditEventRefused(problems);
}

/** The caller's rows eventsWithHead read alongside (its `row_json`), none when it found none: undefined if they don't read as rows. */
function rowsAlong(
  first: Readonly<Record<string, unknown>> | undefined,
): readonly Readonly<Record<string, unknown>>[] | undefined {
  const found: unknown = first?.row_json ?? [];
  if (!Array.isArray(found)) return undefined;
  const rows = found.filter((row): row is Record<string, unknown> => typeof row === 'object' && row !== null);
  return rows.length === found.length ? rows : undefined;
}

/**
 * The event a row holds, if it is whole: readable and sealed by its own hash
 * and MAC, with `head` whole. Its callers have refused a chain holding any
 * event past the head, in the same statement, so none here lies past it.
 */
function wholeEvent(
  keys: KeyProvider,
  chain: Chain,
  row: Readonly<Record<string, unknown>>,
  head: ChainHead | undefined,
): ReadEvent | undefined {
  return wholeEntry(keys, chain, row, head)?.read;
}

/** As wholeEvent, with the sealed fields it checked: the log's page shows their hashes (E10). */
function wholeEntry(
  keys: KeyProvider,
  chain: Chain,
  row: Readonly<Record<string, unknown>>,
  head: ChainHead | undefined,
): { readonly read: ReadEvent; readonly sealed: Omit<StoredEntry, 'content'> } | undefined {
  const sealed = sealedSigned(keys, chain, row);
  const content = contentOf(row);
  const details = detailsObject(row.details);
  if (
    sealed === undefined ||
    content === undefined ||
    details === undefined ||
    head === undefined ||
    !entryIsSealed(keys, chain, { ...sealed, content })
  ) {
    return undefined;
  }
  // contentOf read each of these as text, and the version as a number, or the row wasn't whole.
  const { actor_type: actorType, actor_id: actorId, action, subject_type: type, subject_id: subjectId } = row;
  const read = Object.freeze({
    id: sealed.id,
    seq: sealed.seq,
    recordedAt: sealed.recordedAt,
    event: Object.freeze({
      actor: { type: actorType as ActorType, id: String(actorId) },
      action: String(action),
      subject: { type: String(type), id: String(subjectId), version: Number(row.subject_version) },
      details: Object.freeze({ ...details }) as AuditEvent['details'],
    }),
  });
  return { read, sealed };
}

/** A read that can't be believed, at `seq` when it could be read. */
function brokenAt(seq: unknown): BrokenRead {
  return typeof seq === 'bigint' ? { kind: 'broken', seq } : { kind: 'broken' };
}

/** An event as recording writes it: checked, with its details' text as sealed. */
interface EventToWrite {
  readonly event: AuditEvent;
  readonly details: string;
}

/** A head this transaction moved, the time read when its lock was taken, and what that lock found held (AT13h). */
interface HeadMoved {
  readonly head: ChainHead;
  readonly now: Date;
  readonly held: boolean;
}

/**
 * What a write was held to (AT13h): the head its watch gave, and once the head is locked, whether the chain still ran
 * through it (heldThrough), without which its commit raises nothing (raiseWritten): a write on a chain cut back below
 * the head held to goes on from the cut, and raising it would hide the cut.
 */
interface WriteHold {
  readonly seen: readonly HeadSeen[];
  held: boolean;
}

/**
 * The head each transaction last moved, by organisation (S206 V4). The lock it took on the head row stays held to the
 * transaction's end, so no one else moves the head meanwhile: a later record in the same transaction that asks
 * (`headHeld`) goes on from it with no read of its own. Its move still holds only from that head, so one gone stale
 * (a savepoint rolled back past it) moves nothing, and is read again (recordAllAs).
 */
const headsMoved = new WeakMap<object, Map<string, HeadMoved>>();

/**
 * The organisations each transaction has gone to move the head of (AT13f): its reads see its own events, which may
 * never commit, so none of them raises the head this process has seen.
 */
const headsTaken = new WeakMap<object, Set<string>>();

/**
 * Each transaction's reads of signed states (TR-3): for every object read, the newest signed place it found there
 * (0 for none), by its digest key. A walk later in the same transaction that names an object's newer signed state is a
 * read made on a chain that moved under it (readBelowWalk): an event hidden while the transaction read, put back
 * before its walk.
 */
const readPlaces = new WeakMap<object, Map<string, bigint>>();

/** A read's place kept for its transaction: the lowest it has found of the object. */
export function placeRead(tx: object, type: string, id: string, latest: LatestSignedState): void {
  if (latest.kind === 'broken') return;
  const place = latest.kind === 'none' ? 0n : latest.seq;
  const byKey = readPlaces.get(tx) ?? new Map<string, bigint>();
  readPlaces.set(tx, byKey);
  const key = subjectKey(type, id);
  // The lowest kept: a later read of the object that found more never covers one that found less (an event hidden for
  // the first read alone).
  const before = byKey.get(key);
  if (before === undefined || place < before) byKey.set(key, place);
}

/** A history read in a transaction (TR-3): what it asked for, and the places of the events it got. */
export interface HistoryRead {
  readonly types?: ReadonlySet<string>;
  readonly ids?: ReadonlySet<string>;
  readonly actions?: ReadonlySet<string>;
  readonly afterSeq?: bigint;
  /** An event read by its ID alone. */
  readonly eventId?: string;
  /** How far the read reached where it took only part (`newest`/`oldest` up to its limit, or one event about an object). */
  readonly from?: bigint;
  readonly upTo?: bigint;
  readonly got: ReadonlySet<bigint>;
}

/** Each transaction's history reads, for the walk later in it to hold them to (historyMissed). */
const historyReads = new WeakMap<object, HistoryRead[]>();

export function historyRead(tx: object, read: HistoryRead): void {
  const reads = historyReads.get(tx) ?? [];
  historyReads.set(tx, reads);
  reads.push(read);
}

/** A list read kept: its filter, how far it reached where it took part only, and what it got. */
export function listRead(tx: object, find: HistoryToRead, read: RecordedEventsCheck): void {
  if (read.kind !== 'recorded') return;
  const got = new Set(read.events.map(({ seq }) => seq));
  const named = find.subjectId === undefined ? find.subjectIds : [find.subjectId];
  const places = [...got];
  const full = places.length >= find.limit;
  const lowest = places.reduce<bigint | undefined>(
    (one, seq) => (one === undefined || seq < one ? seq : one),
    undefined,
  );
  const highest = places.reduce<bigint | undefined>(
    (one, seq) => (one === undefined || seq > one ? seq : one),
    undefined,
  );
  historyRead(tx, {
    types: new Set(find.subjectTypes),
    ...(named === undefined ? {} : { ids: new Set(named.map((id) => id.toLowerCase())) }),
    ...(find.actions === undefined ? {} : { actions: new Set(find.actions) }),
    ...(find.afterSeq === undefined ? {} : { afterSeq: find.afterSeq }),
    // Part of what matches only: the newest up to the limit reach down to the lowest got; the oldest, up to the highest.
    ...(full && find.newest === true && lowest !== undefined ? { from: lowest } : {}),
    ...(full && find.oldest === true && highest !== undefined ? { upTo: highest } : {}),
    got,
  });
}

/** One event read kept for the walk later in the transaction (historyMissed): by its ID, or as its object's first. */
function eventRead(tx: object, find: EventToFind, found: bigint | undefined): void {
  const got = new Set(found === undefined ? [] : [found]);
  if ('eventId' in find) {
    historyRead(tx, { eventId: find.eventId.toLowerCase(), got });
    return;
  }
  historyRead(tx, {
    types: new Set([find.onlyAbout.type]),
    ids: new Set([find.onlyAbout.id.toLowerCase()]),
    ...(found === undefined ? {} : { upTo: found }),
    got,
  });
}

/** Whether a history read asked for this event and didn't get it, within how far it reached. */
function missedBy(read: HistoryRead, seen: EventSeen): boolean {
  if (read.got.has(seen.seq)) return false;
  if (read.eventId !== undefined) return read.eventId === seen.id;
  if (read.types?.has(seen.subjectType) !== true) return false;
  if (read.ids !== undefined && !read.ids.has(seen.subjectId.toLowerCase())) return false;
  if (read.actions !== undefined && !read.actions.has(seen.action)) return false;
  if (read.afterSeq !== undefined && seen.seq <= read.afterSeq) return false;
  if (read.from !== undefined && seen.seq < read.from) return false;
  return read.upTo === undefined || seen.seq <= read.upTo;
}

/**
 * The first event a walk later in the transaction read that one of its history reads asked for and didn't get (TR-3):
 * a history read made on a chain that moved under it (an event hidden while it read, put back before the walk). None
 * where every history read stands.
 */
export function historyMissed(tx: object, seen: readonly EventSeen[] | undefined): EventSeen | undefined {
  const reads = historyReads.get(tx);
  if (reads === undefined || seen === undefined) return undefined;
  return seen.find((event) => reads.some((read) => missedBy(read, event)));
}

/** A walked event as a history's filter names it: org events' content order (eventContent). */
function eventSeenIn(entry: StoredEntry): EventSeen | undefined {
  const [, , , , action, , type, id] = entry.content;
  if (typeof action !== 'string' || typeof type !== 'string' || typeof id !== 'string') return undefined;
  return { seq: entry.seq, id: entry.id, subjectType: type, subjectId: id, action };
}

/**
 * The first object this transaction read whose newest signed state a walk later in it found further on (`signed`, the
 * walk's own: each object's newest place on it): the read was made on a chain that moved under it, put back before the
 * walk (TR-3). None where every read stands.
 */
export function readBelowWalk(tx: object, signed: SignedSeen): readonly [string, bigint] | undefined {
  const byKey = readPlaces.get(tx);
  if (byKey === undefined) return undefined;
  for (const [key, place] of signed) {
    const read = byKey.get(key);
    if (read !== undefined && read < place) return [key, place];
  }
  return undefined;
}

/** Recording's steps over the audit tables, for one organisation and the events recorded together, in their order. */
function writerFor(
  tx: AuditTransaction,
  keys: KeyProvider,
  orgId: string,
  toWrite: readonly EventToWrite[],
  along: Along | undefined,
  headHeld: boolean,
  hold: WriteHold,
): ChainBatchWriter {
  let lockedAt: Date | undefined;
  /** Whether the move took; one that did is the head this transaction goes on from. */
  const moved = (took: boolean, head: ChainHead): boolean => {
    if (took && lockedAt !== undefined) {
      const byOrg = headsMoved.get(tx) ?? new Map<string, HeadMoved>();
      byOrg.set(orgId, { head, now: lockedAt, held: hold.held });
      headsMoved.set(tx, byOrg);
    }
    return took;
  };
  return {
    async lockHead() {
      headsTaken.set(tx, (headsTaken.get(tx) ?? new Set<string>()).add(orgId));
      const held = headHeld ? headsMoved.get(tx)?.get(orgId) : undefined;
      if (held !== undefined) {
        // Going on from its own move: the chain runs through what it held to as the first lock found.
        lockedAt = held.now;
        hold.held = held.held;
        return held;
      }
      // The clock in the outer select, which reads a row only once the inner one has locked it; with it, the hash at
      // the head held to (AT13h), at or below the head locked, by the events' key: no trip of its own.
      const { rows } = await timedLock('headLockMs', () =>
        sql<Record<string, unknown>>`
        with locked as materialized (
          select h.seq, h.hash, h.mac, h.mac_key_version from audit.heads h
          where h.org_id = ${orgId}
          for no key update
        )
        select l.*, pg_catalog.date_trunc('milliseconds', pg_catalog.clock_timestamp()) as now,
               ${hashesAt(orgId, hold.seen, sql`l.seq`)} as seen_hash
        from locked l
      `.execute(tx),
      );
      const row = rows[0];
      if (row === undefined) return undefined;
      hold.held = heldThrough(hold.seen, row.seen_hash);
      lockedAt = clockOf(row, chainOf(orgId));
      return { head: headFields(row), now: lockedAt };
    },

    async start(head) {
      await tx
        .insertInto('audit.heads')
        .values({ org_id: orgId, seq: head.seq, hash: head.hash, mac: head.mac, mac_key_version: head.macKeyVersion })
        .onConflict((conflict) => conflict.column('org_id').doNothing())
        .execute();
    },

    async appendAll(sealedEvents, head, previous) {
      // One statement: the head moves only if it is still `previous` with no event past it,
      // and the events are written only if the head moved, so a refused one leaves nothing behind.
      const last = sealedEvents.at(-1);
      if (last === undefined) return false;
      const selects = sealedEvents.map((sealed, index) => {
        // One sealed for each, in their order (recordAllAs).
        const written = toWrite[index];
        if (written === undefined) throw new RangeError('An event sealed that was not asked for');
        const { event, details } = written;
        return sql`
          select m.org_id, ${sealed.seq}::bigint, ${sealed.id}::uuid, ${sealed.recordedAt}::timestamptz,
                 ${event.actor.type}::text, ${event.actor.id}::text, ${event.action}::text,
                 ${event.subject.type}::text, ${event.subject.id}::uuid, ${event.subject.version}::integer,
                 ${details}::text, ${sealed.prevHash}::bytea, ${sealed.hash}::bytea, ${sealed.mac}::bytea,
                 ${sealed.macKeyVersion}::integer
          from moved m
        `;
      });
      const insert = sql`
        insert into audit.events (org_id, seq, id, recorded_at, actor_type, actor_id, action, subject_type,
                                  subject_id, subject_version, details, prev_hash, hash, mac, mac_key_version)
        ${sql.join(selects, sql` union all `)}
      `;
      // The operator's events signed with its own key, which no other process holds (PL-57): written with them, in
      // the same statement, only if the head moved; a role that may not add a signature can't write the events.
      const chain: Chain = { kind: 'organisation', orgId };
      const signatures = sealedEvents.flatMap((sealed, index) => {
        const signed = operatorSignature(keys, chain, toWrite[index]?.event.actor.id ?? '', sealed);
        return signed === undefined
          ? []
          : [sql`(${sealed.seq}::bigint, ${signed.signature}::bytea, ${signed.keyVersion}::integer)`];
      });
      const sign =
        signatures.length === 0
          ? sql``
          : sql`, signed as (
              insert into audit.operator_signatures (org_id, seq, signature, key_version)
              select m.org_id, v.seq, v.signature, v.key_version
              from moved m cross join (values ${sql.join(signatures)}) as v (seq, signature, key_version)
              returning 1
            )`;
      const move = sql`
        update audit.heads
        set seq = ${head.seq}, hash = ${head.hash}, mac = ${head.mac}, mac_key_version = ${head.macKeyVersion}
        where org_id = ${orgId} and seq = ${previous.seq} and hash = ${previous.hash}
          and not exists (select from audit.events p where p.org_id = ${orgId} and p.seq > ${previous.seq})
        returning org_id
      `;
      const allWritten = BigInt(sealedEvents.length);
      if (along !== undefined) {
        // The row's pointer too, only once the events are written (4D2d P8): the statement it came with, run here.
        const gate = sql`exists (select from written)`;
        // Other rows' statements too (GM-1a: a month's total; GM-1b: a payee's windows), given every event's ID in their
        // order, each a statement of its own, read back by its place.
        const also =
          along.also?.(
            sealedEvents.map(({ id }) => id),
            gate,
          ) ?? [];
        // Each named by its place alone (`also_0`, …), never by anything the caller wrote.
        const alsoWith = also.reduce<RawBuilder<unknown>>(
          (before, statement, index) => sql`${before}, ${sql.id(alsoName(index))} as (${statement})`,
          sql``,
        );
        const alsoRead = also.reduce<RawBuilder<unknown>>(
          (before, _, index) =>
            sql`${before}, (select pg_catalog.json_agg(pg_catalog.row_to_json(b)) from ${sql.id(alsoName(index))} b) as ${sql.id(alsoReadName(index))}`,
          sql``,
        );
        const { rows } = await sql<Record<string, unknown> & { written: bigint; along: unknown }>`
          with moved as (${move})${sign}, written as (${insert} returning 1),
          along as (${along.statement(last.id, gate)})${alsoWith}
          select (select pg_catalog.count(*) from written) as written,
                 (select pg_catalog.json_agg(pg_catalog.row_to_json(a)) from along a) as along
                 ${alsoRead}
        `.execute(tx);
        const [row] = rows;
        along.rows = rowsAlong({ row_json: row?.along });
        along.alsoRows = also.map((_, index) => rowsAlong({ row_json: row?.[alsoReadName(index)] }));
        return moved(row?.written === allWritten, head);
      }
      const written = await sql`with moved as (${move})${sign} ${insert}`.execute(tx);
      return moved(written.numAffectedRows === allWritten, head);
    },
  };
}

/** The name of `also`'s statement at `index` in an event's write, and of the rows read back from it: by place alone. */
const alsoName = (index: number): string => `also_${String(index)}`;
const alsoReadName = (index: number): string => `also_along_${String(index)}`;

/** A statement an event's write carries (recordAlong): built with the event's ID, and the rows it gave once run. */
interface Along {
  readonly statement: (eventId: string, gate: RawBuilder<unknown>) => RawBuilder<unknown>;
  /** More statements, given every event's ID in their order (recordAllAlong's `also`). */
  readonly also?:
    ((eventIds: readonly string[], gate: RawBuilder<unknown>) => readonly RawBuilder<unknown>[]) | undefined;
  rows?: readonly Readonly<Record<string, unknown>>[] | undefined;
  alsoRows?: readonly (readonly Readonly<Record<string, unknown>>[] | undefined)[];
}

/**
 * The place below the last LAST_COUNTED up to a head's (`a`), worked out beside the head: under the tenant wall an events'
 * condition with the sum in it isn't leakproof, so Postgres filtered with it after the wall and read the chain from its
 * first event (S236, as S178's coalesce; 3,780 pages for 50,000 events). `greatest` keeps the sum in a bigint's range: a
 * head's place forged to the lowest is still judged, never a read that fails. edgesRead names the head's columns it takes
 * for the same reason: a column planted on the heads under this one's name would make every read ambiguous.
 */
const COUNTED_FROM = sql`greatest(a.seq, ${-(2n ** 63n) + BigInt(LAST_COUNTED)}::bigint) - ${LAST_COUNTED}::bigint`;

/**
 * A chain's edges and the event numbered `anchored` (ChainEdgeReader.edges), in one statement, so all of it comes from
 * one moment; each a seek on the events' key but the count, which reads the last LAST_COUNTED: no more on a longer chain.
 * The probe sends it for each organisation in turn, and the hand-off under the chain's head lock.
 */
export const edgesRead = (orgId: string, anchored: bigint, heldTo: readonly HeadSeen[] = []) => sql<
  Record<string, unknown>
>`
  select (select pg_catalog.count(*) from audit.heads c where c.org_id = ${orgId}) as heads,
         ${hashesAt(orgId, heldTo)} as seen_hash,
         h.seq as head_seq, h.hash as head_hash, h.mac as head_mac, h.mac_key_version as head_mac_key_version,
         (select pg_catalog.min(p.seq) from audit.events p where p.org_id = ${orgId}) as lowest,
         (select pg_catalog.max(p.seq) from audit.events p where p.org_id = ${orgId}) as highest,
         (select p.hash from audit.events p where p.org_id = ${orgId} and p.seq = h.seq limit 1) as head_event_hash,
         (select pg_catalog.count(distinct p.seq) from audit.events p
          where p.org_id = ${orgId} and p.seq > h.counted_from and p.seq <= h.seq) as last_stored,
         ${EVENT_COLUMNS}
  from (values (1)) as one (x)
  left join (
    select a.seq, a.hash, a.mac, a.mac_key_version, ${COUNTED_FROM} as counted_from
    from audit.heads a where a.org_id = ${orgId} limit 1
  ) as h on true
  left join audit.events e on e.org_id = ${orgId} and e.seq = ${anchored}
`;

/**
 * A probe's answer held to the witnessed heads (TR-1), read in its statement: a chain whose head is below one, or that
 * holds another event at one's place, was cut back, whatever the probe found of it against its anchor. Else as it was.
 */
function heldToProbe(
  answer: ChainProbe,
  heldTo: readonly HeadSeen[],
  row: Readonly<Record<string, unknown>> | undefined,
): ChainProbe {
  if (answer.kind === 'failed' || heldTo.length === 0) return answer;
  const { head_seq: seq, head_hash: hash } = row ?? {};
  const head = typeof seq === 'bigint' && hash instanceof Buffer ? { seq, hash } : undefined;
  const cut = headCutBelow(heldTo, head, row?.seen_hash);
  return cut === undefined ? answer : { kind: 'failed', problem: { reason: 'cut_back', seq: cut.seq } };
}

/** The edges from edgesRead's rows: one always (`values` and left joins), but two where two events share a number, the table's key gone, and neither is the one anchored. */
function edgesOf(rows: readonly Readonly<Record<string, unknown>>[]): ChainEdges {
  const row = rows.length > 1 ? { ...rows[0], seq: null } : { ...rows[0] };
  return edgesIn(row, contentOf(row));
}

/**
 * Checking's reads of the audit tables, for one organisation. `seen`, when
 * given, is shown each event row the check reads, as it reads it, for a
 * caller that acts on those very rows once the check passes (eventsSinceChecked).
 */
function readerFor(
  tx: AuditTransaction,
  orgId: string,
  keys: KeyProvider,
  seen?: (row: Readonly<Record<string, unknown>>) => void,
): ChainReader & ChainEdgeReader {
  return {
    async edges(anchored) {
      const { rows } = await edgesRead(orgId, anchored).execute(tx);
      return edgesOf(rows);
    },

    async countBetween(after, upTo) {
      const { rows } = await sql<Record<string, unknown>>`
        select pg_catalog.count(distinct e.seq) as stored from audit.events e
        where e.org_id = ${orgId} and e.seq > ${after} and e.seq <= ${upTo}
      `.execute(tx);
      return countIn(rows[0]);
    },

    async state() {
      const { rows } = await sql<Record<string, unknown>>`
        select (select pg_catalog.count(*) from audit.events e where e.org_id = ${orgId}) as stored,
               h.seq, h.hash, h.mac, h.mac_key_version, h.org_id is not null as has_head
        from (values (1)) as one (x)
        left join audit.heads h on h.org_id = ${orgId}
      `.execute(tx);
      const state = rows[0] ?? {};
      const stored = typeof state.stored === 'bigint' ? state.stored : 0n;
      if (state.has_head !== true) return { head: 'none', stored };
      return { head: headFields(state) ?? 'unreadable', stored };
    },

    async events(after, upTo, limit) {
      const { rows } = await eventsRead(orgId, after, upTo, limit).execute(tx);
      if (seen !== undefined) rows.forEach(seen);
      return rows.map((row) => entryOfRow(keys, orgId, row));
    },
  };
}

/** Up to `limit` of the organisation's events after `after` and at most `upTo`, in number order, as the walk reads them. */
const eventsRead = (orgId: string, after: bigint, upTo: bigint, limit: number) => sql<Record<string, unknown>>`
  select ${SIGNED_EVENT_COLUMNS} from audit.events e
  where e.org_id = ${orgId} and e.seq > ${after} and e.seq <= ${upTo}
  order by e.seq limit ${limit}
`;

/** One event row as the chain checks it, or undefined where it can't be read. */
function entryOfRow(keys: KeyProvider, orgId: string, row: Readonly<Record<string, unknown>>): StoredEntry | undefined {
  const sealed = sealedSigned(keys, { kind: 'organisation', orgId }, row);
  const content = contentOf(row);
  return sealed === undefined || content === undefined ? undefined : { ...sealed, content };
}

/** Whether the chain holds the anchor (keepsAnchor), as one statement: the head's place and the event anchored. */
const keepsAnchorRead = (orgId: string, anchor: AnchorPoint) => sql<{
  head_seq: bigint | null;
  anchored: Buffer | null;
}>`
  select h.seq as head_seq,
         (select e.hash from audit.events e where e.org_id = ${orgId} and e.seq = ${anchor.seq}) as anchored
  from (values (1)) as one (x)
  left join audit.heads h on h.org_id = ${orgId}
`;

/** keepsAnchorRead's answer: no head, a head behind the anchor, or another event where the anchored one was, is wound back. */
function keptIn(
  row: { readonly head_seq: bigint | null; readonly anchored: Buffer | null } | undefined,
  anchor: AnchorPoint,
) {
  // An empty chain's anchor (seq 0, the genesis hash) is held by every chain grown from it: no event to compare.
  if (anchor.seq === 0n) return true;
  const head = row?.head_seq ?? null;
  return head !== null && head >= anchor.seq && row?.anchored?.equals(anchor.hash) === true;
}

/** Who recorded an event, and its details' JSON text, as eventsSinceChecked gives them. */
export interface CheckedEventFacts {
  readonly actorType: string;
  readonly actorId: string;
  readonly details: string;
}

/**
 * The organisation's events since a time (eventsSinceChecked): `checked`, every
 * one, the chain sound from before the time through its head; or
 * `unbelieved`, why not: no organisation's transaction, or the chain's problem.
 */
export type EventsSinceCheck =
  | { readonly kind: 'checked'; readonly events: readonly CheckedEventFacts[] }
  | { readonly kind: 'unbelieved'; readonly reason: string; readonly orgId?: string; readonly seq?: bigint };

/**
 * Every event of the transaction's organisation recorded at or after `since`,
 * by the database's clock, believed only as the chain's check believes it
 * (verifyFromAnchor), in the caller's transaction (S206, R-15): from the last
 * event recorded before `since`, which must be sealed, through the head, every
 * event read whole, linked to the one before and none missing. So none can be
 * hidden by deleting it, editing it or moving another's time, and put back
 * after: the check fails, and the caller refuses. Three statements, and one
 * more each BATCH (500) events: the edge before `since` (0048's index by time),
 * the chain's edges, and the events.
 */
export async function eventsSinceChecked(
  tx: AuditTransaction,
  keys: KeyProvider,
  since: Date,
): Promise<EventsSinceCheck> {
  const tenant = await tenantOfTransaction(tx);
  if (tenant === undefined) return { kind: 'unbelieved', reason: 'no_organisation' };
  const chain = chainOf(tenant);
  const edge = await tx
    .selectFrom('audit.events')
    .select(['seq', 'hash', 'mac_key_version'])
    .where('org_id', '=', chain.orgId)
    .where('recorded_at', '<', since)
    .orderBy('recorded_at', 'desc')
    .orderBy('seq', 'desc')
    .limit(1)
    .executeTakeFirst();
  // The edge is taken as the check's starting place only once the check finds it sealed there (holdsPoint).
  const from: CheckedPoint =
    edge === undefined ? CHAIN_START : { seq: edge.seq, hash: edge.hash, macKeyVersion: edge.mac_key_version };
  const events: CheckedEventFacts[] = [];
  const keep = (row: Readonly<Record<string, unknown>>) => {
    const { actor_type: actorType, actor_id: actorId, details } = row;
    if (isText(actorType) && isText(actorId) && isText(details)) events.push({ actorType, actorId, details });
  };
  const report = await verifyFromAnchor(keys, chain, readerFor(tx, chain.orgId, keys, keep), from);
  const { orgId } = chain;
  if (!report.ok) return { kind: 'unbelieved', reason: report.problem.reason, orgId, seq: report.problem.seq };
  // Short of the head: more events than a step reads, so some went unchecked.
  if (report.seq !== report.to) return { kind: 'unbelieved', reason: 'too_many', orgId, seq: report.seq };
  return { kind: 'checked', events };
}

/**
 * The subject types only the integrity hold's own steps record: the hold, and
 * its investigations (B3+-2b), which clearing it rests on.
 */
const HOLD_SUBJECTS: ReadonlySet<string> = new Set([HOLD_SUBJECT, INVESTIGATION_SUBJECT, HISTORY_CHECK_SUBJECT]);

/**
 * Each trail's recording step for the integrity hold's own events, which the
 * public `record` refuses: only recordHoldEvent reaches it, from this module.
 */
const holdRecorders = new WeakMap<AuditTrail, AuditTrail['record']>();

/**
 * Adds an event about the integrity hold (domain/integrity-hold.ts), or one of
 * its investigations, to the chain, as `record` does. For the audit module's
 * signed states alone: the public `record` refuses both subject types, so no
 * other module can write an event the hold, or its clearing, is read from.
 */
export function recordHoldEvent(
  trail: AuditTrail,
  tx: AuditTransaction,
  orgId: string,
  event: AuditEvent,
): Promise<RecordedAuditEvent> {
  const record = holdRecorders.get(trail);
  if (record === undefined) throw new TypeError('The trail was not made by createAuditTrail');
  return record(tx, orgId, event);
}

/** The events signedEvent marked, the only ones outside the hold's own steps that may carry a state seal. */
const signedEvents = new WeakSet<AuditEvent>();

/**
 * Marks an event carrying a state seal as one to record, by this very object:
 * a copy is not marked. For the audit module's signed states alone, like
 * recordHoldEvent: a seal on any other event is refused, or any caller could
 * make its event an object's latest signed state.
 */
export function signedEvent(event: AuditEvent): AuditEvent {
  signedEvents.add(event);
  return event;
}

/**
 * Locks the organisation's chain head, when it has one, to the end of the
 * transaction, as recording does. For the integrity hold, a state kept in the
 * log alone: it is read only once this is held, so two changes can't both
 * start from one state, and a decision can't pass a hold being set. Every
 * caller reads the log straight after, in a read that checks the transaction
 * is withTenant's for the organisation. The head's lock comes last (ADR-006
 * §6), so nothing else is locked after it. For the audit module alone, like
 * recordHoldEvent.
 */
export async function lockChainHead(tx: AuditTransaction, orgId: string): Promise<void> {
  await headLocking(tx, orgId).execute();
}

const headLocking = (tx: AuditTransaction, orgId: string) =>
  tx.selectFrom('audit.heads').select('seq').where('org_id', '=', chainOf(orgId).orgId).forNoKeyUpdate();

/**
 * lockChainHead, with how a hold waits for the organisation read behind it on
 * the same trip (4D2e D5): each its own statement, so the row is read on a
 * snapshot taken once the lock is held, and one left while it was waited for is seen.
 */
export async function lockChainHeadSeeingWaiting(tx: AuditTransaction, orgId: string): Promise<string | undefined> {
  const waiting = tx.selectFrom('directory.holds_waiting').select('reason').where('org_id', '=', orgId).limit(1);
  const [, found] = await sendTogether(tx, [headLocking(tx, orgId), waiting]);
  return (found.rows[0] as { readonly reason: string } | undefined)?.reason;
}

/**
 * The detail every event a request records carries: the request's correlation
 * ID, sealed with it, so the activity log's row for the request and the events
 * it wrote link (ADR-011 §7). Only the trail adds it, never a caller.
 */
const CORRELATION_DETAIL = 'correlationId';

/** A job's transaction: each statement limited, each trip's answer too (verifyAlone's). */
const JOB_LIMITS = { limited: true, answeredWithinMs: JOB_ANSWER_WITHIN_MS } as const;

export function createAuditTrail({
  keys,
  ids,
  correlationId,
  digest,
}: {
  readonly keys: KeyProvider;
  readonly ids: IdGenerator;
  /** The request's or job's correlation ID (a UUID), sealed into each event's details; none when left out. */
  readonly correlationId?: string | undefined;
  /**
   * The signed states' digest (AT13), where this process keeps one (withSignedStates): every read of a latest signed
   * state is held to it. None for a read that judges a copy, not the live log (a recovery plan's).
   */
  readonly digest?: (Pick<StateDigest, 'latest'> & Partial<Pick<StateDigest, 'heads'>>) | undefined;
}): AuditTrail {
  if (correlationId !== undefined && !UUID.test(correlationId)) {
    throw new TypeError('A correlation ID sealed into the audit log must be a UUID');
  }
  const sealedCorrelation = correlationId?.toLowerCase();

  /** The event checked, which must be about the integrity hold when `hold` says so, and otherwise must not. */
  const checkedToWrite = (hold: boolean, input: AuditEvent): EventToWrite => {
    const event = checkedEvent(input, hidesField);
    if (Object.hasOwn(event.details, CORRELATION_DETAIL)) {
      throw new AuditEventRefused([`details.${CORRELATION_DETAIL} is the request's own, added by the trail alone`]);
    }
    if (HOLD_SUBJECTS.has(event.subject.type) !== hold) {
      throw new AuditEventRefused([
        hold
          ? 'only the integrity hold and its investigations are recorded by their own steps'
          : `subject.type ${event.subject.type} is the integrity hold's, recorded by its own steps`,
      ]);
    }
    const seal = stateSealIn(event.details);
    if (seal === 'malformed') {
      throw new AuditEventRefused([
        'details.stateFingerprint and details.stateKeyVersion must hold a state seal, both of them or neither',
      ]);
    }
    if (seal !== undefined && !hold && !signedEvents.has(input)) {
      throw new AuditEventRefused([
        'details.stateFingerprint and details.stateKeyVersion are a state seal, recorded by signed states alone',
      ]);
    }
    const details = canonicalDetails(
      sealedCorrelation === undefined ? event.details : { ...event.details, [CORRELATION_DETAIL]: sealedCorrelation },
    );
    return { event, details };
  };

  /** Records the events, each as `checkedToWrite` lets it, in one step of the chain, in their order. */
  const recordAllAs = async (
    hold: boolean,
    tx: AuditTransaction,
    orgId: string,
    inputs: readonly AuditEvent[],
    along?: Along,
    headHeld = false,
  ): Promise<readonly RecordedAuditEvent[]> => {
    const events = inputs.map((input) => checkedToWrite(hold, input));
    const chain = chainOf(orgId);
    // AT13h, the header: given before the write, so anything that could undo it, sent from here on, keeps it unraised.
    const moved: { head?: { readonly seq: bigint; readonly hash: Buffer } } = {};
    const watch = watchOf(chain);
    const held: WriteHold = { seen: watch?.heldTo ?? [], held: false };
    // TR-1: the transaction's head to the witness log once it commits, `now` unless every event here may wait.
    const witnessed = chainWitness() !== undefined;
    if (witnessed) witnessedWrite(tx, chain, witnessClassOf(events.map(({ event }) => event.action)));
    if (watch !== undefined || witnessed) {
      await afterCommit(tx, () => {
        if (moved.head === undefined) return;
        if (watch !== undefined) raiseWritten(watch, moved.head, { seen: held.held, accepted: true });
        noteCommitted(tx, chain, moved.head);
      });
    }
    const append = (reuse: boolean) =>
      appendEvents(
        keys,
        chain,
        writerFor(tx, keys, chain.orgId, events, along, reuse, held),
        events.map(({ event, details }) => ({ nextId: () => ids.next(), content: eventContent(event, details) })),
      );
    let sealed: Awaited<ReturnType<typeof append>>;
    try {
      sealed = await append(headHeld);
    } catch (error) {
      // A head gone on from stale moves nothing: read under the lock again, and only that answer stands.
      if (!headHeld || !(error instanceof ChainBroken)) throw error;
      headsMoved.get(tx)?.delete(chain.orgId);
      sealed = await append(false);
    }
    const last = sealed.at(-1);
    if (last !== undefined) {
      moved.head = { seq: last.seq, hash: last.hash };
      wroteTo(tx, chain, moved.head);
      // Kept with an idempotent write's answer (TR-1, migration 0115): a replay holds the chain to it.
      chainHeadWritten(tx, chain.orgId, moved.head);
    }
    return sealed.map(({ id, seq, recordedAt }) => Object.freeze({ id, seq, recordedAt }));
  };

  /** recordAllAs for one event. */
  const recordAs = async (
    hold: boolean,
    tx: AuditTransaction,
    orgId: string,
    input: AuditEvent,
    along?: Along,
  ): Promise<RecordedAuditEvent> => {
    const [recorded] = await recordAllAs(hold, tx, orgId, [input], along);
    if (recorded === undefined) throw new Error('One event asked and none recorded');
    return recorded;
  };

  /**
   * The latest signed state in `rows`, an object's newest signed event and
   * every one after it as eventsWithHead read them (none at all: no event of
   * the object's), judged with the chain's head and the first event past it,
   * which every row of the statement carries alike (`first`).
   */
  const latestIn = (
    tx: AuditTransaction,
    chain: Chain & { readonly kind: 'organisation' },
    subject: readonly [string, string],
    {
      rows,
      first,
    }: {
      readonly rows: readonly Readonly<Record<string, unknown>>[];
      readonly first: Readonly<Record<string, unknown>> | undefined;
    },
    known: bigint | undefined,
  ): LatestSignedState => {
    const latest = heldToDigest(latestOfRows(chain, rows, first), known);
    // Kept for the transaction: a walk later in it holds the read to what it finds (readBelowWalk, TR-3).
    placeRead(tx, ...subject, latest);
    return latest;
  };

  /**
   * Where the digest (AT13) says the object's newest signed event is, if it says. Asked before the statement that reads
   * the log is sent: whatever the walk read was committed by then, so the statement's snapshot, taken after, holds it,
   * and a write landing meanwhile can never read as rolled back.
   */
  const knownOf = (chain: Chain & { readonly kind: 'organisation' }, type: string, id: string): bigint | undefined =>
    digest?.latest(chain, type, id);

  /**
   * The latest signed state held to the digest: the newest signed event the anchor check's walk read for the object is
   * at `known`, so one older here, or none, is broken there: deleted, moved or rolled back past the app. One already
   * broken stays as it is; one at or past `known` is the log's to judge, as ever.
   */
  const heldToDigest = (latest: LatestSignedState, known: bigint | undefined): LatestSignedState => {
    if (known === undefined || latest.kind === 'broken') return latest;
    return latest.kind === 'none' || latest.seq < known ? brokenAt(known) : latest;
  };

  /** What the read holds the chain's head to (AT13f), asked before its statement as `knownOf` is: none without a digest. */
  const watchOf = (chain: Chain & { readonly kind: 'organisation' }): HeadWatch | undefined => digest?.heads?.(chain);

  /**
   * The statement's head held to the highest this process has seen (AT13f, the header): below it, none, not sealed, or
   * another event at its place (`seen_hash`), the chain cut back, broken there. Else raised to it, from a transaction
   * that hasn't gone to move the head, whose reads see only what is committed.
   */
  const cutBack = (
    tx: AuditTransaction,
    chain: Chain & { readonly kind: 'organisation' },
    watch: HeadWatch | undefined,
    first: Readonly<Record<string, unknown>> | undefined,
  ): BrokenRead | undefined => {
    if (watch === undefined) return undefined;
    const head = first?.has_head === true ? headIsWhole(keys, chain, first) : undefined;
    const cut = headCutBelow(watch.heldTo, head, first?.seen_hash);
    if (cut !== undefined) return brokenAt(cut.seq);
    if (head !== undefined && headsTaken.get(tx)?.has(chain.orgId) !== true)
      watch.saw({ seq: head.seq, hash: head.hash });
    return undefined;
  };

  /** A read's own judgement, broken on its own first; else broken where the chain was cut back (cutBack), if it was. */
  const unlessCut = <Read extends { readonly kind: string }>(
    own: Read,
    cut: BrokenRead | undefined,
  ): Read | BrokenRead => (own.kind === 'broken' || cut === undefined ? own : cut);

  /** latestIn's judgement of the rows alone, as before the digest. */
  const latestOfRows = (
    chain: Chain & { readonly kind: 'organisation' },
    rows: readonly Readonly<Record<string, unknown>>[],
    first: Readonly<Record<string, unknown>> | undefined,
  ): LatestSignedState => {
    if (first === undefined) return { kind: 'none' };
    // The first event of the chain past its head (or of a chain with no head), if there is one: such a chain
    // refuses every new event, the integrity hold's among them, so nothing about it is believed.
    const past = first.past_head;
    const pastHead = past !== null;
    const brokenPast = brokenAt(past);
    if (rows.length > LATER_EVENTS_READ) {
      if (pastHead) return brokenPast;
      throw new TooManyEventsAboutObject();
    }
    const events = rows.filter((row) => row.seq !== null);
    const [newestSigned] = events;
    if (newestSigned === undefined) return pastHead ? brokenPast : { kind: 'none' };

    const head = first.has_head === true ? headIsWhole(keys, chain, first) : undefined;
    const read = events.map((row) => ({ row, sealed: sealedSigned(keys, chain, row), content: contentOf(row) }));
    const bad = read.find(
      ({ sealed, content }) =>
        sealed === undefined ||
        content === undefined ||
        head === undefined ||
        sealed.seq > head.seq ||
        !entryIsSealed(keys, chain, { ...sealed, content }),
    );
    const details = detailsObject(newestSigned.details);
    const seal = details === undefined ? undefined : stateSealIn(details);
    const tracked = details === undefined ? undefined : trackedBeforeIn(details);
    const signed = read[0]?.sealed;
    const version = newestSigned.subject_version;
    const action = newestSigned.action;
    if (
      bad !== undefined ||
      signed === undefined ||
      typeof version !== 'number' ||
      typeof action !== 'string' ||
      seal === undefined ||
      seal === 'malformed' ||
      tracked === 'malformed'
    ) {
      return brokenAt((bad ?? read[0])?.row.seq);
    }
    if (pastHead) return brokenPast;
    return Object.freeze({
      kind: 'signed',
      id: signed.id,
      seq: signed.seq,
      recordedAt: signed.recordedAt,
      version,
      seal,
      action,
      tracked,
    });
  };

  /** gatheredWithHead's rows, as each read's answer. */
  const gatheredAnswers = (
    tx: AuditTransaction,
    chain: Chain & { readonly kind: 'organisation' },
    reads: readonly GatheredRead[],
    { rows }: QueryResult<unknown>,
    watch: HeadWatch | undefined,
  ): readonly GatheredLatest[] => {
    const read = rows as readonly Readonly<Record<string, unknown>>[];
    const byItem = reads.map((): Readonly<Record<string, unknown>>[] => []);
    for (const row of read) {
      if (typeof row.item === 'number') byItem[row.item]?.push(row);
    }
    // Every row carries the head alike. Cut back, no row is believed here: each is read again on its own, which alarms.
    const cut = cutBack(tx, chain, watch, read[0]);
    return byItem.map((own, item) => {
      const [first] = own;
      const asked = first?.asked_id;
      const type = reads[item]?.subject;
      // The object the row's read named, if it named one, found in the statement itself: so the digest is asked after
      // it. That can only leave a row unbelieved, read again on its own (signed-states.ts), never an alarm.
      const known = typeof asked === 'string' && type !== undefined ? knownOf(chain, type, asked) : undefined;
      // A backlog, past the head or not, is left to the row's own read, which judges it as it always has.
      return {
        id: typeof asked === 'string' ? asked : null,
        latest:
          own.length > LATER_EVENTS_READ
            ? BACKLOGGED
            : unlessCut(latestIn(tx, chain, [type ?? '', String(asked)], { rows: own, first }, known), cut),
        rows: rowsAlong(first),
      };
    });
  };

  /** latestSignedState, with the caller's row read in the same statement when `rowRead` is given. */
  const latestWith = async (
    tx: AuditTransaction,
    orgId: string,
    subject: AuditSubjectKey,
    rowRead?: RawBuilder<unknown>,
  ): Promise<LatestWithRow> => {
    const problems = subjectKeyProblems(subject);
    if (problems.length > 0) throw new AuditEventRefused(problems);
    await assertTenant(tx, orgId);
    const chain = chainOf(orgId);
    const id = subject.id.toLowerCase();
    const known = knownOf(chain, subject.type, id);
    const watch = watchOf(chain);
    // The object's newest signed event and every one after it.
    const events = await eventsWithHead(
      tx,
      chain,
      sql`e.subject_type = ${subject.type} and e.subject_id = ${id}
        and e.seq >= (
          select pg_catalog.max(s.seq) from audit.events s
          where s.org_id = ${chain.orgId} and s.subject_type = ${subject.type} and s.subject_id = ${id}
            and pg_catalog.strpos(s.details, ${HAS_STATE_SEAL}) > 0
        )`,
      LATER_EVENTS_READ + 1,
      { heldTo: watch?.heldTo, ...(rowRead === undefined ? {} : { alongside: rowRead }) },
    );
    const rows = rowRead === undefined ? undefined : rowsAlong(events[0]);
    const cut = cutBack(tx, chain, watch, events[0]);
    return {
      latest: unlessCut(latestIn(tx, chain, [subject.type, id], { rows: events, first: events[0] }, known), cut),
      rows,
    };
  };

  /**
   * A history's events (recordedEvents), as read beside the chain's head
   * (`first`, which every row of the statement carries alike): each whole, or
   * where one isn't; more than `limit` throws TooManyEventsToRead.
   */
  const historyIn = (
    chain: Chain & { readonly kind: 'organisation' },
    rows: readonly Readonly<Record<string, unknown>>[],
    first: Readonly<Record<string, unknown>> | undefined,
    limit: number,
  ): RecordedEventsCheck => {
    const past = first?.past_head;
    if (typeof past === 'bigint') return brokenAt(past);
    if (rows.length > limit) throw new TooManyEventsToRead(limit);
    const head = first?.has_head === true ? headIsWhole(keys, chain, first) : undefined;
    const events: ReadEvent[] = [];
    for (const row of rows) {
      if (row.seq === null) continue;
      const read = wholeEvent(keys, chain, row, head);
      if (read === undefined) return brokenAt(row.seq);
      events.push(read);
    }
    return Object.freeze({ kind: 'recorded', events: Object.freeze(events) });
  };

  const trail: AuditTrail = Object.freeze({
    record(tx: AuditTransaction, orgId: string, event: AuditEvent): Promise<RecordedAuditEvent> {
      return recordAs(false, tx, orgId, event);
    },

    async recordAlong(
      tx: AuditTransaction,
      orgId: string,
      event: AuditEvent,
      statement: (eventId: string, gate: RawBuilder<unknown>) => RawBuilder<unknown>,
    ): Promise<RecordedAuditEvent & { readonly along: readonly Readonly<Record<string, unknown>>[] | undefined }> {
      const along: Along = { statement };
      const recorded = await recordAs(false, tx, orgId, event, along);
      return Object.freeze({ ...recorded, along: along.rows });
    },

    async recordAllAlong(
      tx: AuditTransaction,
      orgId: string,
      events: readonly AuditEvent[],
      statement: (lastEventId: string, gate: RawBuilder<unknown>) => RawBuilder<unknown>,
      options?: {
        readonly headHeld?: boolean;
        readonly also?: (eventIds: readonly string[], gate: RawBuilder<unknown>) => readonly RawBuilder<unknown>[];
      },
    ) {
      const along: Along = { statement, also: options?.also };
      const recorded = await recordAllAs(false, tx, orgId, events, along, options?.headHeld === true);
      return Object.freeze({ recorded, along: along.rows, alsoAlong: along.alsoRows ?? [] });
    },

    async verify(tx: AuditTransaction, orgId: string, anchor: AnchorPoint | undefined): Promise<ChainReport> {
      await assertTenant(tx, orgId);
      const chain = chainOf(orgId);
      return verifyChain(keys, chain, readerFor(tx, chain.orgId, keys), anchor);
    },

    verifyAlone(db: Kysely<AuditTables>, orgId: string, anchor: AnchorPoint | undefined): Promise<ChainReport> {
      return withTenant(db, orgId, (tx) => trail.verify(tx, orgId, anchor), JOB_LIMITS);
    },

    async checkFromAnchor(
      db: Kysely<AuditTables>,
      orgId: string,
      from: CheckedPoint,
      most?: number,
      heldTo: readonly HeadSeen[] = [],
      recent?: { readonly since: Date; readonly found: Map<bigint, Buffer> },
    ): Promise<WalkedStep> {
      const chain = chainOf(orgId);
      const seen = new Map<string, bigint>();
      const found = new Map<bigint, Buffer>();
      const step = await withTenant(
        db,
        chain.orgId,
        (tx) => {
          const reader = watchingPlaces(seeingSigned(readerFor(tx, chain.orgId, keys), seen), heldTo, found, recent);
          return verifyFromAnchor(keys, chain, reader, from, most);
        },
        JOB_LIMITS,
      );
      // A walk that missed a witnessed head is the chain cut back (TR-1): nothing it read is kept, nothing anchored.
      return walked(heldToWitnessed(step, heldTo, found, from.seq), seen);
    },

    async walkFrom(
      db: Kysely<AuditTables>,
      orgId: string,
      from: CheckedPoint,
      most: number,
      actions: readonly string[],
      heldTo: readonly HeadSeen[] = [],
    ) {
      const chain = chainOf(orgId);
      const kept: WalkedEvent[] = [];
      const found = new Map<bigint, Buffer>();
      const walk = await withTenant(
        db,
        chain.orgId,
        (tx) => {
          const reader = watchingPlaces(readerFor(tx, chain.orgId, keys), heldTo, found);
          // The walk's own reads, each event it read looked at as it goes: no read of their own.
          const keeping: ChainReader & ChainEdgeReader = {
            ...reader,
            async events(after, upTo, limit) {
              const batch = await reader.events(after, upTo, limit);
              for (const entry of batch) {
                const walked = walkedOf(entry, actions);
                if (walked !== undefined) kept.push(walked);
              }
              return batch;
            },
          };
          return verifyFromAnchor(keys, chain, keeping, from, most);
        },
        JOB_LIMITS,
      );
      // A walk that missed a head it is held to is the chain cut back: nothing it read is kept.
      const step = heldToWitnessed(walk, heldTo, found, from.seq);
      return { step, kept: step.ok ? kept : [] };
    },

    async passStep(
      db: Kysely<AuditTables>,
      orgId: string,
      cursor: CheckedPoint,
      target: CheckedPoint,
      most: number,
      watch?: { readonly heads: readonly HeadSeen[]; readonly found: Map<bigint, Buffer> },
    ): Promise<WalkedStep> {
      const chain = chainOf(orgId);
      const seen = new Map<string, bigint>();
      const step = await withTenant(
        db,
        chain.orgId,
        (tx) => {
          const reader = seeingSigned(readerFor(tx, chain.orgId, keys), seen);
          const watching = watch === undefined ? reader : watchingPlaces(reader, watch.heads, watch.found);
          return passStep(keys, chain, watching, cursor, target, most);
        },
        JOB_LIMITS,
      );
      return walked(step, seen);
    },

    async countStep(
      db: Kysely<AuditTables>,
      orgId: string,
      after: bigint,
      upTo: bigint,
    ): Promise<ChainProblem | undefined> {
      const chain = chainOf(orgId);
      return withTenant(db, chain.orgId, (tx) => countStep(readerFor(tx, chain.orgId, keys), after, upTo), JOB_LIMITS);
    },

    async walkLast(db: Kysely<AuditTables>, orgId: string, target: CheckedPoint, most: number): Promise<ChainStep> {
      const chain = chainOf(orgId);
      return withTenant(
        db,
        chain.orgId,
        (tx) => walkLast(keys, chain, readerFor(tx, chain.orgId, keys), target, most),
        JOB_LIMITS,
      );
    },

    async probeHeads(
      db: Kysely<AuditTables>,
      chains: readonly ProbeAsked[],
      signal?: AbortSignal,
      pagesAtOnce = 1,
    ): Promise<ReadonlyMap<string, HeadProbe>> {
      // Once each, in lower case, as the wall and the anchors name them.
      const byOrganisation = new Map<string, ProbeAsked>();
      for (const { orgId, from, heldTo } of chains) {
        const id = chainOf(orgId).orgId;
        byOrganisation.set(id, { orgId: id, from, ...(heldTo === undefined ? {} : { heldTo }) });
      }
      const asked = [...byOrganisation.values()];
      const found = new Map<string, HeadProbe>();
      let next = 0;
      // Each of `pagesAtOnce` takes the next page as it ends one, each page a transaction and a connection of its own.
      const pages = async (): Promise<void> => {
        while (next < asked.length && signal?.aborted !== true) {
          const page = asked.slice(next, next + PROBE_PAGE);
          next += PROBE_PAGE;
          const reads = await readEachTenant(
            db,
            page,
            ({ orgId, from, heldTo }) => edgesRead(orgId, from.seq, heldTo),
            { answeredWithinMs: JOB_ANSWER_WITHIN_MS },
          );
          for (const { item, read } of reads) {
            const { orgId, from, heldTo = [] } = item;
            found.set(
              orgId,
              'failed' in read
                ? { kind: 'missed', error: read.failed }
                : heldToProbe(probeEdges(keys, chainOf(orgId), edgesOf(read.rows), from), heldTo, read.rows[0]),
            );
          }
        }
      };
      await Promise.all(Array.from({ length: Math.max(1, pagesAtOnce) }, pages));
      return found;
    },

    async keepsAnchor(tx: AuditTransaction, orgId: string, anchor: AnchorPoint): Promise<boolean> {
      await assertTenant(tx, orgId);
      if (anchor.seq === 0n) return true;
      const { rows } = await keepsAnchorRead(chainOf(orgId).orgId, anchor).execute(tx);
      return keptIn(rows[0], anchor);
    },

    async keepsAnchorWithin(
      tx: AuditTransaction,
      orgId: string,
      anchor: AnchorPoint,
      from: CheckedPoint,
      most = MOST_WALKED_WITHIN,
    ) {
      await assertTenant(tx, orgId);
      const chain = chainOf(orgId);
      // The events past `from`, as many as the walk may take: one more would be past its reach, read no further.
      const [kept, edges, events] = await sendTogether(tx, [
        keepsAnchorRead(chain.orgId, anchor),
        edgesRead(chain.orgId, from.seq),
        eventsRead(chain.orgId, from.seq, from.seq + BigInt(most), most),
      ]);
      const read: ReadAhead[] = (events.rows as Readonly<Record<string, unknown>>[]).map((row) => ({
        seq: typeof row.seq === 'bigint' ? row.seq : -1n,
        entry: entryOfRow(keys, chain.orgId, row),
      }));
      const edgeRows = edges.rows as Readonly<Record<string, unknown>>[];
      return {
        kept: keptIn(kept.rows[0] as Parameters<typeof keptIn>[0], anchor),
        // Each signed object's newest place on it, for the digest (TR-3), as an anchor check's walk keeps them.
        walk: await walkWithin(keys, chain, edgesOf(edgeRows), read, from, most, signedSubjectOf, eventSeenIn),
      };
    },

    async latestSignedState(tx: AuditTransaction, orgId: string, subject: AuditSubjectKey): Promise<LatestSignedState> {
      return (await latestWith(tx, orgId, subject)).latest;
    },

    latestSignedStateWithRow(
      tx: AuditTransaction,
      orgId: string,
      subject: AuditSubjectKey,
      rowRead: RawBuilder<unknown>,
    ): Promise<LatestWithRow> {
      return latestWith(tx, orgId, subject, rowRead);
    },

    async latestSignedStatesGathered(
      tx: AuditTransaction,
      orgId: string,
      reads: readonly GatheredRead[],
    ): Promise<readonly GatheredLatest[]> {
      gatheredAllowed(reads);
      if (reads.length === 0) return [];
      await assertTenant(tx, orgId);
      const chain = chainOf(orgId);
      const watch = watchOf(chain);
      const found = await gatheredWithHead(chain, reads, watch?.heldTo).execute(tx);
      return gatheredAnswers(tx, chain, reads, found, watch);
    },

    async latestSignedStatesGatheredBehind<const Before extends readonly SentTogether[]>(
      tx: AuditTransaction,
      orgId: string,
      before: Before,
      reads: readonly GatheredRead[],
    ) {
      gatheredAllowed(reads);
      await assertTenant(tx, orgId);
      const chain = chainOf(orgId);
      const watch = watchOf(chain);
      const query = gatheredWithHead(chain, reads, watch?.heldTo);
      const answered: readonly QueryResult<unknown>[] = await sendTogether(tx, [...before, query]);
      const gathered = answered.at(-1) as Awaited<ReturnType<typeof query.execute>>;
      return {
        ahead: answered.slice(0, -1) as unknown as AnswersOf<Before>,
        answers: gatheredAnswers(tx, chain, reads, gathered, watch),
      };
    },

    async latestSignedStates(
      tx: AuditTransaction,
      orgId: string,
      type: string,
      ids: readonly string[],
    ): Promise<ReadonlyMap<string, LatestSignedState | BackloggedRead>> {
      const problems = [
        ...subjectTypeProblems(type),
        ...(ids.every((id) => UUID.test(id)) ? [] : ['subject.id must be a UUID']),
      ];
      if (problems.length > 0) throw new AuditEventRefused(problems);
      const asked = [...new Set(ids.map((id) => id.toLowerCase()))];
      if (asked.length > MOST_LATEST_READ) {
        throw new RangeError(`At most ${MOST_LATEST_READ.toString()} objects' signed states are read at once`);
      }
      if (asked.length === 0) return new Map();
      await assertTenant(tx, orgId);
      const chain = chainOf(orgId);
      // Before the statement, as latestWith asks it.
      const known = new Map(asked.map((id) => [id, knownOf(chain, type, id)]));
      const watch = watchOf(chain);
      // Each object's newest signed event and every one after it, as latestSignedState reads one object's, each
      // object's at most LATER_EVENTS_READ + 1 of its own: past that, its judgement below says so.
      const rows = await eventsWithHead(
        tx,
        chain,
        sql`e.subject_type = ${type}
          and e.seq >= (
            select pg_catalog.max(s.seq) from audit.events s
            where s.org_id = ${chain.orgId} and s.subject_type = ${type} and s.subject_id = e.subject_id
              and pg_catalog.strpos(s.details, ${HAS_STATE_SEAL}) > 0
          )`,
        LATER_EVENTS_READ + 1,
        { each: asked, heldTo: watch?.heldTo },
      );
      const [first] = rows;
      const cut = cutBack(tx, chain, watch, first);
      const byObject = new Map<string, Readonly<Record<string, unknown>>[]>(asked.map((id) => [id, []]));
      for (const row of rows) if (typeof row.subject_id === 'string') byObject.get(row.subject_id)?.push(row);
      // A chain past its head is judged as it is: every object broken, a backlogged one too.
      const pastHead = (first?.past_head ?? null) !== null;
      return new Map(
        asked.map((id) => {
          const own = byObject.get(id) ?? [];
          return [
            id,
            !pastHead && own.length > LATER_EVENTS_READ
              ? BACKLOGGED
              : unlessCut(latestIn(tx, chain, [type, id], { rows: own, first }, known.get(id)), cut),
          ];
        }),
      );
    },

    async subjectIds(
      tx: AuditTransaction,
      orgId: string,
      type: string,
      limit: number,
      after: string | null = null,
    ): Promise<string[]> {
      const problems = subjectTypeProblems(type);
      if (problems.length > 0) throw new AuditEventRefused(problems);
      if (!Number.isSafeInteger(limit) || limit < 1) throw new RangeError('The limit is a whole number from 1');
      if (after !== null && !UUID.test(after)) throw new RangeError('A subject is named by a UUID');
      await assertTenant(tx, orgId);
      let query = tx
        .selectFrom('audit.events')
        .select('subject_id')
        .distinct()
        .where('org_id', '=', chainOf(orgId).orgId)
        .where('subject_type', '=', type);
      if (after !== null) query = query.where('subject_id', '>', after.toLowerCase());
      const rows = await query
        .orderBy('subject_id')
        .limit(limit + 1)
        .execute();
      return rows.map(({ subject_id: id }) => id);
    },

    async newestActionUnverified(
      tx: AuditTransaction,
      orgId: string,
      subject: AuditSubjectKey,
    ): Promise<string | null> {
      const problems = subjectKeyProblems(subject);
      if (problems.length > 0) throw new AuditEventRefused(problems);
      await assertTenant(tx, orgId);
      const row = await tx
        .selectFrom('audit.events')
        .select('action')
        .where('org_id', '=', chainOf(orgId).orgId)
        .where('subject_type', '=', subject.type)
        .where('subject_id', '=', subject.id.toLowerCase())
        .orderBy('seq', 'desc')
        .limit(1)
        .executeTakeFirst();
      return row?.action ?? null;
    },

    async recordedEvent(tx: AuditTransaction, orgId: string, find: EventToFind): Promise<RecordedEventCheck> {
      let which;
      if ('eventId' in find) {
        // Refused before any SQL, as an object's key is: the ID can come from outside (a route's export or file).
        if (!UUID.test(find.eventId)) throw new AuditEventRefused(['eventId must be a UUID']);
        which = sql`e.id = ${find.eventId}`;
      } else {
        const problems = subjectKeyProblems(find.onlyAbout);
        if (problems.length > 0) throw new AuditEventRefused(problems);
        which = sql`e.subject_type = ${find.onlyAbout.type} and e.subject_id = ${find.onlyAbout.id}`;
      }
      await assertTenant(tx, orgId);
      const chain = chainOf(orgId);
      const watch = watchOf(chain);
      const [row] = await eventsWithHead(tx, chain, which, 1, { heldTo: watch?.heldTo });
      const cut = cutBack(tx, chain, watch, row);
      const past = row?.past_head;
      if (typeof past === 'bigint') return brokenAt(past);
      eventRead(tx, find, typeof row?.seq === 'bigint' ? row.seq : undefined);
      if (row === undefined || row.seq === null) return cut ?? { kind: 'none' };
      const head = row.has_head === true ? headIsWhole(keys, chain, row) : undefined;
      const read = wholeEvent(keys, chain, row, head);
      if (read === undefined) return brokenAt(row.seq);
      return cut ?? Object.freeze({ kind: 'recorded', ...read });
    },

    async recordedEvents(tx: AuditTransaction, orgId: string, find: HistoryToRead): Promise<RecordedEventsCheck> {
      const pick = historyPick(find);
      await assertTenant(tx, orgId);
      const chain = chainOf(orgId);
      const watch = watchOf(chain);
      const rows = await eventsWithHead(tx, chain, pick.which, pick.limit, {
        newest: pick.newest,
        heldTo: watch?.heldTo,
      });
      const cut = cutBack(tx, chain, watch, rows[0]);
      const read = unlessCut(historyIn(chain, rows, rows[0], find.limit), cut);
      listRead(tx, find, read);
      return read;
    },

    async recordedHistories(
      tx: AuditTransaction,
      orgId: string,
      finds: readonly HistoryToRead[],
    ): Promise<readonly RecordedEventsCheck[]> {
      if (finds.length > MOST_HISTORIES_READ) {
        throw new RangeError(`At most ${MOST_HISTORIES_READ.toString()} histories are read at once`);
      }
      const picks = finds.map(historyPick);
      if (picks.length === 0) return [];
      await assertTenant(tx, orgId);
      const chain = chainOf(orgId);
      const watch = watchOf(chain);
      const rows = await historiesWithHead(tx, chain, picks, watch?.heldTo);
      const cut = cutBack(tx, chain, watch, rows[0]);
      return finds.map((find, index) => {
        const read = unlessCut(
          historyIn(
            chain,
            rows.filter((row) => row.find === index),
            rows[0],
            find.limit,
          ),
          cut,
        );
        listRead(tx, find, read);
        return read;
      });
    },

    async logPage(
      tx: AuditTransaction,
      orgId: string,
      { from, to, actions, actor, subjects, beforeSeq, limit }: LogPageToRead,
    ) {
      if (!Number.isSafeInteger(limit) || limit < 1) throw new RangeError('The limit is a whole number from 1');
      if (from.getTime() >= to.getTime()) throw new RangeError('The page’s range starts before it ends');
      await assertTenant(tx, orgId);
      const chain = chainOf(orgId);
      const which = sql.join(
        [
          sql`e.recorded_at >= ${from} and e.recorded_at < ${to}`,
          ...(actions === undefined ? [] : [sql`e.action = any(${[...actions]}::text[])`]),
          ...(actor === undefined ? [] : [actorIs(actorAsKept(actor))]),
          ...(subjects === undefined ? [] : [subjectsAre(subjects)]),
          ...(beforeSeq === undefined ? [] : [sql`e.seq < ${beforeSeq}`]),
        ],
        sql` and `,
      );
      // One past the limit tells there is a next page; the rows come back in chain order.
      const watch = watchOf(chain);
      const rows = await eventsWithHead(tx, chain, which, limit + 1, { newest: true, heldTo: watch?.heldTo });
      const [first] = rows;
      const cut = cutBack(tx, chain, watch, first);
      const past = first?.past_head;
      if (typeof past === 'bigint') return brokenAt(past);
      const head = first?.has_head === true ? headIsWhole(keys, chain, first) : undefined;
      const picked = rows.filter((row) => row.seq !== null);
      const shown = picked.slice(Math.max(0, picked.length - limit));
      const events: LogEvent[] = [];
      for (const row of shown) {
        const whole = wholeEntry(keys, chain, row, head);
        if (whole === undefined) return brokenAt(row.seq);
        const { read, sealed } = whole;
        events.push(
          Object.freeze({ ...read, hash: sealed.hash.toString('hex'), prevHash: sealed.prevHash.toString('hex') }),
        );
      }
      const next = picked.length > limit ? (events[0]?.seq ?? null) : null;
      return cut ?? Object.freeze({ kind: 'read', events: Object.freeze(events.toReversed()), next });
    },
  });
  holdRecorders.set(trail, (tx, orgId, event) => recordAs(true, tx, orgId, event));
  return trail;
}

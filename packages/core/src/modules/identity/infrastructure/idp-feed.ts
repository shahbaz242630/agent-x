// The login service's event feed (ADR-003 §4, SEC-OPS-02; B6-2b): the events
// we copy (WATCHED_IDP_EVENTS) created within a span of time, oldest first,
// from Zitadel's event search (`POST /admin/v1/events/_search`), which only a
// service user holding its instance's read-only role (IAM Owner Viewer) may
// ask. The token is the API's directory token (B5-3), that user's.
//
// - The token goes only to the issuer's origin, through the same route as
//   sign-in (`routedToIssuer`), and the outbound fetch's allowlist.
// - Each event is read strictly: its type one the feed asked for (the resets
//   asked for, or every other type we copy: S210 final), its IDs Zitadel's
//   shape, its sequence digits, its time a time. Anything else throws, as
//   does an answer larger than MOST_ANSWER_BYTES: the feed is then tried
//   again later, never read in part. An event's payload, which may hold an
//   email address, is never read, but for two fields' own (each read
//   strictly, nothing else of the payload): a member event's member and
//   roles (SA2), and a passkey confirmed's own ID (SA6: what tells a key the
//   person added inside Agent X apart).
// - A login service that can't be reached, refuses the token, or answers
//   otherwise than 200 throws IdpFeedUnavailable, naming the step, never the
//   answer.
import { classOfIdpEvent, FEED_TYPES, type IdpEventClass, type IdpFeedPart } from '../domain/idp-event.ts';
import { field } from './zitadel-answer.ts';
import { createZitadelCall, type ZitadelCallOptions } from './zitadel-call.ts';

/**
 * How long one call to the login service may take: long enough for one
 * scaled to zero to wake, as staging's does (S122: its container started 19 s
 * into the call, and every run had timed out at 20 s for 10+ days). The call
 * holds no database connection while it waits.
 */
const CALL_TIMEOUT_MS = 60_000;

/** The most an answer may hold: a page of events, each with a payload we don't read. */
const MOST_ANSWER_BYTES = 2 * 1024 * 1024;

/** The most events one search takes. */
export const MOST_EVENTS_A_PAGE = 100;

/** An ID as Zitadel makes them: digits, or letters for its own system actors. */
const ZITADEL_ID = /^[0-9A-Za-z_-]{1,200}$/;

/** A sequence: a whole number, as Zitadel writes a uint64 in JSON. */
const SEQUENCE = /^[0-9]{1,20}$/;

/** One event, as we copy it. */
export interface IdpEvent {
  /** Zitadel's own type, one we copy. */
  readonly type: string;
  readonly eventClass: IdpEventClass;
  /** What it is about: a user, an organisation or the instance, by Zitadel's ID. */
  readonly aggregateType: 'user' | 'org' | 'instance';
  readonly aggregateId: string;
  /** Its place among its aggregate's events: with the aggregate, it names the event. */
  readonly sequence: string;
  readonly createdAt: Date;
  /** Who made it, by Zitadel's user ID; null when Zitadel names no one. */
  readonly editorUserId: string | null;
  /**
   * For rights given, changed or removed (a member event), whose rights and which roles, read from its payload; absent
   * for any other event, or when the payload doesn't hold them as Zitadel writes them (then nothing counts as ours).
   */
  readonly member?: { readonly userId: string; readonly roles: readonly string[] };
  /**
   * For a passkey confirmed (PASSKEY_CONFIRMED_EVENT), the login service's ID for it, read from its payload; absent for
   * any other event, or when the payload doesn't hold one as Zitadel writes it (then the key is never the person's own).
   */
  readonly passkeyId?: string;
}

/** A passkey confirmed, ready to use (Zitadel v4.23.2's own name, as in v4.20.5, v4.20.8, v4.22.0 and v4.23.1): the one event whose payload's passkey ID is read. */
export const PASSKEY_CONFIRMED_EVENT = 'user.human.passwordless.token.verified';

export class IdpFeedUnavailable extends Error {
  override readonly name = 'IdpFeedUnavailable';
  constructor(step: string) {
    super(`the login service's event feed couldn't be read: ${step}`);
  }
}

export interface IdpEventFeed {
  /**
   * The events of the feed `part` (FEED_TYPES) created from `since` to `until`, at most `most`, oldest first. Throws
   * IdpFeedUnavailable.
   */
  eventsBetween(since: Date, until: Date, most: number, part: IdpFeedPart): Promise<readonly IdpEvent[]>;
}

const AGGREGATES: ReadonlySet<string> = new Set(['user', 'org', 'instance']);

/** The event, read strictly; undefined for one that isn't as Zitadel writes it. */
function eventOf(raw: unknown): IdpEvent | undefined {
  const type = field(field(raw, 'type'), 'type');
  const aggregate = field(raw, 'aggregate');
  const aggregateType = field(field(aggregate, 'type'), 'type');
  const aggregateId = field(aggregate, 'id');
  const sequence = field(raw, 'sequence');
  const creationDate = field(raw, 'creationDate');
  const editor = field(field(raw, 'editor'), 'userId');
  if (typeof type !== 'string') return undefined;
  const eventClass = classOfIdpEvent(type);
  if (eventClass === undefined) return undefined;
  if (typeof aggregateType !== 'string' || !AGGREGATES.has(aggregateType)) return undefined;
  if (typeof aggregateId !== 'string' || !ZITADEL_ID.test(aggregateId)) return undefined;
  const sequenceText = typeof sequence === 'number' && Number.isSafeInteger(sequence) ? String(sequence) : sequence;
  if (typeof sequenceText !== 'string' || !SEQUENCE.test(sequenceText)) return undefined;
  if (typeof creationDate !== 'string') return undefined;
  const createdAt = new Date(creationDate);
  if (Number.isNaN(createdAt.getTime())) return undefined;
  if (editor !== undefined && editor !== '' && (typeof editor !== 'string' || !ZITADEL_ID.test(editor)))
    return undefined;
  return {
    type,
    eventClass,
    aggregateType: aggregateType as IdpEvent['aggregateType'],
    aggregateId,
    sequence: sequenceText,
    createdAt,
    editorUserId: typeof editor === 'string' && editor !== '' ? editor : null,
    ...memberOf(eventClass, field(raw, 'payload')),
    ...passkeyOf(type, field(raw, 'payload')),
  };
}

/** A role as Zitadel names one. */
const ROLE = /^[A-Z][A-Z0-9_]{0,63}$/;

/**
 * A member event's member: its `userId` and `roles` alone (SA2: what tells our own routine grants apart), nothing else
 * of the payload, which may hold an email address. Any other event, or a payload not as Zitadel writes it, gives none.
 */
function memberOf(eventClass: IdpEventClass, payload: unknown): Pick<IdpEvent, 'member'> {
  if (eventClass !== 'rights_changed') return {};
  const userId = field(payload, 'userId');
  const roles = field(payload, 'roles') ?? [];
  if (typeof userId !== 'string' || !ZITADEL_ID.test(userId)) return {};
  if (!Array.isArray(roles) || !roles.every((role) => typeof role === 'string' && ROLE.test(role))) return {};
  return { member: { userId, roles: roles as string[] } };
}

/**
 * A passkey confirmed's own ID, its payload's `webAuthNTokenId` alone (SA6), nothing else of the payload; any other
 * event, or a payload not as Zitadel writes it, gives none.
 */
function passkeyOf(type: string, payload: unknown): Pick<IdpEvent, 'passkeyId'> {
  if (type !== PASSKEY_CONFIRMED_EVENT) return {};
  const passkeyId = field(payload, 'webAuthNTokenId');
  return typeof passkeyId === 'string' && ZITADEL_ID.test(passkeyId) ? { passkeyId } : {};
}

export function createIdpEventFeed(login: ZitadelCallOptions): IdpEventFeed {
  const call = createZitadelCall(login, { timeoutMs: CALL_TIMEOUT_MS, mostAnswerBytes: MOST_ANSWER_BYTES });
  const unavailable = (how: string) => new IdpFeedUnavailable(how);

  return {
    async eventsBetween(since, until, most, part) {
      // Each at most MOST_WATCHED_TYPES: frozen constants, held there by idp-event.test.ts.
      const eventTypes = FEED_TYPES[part];
      if (!Number.isSafeInteger(most) || most < 1 || most > MOST_EVENTS_A_PAGE) {
        throw new RangeError(`a search takes 1 to ${String(MOST_EVENTS_A_PAGE)} events`);
      }
      const { status, answer } = await call(
        {
          path: '/admin/v1/events/_search',
          method: 'POST',
          body: {
            asc: true,
            limit: most,
            event_types: eventTypes,
            range: { since: since.toISOString(), until: until.toISOString() },
          },
        },
        unavailable,
      );
      if (status !== 200) throw unavailable(`it answered ${String(status)}`);
      const raw = field(answer, 'events') ?? [];
      if (!Array.isArray(raw) || raw.length > most) throw new IdpFeedUnavailable('the answer holds no list of events');
      return raw.map((each) => {
        const event = eventOf(each);
        if (event === undefined || !eventTypes.includes(event.type)) {
          throw new IdpFeedUnavailable('an event is not as the login service writes them');
        }
        return event;
      });
    },
  };
}

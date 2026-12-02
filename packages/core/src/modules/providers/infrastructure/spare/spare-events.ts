// Spare's webhooks, checked (Phase 5 slice 5C; Spare's docs,
// api-reference/webhook-events and guides/webhooks/receiving-events; research
// §5; SEC-PTR-01, -03, -06). The body is a compact JWT (`application/jose`)
// signed ES256 with a key from Spare's webhook key set (`GET /webhook/jwks`,
// which neither the platform's nor a bank's key set replaces). It is checked
// before anything in it is believed, in this order:
// 1. its size (MOST_EVENT_BYTES) and its media type;
// 2. its form: three base64url parts, each written as base64url writes it;
// 3. its header: `alg` exactly ES256 (never the token's choice: `none`,
//    HS256 and the rest are refused), a `kid`, no `crit` we'd have to obey;
// 4. its signature, with the key its `kid` names: the key set is kept for
//    five minutes (Spare's own cache header), fetched again once for a `kid`
//    not held, but never more than once in ten seconds, so forged `kid`s
//    can't make us hammer Spare;
// 5. its claims: `iss` Spare's issuer for this environment, `aud` our client
//    ID, `sub` `webhook:event` (else `signature`: not a message to us);
//    `iat` and `exp` within the five minutes Spare gives a token, with a
//    little leeway for clocks (else `stale`, SEC-PTR-03);
// 6. its event: `jti` is the event's `id` (and the `x-spare-webhook-id`
//    header, where sent), a type, and what it names (else `malformed`).
// The event's ID is the dedupe key (the same on every retry). What it names
// is a mandate transaction we know (our instruction), else its consent. Like
// every partner message it is a nudge: the status read decides (E1a).
import { createPublicKey, type KeyObject } from 'node:crypto';

import type { Clock } from '../../../../shared-kernel/index.ts';
import { type EventCheck, type EventHeaders, type EventReference, MOST_EVENT_BYTES } from '../../domain/events.ts';
import type { SpareFetch } from './spare-http.ts';
import { isRecord, isText, MOST_ID } from './spare-json.ts';
import { es256Holds, isP256Key } from './spare-signing.ts';

/** The partner's name, as the inbox keys its messages. */
export const SPARE_PARTNER = 'spare';
/** Spare's subject for a webhook token. */
const WEBHOOK_SUBJECT = 'webhook:event';
/** How long Spare's token lasts (`exp` = `iat` + 5 minutes). */
const TOKEN_LIFE_S = 5 * 60;
/** Leeway for the two clocks, either way. */
const SKEW_S = 30;
/** How long the key set is kept: Spare serves it with `max-age=300`. */
const KEYS_KEPT_MS = 5 * 60_000;
/** The least time between two fetches of the key set for a `kid` not held. */
const REFETCH_GAP_MS = 10_000;
/** The most keys and bytes of a key set read: Spare's has a few. */
const MOST_KEYS = 20;
const MOST_KEY_SET_BYTES = 64 * 1024;
/** The longest event type read from a message. */
const MOST_TYPE = 100;

/** A base64url part, written as base64url writes it. */
const BASE64URL = /^[A-Za-z0-9_-]+$/;

export interface SpareEventOptions {
  readonly fetch: SpareFetch;
  readonly clock: Clock;
  readonly apiOrigin: string;
  /** Our client ID at Spare: every token's `aud`. */
  readonly clientId: string;
  /** Spare's webhook issuer for this environment (`iss`). */
  readonly issuer: string;
  readonly callTimeoutMs: number;
  /** Our instruction a mandate transaction is, where we know it. */
  readonly instructionOf: (transactionId: string) => Promise<string | undefined>;
}

type Json = Record<string, unknown>;

/** A base64url part decoded, or undefined where it isn't one exactly as base64url writes it. */
function decoded(part: string): Buffer | undefined {
  if (!BASE64URL.test(part)) return undefined;
  const bytes = Buffer.from(part, 'base64url');
  return bytes.toString('base64url') === part ? bytes : undefined;
}

/** A JSON object from bytes, or undefined. */
function objectOf(bytes: Buffer): Json | undefined {
  try {
    const value: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    return isRecord(value) ? value : undefined;
  } catch {
    return undefined;
  }
}

/** A header's one value, or undefined where it is missing or sent more than once. */
const headerOf = (headers: EventHeaders, name: string): string | undefined => {
  const value = headers[name];
  return typeof value === 'string' ? value : undefined;
};

/** The media type without its parameters, lower case. */
const mediaTypeOf = (contentType: string | undefined): string | undefined =>
  contentType?.split(';', 1)[0]?.trim().toLowerCase();

/** The key a JWK of Spare's key set is, or undefined where it isn't an ES256 signing key. */
function keyOfJwk(jwk: unknown): { readonly kid: string; readonly key: KeyObject } | undefined {
  if (!isRecord(jwk) || !isText(jwk.kid, MOST_ID) || jwk.kty !== 'EC' || jwk.crv !== 'P-256') return undefined;
  if ((jwk.alg !== undefined && jwk.alg !== 'ES256') || (jwk.use !== undefined && jwk.use !== 'sig')) return undefined;
  const { x, y } = jwk;
  if (!isText(x, MOST_ID) || !isText(y, MOST_ID)) return undefined;
  try {
    // Only the public parts are taken: a set that sent a private `d` gives no more than its public key here.
    const key = createPublicKey({ key: { kty: 'EC', crv: 'P-256', x, y }, format: 'jwk' });
    return isP256Key(key, 'public') ? { kid: jwk.kid, key } : undefined;
  } catch {
    return undefined;
  }
}

/** A token's claims checked: refused and why, or the event ID and the event they carry. */
type ClaimsCheck = EventCheck | { readonly kind: 'claims'; readonly jti: string; readonly event: Json };

export function createSpareEvents(options: SpareEventOptions) {
  const { fetch, clock, apiOrigin, clientId, issuer, callTimeoutMs, instructionOf } = options;
  let keys: ReadonlyMap<string, KeyObject> = new Map();
  /** When the key set was last fetched, or tried, in ms since 1970. */
  let fetchedAt = Number.NEGATIVE_INFINITY;
  let fetching: Promise<void> | undefined;

  /** Fetches the key set; a failure keeps the keys held, as Spare's `stale-while-revalidate` allows. */
  async function fetchKeys(): Promise<void> {
    fetchedAt = clock.now().getTime();
    try {
      const response = await fetch(`${apiOrigin}/webhook/jwks`, {
        method: 'GET',
        headers: { accept: 'application/json' },
        redirect: 'error',
        signal: AbortSignal.timeout(callTimeoutMs),
      });
      const text = await response.text();
      if (!response.ok || text.length > MOST_KEY_SET_BYTES) return;
      const set: unknown = JSON.parse(text);
      if (!isRecord(set) || !Array.isArray(set.keys)) return;
      const found = set.keys.slice(0, MOST_KEYS).flatMap((jwk) => keyOfJwk(jwk) ?? []);
      keys = new Map(found.map(({ kid, key }) => [kid, key]));
    } catch {
      // Spare didn't answer, or answered nothing readable: the keys held stay.
    }
  }

  /** The fetch under way, or a new one: never two at once. */
  const refetch = (): Promise<void> => {
    fetching ??= fetchKeys().finally(() => {
      fetching = undefined;
    });
    return fetching;
  };

  /** The key a `kid` names: from the set held while fresh, else fetched again within the bounds above. */
  async function keyFor(kid: string): Promise<KeyObject | undefined> {
    // A fetch under way is waited for (S227, 5D): its start already counts as fetched, so a message arriving during it
    // would otherwise read the keys held before it (none, at first) and be refused as forged, an alert for nothing.
    if (fetching !== undefined) await fetching;
    const since = clock.now().getTime() - fetchedAt;
    if (since >= KEYS_KEPT_MS || (!keys.has(kid) && since >= REFETCH_GAP_MS)) await refetch();
    return keys.get(kid);
  }

  /** The token's claims checked: who it is from and for, its time, its event. */
  function checkClaims(claims: Json, headers: EventHeaders): ClaimsCheck {
    const { iss, aud, sub, iat, exp, jti, event } = claims;
    const forUs = Array.isArray(aud) ? aud.includes(clientId) : aud === clientId;
    if (iss !== issuer || !forUs || sub !== WEBHOOK_SUBJECT) return { kind: 'refused', reason: 'signature' };
    if (typeof iat !== 'number' || typeof exp !== 'number') return { kind: 'refused', reason: 'malformed' };
    const nowS = clock.now().getTime() / 1000;
    if (nowS > exp + SKEW_S || iat > nowS + SKEW_S || exp - iat > TOKEN_LIFE_S) {
      return { kind: 'refused', reason: 'stale' };
    }
    const sentId = headerOf(headers, 'x-spare-webhook-id');
    if (!isText(jti, MOST_ID) || !isRecord(event) || event.id !== jti || (sentId !== undefined && sentId !== jti)) {
      return { kind: 'refused', reason: 'malformed' };
    }
    return { kind: 'claims', jti, event };
  }

  /** What an event names: a mandate transaction of ours, else its consent; undefined where neither. */
  async function referenceOf(event: Json): Promise<EventReference | undefined> {
    const correlation = isRecord(event.correlation) ? event.correlation : {};
    const { mandateTransactionId, consentId } = correlation;
    const instructionId = isText(mandateTransactionId, MOST_ID) ? await instructionOf(mandateTransactionId) : undefined;
    if (instructionId !== undefined) return { kind: 'instruction', instructionId };
    return isText(consentId, MOST_ID) ? { kind: 'consent', consentId } : undefined;
  }

  async function check(body: Uint8Array, headers: EventHeaders): Promise<EventCheck> {
    if (body.byteLength > MOST_EVENT_BYTES || mediaTypeOf(headerOf(headers, 'content-type')) !== 'application/jose') {
      return { kind: 'refused', reason: 'malformed' };
    }
    const parts = Buffer.from(body).toString('latin1').split('.');
    const [headerPart = '', claimsPart = '', signaturePart = ''] = parts;
    const [header, claimsBytes, signature] = [decoded(headerPart), decoded(claimsPart), decoded(signaturePart)];
    if (parts.length !== 3 || header === undefined || claimsBytes === undefined || signature === undefined) {
      return { kind: 'refused', reason: 'signature' };
    }
    const protectedHeader = objectOf(header);
    const kid = protectedHeader?.kid;
    if (protectedHeader?.alg !== 'ES256' || !isText(kid, MOST_ID) || protectedHeader.crit !== undefined) {
      return { kind: 'refused', reason: 'signature' };
    }
    if (protectedHeader.typ !== undefined && protectedHeader.typ !== 'JWT')
      return { kind: 'refused', reason: 'signature' };
    const key = await keyFor(kid);
    if (key === undefined || !es256Holds(`${headerPart}.${claimsPart}`, signature, key)) {
      return { kind: 'refused', reason: 'signature' };
    }
    const claims = objectOf(claimsBytes);
    if (claims === undefined) return { kind: 'refused', reason: 'malformed' };
    const checked = checkClaims(claims, headers);
    if (checked.kind !== 'claims') return checked;
    const reference = await referenceOf(checked.event);
    const { type } = checked.event;
    if (reference === undefined || !isText(type, MOST_TYPE)) return { kind: 'refused', reason: 'malformed' };
    return {
      kind: 'verified',
      event: { partner: SPARE_PARTNER, dedupeKey: checked.jti, eventType: type, reference },
    };
  }

  return {
    /** A webhook checked: verified and normalised, or refused and why; never thrown for, whatever it holds. */
    verify: async (body: Uint8Array, headers: EventHeaders): Promise<EventCheck> => {
      try {
        return await check(body, headers);
      } catch {
        // Only our own record of a transaction can throw here: the message is refused, and Spare sends it again.
        return { kind: 'refused', reason: 'signature' };
      }
    },
  };
}

// Talking to Spare's API (Phase 5 slice 5C; Spare's docs, quickstart/setup
// and request-signing; research §1, §9): its session, its headers, its
// signature, and what its answers mean before the adapter reads them.
//
// - A session: `POST /auth/api-keys/sessions` with our app ID and API key
//   gives a bearer token and a refresh token. The bearer is kept until
//   shortly before it expires; then the refresh token gets a new pair (Spare
//   rotates the refresh token on every use), and if that fails, a new session.
//   Callers waiting at once share one renewal.
// - Every call names the UAE tenant; a write that moves money or makes a
//   consent carries `x-signature` over its canonical body (spare-signing.ts),
//   which is also the body sent.
// - An answer is Spare's, read once: a 2xx with its body, or a 4xx/5xx with
//   Spare's error code (`invalid_argument`, `failed_precondition`, ...). No
//   answer at all (the network, a timeout, a body that can't be read) throws
//   RailUnavailable: nothing is known of the call's outcome. A 401 drops the
//   session, so the next call starts a new one, and throws RailUnavailable
//   too: nothing is ever sent twice from here, whatever the call (ADR-007 §10).
//
// Nothing here is logged: the API key, the tokens and the bodies (a payee's
// IBAN goes in a name check) stay in this request's memory.
import type { KeyObject } from 'node:crypto';

import type { Clock } from '../../../../shared-kernel/index.ts';
import { RailUnavailable } from '../../domain/rail.ts';
import { isRecord, isText } from './spare-json.ts';
import { canonicalBody, detachedSignature } from './spare-signing.ts';

/** The outbound fetch the adapter is given: the app's allowlisted one, or a test's stub. */
export type SpareFetch = (url: string, init: RequestInit) => Promise<Response>;

/** The tenant every UAE call names. */
const TENANT = 'UAE';
/** The most of an answer read: Spare's answers are small, and a runaway one is no answer. */
const MOST_ANSWER_BYTES = 1024 * 1024;
/** How long before its expiry a bearer token is renewed, at most: a call never starts on one about to end. */
const RENEW_EARLY_S = 30;
/** The longest token read: Spare's are JWTs of a few hundred characters. */
const MOST_TOKEN = 16 * 1024;

/** An answer from Spare: its HTTP status, and its body (`data` unwrapped) or its error code. */
export type SpareAnswer =
  | { readonly ok: true; readonly status: number; readonly data: unknown }
  | { readonly ok: false; readonly status: number; readonly code: string };

interface SpareCall {
  readonly method: 'GET' | 'POST';
  readonly path: string;
  readonly query?: Readonly<Record<string, string>>;
  /** A body to send, canonical, and signed where `signed` says so. */
  readonly body?: object;
  readonly signed?: boolean;
}

export interface SpareHttpOptions {
  readonly fetch: SpareFetch;
  readonly clock: Clock;
  readonly apiOrigin: string;
  readonly appId: string;
  readonly apiKey: string;
  readonly signingKey: KeyObject;
  readonly callTimeoutMs: number;
}

export interface SpareHttp {
  call(call: SpareCall): Promise<SpareAnswer>;
}

interface Session {
  readonly bearer: string;
  /** In ms since 1970: renew from then. */
  readonly bearerUntil: number;
  readonly refresh: string;
  readonly refreshUntil: number;
}

const isSeconds = (value: unknown): value is number => typeof value === 'number' && Number.isFinite(value) && value > 0;

/** The body of an answer as JSON, or undefined where it isn't (cut off, empty, too long, not JSON). */
async function jsonOf(response: Response): Promise<unknown> {
  try {
    const text = await response.text();
    return text.length > MOST_ANSWER_BYTES ? undefined : (JSON.parse(text) as unknown);
  } catch {
    return undefined;
  }
}

export function createSpareHttp(options: SpareHttpOptions): SpareHttp {
  const { fetch, clock, apiOrigin, appId, apiKey, signingKey, callTimeoutMs } = options;
  let session: Session | undefined;
  let renewing: Promise<Session> | undefined;

  /** One call on the wire, bounded in time: its response, or RailUnavailable where none came. */
  async function send(url: string, init: RequestInit): Promise<Response> {
    try {
      return await fetch(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(callTimeoutMs) });
    } catch {
      throw new RailUnavailable();
    }
  }

  /** A session from Spare's answer, or RailUnavailable where the answer isn't one (contract: top-level fields). */
  async function sessionFrom(response: Response, now: number): Promise<Session> {
    const body = await jsonOf(response);
    if (!response.ok || !isRecord(body)) throw new RailUnavailable();
    // The contract puts the fields at the top; Spare's guide wraps answers in `data`: either is read.
    const fields = isRecord(body.data) ? body.data : body;
    const {
      access_token: bearer,
      refresh_token: refresh,
      expires_in: lasts,
      refresh_expires_in: refreshLasts,
    } = fields;
    if (!isText(bearer, MOST_TOKEN) || !isText(refresh, MOST_TOKEN) || !isSeconds(lasts) || !isSeconds(refreshLasts)) {
      throw new RailUnavailable();
    }
    const early = Math.min(RENEW_EARLY_S, lasts / 2);
    return {
      bearer,
      bearerUntil: now + (lasts - early) * 1000,
      refresh,
      refreshUntil: now + (refreshLasts - early) * 1000,
    };
  }

  const newSession = async (now: number): Promise<Session> =>
    sessionFrom(
      await send(`${apiOrigin}/auth/api-keys/sessions`, {
        method: 'POST',
        headers: { 'x-tenant': TENANT, 'app-id': appId, 'x-api-key': apiKey },
      }),
      now,
    );

  /** The session refreshed by its refresh token (rotated), or a new one where that fails. */
  async function renew(old: Session | undefined, now: number): Promise<Session> {
    if (old !== undefined && now < old.refreshUntil) {
      try {
        return await sessionFrom(
          await send(`${apiOrigin}/auth/api-keys/sessions/refresh`, {
            method: 'POST',
            headers: { 'x-tenant': TENANT, 'refresh-token': old.refresh },
          }),
          now,
        );
      } catch {
        // A refresh refused or lost: a new session, from the API key, is the way back.
      }
    }
    return newSession(now);
  }

  /** The bearer token: the one held, or a renewal that every caller now shares. */
  async function bearer(): Promise<string> {
    const now = clock.now().getTime();
    if (session !== undefined && now < session.bearerUntil) return session.bearer;
    renewing ??= renew(session, now)
      .then((renewed) => (session = renewed))
      .finally(() => {
        renewing = undefined;
      });
    return (await renewing).bearer;
  }

  return {
    async call({ method, path, query, body, signed = false }) {
      const token = await bearer();
      const headers: Record<string, string> = { authorization: `Bearer ${token}`, 'x-tenant': TENANT };
      let sent: string | undefined;
      if (body !== undefined) {
        sent = canonicalBody(body);
        headers['content-type'] = 'application/json';
        if (signed) headers['x-signature'] = detachedSignature(sent, signingKey);
      }
      const search = query === undefined ? '' : `?${new URLSearchParams(query).toString()}`;
      const url = `${apiOrigin}${path}${search}`;
      const response = await send(url, { method, headers, ...(sent !== undefined && { body: sent }) });
      const answer = await jsonOf(response);
      if (response.status === 401) {
        // The bearer was refused: the next call starts a new session; this one's outcome is Spare's refusal.
        session = undefined;
        throw new RailUnavailable();
      }
      if (response.status === 204) return { ok: true, status: 204, data: undefined };
      if (response.ok) {
        if (!isRecord(answer)) throw new RailUnavailable();
        return { ok: true, status: response.status, data: answer.data };
      }
      const code = isRecord(answer) && typeof answer.code === 'string' ? answer.code : '';
      return { ok: false, status: response.status, code };
    },
  };
}

/** What a 2xx answer holds; a refusal, where the caller needs the call to have worked, is RailUnavailable. */
export function dataOf(answer: SpareAnswer): unknown {
  if (!answer.ok) throw new RailUnavailable();
  return answer.data;
}

/**
 * Whether Spare refused a write before creating anything (its error codes,
 * Spare's docs quickstart/error-codes): a 400 or 422 naming the request as
 * wrong (`invalid_argument`) or the state as not allowing it
 * (`failed_precondition`, as a consent's limits are refused at schedule).
 * An allow-list: any other status (403, 404, 408, 409, 429...) proves nothing
 * whatever code it carries, and our own 401/403/429 must never reach the
 * hand-off as a refusal (handoff.ts), so they stay unknown: RailUnavailable.
 */
const REFUSING_STATUSES: ReadonlySet<number> = new Set([400, 422]);

export const refusedBeforeCreating = ({ status, code }: { readonly status: number; readonly code: string }): boolean =>
  REFUSING_STATUSES.has(status) && (code === 'invalid_argument' || code === 'failed_precondition');

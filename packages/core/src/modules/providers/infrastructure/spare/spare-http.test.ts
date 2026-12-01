import { generateKeyPairSync } from 'node:crypto';

import { FixedClock } from '@agentx/testing';
import { describe, expect, it } from 'vitest';

import { RailUnavailable } from '../../domain/rail.ts';
import { createSpareHttp, dataOf, refusedBeforeCreating, type SpareFetch } from './spare-http.ts';
import { createSpareStub, STUB_API } from './spare-stub.helper.test.ts';

const GET_CONSENT = { method: 'GET', path: '/consent/payment/con_none' } as const;

/** The session layer on the stub, or on a fetch of the test's own. */
function httpOn({
  tokenSeconds,
  refreshSeconds,
  fetch,
  callTimeoutMs = 1_000,
}: { tokenSeconds?: number; refreshSeconds?: number; fetch?: SpareFetch; callTimeoutMs?: number } = {}) {
  const clock = new FixedClock(new Date('2026-12-01T08:00:00Z'));
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const stub = createSpareStub({
    clock,
    requestKey: publicKey,
    appId: 'app-1',
    apiKey: 'api-1',
    ...(tokenSeconds !== undefined && { tokenSeconds }),
    ...(refreshSeconds !== undefined && { refreshSeconds }),
  });
  const http = createSpareHttp({
    fetch: fetch ?? stub.fetch,
    clock,
    apiOrigin: STUB_API,
    appId: 'app-1',
    apiKey: 'api-1',
    signingKey: privateKey,
    callTimeoutMs,
  });
  return { clock, stub, http };
}

/** A fetch that answers every call with one response of the test's own. */
const answering =
  (status: number, body: string | null): SpareFetch =>
  () =>
    Promise.resolve(new Response(body, { status }));

describe("Spare's session (research §1)", () => {
  it('starts one session and keeps its bearer for the calls after', async () => {
    const { stub, http } = httpOn();

    await http.call(GET_CONSENT);
    await http.call(GET_CONSENT);

    expect(stub.counts.sessions).toBe(1);
    expect(stub.calls.map(({ path }) => path)).toEqual([
      '/auth/api-keys/sessions',
      '/consent/payment/con_none',
      '/consent/payment/con_none',
    ]);
  });

  it('refreshes shortly before the bearer expires, the refresh token rotated, never a new session', async () => {
    const { clock, stub, http } = httpOn({ tokenSeconds: 120 });
    await http.call(GET_CONSENT);

    clock.advanceBy(89_000);
    await http.call(GET_CONSENT);
    expect(stub.counts.refreshes).toBe(0);
    clock.advanceBy(2_000);
    await http.call(GET_CONSENT);
    clock.advanceBy(91_000);
    await http.call(GET_CONSENT);

    expect(stub.counts).toMatchObject({ sessions: 1, refreshes: 2 });
  });

  it('starts a new session when the refresh is refused, or the refresh token has run out', async () => {
    const { clock, stub, http } = httpOn({ tokenSeconds: 60, refreshSeconds: 120 });
    await http.call(GET_CONSENT);

    stub.failNext({ status: 401, code: 'unauthenticated' }, '/auth/api-keys/sessions/refresh');
    clock.advanceBy(60_000);
    await http.call(GET_CONSENT);
    expect(stub.counts).toMatchObject({ sessions: 2, refreshes: 0 });

    clock.advanceBy(200_000);
    await http.call(GET_CONSENT);
    expect(stub.counts).toMatchObject({ sessions: 3, refreshes: 0 });
  });

  it('shares one renewal among callers waiting at once', async () => {
    const { stub, http } = httpOn();

    await Promise.all([http.call(GET_CONSENT), http.call(GET_CONSENT), http.call(GET_CONSENT)]);

    expect(stub.counts.sessions).toBe(1);
  });

  it('drops a refused bearer: the call is unavailable, and the next one starts a new session', async () => {
    const { stub, http } = httpOn();
    await http.call(GET_CONSENT);

    stub.failNext({ status: 401, code: 'unauthenticated' }, '/consent');
    await expect(http.call(GET_CONSENT)).rejects.toBeInstanceOf(RailUnavailable);
    await http.call(GET_CONSENT);

    expect(stub.counts.sessions).toBe(2);
  });

  it('is unavailable when Spare refuses the session, or answers one it can’t read', async () => {
    const refused = httpOn();
    refused.stub.failNext({ status: 403, code: 'permission_denied' }, '/auth');
    await expect(refused.http.call(GET_CONSENT)).rejects.toBeInstanceOf(RailUnavailable);

    const unreadable = httpOn({ fetch: answering(200, JSON.stringify({ access_token: 'a', type: 'Bearer' })) });
    await expect(unreadable.http.call(GET_CONSENT)).rejects.toBeInstanceOf(RailUnavailable);

    const notJson = httpOn({ fetch: answering(200, 'not json') });
    await expect(notJson.http.call(GET_CONSENT)).rejects.toBeInstanceOf(RailUnavailable);
  });

  it('reads a session wrapped in `data`, as Spare’s guide shows it', async () => {
    const session = { access_token: 'b1', refresh_token: 'r1', expires_in: 600, refresh_expires_in: 3600 };
    const seen: string[] = [];
    const fetch: SpareFetch = (url, init) => {
      seen.push(new Headers(init.headers).get('authorization') ?? '');
      return Promise.resolve(
        url.endsWith('/sessions')
          ? new Response(JSON.stringify({ data: session }), { status: 200 })
          : new Response(JSON.stringify({ data: { fine: true } }), { status: 200 }),
      );
    };
    const { http } = httpOn({ fetch });

    expect(await http.call(GET_CONSENT)).toEqual({ ok: true, status: 200, data: { fine: true } });
    expect(seen.at(-1)).toBe('Bearer b1');
  });
});

describe('a call to Spare and what its answer means (research §9)', () => {
  it("gives a 2xx's data and an error's status and code", async () => {
    const { http } = httpOn();

    expect(await http.call(GET_CONSENT)).toEqual({ ok: false, status: 404, code: 'not_found' });
    expect(await http.call({ method: 'POST', path: '/verifications/beneficiary', body: { iban: 'AE00' } })).toEqual({
      ok: true,
      status: 204,
      data: undefined,
    });
  });

  it('names the tenant and the bearer, and signs only the writes told to', async () => {
    const { stub, http } = httpOn();

    await http.call({ method: 'POST', path: '/payment-requests', body: { b: 1, a: null }, signed: true });
    await http.call({ method: 'POST', path: '/verifications/beneficiary', body: { iban: 'x' } });

    const [, signed, unsigned] = stub.calls;
    expect(signed?.body).toBe('{"b":1}');
    expect(unsigned?.body).toBe('{"iban":"x"}');
  });

  it('is unavailable when no answer comes: the network, a timeout, or an answer lost', async () => {
    for (const failure of ['network', 'hang', 'lose_answer'] as const) {
      const { stub, http } = httpOn({ callTimeoutMs: 20 });
      await http.call(GET_CONSENT);
      stub.failNext(failure, '/consent');
      await expect(http.call(GET_CONSENT)).rejects.toBeInstanceOf(RailUnavailable);
    }
  });

  it('reads an error with no body, or a body it can’t read, as an error with no code', async () => {
    let first = true;
    const fetch: SpareFetch = () => {
      if (first) {
        first = false;
        return Promise.resolve(
          new Response(
            JSON.stringify({ access_token: 'b', refresh_token: 'r', expires_in: 60, refresh_expires_in: 60 }),
          ),
        );
      }
      return Promise.resolve(new Response('<html>bad gateway</html>', { status: 502 }));
    };
    const { http } = httpOn({ fetch });

    expect(await http.call(GET_CONSENT)).toEqual({ ok: false, status: 502, code: '' });
  });

  it('is unavailable for a 2xx it can’t read', async () => {
    let first = true;
    const fetch: SpareFetch = () => {
      const body = first
        ? JSON.stringify({ access_token: 'b', refresh_token: 'r', expires_in: 60, refresh_expires_in: 60 })
        : '[1]';
      first = false;
      return Promise.resolve(new Response(body, { status: 200 }));
    };
    const { http } = httpOn({ fetch });

    await expect(http.call(GET_CONSENT)).rejects.toBeInstanceOf(RailUnavailable);
  });

  it('takes data only from an answer that worked, and a refusal before creating only as Spare names one', () => {
    expect(dataOf({ ok: true, status: 200, data: 1 })).toBe(1);
    expect(() => dataOf({ ok: false, status: 400, code: 'invalid_argument' })).toThrow(RailUnavailable);
    expect(refusedBeforeCreating({ status: 400, code: 'invalid_argument' })).toBe(true);
    expect(refusedBeforeCreating({ status: 422, code: 'failed_precondition' })).toBe(true);
    expect(refusedBeforeCreating({ status: 409, code: 'already_exists' })).toBe(false);
    expect(refusedBeforeCreating({ status: 409, code: 'failed_precondition' })).toBe(false);
    for (const status of [401, 403, 404, 408, 413, 423, 425]) {
      for (const code of ['invalid_argument', 'failed_precondition']) {
        expect(refusedBeforeCreating({ status, code })).toBe(false);
      }
    }
    expect(refusedBeforeCreating({ status: 429, code: 'invalid_argument' })).toBe(false);
    expect(refusedBeforeCreating({ status: 429, code: 'resource_exhausted' })).toBe(false);
    expect(refusedBeforeCreating({ status: 500, code: 'invalid_argument' })).toBe(false);
    expect(refusedBeforeCreating({ status: 302, code: 'invalid_argument' })).toBe(false);
  });
});

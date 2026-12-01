// Phase 5 slice 5B3c (plan F6, P5-6): the organisation's trade licence
// routes over HTTP, each outcome of a stand-in use case answered: the number
// read by any member, an admin's ask (202, a step-up) and confirm (200), and
// a number that isn't one refused before the use case runs. What the use case
// does in the database is trade-licences.db.test.ts.
import type { MembershipCheck } from '@agentx/core/modules/identity';
import type { TradeLicenceVersion } from '@agentx/core/modules/organizations';
import type { IdempotentRequest } from '@agentx/platform/db';
import type { InjectOptions } from 'fastify';
import { afterEach, describe, expect, it } from 'vitest';

import { ORGANIZATION_HEADER } from './access.ts';
import { liveSession } from './live-session.helper.test.ts';
import { closeServers, COOKIE, ORG, PUBLIC_ORIGIN, routeServer } from './route-server.helper.test.ts';
import { SESSION_COOKIE } from './sign-in.ts';
import type { TradeLicenceRead, TradeLicences, TradeLicenceWrite } from './trade-licences.ts';

const LIVE = liveSession('2026-12-01T09:00:00.000Z');
const ADMIN = { outcome: 'active', id: '0199a0f0-0000-7000-8000-000000005b31', role: 'admin' } as const;
const CHALLENGE = '0199a0f0-0000-7000-8000-000000005b32';
const VERSION: TradeLicenceVersion = {
  id: '0199a0f0-0000-7000-8000-000000005b33',
  licence: 'CN-1234567',
  setBy: LIVE.userId,
  setAt: new Date('2026-12-01T08:00:00.000Z'),
};
const SHOWN = { tradeLicence: { number: 'CN-1234567', setBy: LIVE.userId, setAt: '2026-12-01T08:00:00.000Z' } };

afterEach(closeServers);

interface Asked {
  readonly kind: 'read' | 'ask' | 'confirm';
  readonly member: object;
  readonly keyed?: IdempotentRequest;
  readonly licence?: string;
  readonly stepUpChallengeId?: string;
}

/** A server whose use case answers `read` and `written`, the caller `member`. */
async function withLicences(
  {
    read = { outcome: 'read', tradeLicence: VERSION },
    written = { outcome: 'set', tradeLicence: VERSION },
  }: { read?: TradeLicenceRead; written?: TradeLicenceWrite } = {},
  member: MembershipCheck = ADMIN,
) {
  const asked: Asked[] = [];
  const tradeLicences: TradeLicences = {
    read: (who) => {
      asked.push({ kind: 'read', member: who });
      return Promise.resolve(read);
    },
    ask: (who, keyed, licence) => {
      asked.push({ kind: 'ask', member: who, keyed, licence });
      return Promise.resolve(written);
    },
    confirm: (who, keyed, { stepUpChallengeId, licence }) => {
      asked.push({ kind: 'confirm', member: who, keyed, licence, stepUpChallengeId });
      return Promise.resolve(written);
    },
  };
  const app = await routeServer({ live: LIVE, member, tradeLicences });
  return { app, asked };
}

const headers = { cookie: `${SESSION_COOKIE}=${COOKIE}`, [ORGANIZATION_HEADER]: ORG, origin: PUBLIC_ORIGIN };
const get: InjectOptions = { method: 'GET', url: '/v1/organization/trade-licence', headers };
const post = (path: string, payload: Record<string, unknown>): InjectOptions => ({
  method: 'POST',
  url: `/v1/organization/trade-licence${path}`,
  headers: { ...headers, 'idempotency-key': 'k-1' },
  payload,
});

describe('GET /v1/organization/trade-licence: the number standing, for every member (5B3c)', () => {
  it('shows a viewer the number, who set it and when', async () => {
    const { app, asked } = await withLicences({}, { ...ADMIN, role: 'viewer' });

    const response = await app.inject(get);

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual(SHOWN);
    expect(asked).toMatchObject([{ kind: 'read', member: { orgId: ORG, userId: LIVE.userId } }]);
  });

  it('shows none set as null, and answers a refusal as the use case says', async () => {
    const none = await withLicences({ read: { outcome: 'read', tradeLicence: null } });
    expect((await none.app.inject(get)).json()).toEqual({ tradeLicence: null });

    const refused = await withLicences({ read: { outcome: 'refused', status: 503, code: 'INTEGRITY_FAILED' } });
    expect((await refused.app.inject(get)).statusCode).toBe(503);
  });
});

describe('POST /v1/organization/trade-licence, then /confirm: an admin, with a passkey (5B3c, Rule Book §1.9)', () => {
  it('asks with the number: 202 with the step-up, keyed as its own operation', async () => {
    const { app, asked } = await withLicences({ written: { outcome: 'asked', stepUpChallengeId: CHALLENGE } });

    const response = await app.inject(post('', { tradeLicence: 'DMCC-30412/2024' }));

    expect(response.statusCode).toBe(202);
    expect(response.json()).toEqual({ stepUpChallengeId: CHALLENGE });
    expect(asked).toMatchObject([
      {
        kind: 'ask',
        member: { orgId: ORG, userId: LIVE.userId, sessionId: LIVE.sessionId },
        keyed: { operation: 'organization.trade-licence' },
        licence: 'DMCC-30412/2024',
      },
    ]);
  });

  it('confirms with the step-up and the same number: 200 with the number standing', async () => {
    const { app, asked } = await withLicences();

    const response = await app.inject(post('/confirm', { tradeLicence: 'CN-1234567', stepUpChallengeId: CHALLENGE }));

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual(SHOWN);
    expect(asked).toMatchObject([
      {
        kind: 'confirm',
        keyed: { operation: 'organization.trade-licence.confirm' },
        licence: 'CN-1234567',
        stepUpChallengeId: CHALLENGE,
      },
    ]);
  });

  it.each([
    ['', {}],
    ['', { tradeLicence: '' }],
    ['', { tradeLicence: ' CN-1234567' }],
    ['', { tradeLicence: 'CN 1234567' }],
    ['', { tradeLicence: '-1234567' }],
    ['', { tradeLicence: 'CN_1234567' }],
    ['', { tradeLicence: 'رخصة-1' }],
    ['', { tradeLicence: '1'.repeat(41) }],
    ['', { tradeLicence: 12_345 }],
    ['', { tradeLicence: 'CN-1', more: 1 }],
    ['/confirm', { tradeLicence: 'CN-1' }],
    ['/confirm', { tradeLicence: 'CN-1', stepUpChallengeId: 'not-a-step-up' }],
    ['/confirm', { stepUpChallengeId: CHALLENGE }],
  ])('refuses %s %j before the use case runs: 400', async (path, body) => {
    const { app, asked } = await withLicences();

    expect((await app.inject(post(path, body))).statusCode).toBe(400);
    expect(asked).toEqual([]);
  });

  it('takes 40 characters, the most a number has', async () => {
    const { app, asked } = await withLicences({ written: { outcome: 'asked', stepUpChallengeId: CHALLENGE } });

    expect((await app.inject(post('', { tradeLicence: `A${'1'.repeat(39)}` }))).statusCode).toBe(202);
    expect(asked).toHaveLength(1);
  });

  it.each([
    [409, 'TRADE_LICENCE_UNCHANGED'],
    [403, 'STEP_UP_FAILED'],
  ] as const)('answers the use case’s %i %s', async (status, code) => {
    const { app } = await withLicences({ written: { outcome: 'refused', status, code } });

    const response = await app.inject(post('/confirm', { tradeLicence: 'CN-1', stepUpChallengeId: CHALLENGE }));

    expect(response.statusCode).toBe(status);
    expect(response.json()).toMatchObject({ error: { code } });
  });

  it.each(['approver', 'developer', 'viewer'] as const)('refuses a %s: only an admin sets it', async (role) => {
    const { app, asked } = await withLicences({}, { ...ADMIN, role });

    expect((await app.inject(post('', { tradeLicence: 'CN-1' }))).statusCode).toBe(403);
    expect(asked).toEqual([]);
  });
});

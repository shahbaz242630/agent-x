// D2-3b, D2-4a: the funding sources' routes, answering a member with each
// outcome of the use cases (an agent's: agent-self.test.ts). Who reaches them is the access hook's
// (role-matrix.test.ts); what the use cases do with the partner and the
// database is funding-source-links.db.test.ts and
// funding-source-changes.db.test.ts.
import type { LinkRecord, SourceRecord } from '@agentx/core/modules/funding-sources';
import type { MembershipCheck } from '@agentx/core/modules/identity';
import type { PendingChoice } from '@agentx/core/modules/spend-requests';
import type { IdempotentRequest } from '@agentx/platform/db';
import type { InjectOptions } from 'fastify';
import { afterEach, describe, expect, it } from 'vitest';

import { ORGANIZATION_HEADER } from './access.ts';
import type { FundingSourceChanges, SourceChangeWrite } from './funding-source-changes.ts';
import type { FundingSourceLinks, LinkConfirmWrite, LinkingMember, LinkStartWrite } from './funding-source-links.ts';
import type { FundingSourceReads, SourcePage, SourceShown } from './funding-source-reads.ts';
import { liveSession } from './live-session.helper.test.ts';
import { closeServers, COOKIE, ORG, PUBLIC_ORIGIN, routeServer } from './route-server.helper.test.ts';
import { SESSION_COOKIE } from './sign-in.ts';
import { worded } from './statement-words.helper.test.ts';

const LINK_ID = '0199a0f0-0000-7000-8000-0000000000d1';
const SOURCE_ID = '0199a0f0-0000-7000-8000-0000000000d2';
const AUTHORISE_URL = 'https://bank.fake-partner.invalid/authorise/fake-link-1';

const LIVE = liveSession('2026-10-01T08:00:00.000Z', { endless: true });

const ADMIN: MembershipCheck = { outcome: 'active', id: '0199a0f0-0000-7000-8000-000000000033', role: 'admin' };
const LINKING: LinkingMember = { orgId: ORG, userId: LIVE.userId };

const OPEN_LINK: LinkRecord = {
  id: LINK_ID,
  startedBy: '0199a0f0-0000-7000-8000-000000000033',
  partner: 'fake',
  sessionRef: 'fake-link-1',
  expiresAt: new Date('2026-10-01T08:25:00.000Z'),
  createdAt: new Date('2026-10-01T08:10:00.000Z'),
  outcome: 'open',
  sourceId: null,
  settledAt: null,
};

const LINKED: LinkRecord = {
  ...OPEN_LINK,
  outcome: 'linked',
  sourceId: SOURCE_ID,
  settledAt: new Date('2026-10-01T08:12:00.000Z'),
};

const SOURCE: SourceRecord = {
  id: SOURCE_ID,
  linkId: LINK_ID,
  partner: 'fake',
  externalRef: 'fake-source-1',
  status: 'ACTIVE',
  availability: 'ACTIVE',
  consentStatus: 'Authorized',
  accountConsentId: 'fake-consent-1',
  replacesConsentId: null,
  consentExpiresAt: new Date('2027-10-01T08:12:00.000Z'),
  controls: {
    currency: 'AED',
    period: 'month',
    maxPaymentMinor: 5_000_000n,
    maxPeriodMinor: 20_000_000n,
    maxPeriodPayments: 100,
  },
  summary: { holderName: 'Jasmine AI FZ-LLC', accountType: 'sme', hint: 'AE…6026' },
  partnerChangedAt: new Date('2026-10-01T08:12:00.000Z'),
};

const LINK_ANSWERED = {
  id: LINK_ID,
  status: 'open',
  expiresAt: '2026-10-01T08:25:00.000Z',
  createdAt: '2026-10-01T08:10:00.000Z',
  settledAt: null,
  sourceId: null,
};

/** The source as the routes answer it: never the partner's references, and money as text. */
const SOURCE_ANSWERED = {
  id: SOURCE_ID,
  status: 'ACTIVE',
  availability: 'ACTIVE',
  consentStatus: 'Authorized',
  consentExpiresAt: '2027-10-01T08:12:00.000Z',
  holderName: 'Jasmine AI FZ-LLC',
  accountType: 'sme',
  hint: 'AE…6026',
  controls: {
    currency: 'AED',
    period: 'month',
    maxPaymentMinor: '5000000',
    maxPeriodMinor: '20000000',
    maxPeriodPayments: 100,
  },
};

/** One source shown, or a change's answer: with its consent-expiry choice (E7), none here. */
const SOURCE_SHOWN = { ...SOURCE_ANSWERED, consentExpiry: null };

/** A link's confirm: the admin's consent-expiry choice (E7). */
const CHOSEN = { consentExpiry: 'pause' };

afterEach(closeServers);

interface Call {
  readonly kind: 'start' | 'confirm';
  readonly member: LinkingMember;
  readonly keyed: IdempotentRequest;
  readonly linkId?: string;
  readonly consentExpiry?: PendingChoice;
}

/** A read or a change asked of the D2-4a use cases. */
type Asked =
  | { readonly kind: 'list'; readonly orgId: string; readonly page: SourcePage }
  | { readonly kind: 'show'; readonly orgId: string; readonly sourceId: string }
  | {
      readonly kind: 'refresh' | 'suspend' | 'reactivate' | 'reactivateConfirm' | 'chooseConsentExpiry';
      readonly member: LinkingMember;
      readonly keyed: IdempotentRequest;
      readonly sourceId: string;
      readonly stepUpChallengeId?: string;
      readonly pendingRequests?: PendingChoice;
      readonly consentExpiry?: PendingChoice;
    };

/** A server whose use cases answer `start`, `confirm`, the reads and `refresh`. */
async function withLinks(
  answers: {
    start?: LinkStartWrite;
    confirm?: LinkConfirmWrite;
    list?: Awaited<ReturnType<FundingSourceReads['list']>>;
    show?: SourceShown;
    refresh?: SourceChangeWrite;
    change?: SourceChangeWrite;
  },
  asked: Asked[] = [],
) {
  const calls: Call[] = [];
  const reads: FundingSourceReads = {
    list: (orgId, page) => {
      asked.push({ kind: 'list', orgId, page });
      return Promise.resolve(answers.list ?? { outcome: 'refused', status: 503, code: 'INTEGRITY_FAILED' });
    },
    show: (orgId, sourceId) => {
      asked.push({ kind: 'show', orgId, sourceId });
      return Promise.resolve(answers.show ?? { outcome: 'refused', status: 404, code: 'NOT_FOUND' });
    },
  };
  const changes: FundingSourceChanges = {
    refresh: (member, keyed, sourceId) => {
      asked.push({ kind: 'refresh', member, keyed, sourceId });
      return Promise.resolve(answers.refresh ?? { outcome: 'busy' });
    },
    suspend: (member, keyed, sourceId, pendingRequests) => {
      asked.push({ kind: 'suspend', member, keyed, sourceId, pendingRequests });
      return Promise.resolve(answers.change ?? { outcome: 'busy' });
    },
    chooseConsentExpiry: (member, keyed, sourceId, consentExpiry) => {
      asked.push({ kind: 'chooseConsentExpiry', member, keyed, sourceId, consentExpiry });
      return Promise.resolve(answers.change ?? { outcome: 'busy' });
    },
    reactivate: (member, keyed, sourceId, pendingRequests) => {
      asked.push({ kind: 'reactivate', member, keyed, sourceId, pendingRequests });
      return Promise.resolve(answers.change ?? { outcome: 'busy' });
    },
    reactivateConfirm: (member, keyed, sourceId, { stepUpChallengeId, pendingRequests }) => {
      asked.push({ kind: 'reactivateConfirm', member, keyed, sourceId, stepUpChallengeId, pendingRequests });
      return Promise.resolve(answers.change ?? { outcome: 'busy' });
    },
  };
  const links: FundingSourceLinks = {
    start: (member, keyed) => {
      calls.push({ kind: 'start', member, keyed });
      return Promise.resolve(answers.start ?? { outcome: 'busy' });
    },
    confirm: (member, keyed, linkId, consentExpiry) => {
      calls.push({ kind: 'confirm', member, keyed, linkId, consentExpiry });
      return Promise.resolve(answers.confirm ?? { outcome: 'busy' });
    },
  };
  const app = await routeServer({
    live: LIVE,
    member: ADMIN,
    fundingSourceLinks: links,
    fundingSourceReads: reads,
    fundingSourceChanges: changes,
  });
  return { app, calls };
}

const post = (path: string, payload: unknown = {}, key = 'k-1'): InjectOptions => ({
  method: 'POST',
  url: `/v1/funding-sources/link-sessions${path}`,
  headers: {
    cookie: `${SESSION_COOKIE}=${COOKIE}`,
    [ORGANIZATION_HEADER]: ORG,
    origin: PUBLIC_ORIGIN,
    'idempotency-key': key,
    'content-type': 'application/json',
  },
  payload: JSON.stringify(worded(`/v1/funding-sources/link-sessions${path}`, payload)),
});

/** A record whose events can't be checked now (Phase 3 A1b). */
const STUCK = '0199a0f0-0000-7000-8000-0000000001b1';

describe('POST /v1/funding-sources/link-sessions starts a link at the partner (D2-3b)', () => {
  it('answers 201 with the link and the partner’s page, passing the admin and the key', async () => {
    const { app, calls } = await withLinks({
      start: { outcome: 'started', link: OPEN_LINK, authoriseUrl: AUTHORISE_URL },
    });

    const response = await app.inject(post(''));

    expect(response.statusCode).toBe(201);
    expect(response.json()).toEqual({ link: LINK_ANSWERED, authoriseUrl: AUTHORISE_URL });
    expect(calls).toEqual([
      {
        kind: 'start',
        member: LINKING,
        keyed: expect.objectContaining({ orgId: ORG, operation: 'funding-sources.link.start', key: 'k-1' }) as unknown,
      },
    ]);
  });

  it.each([
    [503, 'PARTNER_UNAVAILABLE'],
    [409, 'LINK_STARTS_SPENT'],
    [403, 'FORBIDDEN'],
    [503, 'INTEGRITY_FAILED'],
  ] as const)('answers %i %s as the use case refuses', async (status, code) => {
    const { app } = await withLinks({ start: { outcome: 'refused', status, code } });

    const response = await app.inject(post(''));

    expect(response.statusCode).toBe(status);
    expect(response.json()).toMatchObject({ error: { code } });
  });

  it.each([
    ['conflict', 409, 'IDEMPOTENCY_KEY_REUSED'],
    ['busy', 409, 'IDEMPOTENCY_KEY_BUSY'],
  ] as const)('answers a key %s as the idempotency store says', async (outcome, status, code) => {
    const { app } = await withLinks({ start: { outcome } });

    const response = await app.inject(post(''));

    expect(response.statusCode).toBe(status);
    expect(response.json()).toMatchObject({ error: { code } });
  });

  it('takes no body but an empty one, before the use case runs', async () => {
    const { app, calls } = await withLinks({});

    const response = await app.inject(post('', { sourceId: SOURCE_ID }));

    expect(response.statusCode).toBe(400);
    expect(calls).toEqual([]);
  });
});

describe('POST /v1/funding-sources/link-sessions/:linkId/confirm asks the partner how it ended (D2-3b)', () => {
  it('answers 202 with the link while the business hasn’t finished at its bank', async () => {
    const { app, calls } = await withLinks({
      confirm: { outcome: 'confirmed', link: OPEN_LINK, source: null, consentExpiry: null },
    });

    const response = await app.inject(post(`/${LINK_ID}/confirm`, CHOSEN));

    expect(response.statusCode).toBe(202);
    expect(response.json()).toEqual({ link: LINK_ANSWERED, source: null });
    expect(calls).toEqual([
      {
        kind: 'confirm',
        member: LINKING,
        keyed: expect.objectContaining({ operation: 'funding-sources.link.confirm' }) as unknown,
        linkId: LINK_ID,
        consentExpiry: 'pause',
      },
    ]);
  });

  it('answers 200 with the link, linked, and its source with the choice kept: never an account number or a partner reference', async () => {
    // Another admin's confirm came first with another choice: theirs is the one kept, and said (PM5, E7 review 40).
    const { app } = await withLinks({
      confirm: { outcome: 'confirmed', link: LINKED, source: SOURCE, consentExpiry: 'cancel' },
    });

    const response = await app.inject(post(`/${LINK_ID}/confirm`, CHOSEN));

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({
      link: { ...LINK_ANSWERED, status: 'linked', sourceId: SOURCE_ID, settledAt: '2026-10-01T08:12:00.000Z' },
      source: { ...SOURCE_SHOWN, consentExpiry: 'cancel' },
    });
    expect(response.body).not.toContain('fake-source-1');
    expect(response.body).not.toContain('fake-consent-1');
  });

  it.each(['rejected', 'expired', 'unknown'] as const)(
    'answers 200 with a link settled %s, and no source',
    async (outcome) => {
      const settled = { ...OPEN_LINK, outcome, settledAt: LINKED.settledAt };
      const { app } = await withLinks({
        confirm: { outcome: 'confirmed', link: settled, source: null, consentExpiry: null },
      });

      const response = await app.inject(post(`/${LINK_ID}/confirm`, CHOSEN));

      expect(response.statusCode).toBe(200);
      expect(response.json()).toMatchObject({ link: { status: outcome, sourceId: null }, source: null });
    },
  );

  it.each([
    [404, 'NOT_FOUND'],
    [503, 'PARTNER_UNAVAILABLE'],
    [503, 'INTEGRITY_FAILED'],
  ] as const)('answers %i %s as the use case refuses', async (status, code) => {
    const { app } = await withLinks({ confirm: { outcome: 'refused', status, code } });

    const response = await app.inject(post(`/${LINK_ID}/confirm`, CHOSEN));

    expect(response.statusCode).toBe(status);
    expect(response.json()).toMatchObject({ error: { code } });
  });

  it('answers a key reused for another request as the idempotency store says', async () => {
    const { app } = await withLinks({ confirm: { outcome: 'conflict' } });

    expect((await app.inject(post(`/${LINK_ID}/confirm`, CHOSEN))).statusCode).toBe(409);
  });

  it('refuses a link ID that isn’t one, and any body, before the use case runs', async () => {
    const { app, calls } = await withLinks({});

    expect((await app.inject(post('/not-a-link/confirm'))).statusCode).toBe(400);
    expect((await app.inject(post(`/${LINK_ID}/confirm`, { sourceId: 'x' }))).statusCode).toBe(400);
    expect(calls).toEqual([]);
  });
});

const read = (url: string): InjectOptions => ({
  method: 'GET',
  url,
  headers: { cookie: `${SESSION_COOKIE}=${COOKIE}`, [ORGANIZATION_HEADER]: ORG },
});

const refresh = (sourceId: string, payload: unknown = {}): InjectOptions => ({
  method: 'POST',
  url: `/v1/funding-sources/${sourceId}/refresh`,
  headers: {
    cookie: `${SESSION_COOKIE}=${COOKIE}`,
    [ORGANIZATION_HEADER]: ORG,
    origin: PUBLIC_ORIGIN,
    'idempotency-key': 'k-1',
    'content-type': 'application/json',
  },
  payload: JSON.stringify(payload),
});

const LAST_ID = '0199a0f0-0000-7000-8000-0000000000ff';

describe('GET /v1/funding-sources lists the organisation’s sources (D2-4a)', () => {
  it('answers a page of sources as Agent X holds them, each with its consent-expiry choice, and where the next starts', async () => {
    const asked: Asked[] = [];
    const sources = [
      { source: SOURCE, consentExpiry: 'pause' as const },
      { source: { ...SOURCE, id: LAST_ID }, consentExpiry: null },
    ];
    const { app } = await withLinks({ list: { outcome: 'listed', sources, next: LAST_ID, unchecked: [STUCK] } }, asked);

    const response = await app.inject(read('/v1/funding-sources'));

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({
      sources: [
        { ...SOURCE_SHOWN, consentExpiry: 'pause' },
        { ...SOURCE_SHOWN, id: LAST_ID },
      ],
      next: LAST_ID,
      unchecked: [STUCK],
    });
    expect(asked).toEqual([{ kind: 'list', orgId: ORG, page: { after: null, limit: 50 } }]);
  });

  it('passes the page asked for', async () => {
    const asked: Asked[] = [];
    const { app } = await withLinks({ list: { outcome: 'listed', sources: [], next: null, unchecked: [] } }, asked);

    const response = await app.inject(read(`/v1/funding-sources?after=${LAST_ID}&limit=2`));

    expect(response.json()).toEqual({ sources: [], next: null, unchecked: [] });
    expect(asked).toEqual([{ kind: 'list', orgId: ORG, page: { after: LAST_ID, limit: 2 } }]);
  });

  it.each(['limit=0', 'limit=51', 'after=not-an-id', 'other=1'])(
    'refuses %s before the use case runs',
    async (query) => {
      const asked: Asked[] = [];
      const { app } = await withLinks({}, asked);

      expect((await app.inject(read(`/v1/funding-sources?${query}`))).statusCode).toBe(400);
      expect(asked).toEqual([]);
    },
  );

  it('answers 503 INTEGRITY_FAILED as the use case refuses', async () => {
    const { app } = await withLinks({ list: { outcome: 'refused', status: 503, code: 'INTEGRITY_FAILED' } });

    const response = await app.inject(read('/v1/funding-sources'));

    expect(response.statusCode).toBe(503);
    expect(response.json()).toMatchObject({ error: { code: 'INTEGRITY_FAILED' } });
  });
});

describe('GET /v1/funding-sources/:id shows one (D2-4a)', () => {
  it('answers the source as Agent X holds it', async () => {
    const asked: Asked[] = [];
    const { app } = await withLinks({ show: { outcome: 'found', source: SOURCE, consentExpiry: null } }, asked);

    const response = await app.inject(read(`/v1/funding-sources/${SOURCE_ID}`));

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual(SOURCE_SHOWN);
    expect(asked).toEqual([{ kind: 'show', orgId: ORG, sourceId: SOURCE_ID }]);
  });

  it('answers a limit the bank set none of as null, never made up (5A2)', async () => {
    const blank = {
      currency: 'AED',
      period: null,
      maxPaymentMinor: null,
      maxPeriodMinor: null,
      maxPeriodPayments: null,
    };
    const { app } = await withLinks({
      show: { outcome: 'found', source: { ...SOURCE, controls: blank }, consentExpiry: null },
    });

    const response = await app.inject(read(`/v1/funding-sources/${SOURCE_ID}`));

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ ...SOURCE_SHOWN, controls: blank });
  });

  it('answers 404 as the use case refuses, and refuses an ID that isn’t one before it runs', async () => {
    const asked: Asked[] = [];
    const { app } = await withLinks({}, asked);

    expect((await app.inject(read(`/v1/funding-sources/${SOURCE_ID}`))).statusCode).toBe(404);
    expect((await app.inject(read('/v1/funding-sources/not-an-id'))).statusCode).toBe(400);
    expect(asked).toHaveLength(1);
  });
});

describe('POST /v1/funding-sources/:id/refresh asks the partner how it stands (D2-4a)', () => {
  it('answers 200 with the source brought up to the partner’s answer, passing the admin and the key', async () => {
    const asked: Asked[] = [];
    const suspended: SourceRecord = { ...SOURCE, availability: 'SUSPENDED', consentStatus: 'Suspended' };
    const { app } = await withLinks({ refresh: { outcome: 'changed', source: suspended, consentExpiry: null } }, asked);

    const response = await app.inject(refresh(SOURCE_ID));

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ ...SOURCE_SHOWN, availability: 'SUSPENDED', consentStatus: 'Suspended' });
    expect(asked).toEqual([
      {
        kind: 'refresh',
        member: LINKING,
        keyed: expect.objectContaining({ orgId: ORG, operation: 'funding-sources.refresh' }) as unknown,
        sourceId: SOURCE_ID,
      },
    ]);
  });

  it.each([
    [404, 'NOT_FOUND'],
    [503, 'PARTNER_UNAVAILABLE'],
    [503, 'INTEGRITY_FAILED'],
  ] as const)('answers %i %s as the use case refuses', async (status, code) => {
    const { app } = await withLinks({ refresh: { outcome: 'refused', status, code } });

    const response = await app.inject(refresh(SOURCE_ID));

    expect(response.statusCode).toBe(status);
    expect(response.json()).toMatchObject({ error: { code } });
  });

  it('answers a key reused for another request as the idempotency store says', async () => {
    const { app } = await withLinks({ refresh: { outcome: 'conflict' } });

    expect((await app.inject(refresh(SOURCE_ID))).statusCode).toBe(409);
  });

  it('refuses any body, before the use case runs', async () => {
    const asked: Asked[] = [];
    const { app } = await withLinks({}, asked);

    expect((await app.inject(refresh(SOURCE_ID, { availability: 'ACTIVE' }))).statusCode).toBe(400);
    expect(asked).toEqual([]);
  });
});

const change = (path: string, payload: unknown = {}): InjectOptions => ({
  method: 'POST',
  url: `/v1/funding-sources/${SOURCE_ID}/${path}`,
  headers: {
    cookie: `${SESSION_COOKIE}=${COOKIE}`,
    [ORGANIZATION_HEADER]: ORG,
    origin: PUBLIC_ORIGIN,
    'idempotency-key': 'k-1',
    'content-type': 'application/json',
  },
  payload: JSON.stringify(worded(`/v1/funding-sources/${SOURCE_ID}/${path}`, payload)),
});

const CHALLENGE_ID = '0199a0f0-0000-7000-8000-0000000000c1';
/** The member as the step-up routes pass them: with their session. */
const IN_SESSION = { ...LINKING, sessionId: LIVE.sessionId };

describe('POST /v1/funding-sources/:id/suspend: the brake (D2-4b)', () => {
  it.each(['cancel', 'pause'] as const)(
    'answers 200 with the source, SUSPENDED, passing the member, the key and the choice: %s',
    async (pendingRequests) => {
      const asked: Asked[] = [];
      const suspended: SourceRecord = { ...SOURCE, status: 'SUSPENDED' };
      const { app } = await withLinks(
        { change: { outcome: 'changed', source: suspended, consentExpiry: null } },
        asked,
      );

      const response = await app.inject(change('suspend', { pendingRequests }));

      expect(response.statusCode).toBe(200);
      expect(response.json()).toEqual({ ...SOURCE_SHOWN, status: 'SUSPENDED' });
      expect(asked).toEqual([
        {
          kind: 'suspend',
          member: LINKING,
          keyed: expect.objectContaining({ orgId: ORG, operation: 'funding-sources.suspend' }) as unknown,
          sourceId: SOURCE_ID,
          pendingRequests,
        },
      ]);
    },
  );

  it.each([
    ['no choice: there is no default', {}],
    ['a choice of its own', { pendingRequests: 'keep' }],
    ['more than its choice', { pendingRequests: 'pause', more: 1 }],
  ])('refuses %s, before the use case runs', async (_what, body) => {
    const asked: Asked[] = [];
    const { app } = await withLinks({}, asked);

    expect((await app.inject(change('suspend', body))).statusCode).toBe(400);
    expect(asked).toEqual([]);
  });
});

describe('POST /v1/funding-sources/:id/reactivate, then /confirm, with a step-up and a choice (D2-4b, E6-P6)', () => {
  it.each(['cancel', 'pause'] as const)(
    'answers the ask 202 with the step-up to sign in again for, passing the choice: %s',
    async (pendingRequests) => {
      const asked: Asked[] = [];
      const { app } = await withLinks({ change: { outcome: 'asked', stepUpChallengeId: CHALLENGE_ID } }, asked);

      const response = await app.inject(change('reactivate', { pendingRequests }));

      expect(response.statusCode).toBe(202);
      expect(response.json()).toEqual({ stepUpChallengeId: CHALLENGE_ID });
      expect(asked).toMatchObject([{ kind: 'reactivate', member: IN_SESSION, sourceId: SOURCE_ID, pendingRequests }]);
    },
  );

  it('answers the confirm 200 with the source, ACTIVE, passing the step-up and the choice', async () => {
    const asked: Asked[] = [];
    const { app } = await withLinks({ change: { outcome: 'changed', source: SOURCE, consentExpiry: null } }, asked);

    const response = await app.inject(
      change('reactivate/confirm', { stepUpChallengeId: CHALLENGE_ID, pendingRequests: 'cancel' }),
    );

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual(SOURCE_SHOWN);
    expect(asked).toMatchObject([
      {
        kind: 'reactivateConfirm',
        member: IN_SESSION,
        keyed: { operation: 'funding-sources.reactivate.confirm' },
        sourceId: SOURCE_ID,
        stepUpChallengeId: CHALLENGE_ID,
        pendingRequests: 'cancel',
      },
    ]);
  });

  it.each([
    [409, 'SOURCE_NOT_SUSPENDED'],
    [409, 'PENDING_REQUESTS_CANCELLED'],
    [403, 'STEP_UP_FAILED'],
    [404, 'NOT_FOUND'],
  ] as const)('answers %i %s as the use case refuses', async (status, code) => {
    const { app } = await withLinks({ change: { outcome: 'refused', status, code } });

    const response = await app.inject(
      change('reactivate/confirm', { stepUpChallengeId: CHALLENGE_ID, pendingRequests: 'pause' }),
    );

    expect(response.statusCode).toBe(status);
    expect(response.json()).toMatchObject({ error: { code } });
  });

  it('answers an un-pause its suspension cancelled 409 on the ask too', async () => {
    const { app } = await withLinks({
      change: { outcome: 'refused', status: 409, code: 'PENDING_REQUESTS_CANCELLED' },
    });

    const response = await app.inject(change('reactivate', { pendingRequests: 'pause' }));

    expect(response.statusCode).toBe(409);
    expect(response.json()).toMatchObject({ error: { code: 'PENDING_REQUESTS_CANCELLED' } });
  });

  it('answers a key reused for another request as the idempotency store says', async () => {
    const { app } = await withLinks({ change: { outcome: 'conflict' } });

    expect((await app.inject(change('reactivate', { pendingRequests: 'cancel' }))).statusCode).toBe(409);
  });

  it.each([
    ['reactivate', {}],
    ['reactivate', { pendingRequests: 'resume' }],
    ['reactivate', { pendingRequests: 'cancel', more: 1 }],
    ['reactivate/confirm', {}],
    ['reactivate/confirm', { stepUpChallengeId: CHALLENGE_ID }],
    ['reactivate/confirm', { pendingRequests: 'cancel' }],
    ['reactivate/confirm', { stepUpChallengeId: 'not-an-id', pendingRequests: 'cancel' }],
    ['reactivate/confirm', { stepUpChallengeId: CHALLENGE_ID, pendingRequests: 'keep' }],
    ['reactivate/confirm', { stepUpChallengeId: CHALLENGE_ID, pendingRequests: 'cancel', status: 'ACTIVE' }],
  ])('refuses %s with %j, there being no default choice, before the use case runs', async (path, payload) => {
    const asked: Asked[] = [];
    const { app } = await withLinks({}, asked);

    expect((await app.inject(change(path, payload))).statusCode).toBe(400);
    expect(asked).toEqual([]);
  });

  it('refuses a confirm with words older than the API confirms with: 409 STATEMENT_CHANGED, before the use case runs', async () => {
    const asked: Asked[] = [];
    const { app } = await withLinks({}, asked);

    const response = await app.inject(
      change('reactivate/confirm', {
        stepUpChallengeId: CHALLENGE_ID,
        pendingRequests: 'cancel',
        statementVersion: 99,
      }),
    );

    expect(response.statusCode).toBe(409);
    expect(response.json()).toMatchObject({ error: { code: 'STATEMENT_CHANGED' } });
    expect(asked).toEqual([]);
  });
});

describe('POST /v1/funding-sources/:id/consent-expiry: an admin’s choice for when its consent runs out (E7)', () => {
  it.each(['cancel', 'pause'] as const)(
    'passes `%s` to the use case, answering the source with its choice',
    async (choice) => {
      const asked: Asked[] = [];
      const { app } = await withLinks({ change: { outcome: 'changed', source: SOURCE, consentExpiry: choice } }, asked);

      const response = await app.inject(change('consent-expiry', { consentExpiry: choice }));

      expect(response.statusCode).toBe(200);
      expect(response.json()).toEqual({ ...SOURCE_SHOWN, consentExpiry: choice });
      expect(asked).toEqual([
        expect.objectContaining({ kind: 'chooseConsentExpiry', sourceId: SOURCE_ID, consentExpiry: choice }),
      ]);
    },
  );

  it.each([
    ['no choice', {}],
    ['another choice', { consentExpiry: 'keep' }],
    ['anything more', { consentExpiry: 'pause', reason: 'x' }],
  ])('refuses %s, before the use case runs', async (_what, body) => {
    const asked: Asked[] = [];
    const { app } = await withLinks({}, asked);

    expect((await app.inject(change('consent-expiry', body))).statusCode).toBe(400);
    expect(asked).toEqual([]);
  });

  it('answers the use case’s refusal', async () => {
    const { app } = await withLinks({
      change: { outcome: 'refused', status: 409, code: 'PENDING_REQUESTS_CANCELLED' },
    });

    const response = await app.inject(change('consent-expiry', { consentExpiry: 'pause' }));

    expect(response.statusCode).toBe(409);
    expect(response.json()).toMatchObject({ error: { code: 'PENDING_REQUESTS_CANCELLED' } });
  });
});

describe('a link’s confirm names the consent-expiry choice (E7)', () => {
  it.each([
    ['none', {}],
    ['another', { consentExpiry: 'keep' }],
  ])('refuses %s, before the use case runs', async (_what, body) => {
    const { app, calls } = await withLinks({});

    expect((await app.inject(post(`/${LINK_ID}/confirm`, body))).statusCode).toBe(400);
    expect(calls).toEqual([]);
  });
});

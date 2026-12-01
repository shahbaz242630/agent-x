// Phase 5 slice 5B3b: the routes of a new list of suppliers for a bank
// consent, answering an admin with each outcome of the use case (a stub).
// Who reaches them is the access hook's (role-matrix.test.ts); what the use
// case does with the partner and the database is
// funding-source-renewals.db.test.ts.
import type { RenewalRecord, SourceRecord } from '@agentx/core/modules/funding-sources';
import type { MembershipCheck } from '@agentx/core/modules/identity';
import type { InjectOptions } from 'fastify';
import { afterEach, describe, expect, it } from 'vitest';

import { ORGANIZATION_HEADER } from './access.ts';
import type { FundingSourceRenewals } from './funding-source-renewals.ts';
import { liveSession } from './live-session.helper.test.ts';
import { closeServers, COOKIE, ORG, PUBLIC_ORIGIN, routeServer } from './route-server.helper.test.ts';
import { SESSION_COOKIE } from './sign-in.ts';

const SOURCE_ID = '0199a0f0-0000-7000-8000-0000000005b1';
const RENEWAL_ID = '0199a0f0-0000-7000-8000-0000000005b2';
const SUPPLIER = '0199a0f0-0000-7000-8000-0000000005b3';
const ANOTHER = '0199a0f0-0000-7000-8000-0000000005b4';
const STARTER = '0199a0f0-0000-7000-8000-0000000005b5';
const CHALLENGE_ID = '0199a0f0-0000-7000-8000-0000000005c1';
const AUTHORISE_URL = 'https://bank.fake-partner.invalid/authorise/fake-renewal-1';

const LIVE = liveSession('2026-12-01T08:00:00.000Z', { endless: true });
const ADMIN: MembershipCheck = { outcome: 'active', id: STARTER, role: 'admin' };
const IN_SESSION = { orgId: ORG, userId: LIVE.userId, sessionId: LIVE.sessionId };

const OPEN: RenewalRecord = {
  id: RENEWAL_ID,
  sourceId: SOURCE_ID,
  replacesConsentId: 'fake-consent-1',
  startedBy: STARTER,
  partner: 'fake',
  sessionRef: 'fake-renewal-1',
  authoriseUrl: AUTHORISE_URL,
  payees: [
    { supplierId: SUPPLIER, beneficiaryRef: 'fake-beneficiary-1' },
    { supplierId: ANOTHER, beneficiaryRef: 'fake-beneficiary-2' },
  ],
  expiresAt: new Date('2026-12-01T08:15:00.000Z'),
  createdAt: new Date('2026-12-01T08:00:00.000Z'),
  outcome: 'open',
  consentId: null,
  settledAt: null,
};

/** The renewal as the routes answer it: never the partner's references or its consents. */
const OPEN_ANSWERED = {
  id: RENEWAL_ID,
  status: 'open',
  supplierIds: [SUPPLIER, ANOTHER],
  startedBy: STARTER,
  expiresAt: '2026-12-01T08:15:00.000Z',
  createdAt: '2026-12-01T08:00:00.000Z',
  settledAt: null,
};

const SOURCE: SourceRecord = {
  id: SOURCE_ID,
  linkId: '0199a0f0-0000-7000-8000-0000000005b6',
  partner: 'fake',
  externalRef: 'fake-source-1',
  status: 'ACTIVE',
  availability: 'ACTIVE',
  consentStatus: 'Authorized',
  accountConsentId: 'fake-consent-2',
  replacesConsentId: 'fake-consent-1',
  consentExpiresAt: new Date('2027-12-01T08:12:00.000Z'),
  controls: { currency: 'AED', period: null, maxPaymentMinor: null, maxPeriodMinor: null, maxPeriodPayments: null },
  summary: { holderName: 'Jasmine AI FZ-LLC', accountType: 'sme', hint: 'AE…6026' },
  partnerChangedAt: new Date('2026-12-01T08:12:00.000Z'),
};

const SOURCE_SHOWN = {
  id: SOURCE_ID,
  status: 'ACTIVE',
  availability: 'ACTIVE',
  consentStatus: 'Authorized',
  consentExpiresAt: '2027-12-01T08:12:00.000Z',
  holderName: 'Jasmine AI FZ-LLC',
  accountType: 'sme',
  hint: 'AE…6026',
  controls: { currency: 'AED', period: null, maxPaymentMinor: null, maxPeriodMinor: null, maxPeriodPayments: null },
  consentExpiry: 'pause',
};

afterEach(closeServers);

type Answer<K extends keyof FundingSourceRenewals> = Awaited<ReturnType<FundingSourceRenewals[K]>>;

/** A server whose use case answers as given, and what it was asked. */
async function withRenewals(answers: {
  ask?: Answer<'ask'>;
  start?: Answer<'start'>;
  refresh?: Answer<'refresh'>;
  list?: Answer<'list'>;
}) {
  const asked: unknown[][] = [];
  const renewals: FundingSourceRenewals = {
    ask: (...args) => {
      asked.push(['ask', ...args.slice(0, 4)]);
      return Promise.resolve(answers.ask ?? { outcome: 'busy' });
    },
    start: (...args) => {
      asked.push(['start', ...args.slice(0, 4)]);
      return Promise.resolve(answers.start ?? { outcome: 'busy' });
    },
    refresh: (...args) => {
      asked.push(['refresh', ...args.slice(0, 4)]);
      return Promise.resolve(answers.refresh ?? { outcome: 'busy' });
    },
    list: (...args) => {
      asked.push(['list', ...args.slice(0, 2)]);
      return Promise.resolve(answers.list ?? { outcome: 'refused', status: 404, code: 'NOT_FOUND' });
    },
  };
  const app = await routeServer({ live: LIVE, member: ADMIN, fundingSourceRenewals: renewals });
  return { app, asked };
}

const post = (path: string, payload: unknown = {}): InjectOptions => ({
  method: 'POST',
  url: `/v1/funding-sources/${SOURCE_ID}/renewals${path}`,
  headers: {
    cookie: `${SESSION_COOKIE}=${COOKIE}`,
    [ORGANIZATION_HEADER]: ORG,
    origin: PUBLIC_ORIGIN,
    'idempotency-key': 'k-1',
    'content-type': 'application/json',
  },
  payload: JSON.stringify(payload),
});

const get = (): InjectOptions => ({
  method: 'GET',
  url: `/v1/funding-sources/${SOURCE_ID}/renewals`,
  headers: { cookie: `${SESSION_COOKIE}=${COOKIE}`, [ORGANIZATION_HEADER]: ORG },
});

const keyed = (operation: string) => expect.objectContaining({ orgId: ORG, operation, key: 'k-1' }) as unknown;

describe('POST /v1/funding-sources/:id/renewals, then /confirm, with a passkey step-up (5B3b)', () => {
  it('answers the ask 202 with the step-up, passing the admin in session, the key and the whole list', async () => {
    const { app, asked } = await withRenewals({ ask: { outcome: 'asked', stepUpChallengeId: CHALLENGE_ID } });

    const response = await app.inject(post('', { supplierIds: [SUPPLIER, ANOTHER] }));

    expect(response.statusCode).toBe(202);
    expect(response.json()).toEqual({ stepUpChallengeId: CHALLENGE_ID });
    expect(asked).toEqual([['ask', IN_SESSION, keyed('funding-sources.renewal'), SOURCE_ID, [SUPPLIER, ANOTHER]]]);
  });

  it('answers the confirm 201 with the renewal and the partner’s page, passing the step-up and the list', async () => {
    const { app, asked } = await withRenewals({
      start: { outcome: 'started', renewal: OPEN, authoriseUrl: AUTHORISE_URL },
    });

    const response = await app.inject(post('/confirm', { stepUpChallengeId: CHALLENGE_ID, supplierIds: [SUPPLIER] }));

    expect(response.statusCode).toBe(201);
    expect(response.json()).toEqual({ renewal: OPEN_ANSWERED, authoriseUrl: AUTHORISE_URL });
    expect(asked).toEqual([
      [
        'start',
        IN_SESSION,
        keyed('funding-sources.renewal.confirm'),
        SOURCE_ID,
        { stepUpChallengeId: CHALLENGE_ID, supplierIds: [SUPPLIER] },
      ],
    ]);
  });

  it.each([
    [409, 'RENEWAL_NOT_OFFERED'],
    [409, 'CONSENT_PAYEES_OPEN'],
    [409, 'CONSENT_PAYEE_LIMIT'],
    [409, 'RENEWAL_SUPPLIER_NOT_PAYABLE'],
    [409, 'RENEWAL_ALREADY_OPEN'],
    [409, 'RENEWAL_REFUSED_BY_PARTNER'],
    [403, 'STEP_UP_FAILED'],
    [503, 'PARTNER_UNAVAILABLE'],
  ] as const)('answers %i %s as the use case refuses, the ask and the confirm alike', async (status, code) => {
    const { app } = await withRenewals({
      ask: { outcome: 'refused', status, code },
      start: { outcome: 'refused', status, code },
    });

    const ask = await app.inject(post('', { supplierIds: [SUPPLIER] }));
    const confirm = await app.inject(post('/confirm', { stepUpChallengeId: CHALLENGE_ID, supplierIds: [SUPPLIER] }));

    for (const response of [ask, confirm]) {
      expect(response.statusCode).toBe(status);
      expect(response.json()).toMatchObject({ error: { code } });
    }
  });

  it('answers a key reused, or busy, as the idempotency store says', async () => {
    const { app } = await withRenewals({ ask: { outcome: 'conflict' } });

    expect((await app.inject(post('', { supplierIds: [SUPPLIER] }))).json()).toMatchObject({
      error: { code: 'IDEMPOTENCY_KEY_REUSED' },
    });
    expect(
      (await app.inject(post('/confirm', { stepUpChallengeId: CHALLENGE_ID, supplierIds: [SUPPLIER] }))).json(),
    ).toMatchObject({ error: { code: 'IDEMPOTENCY_KEY_BUSY' } });
  });

  it.each([
    ['', {}],
    ['', { supplierIds: [] }],
    ['', { supplierIds: ['not-an-id'] }],
    ['', { supplierIds: [SUPPLIER, SUPPLIER.toUpperCase()] }],
    [
      '',
      {
        supplierIds: Array.from(
          { length: 51 },
          (_, index) => `0199a0f0-0000-7000-8000-${String(index).padStart(12, '0')}`,
        ),
      },
    ],
    ['', { supplierIds: [SUPPLIER], more: 1 }],
    ['', { supplierIds: [SUPPLIER], beneficiaryRefs: ['fake-beneficiary-1'] }],
    ['/confirm', { supplierIds: [SUPPLIER] }],
    ['/confirm', { stepUpChallengeId: CHALLENGE_ID }],
  ] as const)('refuses a body that isn’t one (%s %j) before the use case runs', async (path, body) => {
    const { app, asked } = await withRenewals({});

    const response = await app.inject(post(path, body));

    expect(response.statusCode).toBe(400);
    expect(asked).toEqual([]);
  });
});

describe('POST /v1/funding-sources/:id/renewals/:renewalId/refresh, once back from the bank (5B3b)', () => {
  it.each([
    ['still waiting at the bank: 202', OPEN, 202],
    [
      'settled: 200',
      { ...OPEN, outcome: 'linked', consentId: 'fake-consent-2', settledAt: new Date('2026-12-01T08:12:00.000Z') },
      200,
    ],
  ] as const)('answers the renewal and the source, %s', async (_name, renewal, status) => {
    const { app, asked } = await withRenewals({
      refresh: { outcome: 'refreshed', renewal, source: SOURCE, consentExpiry: 'pause' },
    });

    const response = await app.inject(post(`/${RENEWAL_ID}/refresh`));

    expect(response.statusCode).toBe(status);
    expect(response.json()).toEqual({
      renewal: {
        ...OPEN_ANSWERED,
        status: renewal.outcome,
        settledAt: renewal.settledAt === null ? null : renewal.settledAt.toISOString(),
      },
      source: SOURCE_SHOWN,
    });
    expect(asked).toEqual([
      ['refresh', { orgId: ORG, userId: LIVE.userId }, keyed('funding-sources.renewal.refresh'), SOURCE_ID, RENEWAL_ID],
    ]);
  });

  it.each([
    [404, 'NOT_FOUND'],
    [503, 'PARTNER_UNAVAILABLE'],
  ] as const)('answers %i %s as the use case refuses', async (status, code) => {
    const { app } = await withRenewals({ refresh: { outcome: 'refused', status, code } });

    const response = await app.inject(post(`/${RENEWAL_ID}/refresh`));

    expect(response.statusCode).toBe(status);
    expect(response.json()).toMatchObject({ error: { code } });
  });

  it('takes no body but an empty one, and a renewal by its ID alone', async () => {
    const { app, asked } = await withRenewals({});

    expect((await app.inject(post(`/${RENEWAL_ID}/refresh`, { outcome: 'linked' }))).statusCode).toBe(400);
    expect((await app.inject(post('/not-an-id/refresh'))).statusCode).toBe(400);
    expect(asked).toEqual([]);
  });
});

describe('GET /v1/funding-sources/:id/renewals: the latest renewals and whom the approval covers (5B3b)', () => {
  it('answers the renewals, newest first, and the approval in force', async () => {
    const { app, asked } = await withRenewals({
      list: {
        outcome: 'read',
        renewals: [OPEN],
        consent: { kind: 'listed', limit: 10, used: 7, coveredSupplierIds: [SUPPLIER] },
      },
    });

    const response = await app.inject(get());

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({
      renewals: [OPEN_ANSWERED],
      consent: { kind: 'listed', limit: 10, used: 7, coveredSupplierIds: [SUPPLIER] },
    });
    expect(asked).toEqual([['list', ORG, SOURCE_ID]]);
  });

  it('answers a source not the organisation’s 404', async () => {
    const { app } = await withRenewals({});

    const response = await app.inject(get());

    expect(response.statusCode).toBe(404);
    expect(response.json()).toMatchObject({ error: { code: 'NOT_FOUND' } });
  });
});

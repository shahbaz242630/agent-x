// Phase 5 slice 5E2 (LP9, BR-17): the case-reference route over HTTP, its use
// case a stub: what it hands it, its answer, who may call it before the use
// case runs, a body that can't be one, and the use case's own refusals. What
// the use case does is payment-case-references.db.test.ts.
import type { IdempotentRequest } from '@agentx/platform/db';
import type { InjectOptions } from 'fastify';
import { afterEach, describe, expect, it } from 'vitest';

import { ORGANIZATION_HEADER } from './access.ts';
import { liveSession } from './live-session.helper.test.ts';
import type { PaymentCaseReferences } from './payment-case-references.ts';
import type { Refused } from './refused.ts';
import { closeServers, COOKIE, ORG, PUBLIC_ORIGIN, routeServer } from './route-server.helper.test.ts';
import { SESSION_COOKIE } from './sign-in.ts';
import type { SessionMember } from './use-case-work.ts';

const PAYMENT_ID = '0199a0f0-0000-7000-8000-0000000000c1';
const MEMBERSHIP_ID = '0199a0f0-0000-7000-8000-000000000033';
const CASE = 'SPARE-DSP/2026-0042';

const LIVE = liveSession('2026-12-02T08:00:00.000Z', { endless: true });

type Role = 'admin' | 'approver' | 'developer' | 'viewer';

interface Asked {
  readonly member: SessionMember;
  readonly idempotent: IdempotentRequest;
  readonly paymentId: string;
  readonly caseRef: string;
}

afterEach(closeServers);

/** A server whose use case answers as given (or as it would), recording what it was asked, the member `role`. */
async function withCases(refusal?: Refused | { readonly outcome: 'conflict' | 'busy' }, role: Role = 'admin') {
  const asked: Asked[] = [];
  const cases: PaymentCaseReferences = {
    add: (member, idempotent, paymentId, caseRef) => {
      asked.push({ member, idempotent, paymentId, caseRef });
      return Promise.resolve(refusal ?? { outcome: 'added', paymentId, caseRef });
    },
  };
  const app = await routeServer({
    live: LIVE,
    member: { outcome: 'active', id: MEMBERSHIP_ID, role },
    paymentCaseReferences: cases,
  });
  return { app, asked };
}

const post = (payload: unknown, id = PAYMENT_ID, key: string | null = 'case-1'): InjectOptions => ({
  method: 'POST',
  url: `/v1/payments/${id}/case-reference`,
  headers: {
    cookie: `${SESSION_COOKIE}=${COOKIE}`,
    [ORGANIZATION_HEADER]: ORG,
    origin: PUBLIC_ORIGIN,
    ...(key !== null && { 'idempotency-key': key }),
    'content-type': 'application/json',
  },
  payload: JSON.stringify(payload),
});

describe('POST /v1/payments/{id}/case-reference (5E2, LP9)', () => {
  it('hands the use case the admin, the key, the payment and the reference, and answers 201 with it as kept', async () => {
    const { app, asked } = await withCases();

    const answer = await app.inject(post({ caseRef: CASE }));

    expect(answer.statusCode).toBe(201);
    expect(answer.json()).toEqual({ paymentId: PAYMENT_ID, caseRef: CASE });
    expect(asked).toHaveLength(1);
    expect(asked[0]).toMatchObject({ paymentId: PAYMENT_ID, caseRef: CASE, member: { orgId: ORG } });
    expect(asked[0]?.idempotent).toMatchObject({ key: 'case-1', operation: 'payments.case-reference' });
  });

  it('refuses anyone but an admin, before the use case runs', async () => {
    for (const role of ['approver', 'developer', 'viewer'] as const) {
      const { app, asked } = await withCases(undefined, role);

      const answer = await app.inject(post({ caseRef: CASE }));

      expect(answer.statusCode).toBe(403);
      expect(asked).toEqual([]);
    }
  });

  it('refuses a body that cannot be one, and a request with no idempotency key, before the use case runs', async () => {
    const { app, asked } = await withCases();
    for (const body of [
      {},
      { caseRef: 'ab' },
      { caseRef: '-starts-with-a-dash' },
      { caseRef: 'has space' },
      { caseRef: 'x'.repeat(65) },
      { caseRef: CASE, extra: true },
      { caseRef: 42 },
    ]) {
      expect((await app.inject(post(body))).statusCode).toBe(400);
    }
    expect((await app.inject(post({ caseRef: CASE }, 'not-a-uuid'))).statusCode).toBe(400);
    expect((await app.inject(post({ caseRef: CASE }, PAYMENT_ID, null))).json()).toMatchObject({
      error: { code: 'IDEMPOTENCY_KEY_INVALID' },
    });
    expect(asked).toEqual([]);
  });

  it('answers the use case’s refusals as they are', async () => {
    for (const [refusal, status, code] of [
      [{ outcome: 'refused', status: 404, code: 'NOT_FOUND' }, 404, 'NOT_FOUND'],
      [{ outcome: 'refused', status: 409, code: 'CASE_REFERENCES_FULL' }, 409, 'CASE_REFERENCES_FULL'],
      [{ outcome: 'refused', status: 503, code: 'INTEGRITY_FAILED' }, 503, 'INTEGRITY_FAILED'],
    ] as const) {
      const { app } = await withCases(refusal);

      const answer = await app.inject(post({ caseRef: CASE }));

      expect(answer.statusCode).toBe(status);
      expect(answer.json()).toMatchObject({ error: { code } });
    }
  });

  it('answers a key reused for another body as a conflict, and a busy key as busy', async () => {
    const conflict = await withCases({ outcome: 'conflict' });
    expect((await conflict.app.inject(post({ caseRef: CASE }))).statusCode).toBe(409);
    const busy = await withCases({ outcome: 'busy' });
    expect((await busy.app.inject(post({ caseRef: CASE }))).statusCode).toBe(409);
  });
});

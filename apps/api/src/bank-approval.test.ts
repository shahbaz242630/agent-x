// Phase 5 slice 5B3c: when an answer reads its request's notices (withNotices),
// with a stand-in for the read itself. A request still headed to the bank,
// INSTRUCTION_READY among them, is read, its time logged; one ended or handed
// off is not. A read turned away as busy leaves the notices out, marked
// `noticesUnread`, with a plain-English warning, never the answer; any other
// failure fails as any read does. What the read finds in the database is
// bank-approval.db.test.ts.
import type { SpendRequestStatus } from '@agentx/core/modules/spend-requests';
import { OrganisationBusy, PoolWaitRanOut } from '@agentx/platform/db';
import { LogCapture, testLogger } from '@agentx/testing';
import { describe, expect, it } from 'vitest';

import { type NoticeReading, withNotices } from './bank-approval.ts';

const ORG = '0199a0f0-0000-7000-8000-000000005b40';
const REQUEST = '0199a0f0-0000-7000-8000-000000005b41';
const CORRELATION = '0199a0f0-0000-7000-8000-000000005b42';

/** A reading whose transaction answers `read` (or fails with it), counting the transactions it opens. */
function reading(read: () => Promise<unknown>) {
  const capture = new LogCapture();
  let opened = 0;
  const notices: NoticeReading = {
    inOrganisation: <T>() => {
      opened += 1;
      return read() as Promise<T>;
    },
    logger: testLogger(capture),
  };
  return { notices, capture, opened: () => opened };
}

const found = (status: SpendRequestStatus) => ({
  outcome: 'found' as const,
  request: { id: REQUEST, status, supplierId: ORG, fundingSourceId: ORG },
});

const noticesOf = (notices: NoticeReading, status: SpendRequestStatus) =>
  withNotices(notices, ORG, CORRELATION, found(status), ({ request }) => request);

describe('withNotices (5B3c)', () => {
  it.each(['APPROVAL_REQUIRED', 'APPROVED', 'INSTRUCTION_READY'] as const)(
    'reads the notices of one %s, still headed to the bank',
    async (status) => {
      const { notices, opened } = reading(() => Promise.resolve(['PAYEE_NEEDS_BANK_APPROVAL']));

      expect(await noticesOf(notices, status)).toMatchObject({ notices: ['PAYEE_NEEDS_BANK_APPROVAL'] });
      expect(opened()).toBe(1);
    },
  );

  it.each(['DENIED', 'CANCELLED', 'EXPIRED', 'HANDED_OFF', 'VALIDATING'] as const)(
    'reads nothing for one %s: none',
    async (status) => {
      const { notices, opened } = reading(() => Promise.reject(new Error('not to be read')));

      expect(await noticesOf(notices, status)).toMatchObject({ notices: [] });
      expect(opened()).toBe(0);
    },
  );

  it('answers a refusal as it is, reading nothing', async () => {
    const { notices, opened } = reading(() => Promise.reject(new Error('not to be read')));
    const refusal = { outcome: 'refused', status: 404, code: 'NOT_FOUND' } as const;

    expect(await withNotices(notices, ORG, CORRELATION, refusal, () => found('APPROVED').request)).toEqual(refusal);
    expect(opened()).toBe(0);
  });

  it('logs how long a read took', async () => {
    const { notices, capture } = reading(() => Promise.resolve([]));

    await noticesOf(notices, 'APPROVED');

    expect(capture.lines()).toEqual([
      expect.objectContaining({
        level: 'info',
        event: 'spend_request.notices_read',
        requestId: REQUEST,
        durationMs: expect.any(Number) as unknown,
      }),
    ]);
  });

  it.each([
    ['its organisation’s share run out', new OrganisationBusy(10_000)],
    ['the pool’s wait run out', new PoolWaitRanOut(new Error('timeout exceeded when trying to connect'))],
    ['a lock wait run out', Object.assign(new Error('lock timeout'), { code: '55P03' })],
    ['a statement past its limit', Object.assign(new Error('canceling statement'), { code: '57014' })],
    ['a deadlock lost', Object.assign(new Error('deadlock detected'), { code: '40P01' })],
  ])(
    'answers what was decided or read without them, marked unread, with a warning, when busy: %s',
    async (_why, error) => {
      const { notices, capture } = reading(() => Promise.reject(error));

      expect(await noticesOf(notices, 'APPROVED')).toEqual({
        ...found('APPROVED'),
        notices: [],
        noticesUnread: true,
      });
      expect(capture.lines()).toEqual([
        expect.objectContaining({
          level: 'warn',
          event: 'spend_request.notices_unread',
          orgId: ORG,
          correlationId: CORRELATION,
          requestId: REQUEST,
        }),
      ]);
    },
  );

  it('fails as any read does on anything but busy-ness', async () => {
    const { notices, capture } = reading(() => Promise.reject(new Error('relation does not exist')));

    await expect(noticesOf(notices, 'APPROVED')).rejects.toThrow('relation does not exist');
    expect(capture.lines()).toEqual([]);
  });
});
